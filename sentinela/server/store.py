"""Persistência (SQLite, WAL). Para volumes grandes, encaminhe para SIEM via alerts.jsonl/syslog."""
from __future__ import annotations

import hashlib
import json
import math
import secrets
import sqlite3
import threading
import time
from typing import Any, Iterable, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  id TEXT PRIMARY KEY, ts REAL, received REAL, host TEXT, user TEXT, source TEXT, type TEXT,
  severity TEXT, action TEXT, ingest TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ev_host_ts ON events(host, ts);
CREATE INDEX IF NOT EXISTS ev_user_ts ON events(user, ts);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, created REAL, updated REAL, rule_id TEXT, rule_name TEXT,
  severity TEXT, host TEXT, user TEXT, group_key TEXT, status TEXT, count INTEGER, event_ids TEXT,
  summary TEXT, mitre TEXT, playbooks TEXT, playbook_results TEXT, notes TEXT);
CREATE INDEX IF NOT EXISTS al_status ON alerts(status, updated);
CREATE INDEX IF NOT EXISTS al_rule_key ON alerts(rule_id, group_key, updated);
CREATE TABLE IF NOT EXISTS hosts(
  host TEXT PRIMARY KEY, user TEXT, first_seen REAL, last_seen REAL, last_heartbeat REAL, agent_version TEXT,
  os TEXT, risk REAL DEFAULT 0, risk_ts REAL, lockdown INTEGER DEFAULT 0, lockdown_reason TEXT,
  silent_alerted INTEGER DEFAULT 0, integrity TEXT, token_hash TEXT, enrolled REAL);
CREATE INDEX IF NOT EXISTS hosts_token ON hosts(token_hash);
CREATE TABLE IF NOT EXISTS commands(
  id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT, command TEXT, args TEXT, status TEXT, created REAL,
  delivered REAL, acked REAL, result TEXT, requested_by TEXT);
CREATE INDEX IF NOT EXISTS cmd_host_status ON commands(host, status);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT, action TEXT, details TEXT);
"""

SEV_WEIGHT = {"info": 0, "low": 1, "medium": 5, "high": 15, "critical": 40}
RISK_HALF_LIFE = 24 * 3600


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Store:
    def __init__(self, path: str):
        self.path = path
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        if path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)

    def q(self, sql: str, args: Iterable = ()) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, tuple(args)).fetchall()]

    def x(self, sql: str, args: Iterable = ()) -> int:
        with self.lock:
            cur = self.db.execute(sql, tuple(args))
            return cur.lastrowid

    # ---------------- eventos ---------------- #
    def add_event(self, ev: dict, ingest: str) -> bool:
        try:
            self.x("INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?)", (
                ev["id"], ev["ts"], time.time(), ev.get("host", ""), ev.get("user", ""), ev.get("source", ""),
                ev.get("type", ""), ev.get("severity", "info"), ev.get("action", ""), ingest, json.dumps(ev, ensure_ascii=False)))
            return True
        except sqlite3.IntegrityError:
            return False  # duplicado (reenvio do spool)

    def events(self, where: str = "1=1", args: Iterable = (), limit: int = 200) -> list[dict]:
        rows = self.q(f"SELECT data FROM events WHERE {where} ORDER BY ts DESC LIMIT ?", (*args, limit))
        return [json.loads(r["data"]) for r in rows]

    def events_in_window(self, group_field: str, group_value: str, since: float, until: float) -> list[dict]:
        col = {"host": "host", "user": "user"}.get(group_field)
        if col:
            return self.events(f"{col}=? AND ts>=? AND ts<=?", (group_value, since, until), limit=5000)
        # agrupamento por campo arbitrário (ex.: details.actor): filtra em Python
        from .rules import get_path
        return [e for e in self.events("ts>=? AND ts<=?", (since, until), limit=20000)
                if str(get_path(e, group_field)) == str(group_value)]

    # ---------------- hosts ---------------- #
    def touch_host(self, ev: dict) -> None:
        now = time.time()
        host = ev.get("host") or "?"
        row = self.q("SELECT * FROM hosts WHERE host=?", (host,))
        weight = SEV_WEIGHT.get(ev.get("severity", "info"), 0)
        if ev.get("type") == "heartbeat":
            weight = 0
        if not row:
            self.x("INSERT INTO hosts(host,user,first_seen,last_seen,risk,risk_ts) VALUES(?,?,?,?,?,?)",
                   (host, ev.get("user", ""), now, now, weight, now))
            row = self.q("SELECT * FROM hosts WHERE host=?", (host,))
        h = row[0]
        risk = (h["risk"] or 0) * math.pow(0.5, (now - (h["risk_ts"] or now)) / RISK_HALF_LIFE) + weight
        sets = {"last_seen": now, "risk": round(risk, 2), "risk_ts": now, "silent_alerted": 0}
        if ev.get("user") and ev.get("source") != "agent":
            sets["user"] = ev["user"]
        if ev.get("type") in ("heartbeat", "agent_started"):
            d = ev.get("details", {})
            sets.update({"last_heartbeat": now, "agent_version": d.get("version") or ev.get("agent_version"),
                         "os": d.get("os", h["os"]), "integrity": json.dumps(d.get("integrity", {}))})
        cols = ",".join(f"{k}=?" for k in sets)
        self.x(f"UPDATE hosts SET {cols} WHERE host=?", (*sets.values(), host))

    def hosts(self) -> list[dict]:
        now = time.time()
        out = []
        for h in self.q("SELECT * FROM hosts ORDER BY last_seen DESC"):
            h.pop("token_hash", None)
            h["risk_now"] = round((h["risk"] or 0) * math.pow(0.5, (now - (h["risk_ts"] or now)) / RISK_HALF_LIFE), 1)
            h["integrity"] = json.loads(h["integrity"]) if h.get("integrity") else {}
            out.append(h)
        return sorted(out, key=lambda h: -h["risk_now"])

    def host(self, host: str) -> Optional[dict]:
        r = self.q("SELECT * FROM hosts WHERE host=?", (host,))
        return r[0] if r else None

    def enroll(self, host: str, info: dict) -> tuple[str, bool]:
        tok = "sh_" + secrets.token_urlsafe(32)
        now = time.time()
        existed = self.host(host) is not None and bool(self.host(host).get("token_hash"))
        if self.host(host) is None:
            self.x("INSERT INTO hosts(host,first_seen,last_seen,risk,risk_ts) VALUES(?,?,?,0,?)", (host, now, now, now))
        self.x("UPDATE hosts SET token_hash=?, enrolled=?, os=?, agent_version=? WHERE host=?",
               (token_hash(tok), now, info.get("os", ""), info.get("version", ""), host))
        return tok, existed

    def host_by_token(self, token: str) -> Optional[str]:
        r = self.q("SELECT host FROM hosts WHERE token_hash=?", (token_hash(token),))
        return r[0]["host"] if r else None

    def set_lockdown(self, host: str, active: bool, reason: str) -> None:
        if not self.host(host):
            now = time.time()
            self.x("INSERT INTO hosts(host,first_seen,last_seen,risk,risk_ts) VALUES(?,?,?,0,?)", (host, now, now, now))
        self.x("UPDATE hosts SET lockdown=?, lockdown_reason=? WHERE host=?", (int(active), reason, host))

    # ---------------- comandos ---------------- #
    def enqueue(self, host: str, command: str, args: dict, by: str) -> int:
        return self.x("INSERT INTO commands(host,command,args,status,created,requested_by) VALUES(?,?,?,?,?,?)",
                      (host, command, json.dumps(args), "pending", time.time(), by))

    def pending_commands(self, host: str) -> list[dict]:
        rows = self.q("SELECT id,command,args FROM commands WHERE host=? AND status='pending' ORDER BY id", (host,))
        now = time.time()
        for r in rows:
            self.x("UPDATE commands SET status='delivered', delivered=? WHERE id=?", (now, r["id"]))
            r["args"] = json.loads(r["args"] or "{}")
        return rows

    def ack_command(self, host: str, cid: int, ok: bool, result: Any) -> bool:
        r = self.q("SELECT id FROM commands WHERE id=? AND host=?", (cid, host))
        if not r:
            return False
        self.x("UPDATE commands SET status=?, acked=?, result=? WHERE id=?",
               ("done" if ok else "failed", time.time(), json.dumps(result), cid))
        return True

    def commands(self, host: Optional[str] = None, limit: int = 100) -> list[dict]:
        if host:
            return self.q("SELECT * FROM commands WHERE host=? ORDER BY id DESC LIMIT ?", (host, limit))
        return self.q("SELECT * FROM commands ORDER BY id DESC LIMIT ?", (limit,))

    # ---------------- alertas ---------------- #
    def find_open_alert(self, rule_id: str, group_key: str, since: float) -> Optional[dict]:
        r = self.q("SELECT * FROM alerts WHERE rule_id=? AND group_key=? AND status IN ('open','investigating') "
                   "AND updated>=? ORDER BY id DESC LIMIT 1", (rule_id, group_key, since))
        return r[0] if r else None

    def create_alert(self, a: dict) -> int:
        now = time.time()
        return self.x(
            "INSERT INTO alerts(created,updated,rule_id,rule_name,severity,host,user,group_key,status,count,event_ids,"
            "summary,mitre,playbooks,playbook_results,notes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (now, now, a["rule_id"], a["rule_name"], a["severity"], a.get("host", ""), a.get("user", ""), a["group_key"],
             "open", 1, json.dumps(a["event_ids"]), a["summary"], json.dumps(a.get("mitre", [])),
             json.dumps(a.get("playbooks", [])), "[]", "[]"))

    def bump_alert(self, alert_id: int, event_id: str, severity: str) -> None:
        a = self.alert(alert_id)
        ids = (a["event_ids"] + [event_id])[-50:]
        self.x("UPDATE alerts SET updated=?, count=count+1, event_ids=?, severity=? WHERE id=?",
               (time.time(), json.dumps(ids), severity, alert_id))

    def alert(self, alert_id: int) -> Optional[dict]:
        r = self.q("SELECT * FROM alerts WHERE id=?", (alert_id,))
        if not r:
            return None
        a = r[0]
        for k in ("event_ids", "mitre", "playbooks", "playbook_results", "notes"):
            a[k] = json.loads(a[k] or "[]")
        return a

    def alerts(self, status: Optional[str] = None, limit: int = 200) -> list[dict]:
        if status:
            ids = self.q("SELECT id FROM alerts WHERE status=? ORDER BY updated DESC LIMIT ?", (status, limit))
        else:
            ids = self.q("SELECT id FROM alerts ORDER BY updated DESC LIMIT ?", (limit,))
        return [self.alert(r["id"]) for r in ids]

    def set_playbook_results(self, alert_id: int, results: list) -> None:
        self.x("UPDATE alerts SET playbook_results=? WHERE id=?", (json.dumps(results, ensure_ascii=False), alert_id))

    def set_alert_status(self, alert_id: int, status: str, note: str, actor: str) -> None:
        a = self.alert(alert_id)
        notes = a["notes"] + ([{"ts": time.time(), "actor": actor, "status": status, "note": note}])
        self.x("UPDATE alerts SET status=?, updated=?, notes=? WHERE id=?", (status, time.time(), json.dumps(notes), alert_id))

    # ---------------- auditoria / manutenção ---------------- #
    def audit(self, actor: str, action: str, details: dict) -> None:
        self.x("INSERT INTO audit(ts,actor,action,details) VALUES(?,?,?,?)", (time.time(), actor, action, json.dumps(details)))

    def purge(self, retention_days: int) -> None:
        cutoff = time.time() - retention_days * 86400
        self.x("DELETE FROM events WHERE ts<?", (cutoff,))
        self.x("DELETE FROM commands WHERE created<?", (cutoff,))

    def stats(self) -> dict:
        day = time.time() - 86400
        by_type = self.q("SELECT type, action, COUNT(*) n FROM events WHERE ts>=? AND type!='heartbeat' GROUP BY type, action ORDER BY n DESC", (day,))
        sev = self.q("SELECT severity, COUNT(*) n FROM alerts WHERE status IN ('open','investigating') GROUP BY severity")
        return {
            "events_24h": self.q("SELECT COUNT(*) n FROM events WHERE ts>=? AND type!='heartbeat'", (day,))[0]["n"],
            "blocked_24h": self.q("SELECT COUNT(*) n FROM events WHERE ts>=? AND action='blocked'", (day,))[0]["n"],
            "open_alerts": {r["severity"]: r["n"] for r in sev},
            "hosts": self.q("SELECT COUNT(*) n FROM hosts")[0]["n"],
            "hosts_lockdown": self.q("SELECT COUNT(*) n FROM hosts WHERE lockdown=1")[0]["n"],
            "by_type_24h": by_type[:30],
        }
