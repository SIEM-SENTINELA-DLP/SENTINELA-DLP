"""Servidor central do Sentinela DLP: ingestão, correlação, alertas, playbooks, política e console."""
from __future__ import annotations

import fnmatch
import hmac
import json
import logging
import os
import re
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

import yaml
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from .. import PRODUCT, __version__
from ..detectors import SEVERITY_ORDER
from ..policy import DEFAULT_POLICY, deep_merge
from .playbooks import Notifier, PlaybookRunner
from .rules import RuleEngine
from .store import Store

log = logging.getLogger("sentinela.server")
ROOT = Path(__file__).resolve().parents[2]
STATIC = Path(__file__).resolve().parent / "static"
_ENV = re.compile(r"\$\{([A-Z0-9_]+)(?::-([^}]*))?\}")


# --------------------------------------------------------------------------- #
# Configuração
# --------------------------------------------------------------------------- #
def _expand_env(obj: Any) -> Any:
    if isinstance(obj, str):
        return _ENV.sub(lambda m: os.environ.get(m.group(1), m.group(2) or ""), obj)
    if isinstance(obj, dict):
        return {k: _expand_env(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_expand_env(v) for v in obj]
    return obj


def load_yaml(path: Path) -> dict:
    if not path.exists():
        return {}
    return _expand_env(yaml.safe_load(path.read_text(encoding="utf-8")) or {})


def load_config(path: Optional[str] = None) -> dict:
    cfg_path = Path(path or os.environ.get("SENTINELA_SERVER_CONFIG", ROOT / "config" / "server.yaml"))
    cfg = load_yaml(cfg_path)
    base = cfg_path.parent
    for key, default in (("rules_file", "rules.yaml"), ("playbooks_file", "playbooks.yaml"), ("policy_file", "policy.yaml")):
        p = Path(cfg.get(key, default))
        cfg[key] = str(p if p.is_absolute() else base / p)
    return cfg


# --------------------------------------------------------------------------- #
# Modelos
# --------------------------------------------------------------------------- #
class EventIn(BaseModel):
    id: str = Field(min_length=8, max_length=64)
    ts: float
    host: str = Field(default="", max_length=255)
    user: str = Field(default="", max_length=255)
    source: str = Field(max_length=32)
    type: str = Field(max_length=64)
    severity: str = "info"
    action: str = Field(default="", max_length=32)
    details: dict = {}
    findings: dict = {}

    model_config = {"extra": "allow"}


class EventBatch(BaseModel):
    events: list[EventIn] = Field(max_length=1000)


class EnrollIn(BaseModel):
    host: str = Field(min_length=1, max_length=255)
    os: str = ""
    version: str = ""


class AckIn(BaseModel):
    ok: bool
    result: dict = {}


class CommandIn(BaseModel):
    command: str
    args: dict = {}


class LockdownIn(BaseModel):
    active: bool
    reason: str = ""


class StatusIn(BaseModel):
    status: str
    note: str = ""


class PlaybookRunIn(BaseModel):
    host: str
    reason: str = "execução manual"


# --------------------------------------------------------------------------- #
class Principal:
    def __init__(self, kind: str, name: str, host: Optional[str] = None):
        self.kind, self.name, self.host = kind, name, host


class Sentinela:
    """Estado do servidor (injetável para testes)."""

    def __init__(self, cfg: dict, sync_playbooks: bool = False):
        self.cfg = cfg
        srv = cfg.get("server", {})
        self.store = Store(srv.get("db_path", "sentinela.db"))
        self.log_dir = Path(srv.get("log_dir", "logs"))
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.heartbeat_timeout = float(srv.get("heartbeat_timeout", 300))
        self.retention_days = int(srv.get("retention_days", 180))
        auth = cfg.get("auth", {})
        self.admin_tokens = [t for t in auth.get("admin_tokens", []) if t]
        self.enroll_tokens = [t for t in auth.get("enroll_tokens", []) if t]
        self.agent_tokens = [t for t in auth.get("agent_tokens", []) if t]  # legado: token compartilhado
        self.ingest_tokens = {k: v for k, v in (auth.get("ingest_tokens") or {}).items() if v}
        self.allow_reenroll = bool(auth.get("allow_reenroll", True))
        self._lock = threading.Lock()
        self.reload()
        self.sync_playbooks = sync_playbooks
        self.runner = PlaybookRunner(self.store, self.playbooks,
                                     Notifier(cfg.get("notifications", {}), cfg.get("dashboard_url", ""), self.write_alert_log),
                                     sync=sync_playbooks)

    def reload(self) -> None:
        self.rules = load_yaml(Path(self.cfg["rules_file"])).get("rules", []) if self.cfg.get("rules_file") else self.cfg.get("rules", [])
        self.playbooks = load_yaml(Path(self.cfg["playbooks_file"])).get("playbooks", {}) if self.cfg.get("playbooks_file") else self.cfg.get("playbooks", {})
        pol = load_yaml(Path(self.cfg["policy_file"])) if self.cfg.get("policy_file") else {"policy": self.cfg.get("policy", {})}
        self.policy = pol.get("policy", {})
        self.host_overrides = pol.get("host_overrides", {})
        self.engine = RuleEngine(self.store, self.rules)
        if hasattr(self, "runner"):
            self.runner.playbooks = self.playbooks

    # ---- logs para SIEM (Wazuh/Splunk/Elastic/Sentinel leem estes arquivos) ---- #
    def _append(self, name: str, obj: dict) -> None:
        with self._lock, open(self.log_dir / name, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(obj, ensure_ascii=False) + "\n")

    def write_alert_log(self, alert: dict) -> None:
        self._append("alerts.jsonl", {"product": PRODUCT, "kind": "alert", "ts": time.time(), **alert})

    # ---- autenticação ---- #
    def authenticate(self, token: str) -> Optional[Principal]:
        if not token:
            return None
        for t in self.admin_tokens:
            if hmac.compare_digest(t, token):
                return Principal("admin", "admin")
        host = self.store.host_by_token(token)
        if host:
            return Principal("agent", host, host)
        for t in self.agent_tokens:
            if hmac.compare_digest(t, token):
                return Principal("agent", "shared-token")
        for name, t in self.ingest_tokens.items():
            if hmac.compare_digest(t, token):
                return Principal("ingest", name)
        for t in self.enroll_tokens:
            if hmac.compare_digest(t, token):
                return Principal("enroll", "enroll")
        return None

    # ---- política ---- #
    def policy_for(self, host: str) -> dict:
        pol = deep_merge(self.policy, {})
        for pattern, override in (self.host_overrides or {}).items():
            if fnmatch.fnmatch(host.lower(), pattern.lower()):
                pol = deep_merge(pol, override)
        return pol

    # ---- ingestão ---- #
    def ingest(self, ev: dict, principal: Principal) -> list[dict]:
        if principal.kind == "agent" and principal.host:
            ev["host"] = principal.host  # o host vem da credencial, não do payload
        elif principal.kind == "ingest":
            ev["ingest_source"] = principal.name
            if not ev.get("host"):
                ev["host"] = f"{principal.name}:{ev.get('user') or 'desconhecido'}"
        if ev.get("severity") not in SEVERITY_ORDER:
            ev["severity"] = "info"
        if not self.store.add_event(ev, principal.name):
            return []
        self.store.touch_host(ev)
        if ev.get("type") != "heartbeat" or ev.get("severity") != "info":
            self._append("events.jsonl", ev)
        alerts = self.engine.evaluate(ev)
        for a in alerts:
            self.write_alert_log(a)
            self.runner.run_for_alert(a)
        return alerts

    # ---- tarefas periódicas ---- #
    def check_silent_agents(self) -> list[dict]:
        out = []
        now = time.time()
        for h in self.store.q("SELECT * FROM hosts WHERE last_heartbeat IS NOT NULL AND last_heartbeat < ? AND silent_alerted=0",
                              (now - self.heartbeat_timeout,)):
            self.store.x("UPDATE hosts SET silent_alerted=1 WHERE host=?", (h["host"],))
            ev = {"id": f"silent-{h['host']}-{int(now)}", "ts": now, "host": h["host"], "user": h.get("user") or "",
                  "source": "server", "type": "agent_silent", "severity": "high", "action": "detected",
                  "details": {"last_heartbeat": h["last_heartbeat"], "silent_for_s": int(now - h["last_heartbeat"])}, "findings": {}}
            self.store.add_event(ev, "server")
            for a in self.engine.evaluate(ev):
                self.write_alert_log(a)
                self.runner.run_for_alert(a)
                out.append(a)
            self.store.x("UPDATE hosts SET silent_alerted=1 WHERE host=?", (h["host"],))
        return out

    def background(self, stop: threading.Event) -> None:
        last_purge = 0.0
        while not stop.wait(30):
            try:
                self.check_silent_agents()
                if time.time() - last_purge > 86400:
                    self.store.purge(self.retention_days)
                    last_purge = time.time()
            except Exception:
                log.exception("erro na tarefa periódica")


# --------------------------------------------------------------------------- #
def create_app(cfg: Optional[dict] = None, sync_playbooks: bool = False) -> FastAPI:
    cfg = cfg if cfg is not None else load_config()
    st = Sentinela(cfg, sync_playbooks=sync_playbooks)
    stop = threading.Event()

    @asynccontextmanager
    async def lifespan(_app):
        t = threading.Thread(target=st.background, args=(stop,), daemon=True)
        t.start()
        yield
        stop.set()

    app = FastAPI(title="Sentinela DLP", version=__version__, lifespan=lifespan)
    app.state.sentinela = st
    origins = cfg.get("server", {}).get("cors_origins", [])
    if origins:
        app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["*"], allow_headers=["*"])

    def principal(request: Request) -> Principal:
        auth = request.headers.get("authorization", "")
        tok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        p = st.authenticate(tok)
        if not p:
            raise HTTPException(401, "token inválido")
        return p

    def need(*kinds: str):
        def dep(p: Principal = Depends(principal)) -> Principal:
            if p.kind not in kinds:
                raise HTTPException(403, "sem permissão")
            return p
        return dep

    admin = need("admin")

    # ------------------------------ agentes ------------------------------ #
    @app.get("/healthz")
    def healthz():
        return {"ok": True, "version": __version__}

    @app.post("/api/v1/enroll")
    def enroll(body: EnrollIn, p: Principal = Depends(need("enroll", "admin"))):
        if not st.allow_reenroll and st.store.host(body.host) and st.store.host(body.host).get("token_hash"):
            raise HTTPException(409, "host já registrado; revogue no console antes de registrar novamente")
        token, existed = st.store.enroll(body.host, body.model_dump())
        st.store.audit(p.name, "enroll", {"host": body.host, "reenroll": existed})
        if existed:
            st.ingest({"id": f"reenroll-{body.host}-{int(time.time() * 1000)}", "ts": time.time(), "host": body.host,
                       "user": "", "source": "server", "type": "agent_reenrolled", "severity": "medium",
                       "action": "detected", "details": body.model_dump(), "findings": {}}, Principal("server", "server"))
        return {"token": token, "host": body.host}

    @app.post("/api/v1/events")
    def post_events(batch: EventBatch, p: Principal = Depends(need("agent", "ingest", "admin"))):
        alerts = []
        for e in batch.events:
            alerts += st.ingest(e.model_dump(), p)
        return {"accepted": len(batch.events), "alerts": [a["id"] for a in alerts]}

    @app.get("/api/v1/policy")
    def get_policy(host: str = "", p: Principal = Depends(need("agent", "admin"))):
        h = p.host or host
        hrow = st.store.host(h) or {}
        return {"policy": st.policy_for(h), "lockdown": bool(hrow.get("lockdown")),
                "lockdown_reason": hrow.get("lockdown_reason") or ""}

    @app.get("/api/v1/policy/browser")
    def browser_policy(p: Principal = Depends(need("agent", "ingest", "admin"))):
        pol = deep_merge(DEFAULT_POLICY, st.policy)
        return {"browser": pol.get("browser", {}), "detectors": pol.get("detectors", {}),
                "fingerprint_key": pol.get("fingerprint_key"), "mode": pol.get("mode")}

    def _own_host(p: Principal, host: str) -> None:
        if p.kind == "agent" and p.host and p.host != host:
            raise HTTPException(403, "host diferente da credencial")

    @app.get("/api/v1/agents/{host}/commands")
    def agent_commands(host: str, p: Principal = Depends(need("agent"))):
        _own_host(p, host)
        if not p.host:
            raise HTTPException(403, "comandos exigem token por host (enroll)")
        return {"commands": st.store.pending_commands(host)}

    @app.post("/api/v1/agents/{host}/commands/{cid}/ack")
    def agent_ack(host: str, cid: int, body: AckIn, p: Principal = Depends(need("agent"))):
        _own_host(p, host)
        if not st.store.ack_command(host, cid, body.ok, body.result):
            raise HTTPException(404, "comando não encontrado")
        return {"ok": True}

    # ------------------------------ console ------------------------------ #
    @app.get("/api/v1/stats")
    def stats(_=Depends(admin)):
        return st.store.stats()

    @app.get("/api/v1/alerts")
    def alerts(status: Optional[str] = None, limit: int = 200, _=Depends(admin)):
        return {"alerts": st.store.alerts(status, min(limit, 1000))}

    @app.get("/api/v1/alerts/{aid}")
    def alert(aid: int, _=Depends(admin)):
        a = st.store.alert(aid)
        if not a:
            raise HTTPException(404)
        ids = a["event_ids"]
        a["events"] = st.store.events(f"id IN ({','.join('?' * len(ids))})", ids, limit=100) if ids else []
        return a

    @app.post("/api/v1/alerts/{aid}/status")
    def alert_status(aid: int, body: StatusIn, p: Principal = Depends(admin)):
        if body.status not in ("open", "investigating", "resolved", "false_positive"):
            raise HTTPException(400, "status inválido")
        if not st.store.alert(aid):
            raise HTTPException(404)
        st.store.set_alert_status(aid, body.status, body.note, p.name)
        st.store.audit(p.name, "alert_status", {"alert": aid, "status": body.status})
        return {"ok": True}

    @app.post("/api/v1/alerts/{aid}/approve/{playbook}/{step}")
    def approve(aid: int, playbook: str, step: int, p: Principal = Depends(admin)):
        a = st.store.alert(aid)
        if not a:
            raise HTTPException(404)
        res = st.runner.run(playbook, a, approved_step=step, actor=p.name)
        results = [r for r in a["playbook_results"] if not (r.get("playbook") == playbook and r.get("step") == step)] + res
        st.store.set_playbook_results(aid, results)
        st.store.audit(p.name, "approve_step", {"alert": aid, "playbook": playbook, "step": step})
        return {"results": res}

    @app.get("/api/v1/events")
    def events(host: Optional[str] = None, type: Optional[str] = None, limit: int = 200, include_heartbeat: bool = False, _=Depends(admin)):
        where, args = ["1=1"], []
        if host:
            where.append("host=?"); args.append(host)
        if type:
            where.append("type=?"); args.append(type)
        if not include_heartbeat:
            where.append("type!='heartbeat'")
        return {"events": st.store.events(" AND ".join(where), args, min(limit, 2000))}

    @app.get("/api/v1/hosts")
    def hosts(_=Depends(admin)):
        now = time.time()
        out = st.store.hosts()
        for h in out:
            h["online"] = bool(h.get("last_heartbeat")) and now - h["last_heartbeat"] < st.heartbeat_timeout
        return {"hosts": out}

    @app.post("/api/v1/hosts/{host}/commands")
    def host_command(host: str, body: CommandIn, p: Principal = Depends(admin)):
        if body.command not in PlaybookRunner.AGENT_COMMANDS:
            raise HTTPException(400, "comando inválido")
        if body.command in ("lockdown", "unlock"):
            st.store.set_lockdown(host, body.command == "lockdown", body.args.get("reason", "console"))
        cid = st.store.enqueue(host, body.command, body.args, p.name)
        st.store.audit(p.name, "host_command", {"host": host, "command": body.command, "id": cid})
        return {"id": cid}

    @app.post("/api/v1/hosts/{host}/lockdown")
    def host_lockdown(host: str, body: LockdownIn, p: Principal = Depends(admin)):
        return host_command(host, CommandIn(command="lockdown" if body.active else "unlock", args={"reason": body.reason}), p)

    @app.post("/api/v1/hosts/{host}/revoke")
    def host_revoke(host: str, p: Principal = Depends(admin)):
        st.store.x("UPDATE hosts SET token_hash=NULL WHERE host=?", (host,))
        st.store.audit(p.name, "revoke", {"host": host})
        return {"ok": True}

    @app.get("/api/v1/commands")
    def commands(host: Optional[str] = None, _=Depends(admin)):
        return {"commands": st.store.commands(host)}

    @app.post("/api/v1/playbooks/{name}/run")
    def run_playbook(name: str, body: PlaybookRunIn, p: Principal = Depends(admin)):
        fake = {"id": 0, "rule_id": "manual", "rule_name": f"Playbook manual: {name}", "severity": "high",
                "host": body.host, "user": "", "summary": body.reason, "playbooks": [name]}
        res = st.runner.run(name, fake, actor=p.name)
        st.store.audit(p.name, "run_playbook", {"playbook": name, "host": body.host})
        return {"results": res}

    @app.get("/api/v1/rules")
    def rules(_=Depends(admin)):
        return {"rules": st.rules, "playbooks": st.playbooks}

    @app.post("/api/v1/reload")
    def reload(p: Principal = Depends(admin)):
        st.reload()
        st.store.audit(p.name, "reload", {})
        return {"rules": len(st.engine.rules), "playbooks": len(st.playbooks)}

    @app.get("/api/v1/audit")
    def audit(_=Depends(admin)):
        return {"audit": st.store.q("SELECT * FROM audit ORDER BY id DESC LIMIT 500")}

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    @app.exception_handler(Exception)
    async def unhandled(_req, exc):  # não vaza stacktrace para clientes
        log.exception("erro não tratado: %s", exc)
        return JSONResponse({"detail": "erro interno"}, status_code=500)

    return app


def run() -> None:
    import uvicorn
    logging.basicConfig(level=os.environ.get("SENTINELA_LOG", "INFO"))
    cfg = load_config()
    srv = cfg.get("server", {})
    uvicorn.run(create_app(cfg), host=srv.get("host", "0.0.0.0"), port=int(srv.get("port", 8443)),
                ssl_certfile=srv.get("tls_cert") or None, ssl_keyfile=srv.get("tls_key") or None)


if __name__ == "__main__":
    run()
