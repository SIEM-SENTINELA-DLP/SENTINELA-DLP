import time
import uuid

import pytest
from fastapi.testclient import TestClient

from sentinela.server.app import create_app
from sentinela.server.rules import matches

ADMIN, ENROLL, BROWSER = "adm-token", "enroll-token", "browser-token"

RULES = [
    {"id": "R-MATCH", "name": "push bloqueado", "type": "match", "when": {"type": "git_push_blocked"},
     "severity": "high", "playbooks": ["notify"]},
    {"id": "R-TAMPER", "name": "tamper", "type": "match",
     "when": {"details.tags": {"contains": "tamper"}, "action": {"not": "blocked"}}, "severity": "critical",
     "playbooks": ["contain"]},
    {"id": "R-THRESH", "name": "3 bloqueios", "type": "threshold", "when": {"action": "blocked"},
     "group_by": "host", "window": 600, "count": 3, "severity": "critical", "playbooks": ["contain_approval"]},
    {"id": "R-SEQ", "name": "copiou e tentou enviar", "type": "sequence", "group_by": "host", "window": 900,
     "steps": [{"type": "clipboard_sensitive", "severity": {"gte": "high"}}, {"type": ["command_warned", "paste_blocked"]}],
     "severity": "high"},
    {"id": "R-SILENT", "name": "agente silencioso", "type": "match", "when": {"type": "agent_silent"}, "severity": "high"},
    {"id": "R-DISTINCT", "name": "clone em massa", "type": "threshold", "when": {"source": "github", "details.action": "git.clone"},
     "group_by": "user", "distinct": "details.repo", "window": 3600, "count": 3, "severity": "high"},
]
PLAYBOOKS = {
    "notify": {"steps": [{"action": "notify", "channels": ["log", "slack"]}]},
    "contain": {"steps": [{"action": "agent_command", "command": "lockdown", "args": {"reason": "{{alert.rule_name}}"}},
                          {"action": "agent_command", "command": "triage"}]},
    "contain_approval": {"steps": [{"action": "agent_command", "command": "lockdown", "require_approval": True}]},
}


@pytest.fixture
def client(tmp_path):
    cfg = {
        "server": {"db_path": str(tmp_path / "t.db"), "log_dir": str(tmp_path / "logs"), "heartbeat_timeout": 60},
        "auth": {"admin_tokens": [ADMIN], "enroll_tokens": [ENROLL], "ingest_tokens": {"browser": BROWSER}},
        "rules": RULES, "playbooks": PLAYBOOKS,
        "policy": {"allowed_git_remotes": ["github.com/empresa/*"], "mode": "enforce"},
    }
    app = create_app(cfg, sync_playbooks=True)
    with TestClient(app) as c:
        c.st = app.state.sentinela
        yield c


def h(tok):
    return {"Authorization": f"Bearer {tok}"}


def enroll(client, host="pc-01"):
    r = client.post("/api/v1/enroll", json={"host": host, "os": "Linux"}, headers=h(ENROLL))
    assert r.status_code == 200
    return r.json()["token"]


def ev(type_, **kw):
    base = {"id": str(uuid.uuid4()), "ts": time.time(), "host": "pc-01", "user": "ana", "source": "shell",
            "type": type_, "severity": "medium", "action": "alerted", "details": {}, "findings": {}}
    base.update(kw)
    return base


def send(client, tok, *events):
    r = client.post("/api/v1/events", json={"events": list(events)}, headers=h(tok))
    assert r.status_code == 200, r.text
    return r.json()


def test_auth_required(client):
    assert client.post("/api/v1/events", json={"events": []}).status_code == 401
    assert client.get("/api/v1/alerts", headers=h(BROWSER)).status_code == 403
    assert client.get("/api/v1/alerts", headers=h("errado")).status_code == 401


def test_match_rule_creates_alert_and_dedups(client):
    tok = enroll(client)
    r = send(client, tok, ev("git_push_blocked", source="git", action="blocked", severity="high"))
    assert len(r["alerts"]) == 1
    r2 = send(client, tok, ev("git_push_blocked", source="git", action="blocked", severity="high"))
    assert r2["alerts"] == []  # suprimido: incrementa o alerta aberto
    alerts = client.get("/api/v1/alerts", headers=h(ADMIN)).json()["alerts"]
    a = next(a for a in alerts if a["rule_id"] == "R-MATCH")
    assert a["count"] == 2
    assert a["playbook_results"][0]["status"] == "ok"


def test_agent_cannot_spoof_host(client):
    tok = enroll(client, "pc-real")
    send(client, tok, ev("command_warned", host="pc-ceo"))
    events = client.get("/api/v1/events", headers=h(ADMIN)).json()["events"]
    assert events[0]["host"] == "pc-real"
    assert client.get("/api/v1/agents/pc-ceo/commands", headers=h(tok)).status_code == 403


def test_tamper_triggers_lockdown_playbook_and_agent_receives(client):
    tok = enroll(client)
    send(client, tok, ev("exfil_process", source="process", action="alerted", details={"tags": ["tamper"]}))
    cmds = client.get("/api/v1/agents/pc-01/commands", headers=h(tok)).json()["commands"]
    assert [c["command"] for c in cmds] == ["lockdown", "triage"]
    assert cmds[0]["args"]["reason"] == "tamper"
    pol = client.get("/api/v1/policy", headers=h(tok)).json()
    assert pol["lockdown"] is True
    r = client.post(f"/api/v1/agents/pc-01/commands/{cmds[0]['id']}/ack", json={"ok": True, "result": {}}, headers=h(tok))
    assert r.status_code == 200
    assert client.get("/api/v1/agents/pc-01/commands", headers=h(tok)).json()["commands"] == []


def test_threshold_with_approval(client):
    tok = enroll(client)
    for _ in range(3):
        send(client, tok, ev("command_blocked", action="blocked", severity="high"))
    alerts = client.get("/api/v1/alerts", headers=h(ADMIN)).json()["alerts"]
    a = next(a for a in alerts if a["rule_id"] == "R-THRESH")
    assert a["playbook_results"][0]["status"] == "pending_approval"
    assert client.get("/api/v1/agents/pc-01/commands", headers=h(tok)).json()["commands"] == []
    r = client.post(f"/api/v1/alerts/{a['id']}/approve/contain_approval/0", headers=h(ADMIN))
    assert r.json()["results"][0]["status"] == "ok"
    assert client.get("/api/v1/agents/pc-01/commands", headers=h(tok)).json()["commands"][0]["command"] == "lockdown"


def test_sequence_rule(client):
    tok = enroll(client)
    r = send(client, tok, ev("command_warned"))
    assert not any(client.st.store.alert(i)["rule_id"] == "R-SEQ" for i in r["alerts"])
    send(client, tok, ev("clipboard_sensitive", source="clipboard", severity="critical", ts=time.time() - 5))
    r = send(client, tok, ev("paste_blocked", source="browser"))
    assert any(client.st.store.alert(i)["rule_id"] == "R-SEQ" for i in r["alerts"])


def test_distinct_threshold(client):
    for i in range(3):
        r = send(client, ADMIN, ev("github_audit", source="github", host="github:org", user="mallory",
                                   details={"action": "git.clone", "repo": f"org/repo{i}"}))
    assert any(client.st.store.alert(i)["rule_id"] == "R-DISTINCT" for i in r["alerts"])


def test_browser_ingest_host_label(client):
    send(client, BROWSER, ev("paste_blocked", host="", user="ana@empresa.com.br", source="browser"))
    e = client.get("/api/v1/events", headers=h(ADMIN)).json()["events"][0]
    assert e["host"] == "browser:ana@empresa.com.br"
    assert e["ingest_source"] == "browser"
    assert client.get("/api/v1/policy/browser", headers=h(BROWSER)).status_code == 200


def test_silent_agent(client):
    tok = enroll(client)
    send(client, tok, ev("heartbeat", source="agent", severity="info", action="ok", details={"version": "1"}))
    client.st.store.x("UPDATE hosts SET last_heartbeat=? WHERE host='pc-01'", (time.time() - 999,))
    alerts = client.st.check_silent_agents()
    assert alerts and alerts[0]["rule_id"] == "R-SILENT"
    assert client.st.check_silent_agents() == []  # não repete


def test_admin_lockdown_and_hosts(client):
    tok = enroll(client)
    send(client, tok, ev("heartbeat", source="agent", severity="info", action="ok"))
    r = client.post("/api/v1/hosts/pc-01/lockdown", json={"active": True, "reason": "investigação"}, headers=h(ADMIN))
    assert r.status_code == 200
    hosts = client.get("/api/v1/hosts", headers=h(ADMIN)).json()["hosts"]
    assert hosts[0]["lockdown"] == 1 and "token_hash" not in hosts[0]
    audit = client.get("/api/v1/audit", headers=h(ADMIN)).json()["audit"]
    assert any(a["action"] == "host_command" for a in audit)


def test_duplicate_events_ignored(client):
    tok = enroll(client)
    e = ev("git_push_blocked", source="git", action="blocked")
    send(client, tok, e)
    send(client, tok, e)
    assert len(client.get("/api/v1/events", headers=h(ADMIN)).json()["events"]) == 1


def test_alerts_written_for_siem(client, tmp_path):
    tok = enroll(client)
    send(client, tok, ev("git_push_blocked", source="git", action="blocked"))
    assert "R-MATCH" in (tmp_path / "logs" / "alerts.jsonl").read_text()


def test_matcher_ops():
    e = {"severity": "high", "details": {"tags": ["upload", "tamper"], "n": 5}, "type": "x"}
    assert matches(e, {"severity": {"gte": "medium"}})
    assert not matches(e, {"severity": {"gte": "critical"}})
    assert matches(e, {"details.tags": {"contains": "tamper"}})
    assert matches(e, {"any": [{"type": "y"}, {"details.n": {"gt": 3}}]})
    assert not matches(e, {"details.missing": {"exists": True}})
    assert matches(e, {"type": {"not": ["a", "b"]}})
