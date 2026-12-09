#!/usr/bin/env python3
"""Encaminha o audit log da organização GitHub para o Sentinela (regras GH-001..004).

Requisitos (confirmados na documentação do GitHub):
  * GET /orgs/{org}/audit-log — exige GitHub Enterprise Cloud e token de OWNER da org
    com escopo `read:audit_log` (PAT classic) ou equivalente.
  * Eventos de git (git.clone, git.push...) só vêm com include=git|all e ficam retidos
    apenas 7 DIAS no GitHub — por isso este forwarder roda continuamente.
  * Limite: 1.750 consultas/hora por usuário+IP.

Uso:
  GITHUB_TOKEN=... GITHUB_ORG=sua-org SENTINELA_URL=https://sentinela:8443 \
  SENTINELA_TOKEN=<ingest_tokens.github> python3 audit_log_forwarder.py [--once]

Todos os eventos são encaminhados; a severidade abaixo é só uma pré-classificação.
Os nomes de ação variam com o tempo — valide no seu audit log e ajuste SEVERITY/regras.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.request
from pathlib import Path

SEVERITY = [  # (regex da ação, severidade)
    (r"secret_scanning.*(bypass|disable)|push_protection.*(bypass|disable)", "high"),
    (r"^repo\.(transfer|transfer_outgoing)$|private_repository_forking\.enable", "high"),
    (r"^repo\.access$", "medium"),            # mudança de visibilidade (critical se virar público, ver abaixo)
    (r"^repo\.download_zip$|^git\.clone$", "low"),
    (r"^(org\.(add|remove)_member|org\.update_member)|^oauth_application\.|^personal_access_token\.", "low"),
]
STATE = Path(os.environ.get("GH_FORWARDER_STATE", "~/.sentinela-gh-forwarder.json")).expanduser()


def _get(url: str, token: str) -> tuple[list, str]:
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                                               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "sentinela-forwarder"})
    with urllib.request.urlopen(req, timeout=30) as r:
        link = r.headers.get("Link", "")
        m = re.search(r'<([^>]+)>;\s*rel="next"', link)
        return json.loads(r.read() or b"[]"), (m.group(1) if m else "")


def classify(entry: dict) -> str:
    action = entry.get("action", "")
    if action == "repo.access" and str(entry.get("visibility", "")).lower() == "public":
        return "critical"
    for rx, sev in SEVERITY:
        if re.search(rx, action):
            return sev
    return "info"


def to_event(org: str, e: dict) -> dict:
    ts = (e.get("@timestamp") or e.get("created_at") or time.time() * 1000) / 1000
    keep = ("action", "actor", "repo", "repository", "visibility", "user", "team", "actor_ip", "country_code",
            "user_agent", "transport_protocol_name", "repository_public", "business", "operation_type", "programmatic_access_type")
    details = {k: e[k] for k in keep if k in e}
    details.setdefault("repo", e.get("repository", ""))
    return {"id": f"gh-{e.get('_document_id') or hash(json.dumps(e, sort_keys=True))}", "ts": ts,
            "host": f"github:{org}", "user": e.get("actor", ""), "source": "github", "type": "github_audit",
            "severity": classify(e), "action": "logged", "details": details, "findings": {}}


def send(url: str, token: str, events: list) -> None:
    for i in range(0, len(events), 500):
        req = urllib.request.Request(url.rstrip("/") + "/api/v1/events", method="POST",
                                     data=json.dumps({"events": events[i:i + 500]}).encode(),
                                     headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=30).read()


def run_once(org: str, gh_token: str, s_url: str, s_token: str) -> int:
    state = json.loads(STATE.read_text()) if STATE.exists() else {}
    since = state.get("since") or (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    seen = set(state.get("seen", []))
    url = (f"https://api.github.com/orgs/{org}/audit-log?include=all&order=asc&per_page=100"
           f"&phrase=created:%3E%3D{since}")
    events, newest = [], since
    while url:
        page, url = _get(url, gh_token)
        for e in page:
            ev = to_event(org, e)
            if ev["id"] in seen:
                continue
            seen.add(ev["id"])
            events.append(ev)
            newest = max(newest, dt.datetime.fromtimestamp(ev["ts"], dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    if events:
        send(s_url, s_token, events)
    STATE.write_text(json.dumps({"since": newest, "seen": list(seen)[-5000:]}))
    return len(events)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--interval", type=int, default=120)
    a = ap.parse_args()
    env = {k: os.environ.get(k, "") for k in ("GITHUB_TOKEN", "GITHUB_ORG", "SENTINELA_URL", "SENTINELA_TOKEN")}
    if not all(env.values()):
        sys.exit("defina GITHUB_TOKEN, GITHUB_ORG, SENTINELA_URL e SENTINELA_TOKEN")
    while True:
        try:
            n = run_once(env["GITHUB_ORG"], env["GITHUB_TOKEN"], env["SENTINELA_URL"], env["SENTINELA_TOKEN"])
            print(f"{time.strftime('%F %T')} {n} evento(s) encaminhado(s)", flush=True)
        except Exception as e:  # noqa: BLE001
            print(f"erro: {e}", file=sys.stderr, flush=True)
        if a.once:
            break
        time.sleep(a.interval)


if __name__ == "__main__":
    main()
