"""Playbooks de resposta (SOAR leve) e notificadores.

Ações de passo:
  notify         — envia para canais: slack, teams, webhook, email, syslog, log
  agent_command  — enfileira comando no agente (lockdown, unlock, triage, clear_clipboard, kill_process, refresh_policy)
  http           — chamada HTTP genérica (IdP, ITSM, SOAR, EDR...) com templates {{ alert.host }}
Campos opcionais por passo: enabled, min_severity, require_approval (fica pendente até um analista aprovar).
"""
from __future__ import annotations

import json
import logging
import smtplib
import socket
import ssl
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from typing import Optional

from ..detectors import sev_rank
from .rules import render

log = logging.getLogger("sentinela.playbooks")
SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
CEF_SEV = {"info": 1, "low": 3, "medium": 5, "high": 8, "critical": 10}


class Notifier:
    def __init__(self, cfg: dict, dashboard_url: str = "", alert_log=None):
        self.cfg = cfg or {}
        self.dashboard_url = dashboard_url.rstrip("/")
        self.alert_log = alert_log

    def _post_json(self, url: str, payload: dict, headers: Optional[dict] = None) -> int:
        req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST")
        req.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status

    def text(self, alert: dict) -> str:
        link = f"\n{self.dashboard_url}/#alert-{alert['id']}" if self.dashboard_url else ""
        return (f"{SEV_EMOJI.get(alert['severity'], '')} [{alert['severity'].upper()}] {alert['rule_name']}\n"
                f"Host: {alert.get('host') or '-'} | Usuário: {alert.get('user') or '-'}\n"
                f"{alert['summary']}{link}")

    def send(self, channel: str, alert: dict) -> str:
        c = self.cfg.get(channel) or {}
        if channel == "log":
            if self.alert_log:
                self.alert_log(alert)
            return "ok"
        required = {"slack": "webhook_url", "teams": "webhook_url", "webhook": "url", "email": "smtp_host", "syslog": "host"}
        if not c.get(required.get(channel, ""), ""):
            return "skipped (não configurado)"
        if channel == "slack":
            self._post_json(c["webhook_url"], {"text": self.text(alert)})
        elif channel == "teams":
            # Compatível com Workflows do Teams ("When a Teams webhook request is received")
            card = {"type": "AdaptiveCard", "version": "1.4", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "body": [{"type": "TextBlock", "weight": "Bolder", "size": "Medium", "wrap": True,
                              "text": f"{SEV_EMOJI.get(alert['severity'], '')} {alert['rule_name']}"},
                             {"type": "FactSet", "facts": [
                                 {"title": "Severidade", "value": alert["severity"]},
                                 {"title": "Host", "value": alert.get("host") or "-"},
                                 {"title": "Usuário", "value": alert.get("user") or "-"}]},
                             {"type": "TextBlock", "wrap": True, "text": alert["summary"]}]}
            if self.dashboard_url:
                card["actions"] = [{"type": "Action.OpenUrl", "title": "Abrir no Sentinela",
                                    "url": f"{self.dashboard_url}/#alert-{alert['id']}"}]
            self._post_json(c["webhook_url"], {"type": "message", "attachments": [
                {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]})
        elif channel == "webhook":
            self._post_json(c["url"], {"product": "sentinela-dlp", "alert": alert}, c.get("headers"))
        elif channel == "email":
            msg = EmailMessage()
            msg["Subject"] = f"[Sentinela DLP][{alert['severity'].upper()}] {alert['rule_name']} — {alert.get('host', '')}"
            msg["From"] = c["from"]
            msg["To"] = ", ".join(c["to"])
            msg.set_content(self.text(alert))
            with smtplib.SMTP(c["smtp_host"], int(c.get("smtp_port", 587)), timeout=15) as s:
                if c.get("starttls", True):
                    s.starttls(context=ssl.create_default_context())
                if c.get("username"):
                    s.login(c["username"], c["password"])
                s.send_message(msg)
        elif channel == "syslog":
            cef = (f"CEF:0|Sentinela|DLP|1.0|{alert['rule_id']}|{alert['rule_name']}|{CEF_SEV.get(alert['severity'], 5)}|"
                   f"dhost={alert.get('host', '')} duser={alert.get('user', '')} cs1Label=summary cs1={alert['summary']} "
                   f"cn1Label=alertId cn1={alert['id']}")
            payload = f"<{8 * 13 + (2 if alert['severity'] == 'critical' else 4)}>{cef}".encode()
            if c.get("protocol", "udp") == "tcp":
                with socket.create_connection((c["host"], int(c.get("port", 514))), timeout=5) as s:
                    s.sendall(payload + b"\n")
            else:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.sendto(payload, (c["host"], int(c.get("port", 514))))
        else:
            return f"canal desconhecido: {channel}"
        return "ok"


class PlaybookRunner:
    AGENT_COMMANDS = {"lockdown", "unlock", "triage", "clear_clipboard", "kill_process", "refresh_policy"}

    def __init__(self, store, playbooks: dict, notifier: Notifier, sync: bool = False):
        self.store = store
        self.playbooks = playbooks or {}
        self.notifier = notifier
        self.sync = sync
        self.pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="playbook")

    def run_for_alert(self, alert: dict) -> None:
        if self.sync:
            self._run_all(alert)
        else:
            self.pool.submit(self._run_all, alert)

    def _run_all(self, alert: dict) -> None:
        results = []
        for name in alert.get("playbooks", []):
            results.extend(self.run(name, alert))
        self.store.set_playbook_results(alert["id"], results)

    def run(self, name: str, alert: dict, approved_step: Optional[int] = None, actor: str = "engine") -> list[dict]:
        pb = self.playbooks.get(name)
        if not pb:
            return [{"playbook": name, "status": "error", "detail": "playbook inexistente"}]
        results = []
        for i, step in enumerate(pb.get("steps", [])):
            if approved_step is not None and i != approved_step:
                continue
            r = {"playbook": name, "step": i, "action": step.get("action"), "ts": time.time()}
            if not step.get("enabled", True):
                r.update(status="disabled")
            elif step.get("min_severity") and sev_rank(alert["severity"]) < sev_rank(step["min_severity"]):
                r.update(status="skipped", detail=f"severidade < {step['min_severity']}")
            elif step.get("require_approval") and approved_step is None:
                r.update(status="pending_approval", detail="aguardando aprovação de analista")
            else:
                try:
                    r.update(status="ok", detail=self._exec(step, alert, actor))
                except Exception as e:
                    log.exception("falha no passo %s/%s", name, i)
                    r.update(status="error", detail=str(e))
            results.append(r)
        return results

    def _exec(self, step: dict, alert: dict, actor: str) -> str:
        ctx = {"alert": alert}
        action = step.get("action")
        if action == "notify":
            out = {ch: self._safe_send(ch, alert) for ch in step.get("channels", ["log"])}
            return json.dumps(out, ensure_ascii=False)
        if action == "agent_command":
            cmd = step["command"]
            if cmd not in self.AGENT_COMMANDS:
                raise ValueError(f"comando não permitido: {cmd}")
            host = render(step.get("host", "{{alert.host}}"), ctx)
            if not host or host.startswith(("browser:", "github:", "wazuh:")):
                return "sem host de agente associado"
            args = render(step.get("args", {}), ctx)
            if cmd in ("lockdown", "unlock"):
                self.store.set_lockdown(host, cmd == "lockdown", args.get("reason", alert["rule_name"]))
            cid = self.store.enqueue(host, cmd, args, f"playbook:{actor}")
            self.store.audit(f"playbook:{actor}", f"agent_command:{cmd}", {"host": host, "alert": alert["id"], "command_id": cid})
            return f"comando #{cid} ({cmd}) enfileirado para {host}"
        if action == "http":
            url = render(step["url"], ctx)
            body = render(step.get("body", {}), ctx)
            req = urllib.request.Request(url, data=json.dumps(body).encode(), method=step.get("method", "POST"))
            req.add_header("Content-Type", "application/json")
            for k, v in render(step.get("headers", {}), ctx).items():
                req.add_header(k, v)
            with urllib.request.urlopen(req, timeout=int(step.get("timeout", 15))) as resp:
                return f"HTTP {resp.status}"
        raise ValueError(f"ação desconhecida: {action}")

    def _safe_send(self, ch: str, alert: dict) -> str:
        try:
            return self.notifier.send(ch, alert)
        except Exception as e:
            log.warning("falha ao notificar via %s: %s", ch, e)
            return f"erro: {e}"
