"""Watchers do agente: clipboard e processos/rede/mídia removível."""
from __future__ import annotations

import hashlib
import logging
import os
import re
import sys
import threading
import time
from typing import Callable, Optional

from ..commands import CommandAnalyzer, is_private_host
from ..detectors import Scanner, sensitive_path, sev_rank
from ..policy import effective_policy, make_event, spool_event
from .desktop import Clipboard, foreground_app, notify_user

log = logging.getLogger("sentinela.watchers")


class _Loop(threading.Thread):
    interval = 1.0

    def __init__(self, stop: threading.Event):
        super().__init__(daemon=True, name=self.__class__.__name__)
        self.stop_event = stop

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.tick()
            except Exception:  # um watcher nunca derruba o agente
                log.exception("erro em %s", self.name)
            self.stop_event.wait(self.interval)

    def tick(self) -> None:
        raise NotImplementedError


# --------------------------------------------------------------------------- #
# Clipboard
# --------------------------------------------------------------------------- #
class ClipboardWatcher(_Loop):
    """Detecta dado sensível copiado e impede que chegue a apps/sites de IA e mensageria.

    * Ao copiar: registra evento e aplica a ação por severidade (alert/redact/clear).
    * Enquanto houver dado sensível no clipboard: se o foco for para um app/janela da
      lista `blocked_apps` (inclui título de abas do navegador: "ChatGPT", "Claude"...),
      o clipboard é limpo ANTES do colar e o usuário é notificado.
    """

    def __init__(self, stop: threading.Event, clipboard: Clipboard, notifier: Callable = notify_user):
        super().__init__(stop)
        self.cb = clipboard
        self.notify = notifier
        self.last_hash: Optional[str] = None
        self.last_seq: Optional[int] = None
        self.pending: Optional[dict] = None  # conteúdo sensível atualmente no clipboard
        self.refresh_policy()

    def refresh_policy(self) -> None:
        self.policy = effective_policy()
        self.cfg = self.policy.get("clipboard", {})
        self.interval = float(self.cfg.get("interval", 0.8))
        self.scanner = Scanner.from_policy(self.policy)

    def tick(self) -> None:
        if not self.cfg.get("enabled", True):
            return
        seq = self.cb.sequence()
        if seq is None or seq != self.last_seq:
            self.last_seq = seq
            text = self.cb.get()
            if text:
                h = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
                if h != self.last_hash:
                    self.last_hash = h
                    self.on_new_content(text)
            else:
                self.pending = None
        if self.pending:
            self.check_focus()

    def on_new_content(self, text: str) -> None:
        res = self.scanner.scan(text)
        if not res or sev_rank(res.severity) < sev_rank("medium"):
            self.pending = None
            return
        sev = res.severity
        action = self.cfg.get("action_by_severity", {}).get(sev, "alert")
        if self.policy.get("mode") == "monitor":
            action = "alert"
        app, title = foreground_app()
        details = {"chars": len(text), "lines": text.count("\n") + 1, "action": action,
                   "source_app": app, "source_window": title[:120]}
        if action == "clear":
            self.cb.clear()
            self.notify("Sentinela DLP", f"Conteúdo sensível removido da área de transferência ({', '.join(res.summary)}).")
        elif action == "redact":
            redacted = text
            for f in sorted(res.findings, key=lambda f: f.start, reverse=True):
                if f.start >= 0:
                    redacted = redacted[:f.start] + f"[REMOVIDO:{f.kind}]" + redacted[f.end:]
            self.cb.set(redacted)
            self.last_hash = hashlib.sha256(redacted.encode()).hexdigest()
            self.notify("Sentinela DLP", "Dados sensíveis foram mascarados na área de transferência.")
        evt_action = {"clear": "blocked", "redact": "redacted"}.get(action, "alerted")
        spool_event(make_event("clipboard", "clipboard_sensitive", sev, evt_action, details, res.to_dict()))
        self.pending = None if action in ("clear", "redact") else {"severity": sev, "result": res}

    def check_focus(self) -> None:
        min_sev = self.cfg.get("blocked_apps_min_severity", "medium")
        if sev_rank(self.pending["severity"]) < sev_rank(min_sev):
            return
        app, title = foreground_app()
        hay = f"{app} {title}".lower()
        hit = next((b for b in self.cfg.get("blocked_apps", []) if b.lower() in hay), None)
        if not hit:
            return
        res = self.pending["result"]
        enforce = self.policy.get("mode") != "monitor"
        if enforce:
            self.cb.clear()
            self.notify("Sentinela DLP — colagem bloqueada",
                        f"Dados sensíveis ({', '.join(res.summary)}) não podem ser colados em '{hit}'. A área de transferência foi limpa.")
        spool_event(make_event("clipboard", "paste_blocked_app", self.pending["severity"], "blocked" if enforce else "alerted",
                               {"target_app": app, "target_window": title[:120], "matched": hit}, res.to_dict()))
        self.pending = None


# --------------------------------------------------------------------------- #
# Processos, rede e mídia removível
# --------------------------------------------------------------------------- #
_KEYWORDS = re.compile(
    r"curl|wget|scp|sftp|rsync|ftp|nc\b|ncat|netcat|socat|ssh|git|gh\b|aws|gsutil|gcloud|azcopy|\baz\b|rclone|croc|"
    r"wormhole|ngrok|cloudflared|smbclient|/dev/tcp|http\.server|Invoke-|WebClient|BitsTransfer|mail|base64|dig|nslookup",
    re.I,
)


class ProcessWatcher(_Loop):
    """Analisa TODO processo novo (pega scripts, `sh -c`, cron, IDEs — não só o shell interativo)."""

    def __init__(self, stop: threading.Event):
        super().__init__(stop)
        import psutil
        self.psutil = psutil
        self.seen: set[tuple[int, float]] = set()
        self.self_pid = os.getpid()
        self.self_exe = os.path.realpath(sys.executable)
        self.last_net = None
        self.last_net_ts = time.time()
        self.mounts = self._removable_mounts()
        self.first = True
        self.refresh_policy()

    def refresh_policy(self) -> None:
        self.policy = effective_policy()
        self.cfg = self.policy.get("process", {})
        self.interval = float(self.cfg.get("interval", 0.5))
        self.analyzer = CommandAnalyzer(self.policy)

    def _is_own(self, p, cmdline: list[str]) -> bool:
        try:
            if p.pid == self.self_pid or p.ppid() == self.self_pid:
                return True
            if os.path.realpath(p.exe()) == self.self_exe:
                return cmdline[1:3] == ["-m", "sentinela"] or (len(cmdline) > 1 and os.path.basename(cmdline[1]) == "sentinela")
        except (self.psutil.Error, OSError):
            pass
        return False

    def tick(self) -> None:
        if not self.cfg.get("enabled", True):
            return
        alive = set()
        for p in self.psutil.process_iter(["pid", "create_time"]):
            key = (p.info["pid"], p.info["create_time"] or 0.0)
            alive.add(key)
            if key in self.seen:
                continue
            self.seen.add(key)
            if self.first:
                continue  # não reavalia o que já rodava quando o agente subiu
            self._inspect_new(p)
        self.seen &= alive
        self.first = False
        self._egress()
        if self.cfg.get("watch_removable_media", True):
            self._media()

    def _inspect_new(self, p) -> None:
        try:
            cmdline = p.cmdline()
        except (self.psutil.Error, OSError):
            return
        cmd = " ".join(cmdline)
        if not cmd or not _KEYWORDS.search(cmd) or self._is_own(p, cmdline):
            return
        v = self.analyzer.analyze(cmd)
        report_warn = self.cfg.get("report_warn", False)
        if v.verdict == "allow" or (v.verdict == "warn" and not report_warn):
            return
        killed = False
        if v.verdict == "block" and self.cfg.get("kill_on_block", True) and self.policy.get("mode") != "monitor":
            try:
                for c in p.children(recursive=True):
                    c.kill()
                p.kill()
                killed = True
                notify_user("Sentinela DLP — processo bloqueado", f"{cmdline[0]}: {v.reasons[0] if v.reasons else ''}")
            except (self.psutil.Error, OSError) as e:
                log.warning("falha ao encerrar pid %s: %s", p.pid, e)
        try:
            parent = p.parent().name() if p.parent() else ""
            user = p.username()
        except (self.psutil.Error, OSError):
            parent, user = "", ""
        sev = "critical" if "tamper" in v.tags or v.sensitive_files else "high" if v.verdict == "block" else "medium"
        spool_event(make_event("process", "exfil_process" if v.verdict == "block" else "suspicious_process", sev,
                               "blocked" if killed else "alerted",
                               {"pid": p.pid, "command": cmd[:2000], "parent": parent, "proc_user": user, **v.to_dict()}))

    def _egress(self) -> None:
        now = time.time()
        if now - self.last_net_ts < 60:
            return
        counters = self.psutil.net_io_counters()
        if self.last_net is not None:
            sent_mb = (counters.bytes_sent - self.last_net) / (1024 * 1024)
            limit = float(self.cfg.get("egress_spike_mb_per_min", 300))
            if sent_mb > limit:
                spool_event(make_event("network", "egress_spike", "high", "alerted",
                                       {"sent_mb_last_min": round(sent_mb, 1), "limit_mb": limit,
                                        "top_processes": self._external_talkers()}))
        self.last_net, self.last_net_ts = counters.bytes_sent, now
        self._sensitive_file_with_network()

    def _external_talkers(self, limit: int = 10) -> list[dict]:
        out: dict[int, dict] = {}
        try:
            conns = self.psutil.net_connections(kind="inet")
        except (self.psutil.Error, OSError):
            return []
        for c in conns:
            if not c.raddr or not c.pid or c.status != "ESTABLISHED" or is_private_host(c.raddr.ip):
                continue
            e = out.setdefault(c.pid, {"pid": c.pid, "remotes": set()})
            e["remotes"].add(f"{c.raddr.ip}:{c.raddr.port}")
        result = []
        for pid, e in sorted(out.items(), key=lambda kv: -len(kv[1]["remotes"]))[:limit]:
            try:
                name = self.psutil.Process(pid).name()
            except (self.psutil.Error, OSError):
                name = "?"
            result.append({"pid": pid, "name": name, "remotes": sorted(e["remotes"])[:5]})
        return result

    def _sensitive_file_with_network(self) -> None:
        """Processo com arquivo sensível aberto E conexão externa ativa = forte indício de exfiltração."""
        for t in self._external_talkers(limit=50):
            try:
                proc = self.psutil.Process(t["pid"])
                files = [f.path for f in proc.open_files()]
            except (self.psutil.Error, OSError):
                continue
            hits = [f for f in files if sensitive_path(f)]
            if hits and proc.name().lower() not in ("sshd", "ssh-agent", "gpg-agent", "kubectl", "aws", "gcloud", "az"):
                spool_event(make_event("network", "sensitive_file_network", "critical", "alerted",
                                       {"pid": t["pid"], "name": t["name"], "files": hits[:10], "remotes": t["remotes"]}))

    def _removable_mounts(self) -> set[str]:
        out = set()
        try:
            for part in self.psutil.disk_partitions(all=False):
                mp = part.mountpoint
                if "removable" in part.opts or mp.startswith(("/media/", "/run/media/", "/Volumes/")):
                    out.add(mp)
        except Exception:
            pass
        return out

    def _media(self) -> None:
        current = self._removable_mounts()
        for mp in current - self.mounts:
            spool_event(make_event("device", "removable_media_mounted", "medium", "alerted", {"mountpoint": mp}))
        self.mounts = current
