"""Daemon do agente: orquestra watchers, envio de eventos, política central e comandos remotos."""
from __future__ import annotations

import logging
import os
import platform
import shutil
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Optional

from .. import __version__
from ..policy import (effective_policy, is_lockdown, load_agent_config, make_event, set_lockdown, spool_dir,
                      spool_event, state_dir, write_json_atomic)
from .client import ServerClient, flush_spool
from .desktop import get_clipboard, notify_user
from .watchers import ClipboardWatcher, ProcessWatcher

log = logging.getLogger("sentinela.agent")


def integrity_report() -> dict:
    """Verifica se os controles locais continuam instalados (detecção de adulteração)."""
    rep: dict = {}
    try:
        # Instalação corporativa usa --system; instalação de teste por usuário usa --global.
        for scope in ("--system", "--global"):
            hp = subprocess.run(["git", "config", scope, "--get", "core.hooksPath"], capture_output=True, text=True, timeout=5)
            path = os.path.expanduser(hp.stdout.strip())
            if path:
                break
        rep["git_hooks_path"] = path
        rep["git_hooks_scope"] = scope.lstrip("-") if path else ""
        rep["git_hooks_ok"] = bool(path) and Path(path, "pre-push").exists()
    except (OSError, subprocess.TimeoutExpired):
        rep["git_hooks_ok"] = None  # git ausente
    if os.name != "nt":
        files = ["/etc/profile.d/sentinela.sh", "/etc/zsh/zshrc", "/etc/bash.bashrc"]
        rep["shell_hooks"] = {f: ("sentinela" in Path(f).read_text(errors="ignore")) for f in files if Path(f).exists()}
    rep["spool_backlog"] = len(list(spool_dir().glob("*.json"))) if spool_dir().exists() else 0
    return rep


def find_local_hookspath_overrides(roots: list[str], max_depth: int = 4, limit: int = 200) -> list[str]:
    """Repositórios com core.hooksPath local (ex.: husky) ignoram o hook global — reportamos para tratar."""
    found: list[str] = []
    for root in roots:
        root = os.path.expanduser(root)
        base_depth = root.rstrip(os.sep).count(os.sep)
        for dirpath, dirnames, _files in os.walk(root):
            if dirpath.count(os.sep) - base_depth >= max_depth:
                dirnames[:] = []
            dirnames[:] = [d for d in dirnames if d not in ("node_modules", ".venv", "venv", ".cache", "__pycache__")]
            if ".git" in dirnames:
                cfg = Path(dirpath, ".git", "config")
                try:
                    if "hookspath" in cfg.read_text(errors="ignore").lower():
                        found.append(dirpath)
                except OSError:
                    pass
                if len(found) >= limit:
                    return found
    return found


class Agent:
    """role: "full" (tudo), "system" (serviço root: processos/rede/comandos, sem clipboard)
    ou "user" (sessão gráfica do usuário: só clipboard; eventos vão ao spool e o serviço system envia)."""

    def __init__(self, role: str = "full"):
        self.role = role
        self.cfg = load_agent_config()
        srv = self.cfg.get("server", {})
        self.client: Optional[ServerClient] = None
        token = (srv.get("token") or self._enrolled_token(srv)) if role != "user" else None
        if srv.get("url") and token:
            self.client = ServerClient(srv["url"], token, srv.get("verify_tls", True), srv.get("ca_file"))
        self.poll_interval = float(srv.get("poll_interval", 5))
        self.policy_refresh = float(srv.get("policy_refresh", 300))
        self.heartbeat_interval = float(srv.get("heartbeat_interval", 60))
        self.repo_audit_roots = self.cfg.get("repo_audit_roots", ["~"])
        self.srv_cfg = srv
        self.stop = threading.Event()
        self.watchers: list = []
        self.clipboard = get_clipboard()

    @staticmethod
    def _enrolled_token(srv: dict) -> Optional[str]:
        """Token por host: obtido uma vez com o enroll_token e guardado em state/agent_token.json (0600)."""
        path = state_dir() / "agent_token.json"
        if path.exists():
            try:
                import json
                return json.loads(path.read_text())["token"]
            except (OSError, ValueError, KeyError):
                pass
        if not (srv.get("url") and srv.get("enroll_token")):
            return None
        try:
            boot = ServerClient(srv["url"], srv["enroll_token"], srv.get("verify_tls", True), srv.get("ca_file"))
            resp = boot.post("/api/v1/enroll", {"host": platform.node(), "os": f"{platform.system()} {platform.release()}",
                                                "version": __version__})
            write_json_atomic(path, {"token": resp["token"], "host": resp["host"], "ts": time.time()})
            os.chmod(path, 0o600)
            log.info("agente registrado no servidor como %s", resp["host"])
            return resp["token"]
        except Exception as e:
            log.error("falha no registro (enroll) com o servidor: %s", e)
            return None

    # ------------------------------------------------------------------ #
    def start_watchers(self) -> None:
        policy = effective_policy()
        if self.role != "system" and policy.get("clipboard", {}).get("enabled", True):
            if self.clipboard.available():
                self.watchers.append(ClipboardWatcher(self.stop, self.clipboard))
            else:
                log.warning("clipboard indisponível neste ambiente (sem sessão gráfica?); watcher desativado")
        if self.role != "user" and policy.get("process", {}).get("enabled", True):
            try:
                self.watchers.append(ProcessWatcher(self.stop))
            except ImportError:
                log.warning("psutil ausente; watcher de processos desativado")
        for w in self.watchers:
            w.start()

    def refresh_watchers(self) -> None:
        for w in self.watchers:
            w.refresh_policy()

    # ------------------------------------------------------------------ #
    def pull_policy(self) -> None:
        if not self.client:
            return
        try:
            data = self.client.get(f"/api/v1/policy?host={platform.node()}")
            pol = data.get("policy") or {}
            write_json_atomic(state_dir() / "policy.json", pol)
            if "lockdown" in data and bool(data["lockdown"]) != is_lockdown():
                set_lockdown(bool(data["lockdown"]), data.get("lockdown_reason", "servidor"))
            self.refresh_watchers()
        except Exception as e:
            log.debug("falha ao baixar política: %s", e)

    def poll_commands(self) -> None:
        if not self.client:
            return
        try:
            cmds = self.client.get(f"/api/v1/agents/{platform.node()}/commands").get("commands", [])
        except Exception as e:
            log.debug("falha ao buscar comandos: %s", e)
            return
        for c in cmds:
            ok, result = self.execute(c.get("command", ""), c.get("args") or {})
            try:
                self.client.post(f"/api/v1/agents/{platform.node()}/commands/{c['id']}/ack", {"ok": ok, "result": result})
            except Exception as e:
                log.warning("falha ao confirmar comando %s: %s", c.get("id"), e)

    def execute(self, command: str, args: dict) -> tuple[bool, dict]:
        log.info("comando remoto: %s %s", command, args)
        try:
            if command == "lockdown":
                set_lockdown(True, args.get("reason", ""))
                self.refresh_watchers()
                notify_user("Sentinela DLP", "Esta estação foi colocada em modo de contenção pela equipe de segurança. "
                                             "Transferências de dados estão suspensas.")
                spool_event(make_event("agent", "lockdown_enabled", "high", "applied", {"reason": args.get("reason", "")}))
                return True, {"lockdown": True}
            if command == "unlock":
                set_lockdown(False, args.get("reason", ""))
                self.refresh_watchers()
                spool_event(make_event("agent", "lockdown_disabled", "info", "applied", {"reason": args.get("reason", "")}))
                return True, {"lockdown": False}
            if command == "clear_clipboard":
                self.clipboard.clear()
                return True, {}
            if command == "kill_process":
                import psutil
                killed = []
                for p in psutil.process_iter(["pid", "name"]):
                    if p.info["pid"] == args.get("pid") or (args.get("name") and p.info["name"] == args.get("name")):
                        p.kill()
                        killed.append(p.info["pid"])
                return True, {"killed": killed}
            if command == "refresh_policy":
                self.pull_policy()
                return True, {}
            if command == "triage":
                return True, self.triage()
            return False, {"error": f"comando desconhecido: {command}"}
        except Exception as e:
            return False, {"error": str(e)}

    def triage(self) -> dict:
        """Snapshot para investigação: processos com conexões externas e integridade."""
        import psutil
        from ..commands import is_private_host
        conns = []
        for c in psutil.net_connections(kind="inet"):
            if c.raddr and c.status == "ESTABLISHED" and not is_private_host(c.raddr.ip):
                try:
                    name = psutil.Process(c.pid).name() if c.pid else "?"
                except psutil.Error:
                    name = "?"
                conns.append({"pid": c.pid, "name": name, "remote": f"{c.raddr.ip}:{c.raddr.port}"})
        data = {"connections": conns[:200], "integrity": integrity_report(), "lockdown": is_lockdown(),
                "users": [u.name for u in psutil.users()]}
        spool_event(make_event("agent", "triage", "info", "collected", data))
        return {"connections": len(conns)}

    def heartbeat(self) -> None:
        integ = integrity_report()
        sev = "info" if integ.get("git_hooks_ok") in (True, None) else "high"
        spool_event(make_event("agent", "heartbeat", sev, "ok" if sev == "info" else "integrity_failed", {
            "version": __version__, "os": f"{platform.system()} {platform.release()}",
            "clipboard_backend": self.clipboard.name, "watchers": [w.name for w in self.watchers],
            "integrity": integ, "lockdown": is_lockdown(),
        }))

    def repo_audit(self) -> None:
        overrides = find_local_hookspath_overrides(self.repo_audit_roots)
        if overrides:
            spool_event(make_event("git", "repo_hooks_override", "medium", "alerted",
                                   {"repos": overrides[:50], "count": len(overrides),
                                    "hint": "core.hooksPath local ignora o hook global; encadeie `sentinela git-hook pre-push`"}))

    # ------------------------------------------------------------------ #
    def run(self) -> None:
        for d in (spool_dir(), state_dir()):
            d.mkdir(parents=True, exist_ok=True)
        signal.signal(signal.SIGTERM, lambda *_: self.stop.set())
        if hasattr(signal, "SIGINT"):
            signal.signal(signal.SIGINT, lambda *_: self.stop.set())
        log.info("Sentinela agente %s iniciado [%s] (servidor: %s)", __version__, self.role,
                 self.client.url if self.client else "nenhum — eventos ficam no spool")
        if self.role != "user":
            spool_event(make_event("agent", "agent_started", "info", "ok", {"version": __version__}))
        if self.role == "user":
            self.start_watchers()
            while not self.stop.is_set():
                self.stop.wait(300)
                self.refresh_watchers()  # relê política/lockdown baixados pelo serviço system
            return
        self.pull_policy()
        self.start_watchers()
        self.heartbeat()
        last = {"policy": time.time(), "hb": time.time(), "cmd": 0.0, "audit": 0.0, "enroll": time.time()}
        while not self.stop.is_set():
            now = time.time()
            if not self.client and self.srv_cfg.get("url") and now - last["enroll"] >= 60:
                last["enroll"] = now
                token = self.srv_cfg.get("token") or self._enrolled_token(self.srv_cfg)
                if token:
                    s = self.srv_cfg
                    self.client = ServerClient(s["url"], token, s.get("verify_tls", True), s.get("ca_file"))
                    self.pull_policy()
            if self.client:
                flush_spool(self.client)
            if now - last["cmd"] >= self.poll_interval:
                self.poll_commands()
                last["cmd"] = now
            if now - last["policy"] >= self.policy_refresh:
                self.pull_policy()
                last["policy"] = now
            if now - last["hb"] >= self.heartbeat_interval:
                self.heartbeat()
                last["hb"] = now
            if now - last["audit"] >= 3600:
                threading.Thread(target=self.repo_audit, daemon=True).start()
                last["audit"] = now
            self.stop.wait(2.0)
        spool_event(make_event("agent", "agent_stopped", "medium", "stopped", {}))
        if self.client:
            flush_spool(self.client)
        log.info("agente finalizado")


def main(role: str = "full") -> None:
    logging.basicConfig(level=os.environ.get("SENTINELA_LOG", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if not shutil.which("git"):
        log.warning("git não encontrado no PATH")
    Agent(role).run()
