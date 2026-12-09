"""Política do endpoint, caminhos de estado local e spool de eventos.

A política efetiva = DEFAULT_POLICY <- config/agent.yaml (local) <- política
central baixada do servidor (cache em state/policy.json) <- modo lockdown.
"""
from __future__ import annotations

import copy
import getpass
import json
import os
import socket
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Optional

from . import PRODUCT, __version__

try:
    import yaml
except ImportError:  # o hook/CLI ainda funciona sem PyYAML (usa só JSON/defaults)
    yaml = None

AI_DOMAINS = [
    "chatgpt.com", "chat.openai.com", "openai.com", "claude.ai", "gemini.google.com", "bard.google.com",
    "aistudio.google.com", "copilot.microsoft.com", "perplexity.ai", "chat.deepseek.com", "deepseek.com",
    "poe.com", "you.com", "huggingface.co", "chat.mistral.ai", "grok.com", "x.ai", "meta.ai", "character.ai",
    "phind.com", "blackbox.ai", "chat.qwen.ai", "kimi.com",
]
SHARING_DOMAINS = [
    "pastebin.com", "paste.ee", "hastebin.com", "ghostbin.co", "privatebin.net", "rentry.co", "justpaste.it",
    "controlc.com", "dpaste.org", "termbin.com", "ix.io", "sprunge.us", "0x0.st", "transfer.sh", "file.io",
    "temp.sh", "bashupload.com", "gofile.io", "wetransfer.com", "we.tl", "mega.nz", "mediafire.com",
    "anonfiles.com", "catbox.moe", "litterbox.catbox.moe", "sendspace.com", "filebin.net", "pixeldrain.com",
    "dropbox.com", "drive.google.com", "onedrive.live.com", "box.com", "gist.github.com", "codepen.io",
    "jsfiddle.net", "replit.com", "codesandbox.io", "webhook.site", "requestbin.com", "pipedream.net",
    "beeceptor.com", "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "loca.lt", "serveo.net",
    "discord.com", "discordapp.com", "api.telegram.org", "web.telegram.org", "web.whatsapp.com",
]

DEFAULT_POLICY: dict[str, Any] = {
    "mode": "enforce",  # enforce | monitor (monitor: só registra/alerta, nunca bloqueia)
    "fingerprint_key": "troque-esta-chave-no-config",
    "allowed_git_remotes": ["github.com/sua-org/*"],
    "allowed_domains": ["localhost"],
    "allowed_buckets": [],
    "exfil_domains": SHARING_DOMAINS,
    "command": {
        "warn_score": 40,
        "block_score": 70,
        "log_transfers": True,  # registra também transferências permitidas (score>0)
        "prefilter": [
            "curl", "wget", "scp", "sftp", "rsync", "ftp", "tftp", "lftp", "nc", "ncat", "netcat", "socat",
            "telnet", "ssh", "git", "gh", "aws", "gsutil", "gcloud", "az", "azcopy", "rclone", "croc",
            "wormhole", "ffsend", "smbclient", "base64", "xxd", "openssl", "http.server", "SimpleHTTPServer",
            "ngrok", "cloudflared", "lt ", "dig", "nslookup", "mail", "mutt", "sendmail", "xclip", "xsel",
            "pbcopy", "clip", "/dev/tcp", "/dev/udp", "Invoke-", "iwr", "irm", "WebClient", "BitsTransfer",
            "Send-MailMessage", "Set-Clipboard", "sentinela", "systemctl", "pkill", "killall", "kill ",
            "hooksPath", "no-verify", "bash -c", "sh -c", "eval", "python", "node", "php", "ruby", "perl",
        ],
    },
    "git": {
        "block_unapproved_remote": True,
        "block_secrets": True,
        "block_sensitive_files": True,
        "block_severity": "high",  # bloqueia push com achados >= esta severidade
        "max_diff_bytes": 20 * 1024 * 1024,
    },
    "clipboard": {
        "enabled": True,
        "interval": 0.8,
        # ação por severidade: alert (só registra) | redact (substitui pelo texto mascarado) | clear
        "action_by_severity": {"critical": "clear", "high": "alert", "medium": "alert"},
        # Se houver dado sensível no clipboard e o app em foco for um destes, limpa.
        "blocked_apps": [
            "chatgpt", "claude", "telegram", "discord", "whatsapp", "signal", "slack-personal", "copilot",
            "perplexity", "msedgewebview2-copilot",
        ],
        "blocked_apps_min_severity": "medium",
    },
    "browser": {
        "protected_domains": AI_DOMAINS + SHARING_DOMAINS,
        "block_severity": "medium",
        "block_source_code": True,
        "max_file_scan_bytes": 5 * 1024 * 1024,
    },
    "process": {
        "enabled": True,
        "interval": 0.5,
        "report_warn": False,  # True: também registra processos com veredito "warn"
        "kill_on_block": True,  # mata processos que o analisador de comandos bloquearia (pega scripts)
        "egress_spike_mb_per_min": 300,
        "watch_removable_media": True,
    },
    "detectors": {
        "custom_markers": [],  # ex.: ["CONFIDENCIAL", "@suaempresa\\.com\\.br", "br\\.com\\.suaempresa\\."]
        "disabled": [],
        "source_code_min_lines": 15,
        "bulk_pii_threshold": 5,
        "detect_source_code": True,
    },
    "lockdown": False,
}

# Em lockdown: qualquer transferência é bloqueada, clipboard sensível é limpo.
LOCKDOWN_OVERRIDES: dict[str, Any] = {
    "mode": "enforce",
    "command": {"warn_score": 10, "block_score": 20},
    "git": {"block_unapproved_remote": True, "block_severity": "medium", "block_all_push": True},
    "clipboard": {"action_by_severity": {"critical": "clear", "high": "clear", "medium": "clear"}},
    "lockdown": True,
}


def deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


# --------------------------------------------------------------------------- #
# Caminhos
# --------------------------------------------------------------------------- #
def sentinela_home() -> Path:
    env = os.environ.get("SENTINELA_HOME")
    if env:
        return Path(env)
    system = Path("C:/ProgramData/Sentinela") if os.name == "nt" else Path("/var/lib/sentinela")
    if system.exists():
        return system
    return Path.home() / ".sentinela"


def spool_dir() -> Path:
    return sentinela_home() / "spool"


def state_dir() -> Path:
    return sentinela_home() / "state"


def config_path() -> Path:
    env = os.environ.get("SENTINELA_CONFIG")
    if env:
        return Path(env)
    for cand in (sentinela_home() / "agent.yaml", Path("/etc/sentinela/agent.yaml"),
                 Path(__file__).resolve().parent.parent / "config" / "agent.yaml"):
        if cand.exists():
            return cand
    return sentinela_home() / "agent.yaml"


def _load_file(path: Path) -> dict:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return {}
    if path.suffix == ".json" or yaml is None:
        try:
            return json.loads(text)
        except ValueError:
            return {}
    return yaml.safe_load(text) or {}


def load_agent_config() -> dict:
    return _load_file(config_path())


def effective_policy() -> dict:
    cfg = load_agent_config()
    policy = deep_merge(DEFAULT_POLICY, cfg.get("policy", {}))
    central = _load_file(state_dir() / "policy.json")
    if central:
        policy = deep_merge(policy, central)
    if is_lockdown():
        policy = deep_merge(policy, LOCKDOWN_OVERRIDES)
    return policy


def is_lockdown() -> bool:
    return bool(_load_file(state_dir() / "lockdown.json").get("active"))


def set_lockdown(active: bool, reason: str = "") -> None:
    write_json_atomic(state_dir() / "lockdown.json", {"active": active, "reason": reason, "ts": time.time()})


def write_json_atomic(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


# --------------------------------------------------------------------------- #
# Eventos
# --------------------------------------------------------------------------- #
def host_identity() -> dict:
    try:
        user = getpass.getuser()
    except Exception:
        user = os.environ.get("USER") or os.environ.get("USERNAME") or "desconhecido"
    return {"host": socket.gethostname(), "user": user}


def make_event(source: str, type_: str, severity: str, action: str, details: Optional[dict] = None,
               findings: Optional[dict] = None) -> dict:
    ident = host_identity()
    return {
        "id": str(uuid.uuid4()),
        "ts": time.time(),
        "product": PRODUCT,
        "agent_version": __version__,
        "host": ident["host"],
        "user": ident["user"],
        "source": source,
        "type": type_,
        "severity": severity,
        "action": action,
        "lockdown": is_lockdown(),
        "details": details or {},
        "findings": findings or {},
    }


def spool_event(event: dict) -> Optional[Path]:
    """Grava o evento no spool local; o daemon do agente envia ao servidor.

    Desacopla hooks/CLI da rede: funciona offline e não adiciona latência ao shell.
    """
    try:
        d = spool_dir()
        d.mkdir(parents=True, exist_ok=True)
        path = d / f"{time.time_ns():020d}-{event['id']}.json"
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(event, fh, ensure_ascii=False)
        os.replace(tmp, path)
        return path
    except OSError:
        return None
