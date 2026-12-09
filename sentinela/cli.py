"""CLI `sentinela`.

  sentinela check-command --stdin           # usado pelos hooks de shell (exit 0 ok, 1 bloqueado, 2 alerta)
  sentinela git-hook pre-push REMOTE URL    # hook global do git
  sentinela git-hook pre-commit
  sentinela scan [ARQUIVOS... | -]          # varredura manual / CI (exit 1 se achar >= --fail-on)
  sentinela agent                           # daemon
  sentinela status
  sentinela export-domains [--kind exfil|ai|all]
  sentinela install-hooks [--system]
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from . import __version__
from .policy import (AI_DOMAINS, effective_policy, is_lockdown, make_event, set_lockdown, sentinela_home, spool_dir,
                     spool_event, config_path)

RED, YEL, DIM, RST = "\033[1;31m", "\033[1;33m", "\033[2m", "\033[0m"
HOOKS_DIR = Path(__file__).resolve().parent.parent / "hooks"


def _color(s: str, c: str) -> str:
    return f"{c}{s}{RST}" if sys.stderr.isatty() else s


def _git_resolver(name: str):
    try:
        out = subprocess.run(["git", "remote", "get-url", name], capture_output=True, text=True, timeout=3)
        return out.stdout.strip() or None
    except (OSError, subprocess.TimeoutExpired):
        return None


# --------------------------------------------------------------------------- #
def cmd_check_command(args) -> int:
    from .commands import CommandAnalyzer, inline_secrets
    command = sys.stdin.read() if args.stdin else " ".join(args.command)
    command = command.strip()
    if not command:
        return 0
    policy = effective_policy()
    v = CommandAnalyzer(policy, _git_resolver).analyze(command)
    secrets = inline_secrets(command, policy)
    details = {"command": command[:2000], "shell": args.shell, "cwd": os.getcwd(), **v.to_dict()}

    if secrets:
        spool_event(make_event("shell", "secret_in_command", secrets["severity"], "alerted",
                               {"shell": args.shell, "cwd": os.getcwd(), "command_redacted": True}, secrets))
        sys.stderr.write(_color("[sentinela] Atenção: o comando contém segredo/credencial em texto "
                                f"({', '.join(secrets['summary'])}). Ele ficará no histórico do shell — prefira variáveis de ambiente.\n", YEL))

    if v.verdict == "block":
        spool_event(make_event("shell", "command_blocked", "critical" if "tamper" in v.tags or v.sensitive_files else "high",
                               "blocked", details))
        sys.stderr.write(_color("\n⛔ SENTINELA DLP — comando bloqueado\n", RED))
        for r in v.reasons:
            if not r.startswith("Destino interno"):
                sys.stderr.write(f"   • {r}\n")
        sys.stderr.write(_color(f"   score de risco {v.score} (bloqueio ≥ {policy['command']['block_score']}). "
                                "Evento registrado para a equipe de Segurança.\n"
                                "   Precisa dessa transferência a trabalho? Abra um chamado de exceção com a Segurança.\n\n", DIM))
        return 1
    if v.verdict == "warn":
        spool_event(make_event("shell", "command_warned", "medium", "warned", details))
        sys.stderr.write(_color("⚠️  [sentinela] comando com risco de exfiltração registrado: ", YEL)
                         + "; ".join(r for r in v.reasons if not r.startswith("Destino interno")) + "\n")
        return 2
    if v.score > 0 and policy.get("command", {}).get("log_transfers") and set(v.tags) & {"upload", "transfer", "git_push"}:
        spool_event(make_event("shell", "command_transfer", "low", "allowed", details))
    return 0


def cmd_git_hook(args) -> int:
    from .gitscan import run_pre_commit, run_pre_push
    policy = effective_policy()
    if args.hook == "pre-push":
        if len(args.rest) < 2:
            sys.stderr.write("uso: sentinela git-hook pre-push REMOTE URL\n")
            return 1
        return run_pre_push(args.rest[0], args.rest[1], sys.stdin.read(), policy)
    if args.hook == "pre-commit":
        return run_pre_commit(policy)
    return 0


def cmd_scan(args) -> int:
    from .detectors import Scanner, sensitive_path, sev_rank
    scanner = Scanner.from_policy(effective_policy())
    worst = 0
    results = []
    targets = args.paths or ["-"]
    for t in targets:
        if t == "-":
            items = [("<stdin>", sys.stdin.read())]
        else:
            p = Path(t)
            files = [f for f in p.rglob("*") if f.is_file() and ".git" not in f.parts] if p.is_dir() else [p]
            items = []
            for f in files:
                sp = sensitive_path(str(f))
                if sp:
                    results.append({"file": str(f), "kind": "sensitive_file", "label": sp[0], "severity": sp[1], "preview": ""})
                    worst = max(worst, sev_rank(sp[1]))
                try:
                    if f.stat().st_size <= 5 * 1024 * 1024:
                        items.append((str(f), f.read_text(encoding="utf-8", errors="ignore")))
                except OSError:
                    pass
        for name, text in items:
            for fd in scanner.scan(text).findings:
                results.append({"file": name, **fd.to_dict()})
                worst = max(worst, sev_rank(fd.severity))
    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    else:
        for r in results:
            print(f"[{r['severity']:>8}] {r['file']}: {r['label']} {r.get('preview', '')}")
        print(f"\n{len(results)} achado(s).")
    return 1 if worst >= sev_rank(args.fail_on) and results else 0


def cmd_status(_args) -> int:
    pol = effective_policy()
    backlog = len(list(spool_dir().glob("*.json"))) if spool_dir().exists() else 0
    print(json.dumps({
        "version": __version__, "home": str(sentinela_home()), "config": str(config_path()),
        "mode": pol.get("mode"), "lockdown": is_lockdown(), "spool_backlog": backlog,
        "allowed_git_remotes": pol.get("allowed_git_remotes"),
    }, indent=2, ensure_ascii=False))
    return 0


def cmd_lockdown(args) -> int:
    set_lockdown(args.state == "on", "manual (CLI)")
    print("lockdown", "ATIVO" if args.state == "on" else "desativado")
    return 0


def cmd_export_domains(args) -> int:
    pol = effective_policy()
    doms = set()
    if args.kind in ("exfil", "all"):
        doms |= set(pol.get("exfil_domains", []))
    if args.kind in ("ai", "all"):
        doms |= set(AI_DOMAINS)
    print("\n".join(sorted(doms)))
    return 0


def cmd_install_hooks(args) -> int:
    scope = "--system" if args.system else "--global"
    git_hooks = HOOKS_DIR / "git"
    subprocess.run(["git", "config", scope, "core.hooksPath", str(git_hooks)], check=True)
    print(f"git: core.hooksPath ({scope}) -> {git_hooks}")
    print("\nAdicione ao seu shell rc:")
    print(f"  bash: source {HOOKS_DIR / 'shell' / 'sentinela.bash'}")
    print(f"  zsh:  source {HOOKS_DIR / 'shell' / 'sentinela.zsh'}")
    print(f"  pwsh: . {HOOKS_DIR / 'shell' / 'sentinela.ps1'}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sentinela", description="Sentinela DLP — agente de endpoint")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("check-command", help="avalia um comando antes da execução")
    p.add_argument("--stdin", action="store_true")
    p.add_argument("--shell", default="unknown")
    p.add_argument("command", nargs=argparse.REMAINDER)
    p.set_defaults(fn=cmd_check_command)

    p = sub.add_parser("git-hook")
    p.add_argument("hook", choices=["pre-push", "pre-commit"])
    p.add_argument("rest", nargs="*")
    p.set_defaults(fn=cmd_git_hook)

    p = sub.add_parser("scan", help="procura segredos/PII em arquivos ou stdin")
    p.add_argument("paths", nargs="*")
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    p.set_defaults(fn=cmd_scan)

    p = sub.add_parser("agent", help="executa o daemon")
    p.add_argument("--role", default="full", choices=["full", "system", "user"],
                   help="system: serviço root (sem clipboard); user: sessão gráfica (só clipboard)")
    p.set_defaults(fn=lambda a: __import__("sentinela.agent.daemon", fromlist=["main"]).main(a.role) or 0)

    sub.add_parser("status").set_defaults(fn=cmd_status)

    p = sub.add_parser("lockdown")
    p.add_argument("state", choices=["on", "off"])
    p.set_defaults(fn=cmd_lockdown)

    p = sub.add_parser("export-domains", help="lista domínios para proxy/DNS")
    p.add_argument("--kind", default="exfil", choices=["exfil", "ai", "all"])
    p.set_defaults(fn=cmd_export_domains)

    p = sub.add_parser("install-hooks")
    p.add_argument("--system", action="store_true")
    p.set_defaults(fn=cmd_install_hooks)

    args = ap.parse_args(argv)
    if getattr(args, "command", None) and args.command[:1] == ["--"]:
        args.command = args.command[1:]
    return int(args.fn(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
