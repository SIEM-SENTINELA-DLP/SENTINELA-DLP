"""Inspeção de git push / commit.

pre-push: valida o remote contra a allowlist corporativa e varre SOMENTE as linhas
adicionadas nos commits que ainda não existem no remote (segredos, PII,
arquivos sensíveis). pre-commit: mesma varredura no que está staged.

Linhas com o comentário `sentinela:allow` são ignoradas (e o uso é registrado no
evento, para auditoria de falsos positivos).
"""
from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass, field
from typing import Optional

from .commands import git_remote_allowed, normalize_git_url
from .detectors import Scanner, max_severity, sensitive_path, sev_rank
from .policy import make_event, spool_event

ZERO = "0" * 40
ALLOW_MARK = "sentinela:allow"


@dataclass
class PushReport:
    remote: str = ""
    url: str = ""
    allowed_remote: bool = True
    commits: int = 0
    files: set = field(default_factory=set)
    findings: list = field(default_factory=list)  # dicts com file + finding
    sensitive_files: list = field(default_factory=list)
    suppressed: int = 0
    reasons: list = field(default_factory=list)

    @property
    def severity(self) -> str:
        sevs = [f["severity"] for f in self.findings] + [s["severity"] for s in self.sensitive_files]
        if not self.allowed_remote:
            sevs.append("high")
        return max_severity(sevs) if sevs else "info"


def _git(args: list[str], cwd: Optional[str] = None, max_bytes: int = 0) -> str:
    out = subprocess.run(["git", *args], cwd=cwd, capture_output=True, check=False)
    data = out.stdout[:max_bytes] if max_bytes else out.stdout
    return data.decode("utf-8", errors="replace")


def parse_patch(patch: str) -> dict[str, list[str]]:
    """{arquivo: [linhas adicionadas]} a partir de um `git log -p`/`git diff`."""
    files: dict[str, list[str]] = {}
    current = None
    for line in patch.splitlines():
        if line.startswith("+++ "):
            path = line[4:].strip()
            current = None if path == "/dev/null" else path[2:] if path.startswith("b/") else path
            if current is not None:
                files.setdefault(current, [])
        elif line.startswith("diff --git "):
            current = None
        elif current is not None and line.startswith("+") and not line.startswith("+++"):
            files[current].append(line[1:])
    return files


def scan_patch(patch: str, policy: dict, report: PushReport) -> None:
    scanner = Scanner.from_policy(policy)
    for path, lines in parse_patch(patch).items():
        report.files.add(path)
        sp = sensitive_path(path)
        if sp:
            report.sensitive_files.append({"file": path, "label": sp[0], "severity": sp[1]})
        kept = []
        for ln in lines:
            if ALLOW_MARK in ln:
                report.suppressed += 1
            else:
                kept.append(ln)
        if not kept:
            continue
        res = scanner.scan("\n".join(kept))
        for f in res.findings:
            if f.kind == "source_code":
                continue  # push de código para remote aprovado é o fluxo normal
            d = f.to_dict()
            d["file"] = path
            report.findings.append(d)


def _commit_range(local_sha: str, remote_sha: str, remote: str) -> list[str]:
    if remote_sha == ZERO:
        # branch nova: commits que nenhum ref remoto conhece
        return [local_sha, "--not", f"--remotes={remote}"] if remote else [local_sha, "--not", "--remotes"]
    return [f"{remote_sha}..{local_sha}"]


def evaluate_push(remote: str, url: str, refs_stdin: str, policy: dict, cwd: Optional[str] = None) -> PushReport:
    gp = policy.get("git", {})
    report = PushReport(remote=remote, url=url)
    report.allowed_remote = git_remote_allowed(url, policy.get("allowed_git_remotes", []), gp.get("allow_local_remotes", True))
    max_bytes = int(gp.get("max_diff_bytes", 20 * 1024 * 1024))
    for line in refs_stdin.splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        _local_ref, local_sha, _remote_ref, remote_sha = parts
        if local_sha == ZERO:  # deleção de branch
            continue
        rng = _commit_range(local_sha, remote_sha, remote)
        report.commits += len([c for c in _git(["rev-list", *rng], cwd).splitlines() if c.strip()])
        patch = _git(["log", "-p", "--no-color", "--no-ext-diff", "--format=", *rng], cwd, max_bytes)
        scan_patch(patch, policy, report)
    return report


def decide(report: PushReport, policy: dict) -> tuple[bool, list[str]]:
    """Retorna (bloquear?, motivos)."""
    gp = policy.get("git", {})
    threshold = sev_rank(gp.get("block_severity", "high"))
    reasons = []
    if gp.get("block_all_push"):
        reasons.append("Host em LOCKDOWN pela equipe de segurança: push suspenso.")
    if not report.allowed_remote and gp.get("block_unapproved_remote", True):
        reasons.append(f"Remote não aprovado: {normalize_git_url(report.url)} (permitidos: {', '.join(policy.get('allowed_git_remotes', []))})")
    if gp.get("block_secrets", True):
        bad = [f for f in report.findings if sev_rank(f["severity"]) >= threshold]
        if bad:
            reasons.append(f"{len(bad)} segredo(s)/dado(s) sensível(is) nos commits")
    if gp.get("block_sensitive_files", True):
        badf = [s for s in report.sensitive_files if sev_rank(s["severity"]) >= threshold]
        if badf:
            reasons.append(f"{len(badf)} arquivo(s) sensível(is) nos commits")
    block = bool(reasons)
    if policy.get("mode") == "monitor":
        block = False
    return block, reasons


def _print_report(report: PushReport, reasons: list[str], blocked: bool, monitor: bool) -> None:
    w = sys.stderr.write
    bar = "=" * 70
    if blocked:
        w(f"\n{bar}\n  SENTINELA DLP — PUSH BLOQUEADO\n{bar}\n")
    else:
        w(f"\n[sentinela] Atenção{' (modo monitor: não bloqueado)' if monitor else ''}:\n")
    for r in reasons:
        w(f"  • {r}\n")
    for f in report.findings[:15]:
        w(f"    - {f['file']}: {f['label']} [{f['severity']}] {f['preview']}\n")
    for s in report.sensitive_files[:15]:
        w(f"    - {s['file']}: {s['label']} [{s['severity']}]\n")
    if blocked:
        w("\n  O que fazer:\n"
          "    1. Remova o segredo do histórico (git reset / git rebase -i / git filter-repo).\n"
          "    2. Se o segredo já saiu da máquina, considere-o comprometido e ROTACIONE.\n"
          "    3. Falso positivo? Adicione `sentinela:allow` na linha ou fale com a Segurança.\n"
          "  Este evento foi registrado e enviado à equipe de segurança.\n"
          f"{bar}\n\n")


def run_pre_push(remote: str, url: str, refs_stdin: str, policy: dict, cwd: Optional[str] = None) -> int:
    report = evaluate_push(remote, url, refs_stdin, policy, cwd)
    block, reasons = decide(report, policy)
    monitor = policy.get("mode") == "monitor"
    details = {
        "remote": remote,
        "remote_url": normalize_git_url(url),
        "allowed_remote": report.allowed_remote,
        "commits": report.commits,
        "files_changed": len(report.files),
        "sensitive_files": report.sensitive_files[:20],
        "suppressed_lines": report.suppressed,
        "reasons": reasons,
        "repo": _git(["rev-parse", "--show-toplevel"], cwd).strip(),
        "origin": normalize_git_url(_git(["remote", "get-url", "origin"], cwd).strip() or "local:"),
    }
    findings = {"severity": report.severity, "summary": _summary(report.findings), "findings": report.findings[:20]}
    if block:
        spool_event(make_event("git", "git_push_blocked", max_severity([report.severity, "high"]), "blocked", details, findings))
    elif reasons:
        spool_event(make_event("git", "git_push", report.severity, "warned", details, findings))
    else:
        spool_event(make_event("git", "git_push", "info", "allowed", details, findings))
    if reasons:
        _print_report(report, reasons, block, monitor)
    return 1 if block else 0


def run_pre_commit(policy: dict, cwd: Optional[str] = None) -> int:
    report = PushReport(remote="(commit)", url="local:")
    patch = _git(["diff", "--cached", "--no-color", "--no-ext-diff"], cwd)
    scan_patch(patch, policy, report)
    block, reasons = decide(report, {**policy, "git": {**policy.get("git", {}), "block_unapproved_remote": False}})
    if reasons:
        spool_event(make_event("git", "git_commit_blocked" if block else "git_commit", report.severity,
                               "blocked" if block else "warned",
                               {"files_changed": len(report.files), "reasons": reasons, "sensitive_files": report.sensitive_files[:20]},
                               {"severity": report.severity, "summary": _summary(report.findings), "findings": report.findings[:20]}))
        _print_report(report, reasons, block, policy.get("mode") == "monitor")
    return 1 if block else 0


def _summary(findings: list[dict]) -> dict:
    out: dict[str, int] = {}
    for f in findings:
        out[f["kind"]] = out.get(f["kind"], 0) + 1
    return out
