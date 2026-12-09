"""Testes ponta a ponta do hook de git com repositórios reais."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from sentinela.gitscan import evaluate_push, parse_patch, run_pre_push

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(not shutil.which("git"), reason="git ausente")


def git(cwd, *args, check=True, env=None):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=check, env=env)


@pytest.fixture
def repo(tmp_path, sentinela_env):
    bare = tmp_path / "remote.git"
    work = tmp_path / "work"
    git(tmp_path, "init", "--bare", "-q", str(bare))
    git(tmp_path, "init", "-q", "-b", "main", str(work))
    git(work, "config", "user.email", "dev@empresa.com.br")
    git(work, "config", "user.name", "Dev")
    git(work, "remote", "add", "origin", str(bare))
    # instala o hook global no escopo do repositório de teste, apontando para o CLI do venv
    hooks = tmp_path / "hooks"
    shutil.copytree(ROOT / "hooks" / "git", hooks)
    cli = Path(sys.executable).parent / "sentinela"
    for h in hooks.iterdir():
        h.write_text(h.read_text().replace("@SENTINELA_BIN@", str(cli)))
        h.chmod(0o755)
    git(work, "config", "core.hooksPath", str(hooks))
    (work / "README.md").write_text("# projeto\n")
    git(work, "add", ".")
    git(work, "commit", "-qm", "init")
    return work


def push(repo):
    env = {**os.environ}
    return git(repo, "push", "-q", "origin", "main", check=False, env=env)


def test_clean_push_allowed(repo, spooled):
    (repo / "app.py").write_text("print('ola')\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "feat")
    r = push(repo)
    assert r.returncode == 0, r.stderr
    assert any(e["type"] == "git_push" and e["action"] == "allowed" for e in spooled())


def test_pre_commit_blocks_private_key(repo, spooled):
    (repo / "deploy_key").write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n")
    git(repo, "add", ".")
    r = git(repo, "commit", "-qm", "oops", check=False)
    assert r.returncode != 0
    assert "BLOQUEADO" in r.stderr
    assert any(e["type"] == "git_commit_blocked" for e in spooled())


def test_push_with_secret_blocked(repo, spooled):
    (repo / "config.py").write_text("AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "cfg", "--no-verify")   # simula commit que escapou do pre-commit
    r = push(repo)
    assert r.returncode != 0
    assert "PUSH BLOQUEADO" in r.stderr
    evs = [e for e in spooled() if e["type"] == "git_push_blocked"]
    assert evs and evs[0]["findings"]["summary"].get("aws_access_key") == 1
    assert "AKIAIOSFODNN7EXAMPLE" not in str(evs[0])  # o segredo bruto nunca sai


def test_push_env_file_blocked(repo):
    (repo / ".env").write_text("DEBUG=1\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "env", "--no-verify")
    assert push(repo).returncode != 0


def test_allow_comment_suppresses(repo, spooled):
    (repo / "test_fixture.py").write_text("FAKE = 'AKIAIOSFODNN7EXAMPLE'  # sentinela:allow\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "fixture")
    assert push(repo).returncode == 0
    ev = [e for e in spooled() if e["type"] == "git_push"][-1]
    assert ev["details"]["suppressed_lines"] == 1


def test_unapproved_remote_blocked(repo, policy, spooled):
    sha = git(repo, "rev-parse", "HEAD").stdout.strip()
    refs = f"refs/heads/main {sha} refs/heads/main {'0' * 40}\n"
    rc = run_pre_push("pessoal", "https://github.com/pessoal/copia.git", refs, policy, cwd=str(repo))
    assert rc == 1
    ev = spooled()[-1]
    assert ev["details"]["allowed_remote"] is False


def test_approved_remote_ok(repo, policy):
    sha = git(repo, "rev-parse", "HEAD").stdout.strip()
    refs = f"refs/heads/main {sha} refs/heads/main {'0' * 40}\n"
    rep = evaluate_push("origin", "git@github.com:empresa/api.git", refs, policy, cwd=str(repo))
    assert rep.allowed_remote and not rep.findings


def test_parse_patch_only_added_lines():
    patch = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old secret\n+new line\n"
    assert parse_patch(patch) == {"x": ["new line"]}
