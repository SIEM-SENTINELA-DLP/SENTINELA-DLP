import json
import os
from pathlib import Path

import pytest

TEST_POLICY = """
policy:
  fingerprint_key: chave-de-teste
  allowed_git_remotes: ["github.com/empresa/*", "git@github.com:empresa/*"]
  allowed_domains: ["empresa.com.br"]
  allowed_buckets: ["s3://empresa-*"]
  detectors:
    custom_markers: ["CONFIDENCIAL"]
"""


@pytest.fixture(autouse=True)
def sentinela_env(tmp_path, monkeypatch):
    home = tmp_path / "sentinela-home"
    home.mkdir()
    cfg = home / "agent.yaml"
    cfg.write_text(TEST_POLICY)
    monkeypatch.setenv("SENTINELA_HOME", str(home))
    monkeypatch.setenv("SENTINELA_CONFIG", str(cfg))
    return home


@pytest.fixture
def spooled(sentinela_env):
    def read():
        d = sentinela_env / "spool"
        return [json.loads(p.read_text()) for p in sorted(d.glob("*.json"))] if d.exists() else []
    return read


@pytest.fixture
def policy():
    from sentinela.policy import effective_policy
    return effective_policy()
