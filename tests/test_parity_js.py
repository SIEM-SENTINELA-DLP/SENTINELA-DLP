"""Paridade entre os detectores Python e a extensão (mesmos kinds e fingerprints)."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from sentinela.detectors import Scanner, fingerprint

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = [
    "Cliente CPF 529.982.247-25, CNPJ 11.222.333/0001-81 e 12.ABC.345/01DE-35",
    "cartão 4111 1111 1111 1111 validade 12/30",
    "AWS AKIAIOSFODNN7EXAMPLE e ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
    "DATABASE_URL=postgres://admin:S3nh4F0rte@db.prod:5432/app",
    "-----BEGIN OPENSSH PRIVATE KEY-----\nabc",
    "senha = Pr0d#2024!xyz\npassword = os.environ['X']",
    "texto comum sem nada sensível, pedido 529.982.247-26",
]
JS = """
const D = require(process.argv[1]);
const samples = JSON.parse(require('fs').readFileSync(0, 'utf8'));
(async () => {
  const out = [];
  for (const s of samples) {
    const r = D.scan(s, {detectSourceCode: false});
    const fps = [];
    for (const f of r.findings) fps.push([f.kind, await D.fingerprint(f.kind, f.raw, 'chave-de-teste')]);
    out.push(fps.sort());
  }
  console.log(JSON.stringify(out));
})();
"""


@pytest.mark.skipif(not shutil.which("node"), reason="node ausente")
def test_python_and_js_detectors_agree():
    js = subprocess.run(["node", "-e", JS, str(ROOT / "browser-extension" / "detectors.js")],
                        input=json.dumps(SAMPLES), capture_output=True, text=True, check=True)
    js_out = json.loads(js.stdout)
    sc = Scanner(fingerprint_key="chave-de-teste", detect_source_code=False)
    for sample, js_fps in zip(SAMPLES, js_out):
        py = sorted([f.kind, f.fingerprint] for f in sc.scan(sample).findings)
        assert py == js_fps, sample


@pytest.mark.skipif(not shutil.which("node"), reason="node ausente")
def test_js_unit_tests():
    r = subprocess.run(["node", "--test", str(ROOT / "browser-extension" / "tests" / "detectors.test.js")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
