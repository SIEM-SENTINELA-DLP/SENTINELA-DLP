import pytest

from sentinela.detectors import (Scanner, cnpj_valid, cpf_valid, fingerprint, luhn_valid, looks_like_code, redact,
                                 scan_text, sensitive_path)


@pytest.mark.parametrize("v,ok", [
    ("529.982.247-25", True), ("52998224725", True), ("111.444.777-35", True),
    ("529.982.247-26", False), ("111.111.111-11", False), ("123", False),
])
def test_cpf(v, ok):
    assert cpf_valid(v) is ok


@pytest.mark.parametrize("v,ok", [
    ("11.222.333/0001-81", True), ("11222333000181", True), ("11.222.333/0001-82", False),
    ("12.ABC.345/01DE-35", True),   # CNPJ alfanumérico (exemplo oficial da Receita Federal)
    ("12.ABC.345/01DE-36", False), ("00.000.000/0000-00", False),
])
def test_cnpj(v, ok):
    assert cnpj_valid(v) is ok


def test_luhn():
    assert luhn_valid("4111 1111 1111 1111")
    assert not luhn_valid("4111 1111 1111 1112")


def kinds(text, **kw):
    return {f.kind for f in Scanner(**kw).scan(text).findings}


def test_pii_in_text():
    text = "Cliente João, CPF 529.982.247-25, empresa 11.222.333/0001-81, cartão 4111 1111 1111 1111"
    assert {"cpf", "cnpj", "credit_card"} <= kinds(text)


def test_invalid_cpf_not_flagged():
    assert "cpf" not in kinds("pedido 529.982.247-26 e telefone 11987654321")


def test_bulk_pii():
    cpfs = ["529.982.247-25", "111.444.777-35", "390.533.447-05", "714.602.380-01", "248.438.034-80"]
    res = scan_text("\n".join(f"{c};Fulano" for c in cpfs))
    assert "bulk_pii" in res.summary
    assert res.severity == "critical"


@pytest.mark.parametrize("text,kind", [
    ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=", "private_key"),
    ("aws_access_key_id = AKIAIOSFODNN7EXAMPLE", "aws_access_key"),
    ("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "aws_secret_key"),
    ("token: ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789", "github_token"),
    ("DATABASE_URL=postgres://admin:S3nh4F0rte@db.prod:5432/app", "db_connection_string"),
    ("SLACK=xoxb-123456789012-abcdefghijkl", "slack_token"),
    ('{"type": "service_account", "project_id": "x", "private_key": "-----BEGIN', "gcp_service_account"),
    ("senha = Pr0d#2024!xyz", "password_assignment"),
    ("ANTHROPIC_API_KEY=sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345", "anthropic_key"),
])
def test_secrets(text, kind):
    assert kind in kinds(text)


@pytest.mark.parametrize("text", [
    "password = os.environ['DB_PASSWORD']",
    "senha: ${DB_PASS}",
    "password=changeme",
    "api_key: <sua-chave-aqui>",
    "PASSWORD = getenv('X')",
])
def test_password_placeholders_ignored(text):
    assert "password_assignment" not in kinds(text)


def test_custom_marker():
    assert "confidential_marker" in kinds("Documento CONFIDENCIAL - não distribuir", custom_markers=["CONFIDENCIAL"])


def test_source_code_heuristic():
    code = "\n".join(["import os", "def main():", "    x = 1", "    if (x):", "        return x", "class A:",
                      "    pass", "for (i=0;i<1;i++) {", "}", "const a = 1;", "let b = 2;", "function f() {", "}",
                      "public void run() {", "}", "return 0;"])
    assert looks_like_code(code)
    assert not looks_like_code("Olá, tudo bem?\nQueria saber sobre o projeto.\n" * 10)


def test_redaction_does_not_leak():
    secret = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
    res = scan_text(f"token {secret}")
    d = res.to_dict()
    assert secret not in str(d)
    assert redact(secret).startswith("ghp_")


def test_fingerprint_stable_and_normalized():
    assert fingerprint("cpf", "529.982.247-25", "k") == fingerprint("cpf", "52998224725", "k")
    assert fingerprint("cpf", "52998224725", "k") != fingerprint("cpf", "52998224725", "outra")


@pytest.mark.parametrize("path,hit", [
    (".env", True), ("app/.env.production", True), (".env.example", False), ("/home/u/.ssh/id_rsa", True),
    ("id_rsa.pub", False), ("/home/u/.aws/credentials", True), ("prod.tfstate", True), ("backup.sql", True),
    ("src/main.py", False), ("README.md", False), ("gcp-service-account.json", True),
])
def test_sensitive_path(path, hit):
    assert (sensitive_path(path) is not None) is hit
