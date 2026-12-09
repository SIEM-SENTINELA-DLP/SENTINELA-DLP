// node --test browser-extension/tests/detectors.test.js
const test = require("node:test");
const assert = require("node:assert");
const D = require("../detectors.js");

test("CPF / CNPJ (inclui alfanumérico) / cartão", () => {
  assert.ok(D.cpfValid("529.982.247-25"));
  assert.ok(!D.cpfValid("529.982.247-26"));
  assert.ok(!D.cpfValid("111.111.111-11"));
  assert.ok(D.cnpjValid("11.222.333/0001-81"));
  assert.ok(D.cnpjValid("12.ABC.345/01DE-35"));
  assert.ok(!D.cnpjValid("12.ABC.345/01DE-36"));
  assert.ok(D.luhnValid("4111 1111 1111 1111"));
});

test("detecta segredos e PII", () => {
  const r = D.scan("cpf 529.982.247-25\nAKIAIOSFODNN7EXAMPLE\nghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789\n-----BEGIN RSA PRIVATE KEY-----");
  for (const k of ["cpf", "aws_access_key", "github_token", "private_key"]) assert.ok(r.summary[k], k);
  assert.strictEqual(r.severity, "critical");
});

test("placeholders de senha ignorados", () => {
  for (const t of ["password = os.environ['X']", "senha: ${DB}", "password=changeme"]) {
    assert.ok(!D.scan(t).summary.password_assignment, t);
  }
  assert.ok(D.scan("senha = Pr0d#2024!xyz").summary.password_assignment);
});

test("PII em massa e marcador corporativo", () => {
  const cpfs = ["529.982.247-25", "111.444.777-35", "390.533.447-05", "714.602.380-01", "248.438.034-80"];
  assert.ok(D.scan(cpfs.join("\n")).summary.bulk_pii);
  assert.ok(D.scan("Relatório CONFIDENCIAL", { customMarkers: ["CONFIDENCIAL"] }).summary.confidential_marker);
});

test("nomes de arquivo sensíveis", () => {
  assert.strictEqual(D.sensitivePath(".env"), "high");
  assert.strictEqual(D.sensitivePath(".env.example"), null);
  assert.strictEqual(D.sensitivePath("id_rsa"), "critical");
  assert.strictEqual(D.sensitivePath("id_rsa.pub"), null);
  assert.strictEqual(D.sensitivePath("prod-credentials.json"), "critical");
  assert.strictEqual(D.sensitivePath("relatorio.pdf"), null);
});

test("fingerprint HMAC normaliza CPF", async () => {
  const a = await D.fingerprint("cpf", "529.982.247-25", "k");
  const b = await D.fingerprint("cpf", "52998224725", "k");
  assert.strictEqual(a, b);
  assert.strictEqual(a.length, 16);
});
