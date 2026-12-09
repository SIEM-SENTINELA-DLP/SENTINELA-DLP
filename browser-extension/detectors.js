/*
 * Sentinela DLP — detectores (port de sentinela/detectors.py).
 * Mantém os mesmos `kind` e o mesmo fingerprint (HMAC-SHA256 truncado em 16 hex)
 * para que o servidor correlacione o mesmo dado visto no endpoint e no navegador.
 */
(function (root) {
  "use strict";

  const SEV = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
  const maxSeverity = (list) => list.reduce((a, b) => (SEV[b] > SEV[a] ? b : a), "info");
  const digits = (s) => s.replace(/\D/g, "");

  function cpfValid(v) {
    const d = digits(v).split("").map(Number);
    if (d.length !== 11 || new Set(d).size === 1) return false;
    for (const n of [9, 10]) {
      let total = 0;
      for (let i = 0; i < n; i++) total += d[i] * (n + 1 - i);
      if (((total * 10) % 11) % 10 !== d[n]) return false;
    }
    return true;
  }

  function cnpjValid(v) {
    const raw = v.replace(/[.\-/\s]/g, "").toUpperCase();
    if (raw.length !== 14 || !/^[A-Z0-9]{12}\d{2}$/.test(raw) || new Set(raw).size === 1) return false;
    const vals = [...raw].map((c) => c.charCodeAt(0) - 48);
    const w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    const w2 = [6, ...w1];
    for (const [w, n] of [[w1, 12], [w2, 13]]) {
      let r = 0;
      for (let i = 0; i < n; i++) r += vals[i] * w[i];
      r %= 11;
      if ((r < 2 ? 0 : 11 - r) !== vals[n]) return false;
    }
    return true;
  }

  function luhnValid(v) {
    const d = digits(v);
    if (d.length < 13 || d.length > 19 || new Set(d).size === 1) return false;
    let total = 0;
    [...d].reverse().forEach((ch, i) => {
      let n = Number(ch);
      if (i % 2 === 1) { n *= 2; if (n > 9) n -= 9; }
      total += n;
    });
    return total % 10 === 0;
  }

  const cardValid = (v) => luhnValid(v) && /^(4|5[1-5]|2[2-7]|3[47]|3[068]|6|35|50|60)/.test(digits(v));

  function entropy(s) {
    if (!s) return 0;
    const f = {};
    for (const c of s) f[c] = (f[c] || 0) + 1;
    return -Object.values(f).reduce((acc, n) => acc + (n / s.length) * Math.log2(n / s.length), 0);
  }

  const PLACEHOLDERS = /^(\*+|x+|changeme|change_me|password|senha|secret|example|exemplo|test|teste|dummy|null|none|true|false|undefined|your[_-].*|seu[_-].*|<.*>|\{\{.*\}\}|\$\{.*\}|%.*%|redacted|\.\.\.|xxx.*|placeholder|required|optional|string|str|int|todo)$/i;
  const VAR_REFS = /^(os\.|process\.env|env\.|getenv|System\.getenv|\$|config\.|settings\.|self\.|this\.|ENV\[|params)/i;
  function passwordOk(value) {
    const v = value.trim().replace(/^['"`]+|['"`]+$/g, "");
    if (v.length < 6 || PLACEHOLDERS.test(v) || VAR_REFS.test(v)) return false;
    if (v.includes("(") || /_(KEY|TOKEN|SECRET|PASSWORD)$/.test(v)) return false;
    return entropy(v) >= 2.5;
  }

  const P = (kind, label, severity, re, opts = {}) => ({ kind, label, severity, re, group: 0, category: "secret", ...opts });
  const PATTERNS = [
    P("private_key", "Chave privada", "critical", /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g),
    P("aws_access_key", "AWS Access Key ID", "critical", /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g),
    P("aws_secret_key", "AWS Secret Access Key", "critical", /aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})\b/gi, { group: 1 }),
    P("gcp_service_account", "Service account GCP", "critical", /"type"\s*:\s*"service_account"[\s\S]{0,2000}?"private_key"/g),
    P("azure_storage_key", "Connection string Azure Storage", "critical", /DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}/g),
    P("db_connection_string", "Connection string com senha", "critical", /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver|oracle):\/\/[^:\s/@]+:([^@\s]{3,})@[^\s'"]+/g),
    P("github_token", "Token GitHub", "high", /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b/g),
    P("gitlab_token", "Token GitLab", "high", /\bglpat-[A-Za-z0-9_-]{20,}\b/g),
    P("slack_token", "Token Slack", "high", /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g),
    P("slack_webhook", "Webhook Slack", "high", /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/g),
    P("google_api_key", "Google API key", "high", /\bAIza[0-9A-Za-z_-]{35}\b/g),
    P("anthropic_key", "Chave API Anthropic", "high", /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g),
    P("openai_key", "Chave API OpenAI", "high", /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}\b/g),
    P("stripe_key", "Chave Stripe live", "high", /\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b/g),
    P("npm_token", "Token npm", "high", /\bnpm_[A-Za-z0-9]{36}\b/g),
    P("jwt", "JWT", "high", /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g),
    P("password_assignment", "Senha/segredo em texto", "high",
      /\b(?:password|passwd|pwd|senha|secret|client_secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?token)\b["']?\s*[:=]\s*["']?([^\s"',;`]{6,})/gi,
      { group: 1, validator: passwordOk }),
    P("cpf", "CPF", "medium", /(?<![\d.\-])\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?![\d\-])/g, { validator: cpfValid, category: "pii" }),
    P("cnpj", "CNPJ", "medium",
      /(?<![\w.\-/])(?:\d{2}\.?\d{3}\.?\d{3}\/?\d{4}-?\d{2}|[A-Z0-9]{2}\.[A-Z0-9]{3}\.[A-Z0-9]{3}\/[A-Z0-9]{4}-\d{2})(?![\w\-])/g,
      { validator: cnpjValid, category: "pii" }),
    P("credit_card", "Cartão de crédito", "high", /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g, { validator: cardValid, category: "pii" }),
  ];

  const CODE_LINE = /^\s*(?:def |class |import |from \S+ import |function\b|const |let |var |public |private |protected |package |#include|using |func |fn |return\b|if\s*\(|for\s*\(|while\s*\(|try\s*[:{]|catch\s*\(|(?:SELECT|INSERT|UPDATE|DELETE|CREATE TABLE|ALTER TABLE)\b|@\w+|[}\])];?\s*$|.*[{;]\s*$|.*\)\s*(?:=>|->)?\s*[:{]\s*$)/i;
  function looksLikeCode(text, minLines = 15, minRatio = 0.35) {
    const lines = text.split(/\r?\n/).filter((l) => l.trim());
    if (lines.length < minLines) return false;
    return lines.filter((l) => CODE_LINE.test(l)).length / lines.length >= minRatio;
  }

  function redact(value) {
    const v = value.trim();
    if (v.length <= 6) return "*".repeat(v.length);
    const keep = v.length > 16 ? 4 : 2;
    return `${v.slice(0, keep)}${"*".repeat(Math.min(v.length - keep - 2, 12))}${v.slice(-2)} (len=${v.length})`;
  }

  function normalize(kind, value) {
    if (kind === "cpf" || kind === "credit_card") return digits(value);
    if (kind === "cnpj") return value.replace(/[.\-/\s]/g, "").toUpperCase();
    return value.trim();
  }

  async function fingerprint(kind, value, key) {
    const enc = new TextEncoder();
    const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const sig = await crypto.subtle.sign("HMAC", k, enc.encode(normalize(kind, value)));
    return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 16);
  }

  /** Varredura síncrona (decisão de bloqueio não pode esperar). `raw` fica só na extensão. */
  function scan(text, opts = {}) {
    const findings = [];
    if (!text) return { findings, severity: "info", summary: {} };
    text = text.slice(0, opts.maxBytes || 4 * 1024 * 1024);
    const disabled = new Set(opts.disabled || []);
    const seen = new Set();
    for (const p of PATTERNS) {
      if (disabled.has(p.kind)) continue;
      p.re.lastIndex = 0;
      for (const m of text.matchAll(p.re)) {
        const value = p.group ? m[p.group] : m[0];
        if (!value || (p.validator && !p.validator(value))) continue;
        const key = `${p.category}:${m.index}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({ kind: p.kind, label: p.label, severity: p.severity, category: p.category, preview: redact(value), raw: value });
      }
    }
    for (const marker of opts.customMarkers || []) {
      try {
        const m = new RegExp(marker, "i").exec(text);
        if (m) findings.push({ kind: "confidential_marker", label: `Marcador corporativo: ${marker}`, severity: "high", category: "code", preview: redact(m[0]), raw: marker });
      } catch (_) { /* regex inválida na política */ }
    }
    if (opts.detectSourceCode !== false && !disabled.has("source_code") && looksLikeCode(text, opts.sourceCodeMinLines || 15)) {
      const n = text.split(/\r?\n/).length;
      findings.push({ kind: "source_code", label: `Bloco de código-fonte (${n} linhas)`, severity: "medium", category: "code", preview: `${n} linhas`, raw: text.slice(0, 4096) });
    }
    const pii = findings.filter((f) => ["cpf", "cnpj", "credit_card"].includes(f.kind)).length;
    if (pii >= (opts.bulkPiiThreshold || 5)) {
      findings.push({ kind: "bulk_pii", label: `Dados pessoais em massa (${pii} ocorrências)`, severity: "critical", category: "pii", preview: `${pii} registros`, raw: String(pii) });
    }
    const summary = {};
    for (const f of findings) summary[f.kind] = (summary[f.kind] || 0) + 1;
    return { findings, severity: findings.length ? maxSeverity(findings.map((f) => f.severity)) : "info", summary };
  }

  const SENSITIVE_NAMES = [
    [/\.(pem|key|p12|pfx|jks|kdbx|tfstate)$/i, "critical"],
    [/^id_(rsa|ed25519|ecdsa|dsa)(?!.*\.pub$)/i, "critical"],
    [/(^|[\\/])\.env(\.(?!example$|sample$|template$|dist$)[\w.-]+)?$/i, "high"],
    [/(credentials|service-account)[\w.-]*\.json$/i, "critical"],
    [/^\.(git-credentials|npmrc|pypirc)$/i, "high"],
    [/\.(sql|dump|bak)$/i, "high"],
    [/secrets?[\w.-]*\.ya?ml$/i, "high"],
  ];
  function sensitivePath(name) {
    for (const [re, sev] of SENSITIVE_NAMES) if (re.test(name)) return sev;
    return null;
  }

  const api = { SEV, maxSeverity, cpfValid, cnpjValid, luhnValid, scan, fingerprint, sensitivePath, looksLikeCode, redact };
  root.SentinelaDetectors = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
