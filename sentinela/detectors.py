"""Detectores de conteúdo sensível.

Usados pelo agente (clipboard), pelo hook de git (diff do push), pelo analisador
de comandos e pelo CLI `sentinela scan`. A extensão de navegador tem um port
equivalente em `browser-extension/detectors.js` (mesmos nomes de `kind` e mesma
regra de fingerprint, para correlacionar no servidor).

Princípio de privacidade (LGPD): o valor bruto encontrado NUNCA sai do endpoint.
Somente um preview mascarado e um fingerprint HMAC (não reversível sem a chave)
são enviados ao servidor.
"""
from __future__ import annotations

import fnmatch
import hashlib
import hmac
import math
import os
import re
from dataclasses import asdict, dataclass, field
from typing import Callable, Iterable, Optional

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
DEFAULT_FINGERPRINT_KEY = "troque-esta-chave-no-config"
MAX_SCAN_BYTES = 4 * 1024 * 1024


def sev_rank(sev: str) -> int:
    return SEVERITY_ORDER.get(sev, 0)


def max_severity(sevs: Iterable[str]) -> str:
    best = "info"
    for s in sevs:
        if sev_rank(s) > sev_rank(best):
            best = s
    return best


# --------------------------------------------------------------------------- #
# Validadores
# --------------------------------------------------------------------------- #
def _digits(s: str) -> str:
    return "".join(c for c in s if c.isdigit())


def cpf_valid(value: str) -> bool:
    d = [int(c) for c in _digits(value)]
    if len(d) != 11 or len(set(d)) == 1:
        return False
    for n in (9, 10):
        total = sum(d[i] * ((n + 1) - i) for i in range(n))
        if (total * 10) % 11 % 10 != d[n]:
            return False
    return True


def cnpj_valid(value: str) -> bool:
    """Valida CNPJ numérico e o CNPJ alfanumérico (Receita Federal, a partir de jul/2026).

    No alfanumérico, cada caractere vale ord(c) - 48 (dígitos mantêm o valor);
    os dois dígitos verificadores continuam numéricos.
    """
    raw = re.sub(r"[.\-/\s]", "", value).upper()
    if len(raw) != 14 or not re.fullmatch(r"[A-Z0-9]{12}\d{2}", raw):
        return False
    if len(set(raw)) == 1:
        return False
    vals = [ord(c) - 48 for c in raw]
    w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    w2 = [6] + w1
    for weights, n in ((w1, 12), (w2, 13)):
        r = sum(a * b for a, b in zip(vals[:n], weights)) % 11
        check = 0 if r < 2 else 11 - r
        if check != vals[n]:
            return False
    return True


def luhn_valid(value: str) -> bool:
    d = _digits(value)
    if not 13 <= len(d) <= 19 or len(set(d)) == 1:
        return False
    total = 0
    for i, ch in enumerate(reversed(d)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())


_PLACEHOLDERS = re.compile(
    r"^(\*+|x+|changeme|change_me|password|senha|secret|example|exemplo|test|teste|dummy|"
    r"null|none|true|false|undefined|your[_-].*|seu[_-].*|<.*>|\{\{.*\}\}|\$\{.*\}|%.*%|redacted|"
    r"\.\.\.|xxx.*|placeholder|required|optional|string|str|int|todo)$",
    re.I,
)
_VAR_REFS = re.compile(r"^(os\.|process\.env|env\.|getenv|System\.getenv|\$|config\.|settings\.|self\.|this\.|ENV\[|params)", re.I)


def password_value_ok(value: str) -> bool:
    v = value.strip().strip("'\"`")
    if len(v) < 6 or _PLACEHOLDERS.match(v) or _VAR_REFS.match(v):
        return False
    if "(" in v or v.endswith(("_KEY", "_TOKEN", "_SECRET", "_PASSWORD")):
        return False
    return shannon_entropy(v) >= 2.5


def card_valid(value: str) -> bool:
    d = _digits(value)
    if not luhn_valid(d):
        return False
    # Prefixos de bandeiras comuns (Visa, Master, Amex, Elo, Hipercard, Diners, Discover, JCB)
    return bool(re.match(r"^(4|5[1-5]|2[2-7]|3[47]|3[068]|6|35|50|60)", d))


# --------------------------------------------------------------------------- #
# Padrões
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Pattern:
    kind: str
    label: str
    severity: str
    regex: re.Pattern
    validator: Optional[Callable[[str], bool]] = None
    group: int = 0
    category: str = "secret"  # secret | pii | code


def _p(kind, label, severity, rx, validator=None, group=0, category="secret", flags=0):
    return Pattern(kind, label, severity, re.compile(rx, flags), validator, group, category)


PATTERNS: list[Pattern] = [
    # ---- Chaves e credenciais (críticas) ----
    _p("private_key", "Chave privada", "critical",
       r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
    _p("aws_access_key", "AWS Access Key ID", "critical", r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    _p("aws_secret_key", "AWS Secret Access Key", "critical",
       r"(?i)aws_?secret_?access_?key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})\b", group=1),
    _p("gcp_service_account", "Service account GCP", "critical",
       r"\"type\"\s*:\s*\"service_account\"[\s\S]{0,2000}?\"private_key\""),
    _p("azure_storage_key", "Connection string Azure Storage", "critical",
       r"DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}"),
    _p("db_connection_string", "Connection string com senha", "critical",
       r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver|oracle)://"
       r"[^:\s/@]+:([^@\s]{3,})@[^\s'\"]+"),
    # ---- Tokens de serviços (altos) ----
    _p("github_token", "Token GitHub", "high", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"),
    _p("gitlab_token", "Token GitLab", "high", r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
    _p("slack_token", "Token Slack", "high", r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),
    _p("slack_webhook", "Webhook Slack", "high", r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
    _p("google_api_key", "Google API key", "high", r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    _p("anthropic_key", "Chave API Anthropic", "high", r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"),
    _p("openai_key", "Chave API OpenAI", "high", r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}\b"),
    _p("stripe_key", "Chave Stripe live", "high", r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b"),
    _p("npm_token", "Token npm", "high", r"\bnpm_[A-Za-z0-9]{36}\b"),
    _p("jwt", "JWT", "high", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    _p("password_assignment", "Senha/segredo em texto", "high",
       r"(?i)\b(?:password|passwd|pwd|senha|secret|client_secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?token)"
       r"\b[\"']?\s*[:=]\s*[\"']?([^\s\"',;`]{6,})", validator=password_value_ok, group=1),
    # ---- Dados pessoais (LGPD) ----
    _p("cpf", "CPF", "medium", r"(?<![\d.\-])\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?![\d\-])", validator=cpf_valid, category="pii"),
    _p("cnpj", "CNPJ", "medium",
       r"(?<![\w.\-/])(?:\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}|[A-Z0-9]{2}\.[A-Z0-9]{3}\.[A-Z0-9]{3}/[A-Z0-9]{4}-\d{2})(?![\w\-])",
       validator=cnpj_valid, category="pii"),
    _p("credit_card", "Cartão de crédito", "high", r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)", validator=card_valid, category="pii"),
]
PATTERNS_BY_KIND = {p.kind: p for p in PATTERNS}

# Arquivos que nunca deveriam sair da máquina
SENSITIVE_PATH_GLOBS: list[tuple[str, str, str]] = [
    ("*.pem", "Certificado/chave PEM", "critical"),
    ("*.key", "Arquivo de chave", "critical"),
    ("*.p12", "Keystore PKCS#12", "critical"),
    ("*.pfx", "Keystore PFX", "critical"),
    ("*.jks", "Java keystore", "critical"),
    ("*.kdbx", "Cofre KeePass", "critical"),
    ("id_rsa*", "Chave SSH", "critical"),
    ("id_ed25519*", "Chave SSH", "critical"),
    ("id_ecdsa*", "Chave SSH", "critical"),
    ("*/.ssh/*", "Diretório SSH", "critical"),
    ("*/.aws/credentials", "Credenciais AWS", "critical"),
    ("*/.azure/*", "Credenciais Azure", "critical"),
    ("*/.config/gcloud/*", "Credenciais GCP", "critical"),
    ("*/.kube/config", "Kubeconfig", "critical"),
    ("*.tfstate", "Terraform state (contém segredos)", "critical"),
    (".env", "Arquivo .env", "high"),
    (".env.*", "Arquivo .env", "high"),
    ("*/.env", "Arquivo .env", "high"),
    ("*/.env.*", "Arquivo .env", "high"),
    (".git-credentials", "Credenciais Git", "critical"),
    ("*/.git-credentials", "Credenciais Git", "critical"),
    (".npmrc", "Config npm (token)", "high"),
    ("*/.npmrc", "Config npm (token)", "high"),
    (".pypirc", "Config PyPI (token)", "high"),
    ("*/.pypirc", "Config PyPI (token)", "high"),
    ("*/.docker/config.json", "Credenciais Docker", "high"),
    ("/etc/shadow", "Hashes de senha do sistema", "critical"),
    ("*.sql", "Dump de banco", "high"),
    ("*.dump", "Dump de banco", "high"),
    ("*.bak", "Backup", "medium"),
    ("*secrets*.y*ml", "Arquivo de segredos", "high"),
    ("*credentials*.json", "Arquivo de credenciais", "critical"),
    ("*service-account*.json", "Service account", "critical"),
]
_SAFE_PATH_SUFFIXES = (".env.example", ".env.sample", ".env.template", ".env.dist", ".pub")


def sensitive_path(path: str) -> Optional[tuple[str, str]]:
    """Retorna (rótulo, severidade) se o caminho for de um arquivo sensível."""
    if not path:
        return None
    p = path.replace("\\", "/").strip("'\"")
    if p.lower().endswith(_SAFE_PATH_SUFFIXES):
        return None
    base = os.path.basename(p)
    for glob, label, sev in SENSITIVE_PATH_GLOBS:
        target = p if "/" in glob else base
        if fnmatch.fnmatch(target, glob) or fnmatch.fnmatch("/" + p.lstrip("/"), glob):
            return label, sev
    return None


# --------------------------------------------------------------------------- #
# Código-fonte (heurística) e marcadores corporativos
# --------------------------------------------------------------------------- #
_CODE_LINE = re.compile(
    r"^\s*(?:def |class |import |from \S+ import |function\b|const |let |var |public |private |protected |"
    r"package |#include|using |func |fn |return\b|if\s*\(|for\s*\(|while\s*\(|try\s*[:{]|catch\s*\(|"
    r"(?:SELECT|INSERT|UPDATE|DELETE|CREATE TABLE|ALTER TABLE)\b|@\w+|[}\])];?\s*$|.*[{;]\s*$|.*\)\s*(?:=>|->)?\s*[:{]\s*$)",
    re.I,
)


def looks_like_code(text: str, min_lines: int = 15, min_ratio: float = 0.35) -> bool:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) < min_lines:
        return False
    hits = sum(1 for ln in lines if _CODE_LINE.match(ln))
    return hits / len(lines) >= min_ratio


# --------------------------------------------------------------------------- #
# Scanner
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    kind: str
    label: str
    severity: str
    category: str
    preview: str
    fingerprint: str
    start: int = -1
    end: int = -1

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("start"), d.pop("end")
        return d


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)

    @property
    def severity(self) -> str:
        return max_severity(f.severity for f in self.findings) if self.findings else "info"

    @property
    def summary(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.kind] = out.get(f.kind, 0) + 1
        return out

    def __bool__(self) -> bool:
        return bool(self.findings)

    def to_dict(self, limit: int = 20) -> dict:
        return {
            "severity": self.severity,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings[:limit]],
        }


def redact(value: str) -> str:
    v = value.strip()
    if len(v) <= 6:
        return "*" * len(v)
    keep = 4 if len(v) > 16 else 2
    return f"{v[:keep]}{'*' * min(len(v) - keep - 2, 12)}{v[-2:]} (len={len(v)})"


def _normalize(kind: str, value: str) -> str:
    if kind in ("cpf", "credit_card"):
        return _digits(value)
    if kind == "cnpj":
        return re.sub(r"[.\-/\s]", "", value).upper()
    return value.strip()


def fingerprint(kind: str, value: str, key: str = DEFAULT_FINGERPRINT_KEY) -> str:
    """HMAC-SHA256 truncado. Mesmo algoritmo em detectors.js."""
    return hmac.new(key.encode(), _normalize(kind, value).encode(), hashlib.sha256).hexdigest()[:16]


class Scanner:
    def __init__(
        self,
        custom_markers: Iterable[str] = (),
        disabled: Iterable[str] = (),
        source_code_min_lines: int = 15,
        bulk_pii_threshold: int = 5,
        fingerprint_key: str = DEFAULT_FINGERPRINT_KEY,
        detect_source_code: bool = True,
    ):
        self.disabled = set(disabled)
        self.patterns = [p for p in PATTERNS if p.kind not in self.disabled]
        self.markers = [re.compile(m, re.I) for m in custom_markers]
        self.source_code_min_lines = source_code_min_lines
        self.bulk_pii_threshold = bulk_pii_threshold
        self.fingerprint_key = fingerprint_key
        self.detect_source_code = detect_source_code

    @classmethod
    def from_policy(cls, policy: dict) -> "Scanner":
        det = (policy or {}).get("detectors", {}) or {}
        return cls(
            custom_markers=det.get("custom_markers", []),
            disabled=det.get("disabled", []),
            source_code_min_lines=det.get("source_code_min_lines", 15),
            bulk_pii_threshold=det.get("bulk_pii_threshold", 5),
            fingerprint_key=(policy or {}).get("fingerprint_key", DEFAULT_FINGERPRINT_KEY),
            detect_source_code=det.get("detect_source_code", True),
        )

    def scan(self, text: str) -> ScanResult:
        res = ScanResult()
        if not text:
            return res
        text = text[:MAX_SCAN_BYTES]
        seen: set[tuple[str, int]] = set()
        for p in self.patterns:
            for m in p.regex.finditer(text):
                value = m.group(p.group) if p.group else m.group(0)
                if p.validator and not p.validator(value):
                    continue
                # Evita duplicar o mesmo trecho (ex.: chave OpenAI vs Anthropic)
                key = (p.category, m.start())
                if key in seen:
                    continue
                seen.add(key)
                res.findings.append(Finding(
                    p.kind, p.label, p.severity, p.category, redact(value),
                    fingerprint(p.kind, value, self.fingerprint_key), m.start(), m.end(),
                ))
        for rx in self.markers:
            m = rx.search(text)
            if m:
                res.findings.append(Finding(
                    "confidential_marker", f"Marcador corporativo: {rx.pattern}", "high", "code",
                    redact(m.group(0)), fingerprint("marker", rx.pattern, self.fingerprint_key), m.start(), m.end(),
                ))
        if self.detect_source_code and "source_code" not in self.disabled and looks_like_code(text, self.source_code_min_lines):
            n = len(text.splitlines())
            res.findings.append(Finding(
                "source_code", f"Bloco de código-fonte ({n} linhas)", "medium", "code",
                f"{n} linhas", fingerprint("source_code", text, self.fingerprint_key),
            ))
        pii = sum(1 for f in res.findings if f.kind in ("cpf", "cnpj", "credit_card"))
        if pii >= self.bulk_pii_threshold:
            res.findings.append(Finding(
                "bulk_pii", f"Dados pessoais em massa ({pii} ocorrências)", "critical", "pii",
                f"{pii} registros", fingerprint("bulk_pii", str(pii), self.fingerprint_key),
            ))
        return res


def scan_text(text: str, policy: Optional[dict] = None) -> ScanResult:
    return Scanner.from_policy(policy or {}).scan(text)
