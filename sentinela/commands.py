"""Analisador de risco de comandos de terminal (bash/zsh/PowerShell).

Pontua cada comando por sinais de exfiltração: ferramenta de upload, arquivo
sensível como origem, destino externo / serviço de compartilhamento, ofuscação
(base64/gzip piped para rede), túnel, bypass de hooks e adulteração do agente.

Usado em três pontos:
  * hooks de shell (bloqueio interativo antes da execução);
  * process watcher do agente (pega scripts/`sh -c` que não passam pelo shell hook);
  * servidor/regras (tags no evento).
"""
from __future__ import annotations

import fnmatch
import ipaddress
import os
import re
import shlex
from dataclasses import asdict, dataclass, field
from typing import Callable, Optional
from urllib.parse import urlparse

from .detectors import sensitive_path, scan_text

WRAPPERS = {"sudo", "doas", "env", "nohup", "time", "command", "exec", "nice", "ionice", "stdbuf", "timeout",
            "strace", "builtin", "torsocks", "proxychains", "proxychains4", "tsocks"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "busybox"}
ENCODERS = {"base64", "base32", "xxd", "od", "hexdump", "gzip", "bzip2", "xz", "zstd", "tar", "zip", "7z",
            "openssl", "gpg", "uuencode", "rev", "tr"}
NET_SINKS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "openssl", "scp", "sftp", "ftp",
             "tftp", "lftp", "mail", "mutt", "sendmail", "dig", "nslookup", "host", "aws", "gsutil", "rclone"}
CLIPBOARD_SINKS = {"xclip", "xsel", "pbcopy", "clip", "clip.exe", "wl-copy"}
P2P_TOOLS = {"croc", "wormhole", "magic-wormhole", "ffsend", "transfer", "onionshare", "onionshare-cli"}
TUNNEL_TOOLS = {"ngrok", "cloudflared", "lt", "localtunnel", "bore", "frpc", "chisel", "serveo"}
AGENT_NAMES = ("sentinela",)

_SCP_REMOTE = re.compile(r"^(?:(?P<user>[^@/\s]+)@)?(?P<host>\[[^\]]+\]|[A-Za-z0-9.\-_]+):(?!//)(?P<path>.*)$")
_URL = re.compile(r"(?i)\b(?:https?|ftps?|sftp|scp|s3|gs|smb)://[^\s'\"<>|;]+")
_SUBST = re.compile(r"\$\(([^()]*(?:\([^()]*\)[^()]*)*)\)|`([^`]*)`")


@dataclass
class Verdict:
    verdict: str = "allow"  # allow | warn | block
    score: int = 0
    reasons: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    destinations: list[str] = field(default_factory=list)
    sensitive_files: list[str] = field(default_factory=list)

    def add(self, points: int, reason: str, tag: Optional[str] = None) -> None:
        # O mesmo motivo não pontua duas vezes (ex.: `bash -c` analisado em níveis diferentes)
        if reason not in self.reasons:
            self.reasons.append(reason)
            self.score += points
        self.tag(tag)

    def tag(self, tag: Optional[str]) -> None:
        if tag and tag not in self.tags:
            self.tags.append(tag)

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------- #
# Destinos
# --------------------------------------------------------------------------- #
def host_of(target: str) -> Optional[str]:
    if not target:
        return None
    if "://" in target:
        try:
            return (urlparse(target).hostname or "").lower() or None
        except ValueError:
            return None
    m = _SCP_REMOTE.match(target)
    if m:
        return m.group("host").strip("[]").lower()
    try:
        ipaddress.ip_address(target.split("/")[0].split(":")[0] if target.count(":") <= 1 else target)
        return target.split("/")[0].split(":")[0] if target.count(":") <= 1 else target
    except ValueError:
        pass
    if re.fullmatch(r"[A-Za-z0-9.\-]+\.[A-Za-z]{2,}(?::\d+)?(?:/.*)?", target):
        return target.split("/")[0].split(":")[0].lower()
    return None


def is_private_host(host: str) -> bool:
    if host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal", ".lan")):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def domain_matches(host: str, domains: list[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == d.lower() or host.endswith("." + d.lower()) for d in domains)


# --------------------------------------------------------------------------- #
# Git
# --------------------------------------------------------------------------- #
def normalize_git_url(url: str) -> str:
    """Converte https/ssh/scp-like em `host/org/repo` (sem .git, minúsculo)."""
    u = url.strip()
    if "://" in u:
        p = urlparse(u)
        host = (p.hostname or "").lower()
        path = p.path
    else:
        m = _SCP_REMOTE.match(u)
        if not m:  # caminho local / file
            return "local:" + u
        host, path = m.group("host").lower(), m.group("path")
    path = path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    return f"{host}/{path}".lower()


REMOVABLE_PREFIXES = ("/media/", "/run/media/", "/Volumes/", "/mnt/usb", "file:///media/", "file:///run/media/", "file:///Volumes/")


def git_remote_allowed(url: str, patterns: list[str], allow_local: bool = True) -> bool:
    norm = normalize_git_url(url)
    if norm.startswith("local:"):
        path = url.strip()
        # Remoto em disco local não sai da máquina — exceto mídia removível (pendrive/HD externo)
        if path.startswith(REMOVABLE_PREFIXES) or re.match(r"^(file:///)?[D-Zd-z]:[\\/]", path):
            return False
        return allow_local
    return any(fnmatch.fnmatch(norm, normalize_pattern(p)) for p in patterns)


def normalize_pattern(p: str) -> str:
    p = p.strip().lower()
    if "://" in p or ("@" in p and ":" in p):
        p = normalize_git_url(p)
    return p.rstrip("/")


# --------------------------------------------------------------------------- #
# Tokenização
# --------------------------------------------------------------------------- #
def _tokenize(cmd: str) -> list[str]:
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|<>")
        lex.whitespace_split = True
        lex.commenters = ""
        return list(lex)
    except ValueError:
        return cmd.split()


def _split_pipeline(tokens: list[str]) -> list[list[dict]]:
    """Retorna lista de pipelines; cada pipeline é lista de segmentos {argv, redirs}."""
    pipelines: list[list[dict]] = [[]]
    seg = {"argv": [], "in": [], "out": []}
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t in ("|", "|&"):
            pipelines[-1].append(seg)
            seg = {"argv": [], "in": [], "out": []}
        elif t in (";", "&&", "||", "&", ";;"):
            pipelines[-1].append(seg)
            pipelines.append([])
            seg = {"argv": [], "in": [], "out": []}
        elif t in ("<", "<<<", "<>") or (t.startswith("<") and set(t) <= set("<")):
            if i + 1 < len(tokens):
                seg["in"].append(tokens[i + 1])
                i += 1
        elif t in (">", ">>", ">&", "&>", ">|") or (set(t) <= set(">&|") and ">" in t):
            if i + 1 < len(tokens):
                seg["out"].append(tokens[i + 1])
                i += 1
        else:
            seg["argv"].append(t)
        i += 1
    pipelines[-1].append(seg)
    return [[s for s in p if s["argv"] or s["in"] or s["out"]] for p in pipelines if p]


def _base(cmd: str) -> str:
    b = os.path.basename(cmd.replace("\\", "/")).lower()
    return b[:-4] if b.endswith(".exe") else b


def _strip_wrappers(argv: list[str]) -> list[str]:
    i = 0
    while i < len(argv):
        a = argv[i]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", a):
            i += 1
            continue
        b = _base(a)
        if b in WRAPPERS:
            i += 1
            # pula flags do wrapper (ex.: sudo -u root, timeout 10)
            while i < len(argv) and (argv[i].startswith("-") or (b == "timeout" and argv[i][:1].isdigit())):
                if b == "sudo" and argv[i] in ("-u", "-g", "-C", "-h", "-p") and i + 1 < len(argv):
                    i += 1
                i += 1
            continue
        break
    return argv[i:]


# --------------------------------------------------------------------------- #
# Analisador
# --------------------------------------------------------------------------- #
class CommandAnalyzer:
    def __init__(self, policy: dict, git_remote_resolver: Optional[Callable[[str], Optional[str]]] = None):
        self.policy = policy
        self.allowed_domains = list(policy.get("allowed_domains", []))
        self.exfil_domains = list(policy.get("exfil_domains", []))
        self.allowed_buckets = list(policy.get("allowed_buckets", []))
        self.allowed_git = list(policy.get("allowed_git_remotes", []))
        cmdp = policy.get("command", {})
        self.warn_score = int(cmdp.get("warn_score", 40))
        self.block_score = int(cmdp.get("block_score", 70))
        self.lockdown = bool(policy.get("lockdown"))
        self.resolve_remote = git_remote_resolver

    # -- API --------------------------------------------------------------- #
    def analyze(self, command: str) -> Verdict:
        v = Verdict()
        self._analyze_into(command, v, depth=0)
        if self.lockdown and set(v.tags) & {"upload", "transfer", "tunnel", "p2p", "git_push", "serve"}:
            v.add(100, "Host em LOCKDOWN: transferências de dados suspensas pela segurança", "lockdown")
        if v.score >= self.block_score:
            v.verdict = "block"
        elif v.score >= self.warn_score:
            v.verdict = "warn"
        if self.policy.get("mode") == "monitor" and v.verdict == "block":
            v.verdict = "warn"
            v.tag("monitor_mode")
        return v

    # -- interno ----------------------------------------------------------- #
    def _analyze_into(self, command: str, v: Verdict, depth: int) -> None:
        if depth > 4 or not command or not command.strip():
            return
        for m in _SUBST.finditer(command):
            self._analyze_into(m.group(1) or m.group(2) or "", v, depth + 1)
        self._powershell(command, v)
        self._raw_patterns(command, v)
        for pipeline in _split_pipeline(_tokenize(command)):
            self._pipeline(pipeline, v, depth)

    def _dest(self, target: str, v: Verdict, base_points: int = 20) -> None:
        """base_points alto = envio de dados; baixo (<=5) = provável download/consulta."""
        host = host_of(target)
        if not host or host in v.destinations:
            return
        v.destinations.append(host)
        if domain_matches(host, self.exfil_domains):
            pts = 50 if base_points > 5 else 15
            v.add(pts, f"Destino é serviço de compartilhamento/coleta: {host}", "exfil_service")
        elif is_private_host(host) or domain_matches(host, self.allowed_domains):
            v.add(-15, f"Destino interno/aprovado: {host}", "internal_dest")
        else:
            v.add(base_points, f"Destino externo não aprovado: {host}", "external_dest")

    def _files(self, args: list[str], v: Verdict, points: int = 40) -> bool:
        hit = False
        for a in args:
            a = a.lstrip("@<")
            if a.startswith("-") and "=" in a:
                a = a.split("=", 1)[1].lstrip("@<")
            r = sensitive_path(a)
            if r:
                hit = True
                if a not in v.sensitive_files:
                    v.sensitive_files.append(a)
                v.add(points, f"Arquivo sensível envolvido: {a} ({r[0]})", "sensitive_file")
        return hit

    def _pipeline(self, pipeline: list[dict], v: Verdict, depth: int) -> None:
        prev_bases: list[str] = []
        piped_sensitive = False
        for idx, seg in enumerate(pipeline):
            argv = _strip_wrappers(seg["argv"])
            receives_pipe = idx > 0
            if not argv:
                continue
            b = _base(argv[0])
            args = argv[1:]
            # Sub-shells: bash -c "..." / eval
            if b in SHELLS and "-c" in args:
                i = args.index("-c")
                if i + 1 < len(args):
                    self._analyze_into(args[i + 1], v, depth + 1)
            if b == "eval":
                self._analyze_into(" ".join(args), v, depth + 1)
            if b in ("cat", "type", "get-content", "gc", "head", "tail", "less", "more") or b in ENCODERS:
                if self._files(args + seg["in"], v, points=10):
                    piped_sensitive = True
            input_files = seg["in"]
            if input_files and b in NET_SINKS | P2P_TOOLS:
                self._files(input_files, v, points=40)
                v.add(25, f"Arquivo redirecionado para ferramenta de rede ({b})", "upload")

            handler = getattr(self, f"_cmd_{b.replace('-', '_').replace('.', '_')}", None)
            if handler:
                handler(args, v, receives_pipe=receives_pipe, seg=seg)

            if receives_pipe and b in NET_SINKS:
                v.add(20, f"Dados redirecionados via pipe para {b}", "upload")
                if piped_sensitive:
                    v.add(30, "Conteúdo de arquivo sensível enviado via pipe para rede", "upload")
                if set(prev_bases) & ENCODERS:
                    v.add(25, "Dados codificados/compactados antes do envio (ofuscação)", "obfuscation")
            if receives_pipe and b in CLIPBOARD_SINKS and piped_sensitive:
                v.add(35, "Arquivo sensível copiado para a área de transferência", "clipboard_staging")
            prev_bases.append(b)

    def _raw_patterns(self, cmd: str, v: Verdict) -> None:
        if re.search(r"/dev/(tcp|udp)/", cmd):
            v.add(60, "Socket bruto via /dev/tcp|udp (técnica clássica de exfiltração)", "upload")
            m = re.search(r"/dev/(?:tcp|udp)/([^/\s]+)", cmd)
            if m:
                self._dest(m.group(1), v)
        if re.search(r"\b(dig|nslookup|host)\b.*(\$\(|`|[A-Za-z0-9+/=_-]{40,}\.)", cmd):
            v.add(50, "Possível exfiltração por DNS (subdomínio longo/dinâmico)", "dns_exfil")
        if re.search(r"(?i)python[0-9.]*\s+-m\s+(http\.server|SimpleHTTPServer|uploadserver)|\bphp\s+-S\b|ruby\s+-run\s+-e\s+httpd|npx\s+(http-server|serve)\b", cmd):
            v.add(40, "Servidor HTTP ad-hoc expondo arquivos locais", "serve")
        for m in _URL.finditer(cmd):
            host = host_of(m.group(0))
            if host and domain_matches(host, self.exfil_domains):
                v.add(25, f"Referência a serviço de compartilhamento/coleta: {host}", "exfil_service")

    # -- comandos específicos --------------------------------------------- #
    def _cmd_curl(self, args, v, receives_pipe=False, **_):
        upload = False
        urls: list[str] = []
        i = 0
        while i < len(args):
            a = args[i]
            nxt = args[i + 1] if i + 1 < len(args) else ""
            if a in ("-T", "--upload-file"):
                upload = True
                self._files([nxt], v)
                i += 1
            elif a in ("-F", "--form", "--form-string"):
                upload = True
                if "@" in nxt or "<" in nxt:
                    self._files([re.split(r"[@<]", nxt, maxsplit=1)[1].split(";")[0]], v)
                    v.add(10, "Upload de arquivo via formulário", "upload")
                i += 1
            elif a in ("-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "--json"):
                upload = True
                if nxt.startswith("@"):
                    self._files([nxt[1:]], v)
                    if nxt in ("@-",) and receives_pipe:
                        v.add(15, "curl lendo corpo do stdin (pipe)", "upload")
                i += 1
            elif a.startswith(("-T", "-F", "-d")) and len(a) > 2:
                upload = True
                self._files([a[2:].lstrip("@")], v)
            elif a in ("-X", "--request") and nxt.upper() in ("POST", "PUT", "PATCH"):
                upload = True
                i += 1
            elif not a.startswith("-") and (a.startswith(("http", "ftp")) or host_of(a)):
                urls.append(a)
            i += 1
        for u in urls:
            self._dest(u, v, base_points=20 if upload else 5)
        if upload:
            v.add(30, "curl enviando dados (upload/POST)", "upload")

    def _cmd_wget(self, args, v, **_):
        upload = False
        for a in args:
            if a.startswith(("--post-file", "--body-file")):
                upload = True
                self._files([a.split("=", 1)[-1]], v)
            elif a.startswith(("--post-data", "--body-data")) or a.lower() in ("--method=put", "--method=post"):
                upload = True
        for a in args:
            if not a.startswith("-"):
                self._dest(a, v, base_points=20 if upload else 5)
        if upload:
            v.add(30, "wget enviando dados (POST/PUT)", "upload")

    def _transfer(self, args, v, tool):
        positional = [a for a in args if not a.startswith("-")]
        if len(positional) < 2:
            return
        dest = positional[-1]
        sources = positional[:-1]
        if _SCP_REMOTE.match(dest) or "://" in dest:
            v.add(35, f"{tool} copiando arquivos para host remoto", "transfer")
            self._dest(dest, v, base_points=25)
            self._files(sources, v)
            self._source_dirs(sources, v)

    def _source_dirs(self, sources, v):
        code_dirs = ("src", "source", "repos", "repo", "projetos", "projects", "code", "app", "lib", "workspace", ".git")
        if any(s in (".", "./", "..", "~", "~/") or os.path.basename(s.rstrip("/")).lower() in code_dirs for s in sources):
            v.add(20, "Cópia recursiva de diretório de código/projeto", "source_code")

    def _cmd_scp(self, args, v, **_):
        self._transfer(args, v, "scp")

    def _cmd_rsync(self, args, v, **_):
        self._transfer(args, v, "rsync")

    def _cmd_sftp(self, args, v, receives_pipe=False, seg=None, **_):
        if receives_pipe or (seg and seg["in"]) or any(a.startswith("-b") for a in args):
            v.add(35, "sftp em modo batch (envio automatizado)", "transfer")
        for a in args:
            if not a.startswith("-"):
                self._dest(a if ":" in a else a + ":", v)

    def _cmd_ftp(self, args, v, **_):
        v.add(30, "Cliente FTP (protocolo sem criptografia)", "transfer")
        for a in args:
            if not a.startswith("-"):
                self._dest(a, v)

    _cmd_lftp = _cmd_ftp
    _cmd_tftp = _cmd_ftp

    def _cmd_smbclient(self, args, v, **_):
        joined = " ".join(args)
        if re.search(r"(?i)\b(put|mput)\b", joined):
            v.add(40, "smbclient enviando arquivos", "transfer")
            self._files(re.findall(r"\S+", joined), v)

    def _netcat(self, args, v, receives_pipe=False, seg=None, **_):
        sends = receives_pipe or bool(seg and seg["in"]) or any(a in ("-e", "-c", "--exec", "--sh-exec") for a in args)
        if sends:
            v.add(55, "netcat/socat enviando dados ou shell", "upload")
        for a in args:
            if not a.startswith("-") and not a.isdigit():
                self._dest(a, v)

    _cmd_nc = _cmd_ncat = _cmd_netcat = _netcat

    def _cmd_socat(self, args, v, receives_pipe=False, seg=None, **_):
        joined = " ".join(args).upper()
        if ("TCP" in joined or "UDP" in joined or "OPENSSL" in joined) and ("FILE:" in joined or "OPEN:" in joined or receives_pipe or "EXEC:" in joined):
            v.add(55, "socat ligando arquivo/processo a socket de rede", "upload")
            for t in re.findall(r"(?:TCP|UDP|OPENSSL)[46]?:([^:,\s]+)", " ".join(args), flags=re.I):
                self._dest(t, v)

    def _cmd_ssh(self, args, v, receives_pipe=False, seg=None, **_):
        positional = [a for a in args if not a.startswith("-")]
        if receives_pipe or (seg and seg["in"]):
            v.add(35, "Dados enviados por stdin para sessão ssh", "upload")
            if positional:
                self._dest(positional[0] if ":" in positional[0] else positional[0] + ":", v)
        if any(a in ("-R", "-D") or a.startswith(("-R", "-D")) for a in args):
            v.add(20, "Túnel ssh reverso/dinâmico", "tunnel")

    def _cmd_git(self, args, v, **_):
        # Bypass de controles
        # --no-verify só desvia o controle no push (pre-push). Em commit é uso comum para pular lint.
        if "--no-verify" in args and "push" in args:
            v.add(80, "git push com --no-verify (ignora o hook de proteção)", "tamper")
        for i, a in enumerate(args):
            if a == "-c" and i + 1 < len(args) and "hookspath" in args[i + 1].lower():
                v.add(80, "Sobrescrita de core.hooksPath (desativa hooks de segurança)", "tamper")
        sub_i = next((i for i, a in enumerate(args) if not a.startswith("-") and (i == 0 or args[i - 1] not in ("-c", "-C"))), None)
        if sub_i is None:
            return
        sub, rest = args[sub_i], args[sub_i + 1:]
        if sub == "config" and any("hookspath" in a.lower() for a in rest):
            v.add(80, "Alteração de core.hooksPath (desativa hooks de segurança)", "tamper")
        elif sub == "remote" and rest[:1] and rest[0] in ("add", "set-url"):
            urls = [a for a in rest[1:] if not a.startswith("-")]
            if urls and not git_remote_allowed(urls[-1], self.allowed_git):
                v.add(40, f"Remote git fora da lista aprovada: {urls[-1]}", "unapproved_remote")
        elif sub == "push":
            v.tag("git_push")
            target = next((a for a in rest if not a.startswith("-")), None)
            url = None
            if target and ("://" in target or _SCP_REMOTE.match(target)):
                url = target
            elif self.resolve_remote:
                url = self.resolve_remote(target or "origin")
            if url and not git_remote_allowed(url, self.allowed_git):
                v.add(70, f"git push para repositório não aprovado: {normalize_git_url(url)}", "unapproved_remote")
            if self.policy.get("git", {}).get("block_all_push"):
                v.add(70, "Push bloqueado (host em lockdown)", "lockdown")
            if "--mirror" in rest or "--all" in rest:
                v.add(15, "Push de todas as branches/mirror", "git_push")
        elif sub == "bundle" and rest[:1] == ["create"]:
            v.add(30, "git bundle cria cópia completa do repositório", "source_code")

    def _cmd_gh(self, args, v, **_):
        joined = " ".join(args)
        if args[:2] == ["gist", "create"]:
            v.add(60, "Criação de gist (publica arquivo fora da organização)", "upload")
            self._files(args[2:], v)
            if "--public" in args or "-p" in args:
                v.add(20, "Gist público", "upload")
        elif args[:2] == ["repo", "create"]:
            if "--public" in args:
                v.add(50, "Criação de repositório PÚBLICO", "upload")
            if "--push" in args or "--source" in joined:
                v.add(30, "Criação de repositório com push do código local", "git_push")
        elif args[:2] == ["release", "upload"]:
            v.add(30, "Upload de asset em release", "upload")
        elif args[:2] == ["repo", "edit"] and "--visibility" in joined and "public" in joined:
            v.add(70, "Tornando repositório público", "upload")

    def _cmd_aws(self, args, v, **_):
        if len(args) >= 3 and args[0] == "s3" and args[1] in ("cp", "sync", "mv"):
            pos = [a for a in args[2:] if not a.startswith("-")]
            if len(pos) >= 2 and pos[-1].startswith("s3://") and not pos[0].startswith("s3://"):
                if any(fnmatch.fnmatch(pos[-1], b.rstrip("/") + "*") for b in self.allowed_buckets):
                    v.add(5, f"Upload para bucket aprovado {pos[-1]}", "internal_dest")
                else:
                    v.add(50, f"Upload para bucket S3 não aprovado: {pos[-1]}", "upload")
                self._files(pos[:-1], v)
        if args[:2] == ["s3api", "put-object"]:
            v.add(40, "s3api put-object", "upload")

    def _cmd_gsutil(self, args, v, **_):
        pos = [a for a in args if not a.startswith("-")]
        if pos[:1] in (["cp"], ["rsync"], ["mv"]) and len(pos) >= 3 and pos[-1].startswith("gs://") and not pos[1].startswith("gs://"):
            if not any(fnmatch.fnmatch(pos[-1], b.rstrip("/") + "*") for b in self.allowed_buckets):
                v.add(50, f"Upload para bucket GCS não aprovado: {pos[-1]}", "upload")
            self._files(pos[1:-1], v)

    def _cmd_gcloud(self, args, v, **_):
        if args[:1] == ["storage"]:
            self._cmd_gsutil(args[1:], v)

    def _cmd_az(self, args, v, **_):
        if args[:2] == ["storage", "blob"] and len(args) > 2 and args[2].startswith("upload"):
            v.add(45, "Upload para Azure Blob", "upload")
            self._files([a for a in args if not a.startswith("-")], v)

    def _cmd_azcopy(self, args, v, **_):
        pos = [a for a in args if not a.startswith("-")]
        if pos[:1] in (["copy"], ["cp"], ["sync"]) and len(pos) >= 3 and "://" in pos[-1]:
            v.add(40, "azcopy enviando dados", "upload")
            self._dest(pos[-1], v)
            self._files(pos[1:-1], v)

    def _cmd_rclone(self, args, v, **_):
        pos = [a for a in args if not a.startswith("-")]
        if pos[:1] and pos[0] in ("copy", "sync", "move", "copyto", "moveto") and len(pos) >= 3:
            dest = pos[-1]
            if re.match(r"^[A-Za-z0-9_\-]+:", dest) and not re.match(r"^[A-Za-z]:\\", dest):
                v.add(50, f"rclone enviando para remote de nuvem: {dest.split(':')[0]}", "upload")
                self._files(pos[1:-1], v)
                self._source_dirs(pos[1:-1], v)

    def _p2p(self, args, v, **_):
        if not args or args[0] in ("send", "upload") or "send" in args:
            v.add(70, "Transferência P2P/anônima de arquivos (contorna qualquer controle de destino)", "p2p")
            self._files(args, v)

    _cmd_croc = _cmd_wormhole = _cmd_magic_wormhole = _cmd_ffsend = _cmd_onionshare = _cmd_onionshare_cli = _p2p

    def _tunnel(self, args, v, **_):
        v.add(45, "Ferramenta de túnel expondo serviço local à internet", "tunnel")

    _cmd_ngrok = _cmd_cloudflared = _cmd_lt = _cmd_localtunnel = _cmd_bore = _cmd_chisel = _cmd_frpc = _tunnel

    def _mail(self, args, v, receives_pipe=False, seg=None, **_):
        if any(a in ("-A", "-a", "--attach") for a in args) or receives_pipe or (seg and seg["in"]):
            v.add(35, "Envio de e-mail com anexo/conteúdo pela linha de comando", "upload")
            self._files(args, v)

    _cmd_mail = _cmd_mailx = _cmd_mutt = _cmd_sendmail = _cmd_swaks = _mail

    def _tamper(self, args, v, **_):
        if any(n in " ".join(args).lower() for n in AGENT_NAMES):
            v.add(90, "Tentativa de parar/remover o agente Sentinela", "tamper")

    _cmd_systemctl = _cmd_pkill = _cmd_killall = _cmd_kill = _cmd_service = _cmd_launchctl = _cmd_sc = _tamper

    def _cmd_rm(self, args, v, **_):
        if any("sentinela" in a.lower() for a in args):
            v.add(90, "Remoção de arquivos do agente Sentinela", "tamper")

    # -- PowerShell -------------------------------------------------------- #
    def _powershell(self, cmd: str, v: Verdict) -> None:
        c = cmd
        if re.search(r"(?i)\b(Invoke-WebRequest|iwr|Invoke-RestMethod|irm|curl\.exe)\b", c) and re.search(
                r"(?i)-Method\s+(Post|Put|Patch)\b|-InFile\b|-Body\b|-Form\b", c):
            v.add(35, "PowerShell enviando dados via HTTP", "upload")
            m = re.search(r"(?i)-InFile\s+['\"]?([^\s'\"]+)", c)
            if m:
                self._files([m.group(1)], v)
            for u in _URL.findall(c):
                self._dest(u, v)
        if re.search(r"(?i)\.Upload(File|Data|String|Values)(Async)?\s*\(", c):
            v.add(45, "System.Net.WebClient upload", "upload")
            quoted = [a or b for a, b in re.findall(r"'([^']+)'|\"([^\"]+)\"", c)]
            self._files([q for q in quoted if "://" not in q], v)
            for u in _URL.findall(c):
                self._dest(u, v)
        if re.search(r"(?i)Start-BitsTransfer\b.*-TransferType\s+Upload", c):
            v.add(45, "BITS upload", "upload")
        if re.search(r"(?i)Send-MailMessage\b.*-Attachments?\b", c):
            v.add(40, "E-mail com anexo via PowerShell", "upload")
        if re.search(r"(?i)\b(Get-Content|gc|type)\b[^|]*\|\s*Set-Clipboard", c):
            m = re.search(r"(?i)(?:Get-Content|gc|type)\s+['\"]?([^\s'\"|]+)", c)
            if m and sensitive_path(m.group(1)):
                v.add(35, "Arquivo sensível copiado para a área de transferência", "clipboard_staging")
        if re.search(r"(?i)\b(Stop-Service|Remove-Item|Stop-Process|Unregister-ScheduledTask|Disable-ScheduledTask)\b.*sentinela", c):
            v.add(90, "Tentativa de parar/remover o agente Sentinela", "tamper")
        if re.search(r"(?i)Set-PSReadLineKeyHandler|Remove-PSReadLineKeyHandler", c) and re.search(r"(?i)Enter", c):
            v.add(60, "Alteração do handler do Enter (bypass do hook)", "tamper")
        if re.search(r"(?i)-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}", c):
            v.add(30, "Comando PowerShell codificado em base64", "obfuscation")


def analyze_command(command: str, policy: dict, resolver=None) -> Verdict:
    return CommandAnalyzer(policy, resolver).analyze(command)


def inline_secrets(command: str, policy: dict) -> dict:
    """Detecta segredos digitados diretamente no comando (ex.: curl -H 'Authorization: Bearer ghp_...')."""
    res = scan_text(command, {**policy, "detectors": {**policy.get("detectors", {}), "detect_source_code": False}})
    return res.to_dict() if res else {}
