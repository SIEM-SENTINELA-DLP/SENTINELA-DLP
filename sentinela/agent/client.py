"""Cliente HTTP do agente (stdlib apenas) + envio do spool."""
from __future__ import annotations

import json
import logging
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

from ..policy import spool_dir

log = logging.getLogger("sentinela.client")


class ServerClient:
    def __init__(self, url: str, token: str, verify_tls: bool = True, ca_file: Optional[str] = None, timeout: int = 10):
        self.url = url.rstrip("/")
        self.token = token
        self.timeout = timeout
        if self.url.startswith("https"):
            self.ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
            if not verify_tls:
                self.ctx.check_hostname = False
                self.ctx.verify_mode = ssl.CERT_NONE
        else:
            self.ctx = None

    def _req(self, method: str, path: str, payload: Any = None) -> Any:
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.token}")
        req.add_header("Content-Type", "application/json")
        req.add_header("User-Agent", "sentinela-agent")
        with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as resp:
            body = resp.read()
            return json.loads(body) if body else {}

    def get(self, path: str) -> Any:
        return self._req("GET", path)

    def post(self, path: str, payload: Any) -> Any:
        return self._req("POST", path, payload)


def flush_spool(client: ServerClient, batch_size: int = 200, max_age_days: int = 30) -> int:
    """Envia eventos do spool em lotes. Retorna quantos foram enviados."""
    d: Path = spool_dir()
    if not d.exists():
        return 0
    files = sorted(p for p in d.glob("*.json"))
    sent = 0
    cutoff = time.time() - max_age_days * 86400
    for i in range(0, len(files), batch_size):
        chunk = files[i:i + batch_size]
        events, ok_files = [], []
        for p in chunk:
            try:
                events.append(json.loads(p.read_text(encoding="utf-8")))
                ok_files.append(p)
            except (OSError, ValueError):
                # arquivo corrompido ou ainda sendo escrito
                try:
                    if p.stat().st_mtime < cutoff:
                        p.unlink()
                except OSError:
                    pass
        if not events:
            continue
        try:
            client.post("/api/v1/events", {"events": events})
        except urllib.error.HTTPError as e:
            log.warning("servidor recusou eventos: HTTP %s", e.code)
            if e.code in (400, 413, 422):  # lote inválido: descarta para não travar a fila
                for p in ok_files:
                    p.unlink(missing_ok=True)
            return sent
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            log.debug("servidor indisponível (%s); eventos ficam no spool", e)
            return sent
        for p in ok_files:
            p.unlink(missing_ok=True)
        sent += len(events)
    return sent
