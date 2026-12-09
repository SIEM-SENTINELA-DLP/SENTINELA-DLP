# Sentinela DLP: contexto para o Claude e os subagentes

Sistema de prevenção de vazamento de dados: agente de endpoint (Python), hooks git/shell, extensão Chrome/Edge (JS, MV3), servidor central (FastAPI + SQLite) com regras de correlação e playbooks. Visão geral em `README.md`, mapa em `docs/arquitetura.html`.

**Ao retomar o trabalho, leia `docs/CONTEXTO.md`**: objetivo, decisões e motivos, estado do piloto e pendências.

## Comandos

- Testes Python: `.venv/bin/python -m pytest -q` (devem terminar com todos passando)
- Testes da extensão: `node --test browser-extension/tests/detectors.test.js`
- Ambiente local de teste: `scripts/dev.sh` (ver `docs/TESTE-LOCAL.md`)
- Avaliar um comando: `printf '%s' 'CMD' | .venv/bin/sentinela check-command --stdin; echo $?` (0 ok, 1 bloqueado, 2 alerta)
- Varredura de arquivos: `.venv/bin/sentinela scan CAMINHO --json`
- Testes que leem política usam `tests/conftest.py`, que isola `SENTINELA_HOME`. Nunca rode testes contra `/var/lib/sentinela`.

## Invariantes (não quebrar)

1. **O valor bruto de um segredo ou PII nunca sai da estação.** Eventos levam só `preview` mascarado (`redact`) e `fingerprint` HMAC. Exceção conhecida, a corrigir: `details.command` em eventos de comando leva a linha inteira.
2. **Paridade Python ↔ JS.** `sentinela/detectors.py` e `browser-extension/detectors.js` têm os mesmos `kind`, validadores e normalização de fingerprint. Mudou um, mude o outro; `tests/test_parity_js.py` precisa passar.
3. **Hooks são rápidos e offline.** CLI e hooks não fazem rede: gravam no spool (`policy.spool_event`) e o agente envia. Todo novo termo do analisador entra também no pré-filtro dos hooks (`hooks/shell/*`, `policy.DEFAULT_POLICY.command.prefilter`, `_KEYWORDS` em `agent/watchers.py`).
4. **`mode: monitor` nunca bloqueia.** Todo novo ponto de bloqueio respeita `policy["mode"]`.
5. **Fail-safe do agente.** Watchers não derrubam o daemon (exceções capturadas em `_Loop.run`) e nunca encerram processos do próprio agente (`ProcessWatcher._is_own`).
6. **Servidor confia na credencial, não no payload.** O host de eventos de agente vem do token (`Sentinela.ingest`). Ações administrativas gravam auditoria (`store.audit`). O console escapa todo texto vindo de endpoints (`esc()` em `static/index.html`).
7. **Bypass encontrado vira teste.** Todo desvio do analisador ou dos hooks ganha caso em `tests/test_commands.py` ou `tests/test_gitscan.py` antes da correção.

## Convenções

- Mensagens ao usuário final, comentários e docs em português do Brasil.
- Severidades: `info < low < medium < high < critical` (`detectors.SEVERITY_ORDER`).
- Configuração editável fica em `config/*.yaml`, não em código. O servidor recarrega com `POST /api/v1/reload`.
- Escopo de segurança: este projeto testa e endurece **os próprios controles**. Testes de desvio usam destinos fictícios e não exfiltram nada de verdade.

## Pendências conhecidas

- Spool pode ser apagado pelo usuário enquanto offline (permissão 1733); mover para fila protegida pelo serviço root.
- Heartbeat não distingue "offline" de "agente removido" (TAMPER-002).
- `details.command` deve ter os achados mascarados antes de gravar o evento.
