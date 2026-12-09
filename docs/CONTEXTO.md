# Contexto do projeto: instrução para retomar o trabalho

Leia este arquivo ao começar uma nova sessão (sua, de um colega ou do Claude Code). Ele resume de onde o projeto veio, o que foi decidido e por quê, o que está rodando e o que falta. As regras que não podem ser quebradas estão no `CLAUDE.md`; o que o sistema faz está no `README.md`.

Atualizado em 01/12/2026.

## 1. Objetivo

A empresa não tinha monitoramento de exfiltração de dados. Não sabia quando uma máquina fazia `git push`, nem quando alguém tentava levar código ou credenciais para fora. O pedido foi uma solução completa, efetiva e eficiente para:

1. **Monitorar** push de git, envio de código e de credenciais, com orquestração de logs.
2. **Detectar** suspeitas de exfiltração, **alertar** e acionar **playbooks** de bloqueio.
3. **Prevenir**: impedir copiar CPF ou senha e colar em IA ou site de compartilhamento, e bloquear comandos de terminal que transferem código, credenciais ou dados confidenciais.

O projeto foi construído do zero, como assunto novo, sem reaproveitar contexto de conversas anteriores.

## 2. Decisões e motivos

| Decisão | Motivo |
|---|---|
| Agente próprio em Python + hooks + extensão + servidor FastAPI, em vez de só integrar um produto | Nenhuma ferramenta gratuita cobre git, terminal, clipboard e navegador juntos; o servidor exporta para SIEM (Wazuh, syslog CEF) para não competir com o que já existe |
| Defesa em camadas (shell → processo → rede/GitHub → adulteração) | Cada camada tem um ponto cego; um admin local burla qualquer agente, então a detecção de adulteração e o push protection do GitHub fecham o ciclo |
| Valor bruto nunca sai da máquina; só preview mascarado + fingerprint HMAC | LGPD (minimização) e para o próprio DLP não virar fonte de vazamento; o fingerprint permite correlacionar o mesmo CPF entre clipboard e navegador |
| Offline-first: hooks gravam no spool, agente envia depois | Latência zero no shell e bloqueio local mesmo fora da rede |
| Identidade por host (enroll → token próprio) | Um host comprometido não se passa por outro; o servidor ignora o `host` do payload |
| Hooks git via `core.hooksPath` com encadeamento para hooks locais | Não quebra hooks que os repositórios já usam; `--git-common-dir` + guarda contra recursão |
| Pré-filtro de palavras-chave nos hooks do shell | Só chama o analisador quando o comando pode ser de transferência; medido ~94 ms no pior caso |
| Lockdown automático só quando o controle **falhou** ou houve adulteração; padrões de comportamento pedem aprovação | Evita parar o trabalho de alguém por falso positivo |
| Regra TAMPER-005 separada de TAMPER-001 | Hooks ausentes (instalação incompleta) não devem disparar lockdown automático, só notificar e fazer triagem |
| `git commit --no-verify` não bloqueia; `git push --no-verify` bloqueia | Pular lint no commit é hábito comum; no push, desvia o controle |
| Remotes git locais permitidos, exceto em mídia removível (`/media`, `/Volumes`, D–Z) | Cobre cópia de repositório para pendrive |
| Integridade aceita hooks em `--system` (produção) ou `--global` (piloto) | Piloto sem root não deve gerar alerta falso de adulteração |
| Extensão: política gerenciada tem prioridade; sem ela, página de opções | Permite o piloto sem GPO sem abrir brecha em produção |
| CNPJ alfanumérico (valor do caractere = código ASCII − 48) | Formato novo da Receita Federal; validado com o exemplo oficial `12.ABC.345/01DE-35` |

## 3. Estado atual

### Código e testes
- 124 testes Python e 6 da extensão passando (`.venv/bin/python -m pytest -q`, `node --test browser-extension/tests/detectors.test.js`).
- Validado de verdade: hook do zsh em terminal real com oh-my-zsh; servidor + agente reais (registro, eventos, alertas, triagem, lockdown pelo console em ~1 s); push real bloqueado pelo hook.
- **Não testado**: instalador Windows, extensão num navegador real, build Docker (sem Docker no WSL), nomes de ações do audit log do GitHub.

### Piloto na máquina do responsável (WSL2 Ubuntu, zsh + oh-my-zsh, systemd ligado)
- Rodando com `scripts/dev.sh`: servidor em `http://localhost:8443` (dados em `local/`), agente em `~/.sentinela` com `--role full`, host registrado como `DESKTOP-MENH1E7`.
- Política de teste em `local/config/policy.yaml`: modo `enforce`; remotes permitidos `git.colmeia-corp.com/*` e `github.com/Colmeia-manager-project/*`; domínio `colmeia-corp.com`; `kill_on_block: false`; lockdown sempre com aprovação.
- Hooks ativos só para o usuário: `git config --global core.hooksPath ~/.sentinela/hooks/git` e uma linha marcada `# sentinela-dlp (teste local)` no `~/.zshrc`. Backup do zshrc em `~/.sentinela/zshrc.backup`.
- Demo: 6/6 comandos de exfiltração bloqueados, push com chave AWS e push para repositório pessoal bloqueados.
- Extensão copiada para `C:\Users\AndrewMike\sentinela-extension`, pronta para "Carregar sem compactação" (Chrome e Edge instalados).
- Clipboard: o agente no WSL não enxerga o clipboard do Windows; quem cobre é a extensão.
- Agente e servidor não sobem sozinhos após reiniciar: rodar `scripts/dev.sh up`.

### Próximo marco: máquinas de colegas
1. Liberar a porta 8443 para a rede. O WSL2 está em modo NAT (sem `.wslconfig`); precisa de rede espelhada ou `netsh portproxy` + regra de firewall, com admin no Windows. Ver `docs/TESTE-LOCAL.md`.
2. `scripts/dev.sh pack` → enviar o pacote; token de registro por canal privado (`scripts/dev.sh console`).
3. No colega: `scripts/dev.sh join --server http://IP:8443 --enroll-token TOKEN` e `scripts/dev.sh hooks-install`.
4. Começar em `mode monitor` se quiser medir falsos positivos antes de bloquear (`scripts/dev.sh mode monitor`).

## 4. Pendências (propostas, ainda não aprovadas)

1. **Mascarar `details.command`**: eventos de terminal levam a linha inteira, que pode conter um token. Aplicar `redact` nos achados antes de gravar. Única quebra conhecida da regra "valor bruto nunca sai".
2. **Spool protegido**: o serviço root move eventos do spool (1733) para `state/queue/` (só root) a cada 2 s, com ou sem rede.
3. **Heartbeat ciente de offline**: ao reconectar, enviar tempo offline e eventos acumulados; TAMPER-002 passa a distinguir "fora da rede" de "agente removido".
4. **Ingestão pela internet** com mTLS (ou VPN sempre ligada) e, opcionalmente, lockdown automático após X horas offline.
5. Instalador macOS e testes da extensão em navegador real por site (ChatGPT, Claude, Gemini, Copilot).

Ordem sugerida com os subagentes: `endpoint-agent-engineer` (1–3) → `security-privacy-reviewer` → `docs-maintainer`. Antes de piloto amplo, `evasion-tester` no analisador de comandos.

## 5. Fatos verificados que não estão óbvios no código

- **API do GitHub** (conferida na documentação oficial): `POST /orgs/{org}/code-security/configurations` com `secret_scanning`, `secret_scanning_push_protection` e `enforcement`; `/attach` com `scope=all`; `PUT .../defaults` com `default_for_new_repos=all`; `PATCH /orgs/{org}` com `members_can_create_public_repositories` e `members_can_fork_private_repositories`. Audit log (`GET /orgs/{org}/audit-log`): `include=web|git|all`, `per_page` ≤ 100, escopo `read:audit_log`, só owner, só Enterprise Cloud; eventos git ficam só 7 dias. Os nomes de ação `repo.access`, `repo.download_zip` e os de bypass **não** foram confirmados.
- **Node 24**: `node --test <diretório>` falha; passe o caminho do arquivo de teste.
- **Frontmatter dos subagentes**: descrições com `: ` quebram o YAML; mantenha entre aspas.
- **zsh**: globs sem aspas (`--include=*.py`) dão "no matches found"; use aspas.
- **Spool**: nomes de arquivo usam `time_ns` para manter a ordem; milissegundos geravam ordem instável nos testes.

## 6. Como trabalhar neste projeto

- Siga as invariantes do `CLAUDE.md`. Desvio encontrado vira teste antes da correção.
- Mudou detector: Python e JS juntos, com teste de paridade.
- Novo termo no analisador: atualizar também o pré-filtro dos hooks e `_KEYWORDS` do watcher.
- Testes de desvio só como texto contra o analisador, com destinos fictícios (`*.example`, `*.invalid`, 203.0.113.0/24). Nada é enviado de verdade.
- Ao concluir uma pendência, remova-a daqui, do `README.md` e do `CLAUDE.md`, e atualize `docs/arquitetura.html` se o fluxo mudou.
- Texto para usuários, comentários e docs em português do Brasil.
