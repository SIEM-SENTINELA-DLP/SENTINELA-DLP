# Teste local (piloto em poucas máquinas)

Roda sem root e sem Docker. Tudo é reversível com `scripts/dev.sh hooks-uninstall` e `scripts/dev.sh down`.

## Máquina que hospeda o servidor

```bash
scripts/dev.sh setup --allow 'gitlab.suaempresa.com/*' --allow 'github.com/sua-org/*' --domain suaempresa.com
scripts/dev.sh up              # servidor (porta 8443) + agente
scripts/dev.sh hooks-install   # hooks de git (core.hooksPath --global) e do shell (~/.zshrc, ~/.bashrc)
scripts/dev.sh demo            # cenários de teste; nada é enviado para fora
scripts/dev.sh console         # URL do console, token admin e token de registro para colegas
scripts/dev.sh extension       # prepara a extensão para "Carregar sem compactação"
```

Tokens e dados ficam em `local/` (ignorado pelo git, `.env` com permissão 600). O agente fica em `~/.sentinela`.

Diferenças em relação à instalação corporativa:

| Item | Teste local | Produção |
|---|---|---|
| Hooks git | `git config --global` (só o seu usuário) | `--system`, gerenciado pelo root |
| Falha do hook | deixa passar (fail-open) | bloqueia (fail-closed) |
| Processo suspeito | só registra (`kill_on_block: false`) | encerra |
| Lockdown automático | pede aprovação no console | automático para adulteração |
| Remoção pelo usuário | possível | detectada (TAMPER-*) |

## Máquina de colega

1. Gere o pacote: `scripts/dev.sh pack` (sem `.venv`, tokens nem dados) e envie.
2. O colega descompacta e roda:

```bash
scripts/dev.sh join --server http://IP_DO_SERVIDOR:8443 --enroll-token TOKEN
scripts/dev.sh hooks-install
```

Envie o token de registro por um canal privado, não junto do pacote.

### Servidor dentro do WSL2

No modo de rede padrão (NAT) do WSL2, outras máquinas não alcançam a porta do WSL. Escolha uma opção (requer administrador no Windows):

- **Rede espelhada** (Windows 11 22H2+): em `%USERPROFILE%\.wslconfig`, adicione `[wsl2]` e `networkingMode=mirrored`, rode `wsl --shutdown` e libere a porta no firewall:
  `New-NetFirewallRule -DisplayName "Sentinela teste" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow -Profile Domain,Private`
- **Redirecionamento de porta** (refazer quando o IP do WSL mudar):
  `netsh interface portproxy add v4tov4 listenport=8443 listenaddress=0.0.0.0 connectport=8443 connectaddress=<IP do WSL: hostname -I>` e a mesma regra de firewall.

Teste da máquina do colega: `curl http://IP_DO_SERVIDOR:8443/healthz`.

## Limitações conhecidas do piloto

- **Clipboard no WSL**: o agente no WSL não enxerga a área de transferência do Windows. A proteção de colar em sites de IA vem da extensão do navegador.
- **HTTP sem TLS**: aceitável numa rede interna de teste; em produção use HTTPS (proxy reverso ou certificado no uvicorn).
- **Agente para no logout/reboot**: rode `scripts/dev.sh up` (ou `join` no colega) de novo. Os eventos gerados nesse intervalo ficam no spool e são enviados quando o agente volta.
- Não testado ainda: instaladores Windows e macOS, extensão em uso prolongado nos sites de IA.

## Desfazer

```bash
scripts/dev.sh hooks-uninstall   # remove core.hooksPath global e as linhas do ~/.zshrc/~/.bashrc
scripts/dev.sh down              # para servidor e agente
scripts/dev.sh reset             # apaga banco e eventos do teste
```
