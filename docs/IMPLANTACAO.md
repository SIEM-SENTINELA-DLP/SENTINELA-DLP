# Plano de implantação

Recomendação: implantar em **4 fases** e começar em `mode: monitor`. Bloquear no dia 1 sem calibragem gera falsos positivos, atrito com desenvolvedores e pressão para desligar a ferramenta.

## Fase 0: fundação (semana 1)

1. **Servidor**
   - Uma VM Linux (2 vCPU / 4 GB atende ~1.000 endpoints), Docker, DNS interno `sentinela.suaempresa.local`.
   - Certificado TLS da CA interna em `deploy/certs/`.
   - `.env` com tokens fortes, guardado num cofre (Vault, Azure Key Vault, 1Password).
   - `docker compose --env-file .env -f deploy/docker-compose.yml up -d`.
   - Restrinja a porta 8443 à rede corporativa/VPN. Expor o console na internet não é necessário.
2. **Política** (`config/policy.yaml`)
   - `allowed_git_remotes`: suas orgs/grupos (GitHub, GitLab, Azure DevOps).
   - `allowed_domains` e `allowed_buckets`: destinos internos legítimos.
   - `custom_markers`: termos que identificam material interno (`CONFIDENCIAL`, pacote `br.com.suaempresa`, domínio de e-mail).
   - `fingerprint_key`: chave aleatória. Use a mesma na política da extensão.
3. **Notificações**: webhook de Slack ou Teams (Workflows) e/ou e-mail/syslog em `server.yaml`.
4. **GitHub** (controle no servidor, o mais importante contra push indevido):
   - `integrations/github/harden-org.sh sua-org` (push protection, sem repositório público, sem fork de privado).
   - SSO obrigatório, IP allow list, restrição de PATs.
   - Se for Enterprise Cloud, suba o `github-forwarder` (`docker compose --profile github up -d`). Eventos de git ficam só 7 dias no GitHub.

## Fase 1: piloto em modo monitor (semanas 2-3)

- 10 a 20 máquinas, misturando devs, dados/BI, suporte e financeiro.
- Linux: `sudo ./deploy/install-agent.sh --server https://... --enroll-token ... --mode monitor`
- Windows: `.\deploy\install-agent.ps1 -Server https://... -EnrollToken ... -Mode monitor` (via Intune/SCCM).
- Extensão: publique na Chrome Web Store como privada (ou CRX auto-hospedado) e force via `deploy/browser-policy/` com `"mode": "monitor"`.
- **Calibre diariamente** no console:
  - Comandos que aparecem como `command_warned`/`command_blocked` e são legítimos: adicione destinos a `allowed_domains` ou crie `host_overrides` para o time.
  - Falsos positivos de segredo: ajuste `detectors.disabled` ou peça `sentinela:allow` na linha.
  - Revise GIT-003 (repositórios com husky) e encadeie o hook.

## Fase 2: bloqueio gradual (semanas 4-6)

Mude `mode: enforce` na política central. Os agentes recebem em até 5 minutos, sem reinstalar. Ordem sugerida, do menor para o maior atrito:

1. Push para remote não aprovado e push com segredo `critical`/`high`.
2. Colagem/upload em IA e sites de compartilhamento (extensão `"mode": "enforce"`).
3. Comandos de terminal com score ≥ 70.
4. Clipboard → apps desktop de IA/mensageria.

Comunique antes: o que é bloqueado, por quê, e como pedir exceção. Um canal `#seguranca-dlp` reduz muito o atrito.

## Fase 3: toda a empresa + endurecimento (semana 7+)

- Rollout em ondas de 20%.
- **Remover admin local** de todos (pré-requisito para a eficácia do agente).
- Bloquear navegadores não gerenciados (AppLocker/WDAC ou MDM) para impedir contornar a extensão.
- Proxy/DNS: `sentinela export-domains --kind exfil` no Squid/DNS filter (`integrations/proxy/`).
- Wazuh/SIEM: regras e integração bidirecional (`integrations/wazuh/`), auditd nos Linux.
- Avaliar `require_approval: false` em `contain_host_approval` para resposta automática total.

## Métricas de sucesso

| Métrica | Onde ver | Meta |
|---|---|---|
| Cobertura (hosts online / total) | Console → Hosts | > 98% |
| Hosts com integridade OK | Console → Hosts | 100% |
| Taxa de falso positivo (alertas `false_positive` / total) | Status dos alertas | < 10% após a fase 1 |
| Tempo até triagem de alerta crítico | Notas dos alertas | < 15 min |
| Bloqueios por semana (tendência) | Cards do console | queda após comunicação |

## Operação

- Recarregar regras/playbooks/política sem reiniciar: `POST /api/v1/reload` (token admin).
- Backup: volume `sentinela-data` (SQLite em WAL; use `sqlite3 .backup` a quente).
- Retenção: `retention_days` (padrão 180). Alertas são mantidos. Para retenção longa, envie `alerts.jsonl`/`events.jsonl` ao SIEM.
- Escala: SQLite atende bem até alguns milhares de hosts. Acima disso, mantenha o Sentinela como coletor e motor de prevenção e use o SIEM como armazenamento.
- Revogar um host (máquina perdida/reinstalada): `POST /api/v1/hosts/{host}/revoke`.
