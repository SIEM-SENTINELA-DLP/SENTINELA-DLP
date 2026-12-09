# Runbook de resposta: alertas do Sentinela DLP

Para cada alerta: **abra no console → leia os eventos relacionados → classifique → aja → registre nota**.
Status: `open` → `investigating` → `resolved` | `false_positive`.

## Ações disponíveis no console

| Ação | Efeito no endpoint |
|---|---|
| **Lockdown** | Bloqueia todo push e transferência pelo terminal, limpa clipboard sensível e notifica o usuário. Persiste até "Liberar" (o servidor reaplica a cada sincronização). |
| **Triagem** | Snapshot com processos e conexões externas, integridade dos hooks e usuários logados (evento `triage`). |
| **Limpar clipboard** | Esvazia a área de transferência. |
| **Aprovar passo** | Executa passos de playbook com `require_approval`. |

Via API (automação, Wazuh, SOAR): `POST /api/v1/hosts/{host}/lockdown {"active": true, "reason": "..."}`.

## Por tipo de alerta

### GIT-001: push bloqueado
1. Veja `details.remote_url` e `findings`.
2. **Remote não aprovado** (ex.: `github.com/usuario-pessoal/...`): tentativa de levar código para fora. Converse com o gestor. Se houver outras tentativas (CORR-001), faça lockdown e acione RH/Jurídico conforme política interna.
3. **Segredo no commit** (remote aprovado): normalmente é engano. O push foi bloqueado, então o segredo não saiu. Oriente o dev a limpar o histórico. Se ele já tinha feito push antes por outro caminho, **rotacione a credencial**.

### CMD-001 / CMD-002: comando ou processo de exfiltração
1. Leia `details.command`, `reasons` e `destinations`.
2. Destino legítimo (servidor de parceiro, bucket do time)? Marque como `false_positive` e ajuste `allowed_domains`/`allowed_buckets` ou `host_overrides`.
3. Destino pessoal ou serviço de compartilhamento, com arquivo sensível: incidente. Faça triagem e, se repetido, lockdown.
4. CMD-002 significa que o comando rodou fora do shell (script/cron/IDE) e o agente **matou o processo**. Investigue a origem (`details.parent`).

### TAMPER-001 / TAMPER-004 / TAMPER-005: adulteração
- TAMPER-004: tentativa impedida (ex.: `git push --no-verify`). Converse com o usuário; muitas vezes é hábito de pular lint.
- TAMPER-001: o controle **foi** desativado (processo de parada executado). O playbook já aplica lockdown. Trate como incidente.
- TAMPER-005: hooks ausentes. Verifique se a instalação está íntegra (`git config --system core.hooksPath`) e reinstale.

### TAMPER-002: agente silencioso
Máquina desligada ou fora da rede é o normal. Se a máquina está online (VPN/EDR mostram atividade) e o agente não, é suspeita de remoção. Abra chamado com o suporte para verificar presencialmente.

### DATA-001: dados pessoais em massa
Prioridade alta (potencial incidente LGPD). Identifique a origem (clipboard, push, upload no navegador). Se o dado saiu do ambiente (ação `alerted`/`allowed`, não `blocked`), acione o DPO: pode haver obrigação de comunicar à ANPD e aos titulares.

### DATA-002: colagem/upload bloqueado em IA ou compartilhamento
Normalmente é falta de conhecimento da política. Oriente sobre as IAs aprovadas (ex.: instância corporativa) e anonimização. Recorrência do mesmo usuário vale treinamento direcionado.

### NET-001 / NET-002: arquivo sensível com conexão externa / pico de upload
Rode triagem imediatamente. Veja `top_processes` e `remotes`. Backup corporativo e sincronização do OneDrive/Drive da empresa são falsos positivos comuns; documente exceções.

### CORR-001: tentativas persistentes
Três ou mais bloqueios em 10 minutos indicam alguém testando os controles. O playbook pede **aprovação de lockdown**: aprove se não houver explicação imediata.

### GH-001..004: GitHub
- Repositório público: reverta a visibilidade **imediatamente** no GitHub e considere todos os segredos do histórico comprometidos.
- Clonagem em massa: compare com a função do usuário. Clonar dezenas de repositórios fora do escopo, especialmente perto de desligamento, é sinal clássico de exfiltração.
- Bypass de push protection: veja qual segredo foi aceito e por quê.

## Desligamento de colaboradores (fluxo preventivo)

1. Ao receber o aviso de desligamento, aplique `host_overrides` com política mais restrita ou **lockdown** na máquina.
2. Revise eventos dos últimos 30 dias do usuário (Console → Eventos, filtro por host).
3. Revogue acessos: SSO, GitHub, VPN.
4. Revogue o host no Sentinela após a devolução do equipamento (`/revoke`).
