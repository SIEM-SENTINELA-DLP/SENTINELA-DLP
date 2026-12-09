#!/usr/bin/env bash
# Endurece a organização GitHub contra vazamento de código (controle no SERVIDOR — não depende do endpoint).
# Requer: gh CLI autenticado como owner da org.  Uso: ./harden-org.sh sua-org
# Endpoints conferidos na documentação REST do GitHub (code security configurations / update an organization).
# Observação: secret scanning/push protection em repositórios PRIVADOS exige licença GitHub Secret Protection.
set -euo pipefail
ORG="${1:?uso: $0 <org>}"

echo "== Restringindo criação de repositórios públicos e fork de privados"
gh api -X PATCH "/orgs/$ORG" \
  -F members_can_create_public_repositories=false \
  -F members_can_fork_private_repositories=false >/dev/null

echo "== Criando configuração de segurança (secret scanning + push protection)"
CFG_ID=$(gh api -X POST "/orgs/$ORG/code-security/configurations" \
  -f name="sentinela-baseline" \
  -f description="Baseline DLP: secret scanning e push protection obrigatórios" \
  -f secret_scanning=enabled \
  -f secret_scanning_push_protection=enabled \
  -f enforcement=enforced --jq .id)
echo "   configuração id=$CFG_ID"

echo "== Aplicando a todos os repositórios"
gh api -X POST "/orgs/$ORG/code-security/configurations/$CFG_ID/attach" -f scope=all >/dev/null

echo "== Definindo como padrão para repositórios novos"
gh api -X PUT "/orgs/$ORG/code-security/configurations/$CFG_ID/defaults" -f default_for_new_repos=all >/dev/null

cat <<MSG
Concluído. Recomendações adicionais (manuais, no GitHub):
  * SSO/SAML obrigatório e, se possível, Enterprise Managed Users (contas pessoais não acessam o código).
  * IP allow list da organização (só rede corporativa/VPN).
  * Desativar PATs classic e exigir aprovação de fine-grained PATs.
  * Restringir Deploy keys e GitHub Apps de terceiros.
  * Rodar integrations/github/audit_log_forwarder.py continuamente (eventos de git ficam só 7 dias).
MSG
