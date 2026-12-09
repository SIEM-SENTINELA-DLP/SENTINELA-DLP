#!/bin/sh
# Active response do Wazuh: coloca o host do alerta em lockdown no Sentinela.
# Instale em /var/ossec/active-response/bin/ (root:wazuh 750). Defina SENTINELA_URL e SENTINELA_ADMIN_TOKEN
# em /var/ossec/etc/sentinela.env (root:wazuh 640).
. /var/ossec/etc/sentinela.env
read -r INPUT
HOST=$(printf '%s' "$INPUT" | python3 -c 'import sys,json; a=json.load(sys.stdin)["parameters"]["alert"]; print(a.get("data",{}).get("host") or a["agent"]["name"])')
RULE=$(printf '%s' "$INPUT" | python3 -c 'import sys,json; print(json.load(sys.stdin)["parameters"]["alert"]["rule"]["description"][:200])')
[ -z "$HOST" ] && exit 0
curl -fsS -X POST "$SENTINELA_URL/api/v1/hosts/$HOST/lockdown" \
  -H "Authorization: Bearer $SENTINELA_ADMIN_TOKEN" -H "Content-Type: application/json" \
  --data "$(python3 -c 'import json,sys; print(json.dumps({"active": True, "reason": "Wazuh: " + sys.argv[1]}))' "$RULE")" \
  >> /var/ossec/logs/active-responses.log 2>&1
