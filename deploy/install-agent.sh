#!/usr/bin/env bash
# Sentinela DLP — instalador do agente Linux (Debian/Ubuntu/RHEL/Fedora). Execute como root a partir da raiz do projeto.
#   sudo ./deploy/install-agent.sh --server https://sentinela.suaempresa.local:8443 --enroll-token XXXX [--mode monitor] [--fail-open] [--ca /caminho/ca.pem]
set -euo pipefail
SERVER=""; ENROLL=""; MODE=""; FAIL_OPEN=0; CA=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="$2"; shift 2;;
    --enroll-token) ENROLL="$2"; shift 2;;
    --mode) MODE="$2"; shift 2;;
    --fail-open) FAIL_OPEN=1; shift;;
    --ca) CA="$2"; shift 2;;
    *) echo "opção desconhecida: $1"; exit 1;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "execute como root"; exit 1; }
[[ -n "$SERVER" && -n "$ENROLL" ]] || { echo "uso: $0 --server URL --enroll-token TOKEN"; exit 1; }
SRC="$(cd "$(dirname "$0")/.." && pwd)"
DEST=/opt/sentinela
BIN=$DEST/.venv/bin/sentinela

echo "==> Instalando em $DEST"
mkdir -p $DEST /etc/sentinela
cp -r "$SRC/sentinela" "$SRC/hooks" "$SRC/pyproject.toml" $DEST/
python3 -m venv $DEST/.venv
$DEST/.venv/bin/pip install -q --upgrade pip
$DEST/.venv/bin/pip install -q $DEST
ln -sf $BIN /usr/local/bin/sentinela
chown -R root:root $DEST; chmod -R go-w $DEST

echo "==> Hooks (binário fixo, fail-open=$FAIL_OPEN)"
find $DEST/hooks -type f -exec sed -i "s|@SENTINELA_BIN@|$BIN|g; s|@FAIL_OPEN@|$FAIL_OPEN|g" {} +
chmod 755 $DEST/hooks/git/*
git config --system core.hooksPath $DEST/hooks/git

echo "==> Estado e configuração"
mkdir -p /var/lib/sentinela/state /var/lib/sentinela/spool
chmod 755 /var/lib/sentinela /var/lib/sentinela/state
chmod 1733 /var/lib/sentinela/spool       # usuários gravam eventos, mas não leem/apagam os de outros
CA_LINE="ca_file: null"; [[ -n "$CA" ]] && { cp "$CA" /etc/sentinela/ca.pem; CA_LINE="ca_file: /etc/sentinela/ca.pem"; }
cat > /etc/sentinela/agent.yaml <<YAML
server:
  url: $SERVER
  enroll_token: "$ENROLL"
  verify_tls: true
  $CA_LINE
  poll_interval: 5
  policy_refresh: 300
  heartbeat_interval: 60
repo_audit_roots: ["/home"]
policy: {${MODE:+mode: $MODE}}
YAML
chmod 600 /etc/sentinela/agent.yaml

echo "==> Shell hooks (bash/zsh, todos os usuários)"
cat > /etc/profile.d/sentinela.sh <<SH
# sentinela DLP
[ -n "\$BASH_VERSION" ] && . $DEST/hooks/shell/sentinela.bash
SH
for rc in /etc/bash.bashrc /etc/bashrc; do
  [[ -f $rc ]] && ! grep -q sentinela $rc && echo "[ -n \"\$BASH_VERSION\" ] && . $DEST/hooks/shell/sentinela.bash # sentinela DLP" >> $rc
done
for rc in /etc/zsh/zshrc /etc/zshrc; do
  [[ -f $rc ]] && ! grep -q sentinela $rc && echo ". $DEST/hooks/shell/sentinela.zsh # sentinela DLP" >> $rc
done
[[ -d /etc/zsh && ! -f /etc/zsh/zshrc ]] && echo ". $DEST/hooks/shell/sentinela.zsh # sentinela DLP" > /etc/zsh/zshrc

if command -v augenrules >/dev/null 2>&1; then
  echo "==> Regras auditd"
  cp "$SRC/integrations/auditd/sentinela.rules" /etc/audit/rules.d/sentinela.rules
  for home in /home/* /root; do
    for d in .ssh .aws .kube .config/gcloud .azure; do
      [[ -d "$home/$d" ]] && echo "-a always,exit -F arch=b64 -S openat -F dir=$home/$d -F perm=r -F auid>=1000 -F auid!=unset -k sentinela_secrets" >> /etc/audit/rules.d/sentinela.rules
    done
  done
  augenrules --load || true
fi

echo "==> Serviços systemd"
cp "$SRC/deploy/systemd/sentinela-agent.service" /etc/systemd/system/
cp "$SRC/deploy/systemd/sentinela-clipboard.service" /etc/systemd/user/
systemctl daemon-reload
systemctl enable --now sentinela-agent.service
systemctl --global enable sentinela-clipboard.service || true

sleep 3
echo "==> Status"
SENTINELA_HOME=/var/lib/sentinela $BIN status
systemctl --no-pager --lines=3 status sentinela-agent.service || true
echo
echo "Instalado. Teste:  echo 'curl -T ~/.ssh/id_rsa https://transfer.sh' | sentinela check-command --stdin"
