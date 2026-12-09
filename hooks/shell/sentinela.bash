# Sentinela DLP — inspeção de comandos no bash interativo.
# Instalação: /etc/profile.d/sentinela.sh ou /etc/bash.bashrc ->  source /opt/sentinela/hooks/shell/sentinela.bash
# Mecanismo: trap DEBUG + extdebug (trap retornando != 0 impede a execução do comando).
[[ $- == *i* ]] || return 0
[[ -n "${__SENTINELA_LOADED:-}" ]] && return 0
__SENTINELA_LOADED=1
__SENTINELA_BIN="${__SENTINELA_BIN:-@SENTINELA_BIN@}"
[[ "$__SENTINELA_BIN" == @* ]] && __SENTINELA_BIN="$(command -v sentinela 2>/dev/null)"
[[ -z "$__SENTINELA_BIN" ]] && return 0

# Pré-filtro barato: só chama o analisador quando o comando tem termos de interesse.
__SENTINELA_RE='curl|wget|scp|sftp|rsync|ftp|nc |ncat|netcat|socat|telnet|ssh|git|gh |aws |gsutil|gcloud|az |azcopy|rclone|croc|wormhole|ffsend|smbclient|base64|xxd|openssl|http\.server|SimpleHTTPServer|ngrok|cloudflared|lt |dig |nslookup|mail|mutt|sendmail|xclip|xsel|pbcopy|clip|/dev/tcp|/dev/udp|sentinela|systemctl|pkill|killall|kill |hooksPath|no-verify|bash -c|sh -c|eval|python|node|php|ruby|perl'

__sentinela_last_hist=""
__sentinela_blocked_hist=""

__sentinela_debug_trap() {
    # Ignora comandos do próprio prompt/completions
    [[ -n "${COMP_LINE:-}" ]] && return 0
    [[ "${BASH_COMMAND}" == "${PROMPT_COMMAND:-__none__}" ]] && return 0
    local hist line
    hist="$(HISTTIMEFORMAT='' builtin history 1)"
    line="${hist#*[0-9]  }"
    # A linha inteira é avaliada uma vez; partes seguintes de um pipeline herdam o veredito.
    if [[ "$hist" == "$__sentinela_last_hist" ]]; then
        [[ "$hist" == "$__sentinela_blocked_hist" ]] && return 1
        return 0
    fi
    __sentinela_last_hist="$hist"
    [[ -z "$line" ]] && line="$BASH_COMMAND"
    [[ "$line" =~ $__SENTINELA_RE ]] || return 0
    printf '%s' "$line" | "$__SENTINELA_BIN" check-command --stdin --shell bash
    if [[ $? -eq 1 ]]; then
        __sentinela_blocked_hist="$hist"
        return 1
    fi
    return 0
}

shopt -s extdebug
trap '__sentinela_debug_trap' DEBUG
readonly -f __sentinela_debug_trap 2>/dev/null
