# Sentinela DLP — inspeção de comandos no zsh interativo.
# Instalação: /etc/zsh/zshrc ->  source /opt/sentinela/hooks/shell/sentinela.zsh
# Mecanismo: wrapper do widget accept-line (avalia $BUFFER antes de executar).
# O widget é instalado no primeiro prompt, DEPOIS do .zshrc do usuário/plugins (oh-my-zsh etc.).
[[ -o interactive ]] || return 0
(( ${+__SENTINELA_LOADED} )) && return 0
typeset -g __SENTINELA_LOADED=1
typeset -g __SENTINELA_BIN="${__SENTINELA_BIN:-@SENTINELA_BIN@}"
[[ "$__SENTINELA_BIN" == @* ]] && __SENTINELA_BIN="$(command -v sentinela 2>/dev/null)"
[[ -z "$__SENTINELA_BIN" ]] && return 0
typeset -g __SENTINELA_RE='curl|wget|scp|sftp|rsync|ftp|nc |ncat|netcat|socat|telnet|ssh|git|gh |aws |gsutil|gcloud|az |azcopy|rclone|croc|wormhole|ffsend|smbclient|base64|xxd|openssl|http\.server|SimpleHTTPServer|ngrok|cloudflared|lt |dig |nslookup|mail|mutt|sendmail|xclip|xsel|pbcopy|clip|/dev/tcp|/dev/udp|sentinela|systemctl|pkill|killall|kill |hooksPath|no-verify|bash -c|sh -c|eval|python|node|php|ruby|perl'

__sentinela_accept_line() {
    local cmd="$BUFFER" out rc
    if [[ -n "$cmd" && "$cmd" =~ $__SENTINELA_RE ]]; then
        out="$(print -rn -- "$cmd" | "$__SENTINELA_BIN" check-command --stdin --shell zsh 2>&1)"
        rc=$?
        if (( rc == 1 )); then
            zle -I
            print -r -- "$out" >&2
            print -s -- "# [bloqueado pelo Sentinela] $cmd"
            BUFFER=""
            zle -R
            return 0
        elif [[ -n "$out" ]]; then
            zle -I
            print -r -- "$out" >&2
        fi
    fi
    zle __sentinela_orig_accept_line
}

__sentinela_install_widget() {
    if [[ "${widgets[accept-line]}" == user:__sentinela_accept_line ]]; then
        :
    elif [[ "${widgets[accept-line]}" == user:* ]]; then
        zle -A accept-line __sentinela_orig_accept_line
    else
        zle -A .accept-line __sentinela_orig_accept_line
    fi
    zle -N accept-line __sentinela_accept_line
    precmd_functions=(${precmd_functions:#__sentinela_install_widget})
}
zmodload zsh/zle 2>/dev/null
autoload -Uz add-zsh-hook 2>/dev/null
precmd_functions+=(__sentinela_install_widget)
