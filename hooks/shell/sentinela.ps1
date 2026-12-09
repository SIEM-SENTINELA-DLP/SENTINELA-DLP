# Sentinela DLP — inspeção de comandos no PowerShell (5.1 e 7+) via PSReadLine.
# Instalação (todos os usuários): adicionar ao $PSHOME\Profile.ps1:
#     . 'C:\Program Files\Sentinela\hooks\shell\sentinela.ps1'
if ($global:__SentinelaLoaded) { return }
$global:__SentinelaLoaded = $true
if (-not (Get-Module -Name PSReadLine)) { try { Import-Module PSReadLine -ErrorAction Stop } catch { return } }

$global:__SentinelaBin = '@SENTINELA_BIN@'
if ($global:__SentinelaBin.StartsWith('@')) {
    $c = Get-Command sentinela -ErrorAction SilentlyContinue
    if (-not $c) { return }
    $global:__SentinelaBin = $c.Source
}
$global:__SentinelaRe = 'curl|wget|scp|sftp|rsync|ftp|ncat|netcat|ssh|git|gh |aws |gsutil|gcloud|az |azcopy|rclone|croc|ngrok|cloudflared|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|WebClient|BitsTransfer|Send-MailMessage|Set-Clipboard|clip|sentinela|Stop-Service|Stop-Process|Remove-Item|ScheduledTask|PSReadLineKeyHandler|hooksPath|no-verify|-enc|python|node'

Set-PSReadLineKeyHandler -Key Enter -BriefDescription 'SentinelaDLP' -LongDescription 'Inspeção DLP antes de executar' -ScriptBlock {
    $line = $null; $cursor = $null
    [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState([ref]$line, [ref]$cursor)
    if ($line -and ($line -match $global:__SentinelaRe)) {
        $out = $line | & $global:__SentinelaBin check-command --stdin --shell pwsh 2>&1 | Out-String
        $rc = $LASTEXITCODE
        if ($rc -eq 1) {
            [Microsoft.PowerShell.PSConsoleReadLine]::RevertLine()
            Write-Host ''
            Write-Host $out -ForegroundColor Red
            [Microsoft.PowerShell.PSConsoleReadLine]::InvokePrompt()
            return
        } elseif ($out.Trim()) {
            Write-Host ''
            Write-Host $out -ForegroundColor Yellow
        }
    }
    [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
}
