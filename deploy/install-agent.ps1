#Requires -RunAsAdministrator
<#
  Sentinela DLP — instalador do agente Windows (PowerShell 5.1+). Requer Python 3.10+ e Git for Windows.
    .\deploy\install-agent.ps1 -Server https://sentinela.suaempresa.local:8443 -EnrollToken XXXX [-Mode monitor] [-FailOpen]
  Distribuição em massa: Intune (Win32 app) / GPO startup script / SCCM.
#>
param(
  [Parameter(Mandatory)] [string]$Server,
  [Parameter(Mandatory)] [string]$EnrollToken,
  [string]$Mode = "",
  [switch]$FailOpen
)
$ErrorActionPreference = "Stop"
$Src  = Split-Path -Parent $PSScriptRoot
$Dest = "C:\Program Files\Sentinela"
$Data = "C:\ProgramData\Sentinela"
$Py   = (Get-Command python -ErrorAction Stop).Source

Write-Host "==> Instalando em $Dest"
New-Item -ItemType Directory -Force -Path $Dest, "$Data\state", "$Data\spool" | Out-Null
Copy-Item -Recurse -Force "$Src\sentinela", "$Src\hooks", "$Src\pyproject.toml" $Dest
& $Py -m venv "$Dest\.venv"
& "$Dest\.venv\Scripts\python.exe" -m pip install -q --upgrade pip
& "$Dest\.venv\Scripts\python.exe" -m pip install -q $Dest
$Bin = "$Dest\.venv\Scripts\sentinela.exe"
$BinPosix = $Bin -replace '\\', '/'

Write-Host "==> Permissões"
icacls $Dest /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "Users:(OI)(CI)RX" | Out-Null
icacls "$Data\state" /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "Users:(OI)(CI)R" | Out-Null
# usuários podem criar arquivos no spool, mas não ler/apagar arquivos de outros
icacls "$Data\spool" /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "Users:(CI)(WD,AD,S)" "CREATOR OWNER:(OI)(CI)(IO)F" | Out-Null

Write-Host "==> Hooks"
Get-ChildItem -Recurse -File "$Dest\hooks" | ForEach-Object {
  (Get-Content $_.FullName -Raw) -replace '@SENTINELA_BIN@', $BinPosix -replace '@FAIL_OPEN@', ([int][bool]$FailOpen) |
    Set-Content -NoNewline -Encoding utf8 $_.FullName
}
# Hooks shell do git usam fim de linha LF
Get-ChildItem "$Dest\hooks\git" | ForEach-Object { $t = [IO.File]::ReadAllText($_.FullName) -replace "`r`n", "`n"; [IO.File]::WriteAllText($_.FullName, $t) }
git config --system core.hooksPath (($Dest -replace '\\', '/') + "/hooks/git")

Write-Host "==> Configuração"
$modeLine = if ($Mode) { "mode: $Mode" } else { "" }
@"
server:
  url: $Server
  enroll_token: "$EnrollToken"
  verify_tls: true
  poll_interval: 5
  policy_refresh: 300
  heartbeat_interval: 60
repo_audit_roots: ["C:/Users"]
policy: {$modeLine}
"@ | Set-Content -Encoding utf8 "$Data\agent.yaml"
icacls "$Data\agent.yaml" /inheritance:r /grant:r "Administrators:F" "SYSTEM:F" | Out-Null

Write-Host "==> PowerShell (todos os usuários, 5.1 e 7)"
$line = ". '$Dest\hooks\shell\sentinela.ps1' # sentinela DLP"
$profiles = @("$env:windir\System32\WindowsPowerShell\v1.0\profile.ps1")
if (Test-Path "$env:ProgramFiles\PowerShell\7") { $profiles += "$env:ProgramFiles\PowerShell\7\profile.ps1" }
foreach ($p in $profiles) {
  if (-not (Test-Path $p) -or -not (Select-String -Path $p -Pattern "sentinela" -Quiet)) { Add-Content -Path $p -Value $line }
}

Write-Host "==> Tarefas agendadas (serviço SYSTEM + clipboard na sessão do usuário)"
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit 0 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$envArgs = "-m sentinela agent"
$sys = New-ScheduledTaskAction -Execute "$Dest\.venv\Scripts\python.exe" -Argument "$envArgs --role system"
Register-ScheduledTask -TaskName "SentinelaAgent" -Action $sys -Trigger (New-ScheduledTaskTrigger -AtStartup) `
  -Principal (New-ScheduledTaskPrincipal -UserId "SYSTEM" -RunLevel Highest) -Settings $settings -Force | Out-Null
$usr = New-ScheduledTaskAction -Execute "$Dest\.venv\Scripts\pythonw.exe" -Argument "$envArgs --role user"
Register-ScheduledTask -TaskName "SentinelaClipboard" -Action $usr -Trigger (New-ScheduledTaskTrigger -AtLogOn) `
  -Principal (New-ScheduledTaskPrincipal -GroupId "S-1-5-32-545" -RunLevel Limited) -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName "SentinelaAgent"

Write-Host "Instalado. Teste:  'curl.exe -T .env https://transfer.sh' | sentinela check-command --stdin"
Write-Host "Recomendado: instalar a extensão de navegador via GPO/Intune (deploy\browser-policy)."
