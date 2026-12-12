param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'config.json'),
    [string]$LogPath = (Join-Path $PSScriptRoot 'poweron-external.log')
)

# Runs on an ALWAYS-ON machine (not the cloud PC). Every run it checks the
# TeleAgent instance list and powers the instance on when it is off (status 3).
# Requires config.json (the same file used by TeleAgentGo) next to this script.
# Schedule it every 5 minutes with Task Scheduler.

$ErrorActionPreference = 'Stop'
function Log($m) {
  Add-Content -Path $LogPath -Value ((Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + $m) -Encoding UTF8
}

try {
  if (-not (Test-Path $ConfigPath)) { throw "config not found: $ConfigPath" }
  $cfg = Get-Content $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
  $acc = @($cfg.accounts | Where-Object { $_.enabled -eq $true }) | Select-Object -First 1
  if (-not $acc) { throw 'no enabled account in config' }
  if (-not $acc.sso_token) { throw 'account.sso_token is empty; run TeleAgentGo.exe -login again' }

  $base = ([string]$cfg.base_url).TrimEnd('/')
  $hdr = @{
    'Accept' = 'application/json, text/plain, */*'
    'x-client-platform' = 'web'
    'Referer' = 'https://agent.teleai.com.cn/teleagent'
    'User-Agent' = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36'
    'x-token' = [string]$acc.sso_token
  }

  $list = Invoke-RestMethod -Uri ($base + '/teleagent-manager/v1/instance/list') -Headers $hdr -Method Get -TimeoutSec 20
  $inst = @($list.data)[0]
  if (-not $inst) { Log 'no instance in list'; exit 0 }

  $st = [int]$inst.status
  $sr = [int]$inst.statusReason
  if ($st -eq 3) {
    Invoke-RestMethod -Uri ($base + '/teleagent-manager/v1/instance/start') -Headers $hdr -Method Post -ContentType 'application/json' -Body ('{"id":"' + [string]$inst.id + '"}') -TimeoutSec 20 | Out-Null
    Log ("instance off (reason={0}), start requested" -f $sr)
  } else {
    Log ("instance status={0} reason={1}, nothing to do" -f $st, $sr)
  }
} catch {
  Log ('error: ' + $_.Exception.Message)
  exit 1
}
