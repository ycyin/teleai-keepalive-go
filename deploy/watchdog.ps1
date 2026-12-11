param(
    [string]$Root = 'C:\TeleAgentGo'
)

# Minimal process watchdog. All keepalive logic now lives inside TeleAgentGo:
#   - CLINK sessions and fake mouse input
#   - manager heartbeat / refresh / automatic start
#   - clipa service check, power button policy
#   - shutdown event logging (1074 / 41 / 6008)
# This script only restarts the program if it exits unexpectedly.

$ErrorActionPreference = 'Continue'
$logDir = Join-Path $Root 'logs'
if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
$log = Join-Path $logDir 'watchdog.log'

function Log($m) {
    Add-Content -Path $log -Value ((Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + $m) -Encoding UTF8
}

try {
    if (-not (Get-Process TeleAgentGo -ErrorAction SilentlyContinue)) {
        $exe = Join-Path $Root 'TeleAgentGo.exe'
        if (Test-Path $exe) {
            Start-Process -FilePath $exe -WorkingDirectory $Root -WindowStyle Hidden
            Log 'TeleAgentGo: started'
        } else {
            Log ('TeleAgentGo: exe missing: ' + $exe)
        }
    }
} catch {
    Log ('TeleAgentGo start error: ' + $_.Exception.Message)
}
