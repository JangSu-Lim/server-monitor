<#
    Run-Cycle.ps1  (Step 5 - one monitoring cycle: collect + evaluate)
    ------------------------------------------------------------------
    This is what Task Scheduler calls every minute.
    It runs collection, then rule evaluation, and writes a heartbeat file
    so we (and later an external dead-man switch) can tell the poller is alive.

    Params:
      -Local   collect THIS PC (dev). Omit to collect servers in config.
    Manual test:
      .\Run-Cycle.ps1 -Local
#>
param(
    [switch]$Local
)

$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
$cfg  = Import-PowerShellDataFile -Path "$here\config.psd1"
foreach ($__cfgKey in @('DbPath', 'CredentialPath')) { if ($cfg[$__cfgKey] -and -not [IO.Path]::IsPathRooted($cfg[$__cfgKey])) { $cfg[$__cfgKey] = Join-Path (Split-Path -Parent "$here\config.psd1") $cfg[$__cfgKey] } }   # config.psd1 의 상대 경로 = config.psd1 폴더 기준

# ensure DB folder exists (also where we drop the heartbeat)
$dbDir = Split-Path -Parent $cfg.DbPath
if (-not (Test-Path $dbDir)) { New-Item -ItemType Directory -Path $dbDir -Force | Out-Null }
$cycleLog = Join-Path $dbDir 'run-cycle.log'
# keep the log from growing without limit; a fresh file also starts in UTF-8
if ((Test-Path $cycleLog) -and ((Get-Item $cycleLog).Length -gt 5MB)) { Move-Item $cycleLog ("{0}.{1}" -f $cycleLog, (Get-Date -f 'yyyyMMdd_HHmm')) -Force }

function Log($msg) {
    $line = "{0}  {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
    Add-Content -Path $cycleLog -Value $line -Encoding UTF8
}

$mtx = New-Object System.Threading.Mutex($false, 'Global\ServerMonCycle')
$gotLock = $false
try { $gotLock = $mtx.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $gotLock = $true }
if (-not $gotLock) {
    Log "cycle skipped (already running)"
    exit
}

Log "cycle start (Local=$Local)"

# collect and evaluate must both succeed for the cycle to count as done
$collectOk = $false; $evaluateOk = $false
# 1) collect
try {
    if ($Local) { & "$here\2_Collect-ServerStatus.ps1" -Local | Out-Null }
    else        { & "$here\2_Collect-ServerStatus.ps1"        | Out-Null }
    Log "collect ok"; $collectOk = $true
} catch {
    Log "collect FAILED: $($_.Exception.Message)"
}

# 2) evaluate
try {
    & "$here\3_Evaluate-Rules.ps1" | Out-Null
    Log "evaluate ok"; $evaluateOk = $true
} catch {
    Log "evaluate FAILED: $($_.Exception.Message)"
}

# 2-1) automation check (scheduled jobs + resident bot)
# Writes a snapshot the dashboard reads; never let it break the cycle.
try {
    $auto = & "$here\6_Check-Automation.ps1" -Quiet
    $autoPath = Join-Path $dbDir 'automation-state.json'
    $payload = [pscustomobject]@{ ts = (Get-Date).ToString('s'); jobs = @($auto) }
    $payload | ConvertTo-Json -Depth 4 | Set-Content -Path $autoPath -Encoding UTF8
    $bad = @($auto | Where-Object { $_.Status -in 'fail','missed' }).Count
    Log "automation ok (fail/missed $bad of $(@($auto).Count))"
} catch {
    Log "automation FAILED: $($_.Exception.Message)"
}
# 3) heartbeat file (proof the poller ran) - used later by dead-man switch
$hb = Join-Path $dbDir 'heartbeat.txt'
(Get-Date).ToString('s') | Set-Content -Path $hb -Encoding ASCII

# 3-1) dead-man switch ping (only when cycle completed)
try {
    . "$here\Load-DotEnv.ps1"
    $envmap = Import-DotEnv "$here\.env"
    if ($envmap['HEALTHCHECK_URL'] -and $collectOk -and $evaluateOk) {
        Invoke-RestMethod -Uri $envmap['HEALTHCHECK_URL'] -TimeoutSec 10 -Method Get | Out-Null
    }
} catch {
    Log "healthcheck ping failed: $($_.Exception.Message)"
}

if (-not ($collectOk -and $evaluateOk)) { Log "healthcheck ping skipped (collect=$collectOk evaluate=$evaluateOk)" }
Log "cycle done"

$mtx.ReleaseMutex()
$mtx.Dispose()
