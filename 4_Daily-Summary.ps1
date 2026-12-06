<#
    4_Daily-Summary.ps1  (Step 6 - daily green "all clear" summary)
    ------------------------------------------------------------------
    Sends ONE daily summary to Telegram:
      - no active alerts  -> green "all clear"
      - active alerts      -> yellow, lists them
      - no recent metrics  -> warning "collector may be down"
    Silence != normal: this message arriving daily proves the poller is alive.

    Scheduled once/day by Register-DailyTask.ps1 (or the Task Scheduler GUI).
    Manual test:  .\4_Daily-Summary.ps1
#>
param(
    [string]$ConfigPath = "$PSScriptRoot\config.psd1",
    [string]$MsgPath    = "$PSScriptRoot\messages.ko.json"
)

Import-Module PSSQLite -ErrorAction Stop
. "$PSScriptRoot\Notify-Telegram.ps1"
. "$PSScriptRoot\Load-DotEnv.ps1"

$cfg = Import-PowerShellDataFile -Path $ConfigPath
foreach ($__cfgKey in @('DbPath', 'CredentialPath')) { if ($cfg[$__cfgKey] -and -not [IO.Path]::IsPathRooted($cfg[$__cfgKey])) { $cfg[$__cfgKey] = Join-Path (Split-Path -Parent $ConfigPath) $cfg[$__cfgKey] } }   # config.psd1 의 상대 경로 = config.psd1 폴더 기준
$db  = $cfg.DbPath

$envmap = Import-DotEnv "$PSScriptRoot\.env"
if (-not $cfg.Telegram) { $cfg.Telegram = @{} }
if ($envmap['TELEGRAM_BOT_TOKEN']) { $cfg.Telegram.BotToken = $envmap['TELEGRAM_BOT_TOKEN'] }
if ($envmap['TELEGRAM_CHAT_ID'])   { $cfg.Telegram.ChatId   = $envmap['TELEGRAM_CHAT_ID'] }

$MSG = $null
if (Test-Path $MsgPath) { try { $MSG = Get-Content $MsgPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch {} }
if ($MSG) { $cfg.Msg = $MSG }
$S = if ($MSG) { $MSG.summary } else { $null }

function Q($sql, $p = @{}) { Invoke-SqliteQuery -DataSource $db -Query $sql -SqlParameters $p }

# how many servers, latest collection time, active alerts
$srvCount = (Q "SELECT COUNT(*) AS n FROM servers").n
$lastTs   = (Q "SELECT MAX(ts) AS t FROM metrics").t
$active   = Q "SELECT server, severity, message FROM alerts WHERE state='active' ORDER BY severity"

$sevLabel = @{}
if ($S -and $S.sev_label) { foreach ($k in 'critical','warning','summary','info') { $sevLabel[$k] = $S.sev_label.$k } }
else { $sevLabel = @{ critical='CRITICAL'; warning='WARNING'; summary='SUMMARY'; info='INFO' } }

# body
$lines = @()
if (-not $lastTs) {
    $body = if ($S) { $S.no_data } else { 'WARNING: no recent metrics - check collector' }
    Send-Telegram -Config $cfg -Severity warning -Title (if($S){$S.title}else{'Daily summary'}) -Body $body
    Write-Host "daily summary sent (no data)."
    return
}

# is collector stale? (older than 15 min)
$ageMin = [int]((Get-Date) - [datetime]$lastTs).TotalMinutes
$staleNote = ''
if ($ageMin -gt 15) { $sn = if ($S -and $S.stale_note) { $S.stale_note -replace '\{age\}', $ageMin } else { "stale: last collect $ageMin min ago" }; $staleNote = "`n$sn" }

if (@($active).Count -eq 0) {
    $head = if ($S) { $S.all_clear } else { 'all clear' }
    $lines += $head
} else {
    $n = @($active).Count
    $head = if ($S) { ($S.has_active -replace '\{n\}', $n) } else { "active: $n" }
    $lines += $head
    foreach ($a in $active) {
        $sv = if ($sevLabel[$a.severity]) { $sevLabel[$a.severity] } else { $a.severity }
        $item = if ($S) { $S.line_item } else { '- [{sev}] {server}: {msg}' }
        $item = $item -replace '\{sev\}',$sv -replace '\{server\}',$a.server -replace '\{msg\}',$a.message
        $lines += $item
    }
}

$footer = if ($S) { ($S.footer_servers -replace '\{s\}',$srvCount -replace '\{ts\}',$lastTs) } else { "servers $srvCount, last $lastTs" }
$body = ($lines -join "`n") + "`n`n" + $footer + $staleNote

$title = if ($S) { $S.title } else { 'Daily summary' }
Send-Telegram -Config $cfg -Severity summary -Title $title -Body $body
Write-Host "daily summary sent (active=$(@($active).Count))." -ForegroundColor Green
Add-Content -LiteralPath "$PSScriptRoot\daily-summary.log" -Value ("{0}  daily summary sent, active {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), @($active).Count) -Encoding UTF8

# ---------------------------------------------------------------------------
# Expire one-shot alerts.
# Diff rules report an event that happened once, so there is no condition to
# clear and they stay open forever - by 2026-11-30 some 1,728 had piled up
# since late August and buried the ones that mattered. State rules close
# themselves when the condition lifts, so they are never touched here.
# The baseline tables keep what changed and when; this only clears the inbox.
# ---------------------------------------------------------------------------
try {
    Import-Module PSSQLite -ErrorAction SilentlyContinue
    $expDays = 30
    $expCfg  = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'rules.psd1')
    $expIds  = @($expCfg.Rules | Where-Object { $_.Type -eq 'diff' } | ForEach-Object { $_.Id })
    if ($expIds.Count -gt 0) {
        $expIn   = ($expIds | ForEach-Object { "'" + $_.Replace("'","''") + "'" }) -join ','
        $expTs   = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
        $expConn = New-SQLiteConnection -DataSource (Join-Path $PSScriptRoot 'monitoring.db')
        Invoke-SqliteQuery -SQLiteConnection $expConn -Query "PRAGMA busy_timeout = 10000" | Out-Null
        $expBefore = (Invoke-SqliteQuery -SQLiteConnection $expConn -Query "SELECT COUNT(*) AS n FROM alerts WHERE state!='resolved'").n
        Invoke-SqliteQuery -SQLiteConnection $expConn -Query @"
UPDATE alerts SET state='resolved', resolved_ts='$expTs'
WHERE state!='resolved' AND rule_id IN ($expIn)
  AND ts < date('now','localtime','-$expDays days')
"@
        $expAfter = (Invoke-SqliteQuery -SQLiteConnection $expConn -Query "SELECT COUNT(*) AS n FROM alerts WHERE state!='resolved'").n
        $expConn.Close()
        $expN = $expBefore - $expAfter
        if ($expN -gt 0) {
            Add-Content -LiteralPath "$PSScriptRoot\daily-summary.log" -Value ("{0}  expired {1} one-shot alert(s) older than {2} days" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $expN, $expDays) -Encoding UTF8
        }
    }
} catch {
    Add-Content -LiteralPath "$PSScriptRoot\daily-summary.log" -Value ("{0}  alert expiry failed: {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $_.Exception.Message) -Encoding UTF8
}
