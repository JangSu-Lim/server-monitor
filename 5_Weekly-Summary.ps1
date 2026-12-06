<#
    5_Weekly-Summary.ps1  (weekly trend report)
    ------------------------------------------------------------------
    Daily summary answers "is anything wrong right now".
    This answers "what happened this week" - which rules keep firing,
    which servers need attention, whether collection stayed healthy.

    Sent once a week (Monday 08:00). Manual test:  .\5_Weekly-Summary.ps1
    All output text comes from messages.ko.json so this file stays ASCII.
#>
param(
    [string]$ConfigPath = "$PSScriptRoot\config.psd1",
    [string]$MsgPath    = "$PSScriptRoot\messages.ko.json",
    [int]$Days          = 7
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
$W = if ($MSG -and $MSG.weekly) { $MSG.weekly } else { $null }

function T($key, $fallback) { if ($W -and $W.$key) { $W.$key } else { $fallback } }
function Q($sql, $p = @{}) { Invoke-SqliteQuery -DataSource $db -Query $sql -SqlParameters $p }

$since = (Get-Date).AddDays(-1 * $Days).ToString('s')
$lines = @()

# ---- 1) alert volume ---------------------------------------------------
$fired = @(Q "SELECT rule_id, server, severity, ts, resolved_ts, state FROM alerts WHERE ts > @s" @{s=$since})
$nFire = @($fired).Count
$nCrit = @($fired | Where-Object { $_.severity -eq 'critical' }).Count
$nOpen = @(Q "SELECT rowid FROM alerts WHERE state='active'").Count

$lines += (T 'sec_alerts' '[ALERTS]')
$lines += ("  {0} {1}{2}  ({3} {4}{2})" -f (T 'fired' 'fired'), $nFire, (T 'unit' 'ea'), (T 'crit' 'critical'), $nCrit)
$lines += ("  {0} {1}{2}" -f (T 'still_open' 'still open'), $nOpen, (T 'unit' 'ea'))

# ---- 2) noisiest rules -------------------------------------------------
# A rule firing many times is either a real recurring problem or a bad
# threshold. Either way it is the thing worth looking at first.
$byRule = @(Q @"
SELECT rule_id, COUNT(*) AS n FROM alerts WHERE ts > @s
GROUP BY rule_id ORDER BY n DESC LIMIT 5
"@ @{s=$since})
if (@($byRule).Count -gt 0) {
    $lines += ''
    $lines += (T 'sec_top_rules' '[TOP RULES]')
    foreach ($r in $byRule) { $lines += ("  {0,-24} {1}{2}" -f $r.rule_id, $r.n, (T 'unit' 'ea')) }
}

# ---- 3) noisiest servers -----------------------------------------------
$bySrv = @(Q @"
SELECT server, COUNT(*) AS n FROM alerts WHERE ts > @s
GROUP BY server ORDER BY n DESC LIMIT 5
"@ @{s=$since})
if (@($bySrv).Count -gt 0) {
    $lines += ''
    $lines += (T 'sec_top_servers' '[TOP SERVERS]')
    foreach ($r in $bySrv) { $lines += ("  {0,-12} {1}{2}" -f $r.server, $r.n, (T 'unit' 'ea')) }
}

# ---- 4) long-standing alerts -------------------------------------------
# Anything open for days is either forgotten or waiting on someone else.
# Naming it every week is how it stops being forgotten.
$stale = @(Q @"
SELECT server, rule_id, ts FROM alerts WHERE state='active'
  AND ts < datetime('now','localtime','-2 days') ORDER BY ts
"@)
if (@($stale).Count -gt 0) {
    $lines += ''
    $lines += (T 'sec_stale' '[OPEN OVER 2 DAYS]')
    foreach ($r in $stale) {
        $ageD = [int]((Get-Date) - [datetime]$r.ts).TotalDays
        $lines += ("  {0} {1}  {2}d" -f $r.server, $r.rule_id, $ageD)
    }
}

# ---- 5) disk trend -----------------------------------------------------
$disk = @(Q @"
SELECT m.server,
       (SELECT disk_max FROM metrics WHERE server=m.server ORDER BY ts DESC LIMIT 1) AS now_pct,
       (SELECT disk_max FROM metrics WHERE server=m.server AND ts <= @s ORDER BY ts DESC LIMIT 1) AS old_pct
FROM metrics m GROUP BY m.server
"@ @{s=$since})
$moved = @($disk | Where-Object { $null -ne $_.old_pct -and [math]::Abs([double]$_.now_pct - [double]$_.old_pct) -ge 2 })
if (@($moved).Count -gt 0) {
    $lines += ''
    $lines += (T 'sec_disk' '[DISK CHANGE]')
    foreach ($r in ($moved | Sort-Object { [double]$_.now_pct - [double]$_.old_pct } -Descending)) {
        $d = [math]::Round([double]$r.now_pct - [double]$r.old_pct, 1)
        $sign = if ($d -gt 0) { '+' } else { '' }
        $lines += ("  {0}  {1}% -> {2}%  ({3}{4})" -f $r.server, $r.old_pct, $r.now_pct, $sign, $d)
    }
}

# ---- 6) collection health ----------------------------------------------
# The gap that matters is the longest one, not the average. A 13 hour hole
# on 2026-09-09 went unnoticed because nothing summarised it.
# The collection percentage below is measured on ONE server - the first
# row of the servers table - not on all eight. Surfacing which one, so
# the figure is not read as an estate-wide number (2026-10-20).
$baseSrv = (Q "SELECT code FROM servers LIMIT 1").code
$gapRows = @(Q @"
SELECT ts FROM metrics WHERE server=(SELECT code FROM servers LIMIT 1)
  AND ts > @s ORDER BY ts
"@ @{s=$since})
$maxGap = 0
for ($i = 1; $i -lt @($gapRows).Count; $i++) {
    $g = [int](([datetime]$gapRows[$i].ts) - ([datetime]$gapRows[$i-1].ts)).TotalMinutes
    if ($g -gt $maxGap) { $maxGap = $g }
}
$lines += ''
$lines += (T 'sec_health' '[COLLECTION]')
$expect = [int]($Days * 24 * 60 / 2)
$pct = if ($expect -gt 0) { [math]::Round(@($gapRows).Count / $expect * 100, 1) } else { 0 }
$lines += ("  {0} {1}{2}  ({3} {4}{2}, {5}%, {6})" -f (T 'cycles' 'cycles'), @($gapRows).Count, (T 'unit_run' 'x'), (T 'expected' 'expected'), $expect, $pct, $baseSrv)
$gapTxt = if ($maxGap -ge 60) { "{0}{1} {2}{3}" -f [int]($maxGap/60), (T 'unit_h' 'h'), ($maxGap%60), (T 'unit_m' 'm') } else { "{0}{1}" -f $maxGap, (T 'unit_m' 'm') }
$lines += ("  {0} {1}" -f (T 'max_gap' 'longest gap'), $gapTxt)

# ---- 7) audit findings -------------------------------------------------
$auditDir = Join-Path (Split-Path $db) 'audit'
if (Test-Path $auditDir) {
    $latest = Get-ChildItem $auditDir -Filter 'live_weekly_*.csv' -EA SilentlyContinue |
              Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($latest) {
        $rows = @(Import-Csv $latest.FullName -EA SilentlyContinue)
        $h = @($rows | Where-Object { $_.Severity -eq 'HIGH' }).Count
        $m = @($rows | Where-Object { $_.Severity -eq 'MED' }).Count
        $lines += ''
        $lines += (T 'sec_audit' '[AUDIT]')
        $lines += ("  {0}  HIGH {1}  MED {2}" -f $latest.LastWriteTime.ToString('MM-dd HH:mm'), $h, $m)
    }
}

$title = T 'title' 'Weekly monitoring report'
$body  = ($lines -join "`n")

Send-Telegram -Config $cfg -Severity summary -Title $title -Body $body -LabelOverride (T 'label' 'WEEKLY')
Write-Host $title -ForegroundColor Cyan
Write-Host $body
Add-Content -LiteralPath "$PSScriptRoot\weekly-summary.log" -Value ("{0}  weekly summary sent, {1} line(s)" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), @($lines).Count) -Encoding UTF8
