<#
    7_Update-ThreatFeed.ps1  (Step 7 - public threat intel feed -> local table)
    ------------------------------------------------------------------
    What it does:
      1) Download the AbuseIPDB blacklist (IPs reported by many operators)
      2) Load it into threat_ip, replacing the previous list atomically
      3) Record the result in collect_state so a stale feed can be alerted on

    Why a downloaded list instead of live API lookups:
      - One call a day instead of one per IP. The free tier allows 1,000
        checks a day; the servers see far more addresses than that.
      - Nothing of ours leaves the building. Only the list comes in, so the
        "no internal data exposure" constraint holds by construction.
      - Matching is a local SQL join, so rule evaluation stays fast.

    Scope:
      Our own public ranges and private networks are dropped on load, so a
      match can never be one of our own servers.

    Failure handling:
      On any failure the existing threat_ip is left untouched - a stale list
      still catches known-bad addresses. The age is written to collect_state
      and rule threat_feed_stale warns when it stops being refreshed.

    Requires:
      .env  ->  ABUSEIPDB_KEY=<key>      (free account, Account > API)

    Run:
      .\7_Update-ThreatFeed.ps1            # normal, once a day
      .\7_Update-ThreatFeed.ps1 -WhatIf    # download and report, do not write
#>
param(
    [string]$ConfigPath = "$PSScriptRoot\config.psd1",
    [int]$ConfidenceMinimum = 90,
    [switch]$WhatIf
)

$ErrorActionPreference = 'Stop'
Import-Module PSSQLite -ErrorAction Stop
. "$PSScriptRoot\Load-DotEnv.ps1"

$cfg = Import-PowerShellDataFile -Path $ConfigPath
foreach ($__cfgKey in @('DbPath', 'CredentialPath')) { if ($cfg[$__cfgKey] -and -not [IO.Path]::IsPathRooted($cfg[$__cfgKey])) { $cfg[$__cfgKey] = Join-Path (Split-Path -Parent $ConfigPath) $cfg[$__cfgKey] } }   # config.psd1 의 상대 경로 = config.psd1 폴더 기준
$db  = $cfg.DbPath

# ---- schema -------------------------------------------------------------
Invoke-SqliteQuery -DataSource $db -Query @"
CREATE TABLE IF NOT EXISTS threat_ip(
  ip TEXT PRIMARY KEY, source TEXT, score INTEGER, country TEXT, updated_ts TEXT);
CREATE INDEX IF NOT EXISTS ix_threat_ip_ip ON threat_ip(ip);
CREATE TABLE IF NOT EXISTS collect_state(k TEXT PRIMARY KEY, v TEXT);
"@ | Out-Null

# ---- key ----------------------------------------------------------------
$envmap = Import-DotEnv "$PSScriptRoot\.env"
$key = $envmap['ABUSEIPDB_KEY']
if (-not $key) {
    Write-Host "[feed] ABUSEIPDB_KEY not found in .env - nothing to do" -ForegroundColor Red
    exit 1
}

# ---- our own address space is never a threat ----------------------------
# Matches by prefix. Keep this in sync with the outbound filter in
# 2_Collect-ServerStatus.ps1.
$ownPrefix = @('220.85.109.', '112.169.8.', '211.104.139.',
               '10.', '192.168.', '127.', '169.254.') +
             (16..31 | ForEach-Object { "172.$_." })

function Test-Own($ip) {
    foreach ($p in $ownPrefix) { if ($ip.StartsWith($p)) { return $true } }
    return $false
}

# ---- download -----------------------------------------------------------
Write-Host ""
Write-Host "=== threat feed update ($(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) ==="

$rows = $null
try {
    # TLS 1.2 is not the default on older Windows builds.
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch {}

    $uri = "https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=$ConfidenceMinimum"
    $res = Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 120 `
             -Headers @{ Key = $key; Accept = 'application/json' }
    $rows = @($res.data)
    Write-Host ("downloaded : {0} addresses (confidence >= {1})" -f $rows.Count, $ConfidenceMinimum)
}
catch {
    $msg = $_.Exception.Message
    Write-Host "download FAILED -> $msg" -ForegroundColor Red
    # Deliberately leave threat_ip and last_feed_ok alone. Evaluation keeps
    # using the previous list and threat_feed_stale will warn in time.
    Invoke-SqliteQuery -DataSource $db -Query "INSERT OR REPLACE INTO collect_state VALUES('last_feed_error',@v)" `
        -SqlParameters @{ v = "$(Get-Date -Format 's') $msg" } | Out-Null
    exit 1
}

if (-not $rows -or $rows.Count -eq 0) {
    Write-Host "empty response - keeping previous list" -ForegroundColor DarkYellow
    exit 1
}

# ---- filter -------------------------------------------------------------
$keep = @()
$skipped = 0
foreach ($r in $rows) {
    $ip = "$($r.ipAddress)"
    if (-not $ip) { continue }
    if (Test-Own $ip) { $skipped++; continue }
    $keep += [pscustomobject]@{
        Ip      = $ip
        Score   = [int]$r.abuseConfidenceScore
        Country = "$($r.countryCode)"
    }
}
Write-Host ("after filter: {0} kept / {1} dropped (our own ranges)" -f $keep.Count, $skipped)

if ($WhatIf) {
    Write-Host "-WhatIf: database not modified" -ForegroundColor DarkGray
    $keep | Select-Object -First 5 | Format-Table -AutoSize
    exit 0
}

# ---- atomic replace -----------------------------------------------------
# Staging table first, then swap inside one transaction. A crash halfway
# through must not leave us with half a list.
$now  = (Get-Date).ToString('s')
$conn = New-SQLiteConnection -DataSource $db
try {
    Invoke-SqliteQuery -SQLiteConnection $conn -Query "DROP TABLE IF EXISTS threat_ip_new" | Out-Null
    Invoke-SqliteQuery -SQLiteConnection $conn -Query @"
CREATE TABLE threat_ip_new(
  ip TEXT PRIMARY KEY, source TEXT, score INTEGER, country TEXT, updated_ts TEXT)
"@ | Out-Null

    $tx = $conn.BeginTransaction()
    try {
        foreach ($k in $keep) {
            Invoke-SqliteQuery -SQLiteConnection $conn `
                -Query "INSERT OR REPLACE INTO threat_ip_new VALUES(@i,'abuseipdb',@s,@c,@t)" `
                -SqlParameters @{ i = $k.Ip; s = $k.Score; c = $k.Country; t = $now } | Out-Null
        }
        $tx.Commit()
    } catch {
        $tx.Rollback()
        throw
    }

    $tx2 = $conn.BeginTransaction()
    try {
        Invoke-SqliteQuery -SQLiteConnection $conn -Query "DROP TABLE IF EXISTS threat_ip" | Out-Null
        Invoke-SqliteQuery -SQLiteConnection $conn -Query "ALTER TABLE threat_ip_new RENAME TO threat_ip" | Out-Null
        Invoke-SqliteQuery -SQLiteConnection $conn -Query "CREATE INDEX IF NOT EXISTS ix_threat_ip_ip ON threat_ip(ip)" | Out-Null
        $tx2.Commit()
    } catch {
        $tx2.Rollback()
        throw
    }

    Invoke-SqliteQuery -SQLiteConnection $conn -Query "INSERT OR REPLACE INTO collect_state VALUES('last_feed_ok',@t)" `
        -SqlParameters @{ t = $now } | Out-Null
    Invoke-SqliteQuery -SQLiteConnection $conn -Query "INSERT OR REPLACE INTO collect_state VALUES('last_feed_count',@n)" `
        -SqlParameters @{ n = "$($keep.Count)" } | Out-Null
}
finally {
    $conn.Close()
    $conn.Dispose()
}

# ---- report -------------------------------------------------------------
$total = (Invoke-SqliteQuery -DataSource $db -Query "SELECT COUNT(*) AS n FROM threat_ip").n
Write-Host ("stored     : {0} rows in threat_ip" -f $total) -ForegroundColor Green

# Immediate value check: does anything we already recorded match the feed?
$hitOut = Invoke-SqliteQuery -DataSource $db -Query @"
SELECT b.server, b.item_key, t.score, t.country
FROM baseline b JOIN threat_ip t
  ON substr(b.item_key, 1, instr(b.item_key, ':') - 1) = t.ip
WHERE b.kind = 'outbound'
"@
$hitLog = Invoke-SqliteQuery -DataSource $db -Query @"
SELECT e.server, e.src_ip, COUNT(*) AS n, t.score, t.country
FROM sec_event e JOIN threat_ip t ON e.src_ip = t.ip
WHERE e.src_ip IS NOT NULL AND e.src_ip <> ''
GROUP BY e.server, e.src_ip
"@

Write-Host ""
Write-Host ("match now  : outbound {0} / logon-failure {1}" -f @($hitOut).Count, @($hitLog).Count) `
    -ForegroundColor $(if (@($hitOut).Count + @($hitLog).Count -gt 0) { 'Yellow' } else { 'Gray' })
if (@($hitOut).Count -gt 0) { $hitOut | Format-Table -AutoSize -Wrap }
if (@($hitLog).Count -gt 0) { $hitLog | Format-Table -AutoSize -Wrap }
Add-Content -LiteralPath "$PSScriptRoot\threat-feed.log" -Value ("{0}  threat feed updated, match outbound {1} / logon-failure {2}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), @($hitOut).Count, @($hitLog).Count) -Encoding UTF8
