<#
    Backup-Monitoring.ps1
    =========================================================================
    Copies monitoring.db to a network share, verifies the copy, and keeps the
    last N copies. Runs while collection is active - it uses SQLite's online
    backup API, not a file copy.

    Why not a plain Copy-Item: the collector writes to the DB every two
    minutes. A file copy that lands mid-write produces a file that opens fine
    and fails later. BackupDatabase copies page by page and restarts if the
    source changes underneath it.

    Why verify before uploading: a corrupt backup believed to be good is
    worse than no backup. PRAGMA integrity_check runs on the local copy and
    nothing reaches the share unless it returns ok.

    Why the share path is a parameter and not in this file: the path contains
    Korean characters. Keeping it out lets this file stay pure ASCII, so it
    cannot be damaged by an editor that saves as CP949. The scheduled task
    carries the path (Task Scheduler stores arguments as UTF-16).

    IMPORTANT - the scheduled task must run as a password-logon user account,
    not SYSTEM. A SYSTEM task has no network credentials and cannot reach a
    share; it would fail every night.

    Run:
        .\Backup-Monitoring.ps1 -Share '<공유폴더 UNC 경로>'
        .\Backup-Monitoring.ps1 -Share '...' -WhatIf     # no write, no upload
        .\Backup-Monitoring.ps1 -Share '...' -Keep 30

    Exit codes:  0 ok, 1 failed (so the task result and the log agree)
#>

param(
    [Parameter(Mandatory)][string]$Share,
    [string]$DbPath       = (Join-Path $PSScriptRoot 'monitoring.db'),
    [string]$LogPath  = (Join-Path $PSScriptRoot 'backup.log'),
    [int]$Keep        = 14,
    [switch]$WhatIf
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- logging
function Write-BackupLog {
    param([string]$Text)
    $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Text
    Write-Host $line
    try { Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8 } catch { }
}

function Stop-WithFailure {
    param([string]$Reason)
    Write-BackupLog ('backup FAILED: ' + $Reason)
    exit 1
}

# ---------------------------------------------------------------- checks
if ($Keep -lt 1) { Stop-WithFailure '-Keep must be at least 1' }
if (-not (Test-Path -LiteralPath $DbPath)) { Stop-WithFailure ('source not found: ' + $DbPath) }

# The share is checked before the copy is made. A 400 MB local copy that
# cannot be uploaded is wasted work, and on a disconnected share the error
# should say so plainly.
if (-not (Test-Path -LiteralPath $Share)) {
    Stop-WithFailure 'share not reachable - check cmdkey for the share host under the task account (an interactive session reaching the share is not proof)'
}

try { Import-Module PSSQLite -ErrorAction Stop } catch { Stop-WithFailure 'PSSQLite module not available' }

$started = [Diagnostics.Stopwatch]::StartNew()
$stamp   = Get-Date -Format 'yyyyMMdd'
$tmp     = $DbPath + '.tmpbackup'
$target  = Join-Path $Share ('monitoring_' + $stamp + '.db')

# ---------------------------------------------------------------- 1) copy
if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }

$srcConn = $null
$dstConn = $null
try {
    $srcConn = New-SQLiteConnection -DataSource $DbPath
    $dstConn = New-SQLiteConnection -DataSource $tmp
    $srcConn.BackupDatabase($dstConn, 'main', 'main', -1, $null, 0)
}
catch {
    $why = $_.Exception.Message
    if ($dstConn) { try { $dstConn.Close() } catch { } }
    if ($srcConn) { try { $srcConn.Close() } catch { } }
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    Stop-WithFailure ('online backup failed - ' + $why)
}
finally {
    if ($dstConn) { try { $dstConn.Close() } catch { } }
    if ($srcConn) { try { $srcConn.Close() } catch { } }
}

if (-not (Test-Path -LiteralPath $tmp)) { Stop-WithFailure 'copy was not created' }
$bytes = (Get-Item -LiteralPath $tmp).Length
$mb    = [math]::Round($bytes / 1MB, 1)

# ---------------------------------------------------------------- 2) verify
# Nothing reaches the share before these pass.
try {
    $chk = (Invoke-SqliteQuery -DataSource $tmp -Query 'PRAGMA integrity_check').integrity_check
}
catch {
    $why = $_.Exception.Message
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    Stop-WithFailure ('copy could not be opened - ' + $why)
}
if ("$chk" -ne 'ok') {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    Stop-WithFailure ('integrity_check said: ' + $chk)
}

# A structurally valid but empty file would also pass integrity_check, so
# check that the tables the monitor depends on actually carry rows.
foreach ($t in @('alerts', 'baseline', 'baseline_change', 'servers')) {
    $n = 0
    try { $n = [int](Invoke-SqliteQuery -DataSource $tmp -Query ("SELECT COUNT(*) AS n FROM [" + $t + "]")).n } catch { }
    if ($n -lt 1) {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        Stop-WithFailure ('table ' + $t + ' is empty in the copy')
    }
}

if ($WhatIf) {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    Write-BackupLog ('[preview] copy verified, {0} MB - nothing uploaded' -f $mb)
    exit 0
}

# ---------------------------------------------------------------- 3) upload
try {
    Copy-Item -LiteralPath $tmp -Destination $target -Force
}
catch {
    $why = $_.Exception.Message
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    Stop-WithFailure ('upload failed - ' + $why)
}
Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue

# Confirm the uploaded file is the size we sent. A share that silently
# truncates is better found here than on the day it is needed.
$up = Get-Item -LiteralPath $target -ErrorAction SilentlyContinue
if (-not $up) { Stop-WithFailure 'uploaded file not found on the share' }
if ($up.Length -ne $bytes) {
    Stop-WithFailure ('uploaded size differs: sent {0} got {1}' -f $bytes, $up.Length)
}

# ---------------------------------------------------------------- 4) keep N
# Retention runs only after a successful upload. A failed run must never
# delete yesterday's good copy.
$kept    = 0
$removed = 0
try {
    $all = @(Get-ChildItem -LiteralPath $Share -Filter 'monitoring_*.db' -File -ErrorAction Stop |
             Sort-Object Name -Descending)
    $kept = [Math]::Min($all.Count, $Keep)
    if ($all.Count -gt $Keep) {
        foreach ($old in ($all | Select-Object -Skip $Keep)) {
            try { Remove-Item -LiteralPath $old.FullName -Force -ErrorAction Stop; $removed++ }
            catch { Write-BackupLog ('  could not delete ' + $old.Name + ' - ' + $_.Exception.Message) }
        }
    }
}
catch {
    Write-BackupLog ('  retention skipped - ' + $_.Exception.Message)
}

$started.Stop()
Write-BackupLog ('backup ok, {0} MB in {1:N1}s, {2} kept, {3} removed' -f `
    $mb, $started.Elapsed.TotalSeconds, $kept, $removed)
exit 0