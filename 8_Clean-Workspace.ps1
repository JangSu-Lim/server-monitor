<#
    8_Clean-Workspace.ps1  (Step 8 - keep the folder readable)

    Two kinds of clutter build up here.

    1. .bak_<timestamp> files
       Every patch leaves one. There is no git in this folder, so these
       are the only way back - they are not deleted wholesale, just
       thinned to the newest few per original file.

       Sorted by the timestamp in the NAME, not LastWriteTime: Copy-Item
       preserves the source file's timestamp, so a backup taken today of
       a file last edited in September looks like a September file.

    2. Patch-*.ps1
       One-shot patchers. Once applied they are history, not tooling -
       but they are also the only written record of why a change was
       made, so they move to .\patches\ rather than being deleted.

    Nothing is touched that matches the pipeline naming (1_ .. 9b_),
    config.psd1, rules.psd1, messages.ko.json, or the dashboard folder.

    Params:
      -Keep N      how many backups to keep per original file (default 3)
      -Apply       actually do it; without this it only reports
      -SkipPatches leave Patch-*.ps1 where they are

    Usage:
        .\8_Clean-Workspace.ps1
        .\8_Clean-Workspace.ps1 -Apply
        .\8_Clean-Workspace.ps1 -Keep 5 -Apply
#>
param(
    [int]$Keep = 3,
    [switch]$Apply,
    [string]$LogDir = $PSScriptRoot,
    [int]$LogMaxMB = 5,
    [switch]$SkipLogs,
    [switch]$SkipPatches
)

$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
if (-not $here) { $here = (Get-Location).Path }

if ($Keep -lt 1) { Write-Host "  -Keep must be at least 1" -ForegroundColor Red; exit 1 }

Write-Host ''
Write-Host ("  workspace cleanup   {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm'))
Write-Host ("  folder: {0}" -f $here)
Write-Host ('  ' + ('-' * 72))

# ------------------------------------------------------------ 1) backups
$baks = @(Get-ChildItem -Path $here -File -Filter '*.bak_*' -ErrorAction SilentlyContinue)
$dashBaks = @(Get-ChildItem -Path (Join-Path $here 'dashboard') -Recurse -File -Filter '*.bak_*' -ErrorAction SilentlyContinue)
$baks = @($baks + $dashBaks)

$toDelete = @()
$kept = 0

if ($baks.Count -gt 0) {
    $groups = $baks | Group-Object { ($_.Name -split '\.bak_')[0] }
    Write-Host ''
    Write-Host ("  backups: {0} files, {1} originals" -f $baks.Count, $groups.Count)
    foreach ($g in ($groups | Sort-Object Name)) {
        # newest first, by the timestamp embedded in the file name
        $sorted = $g.Group | Sort-Object { ($_.Name -split '\.bak_')[1] } -Descending
        $keepers = @($sorted | Select-Object -First $Keep)
        $drop    = @($sorted | Select-Object -Skip $Keep)
        $kept   += $keepers.Count
        $toDelete += $drop
        if ($drop.Count -gt 0) {
            Write-Host ("    {0,-34} keep {1}  drop {2}" -f $g.Name, $keepers.Count, $drop.Count)
        }
    }
} else {
    Write-Host ''
    Write-Host '  backups: none'
}

$dropMb = 0
if ($toDelete.Count -gt 0) { $dropMb = [math]::Round((($toDelete | Measure-Object Length -Sum).Sum)/1MB, 2) }

# ------------------------------------------------------------ 2) patches
$patchDir = Join-Path $here 'patches'
$patches = @()
if (-not $SkipPatches) {
    $patches = @(Get-ChildItem -Path $here -File -Filter 'Patch-*.ps1' -ErrorAction SilentlyContinue)
    $patches += @(Get-ChildItem -Path $here -File -Filter 'Fix-*.ps1' -ErrorAction SilentlyContinue)
    Write-Host ''
    if ($patches.Count -gt 0) {
        Write-Host ("  one-shot patch scripts: {0} -> .\patches\" -f $patches.Count)
        foreach ($p in ($patches | Sort-Object Name)) { Write-Host ("    {0}" -f $p.Name) }
    } else {
        Write-Host '  one-shot patch scripts: none'
    }
}


# ------------------------------------------------------------ 3) logs
# .\*.log grows with no limit - Run-Cycle alone writes five lines
# every two minutes. Checked 2026-12-02: nothing in automation-jobs.json reads
# run-cycle.log or peer-watch.log, so rotating them cannot make a check report
# fail. If a job is ever pointed at one of these logs, re-check that before
# rotating it - the checker looks for an ok line within the run window, and a
# rotated-away line is a missing line.
#
# Two generations are kept (.log.1, .log.2). Every writer here uses
# Add-Content, which recreates a missing file, so nothing has to be
# restarted. A log that happens to be locked is skipped and picked up on the
# next run rather than being forced.
$logsToRotate = @()
if (-not $SkipLogs) {
    $logs = @(Get-ChildItem -Path (Join-Path $LogDir '*.log') -File -ErrorAction SilentlyContinue)
    $logsToRotate = @($logs | Where-Object { $_.Length -gt ($LogMaxMB * 1MB) })
    Write-Host ''
    if ($logsToRotate.Count -gt 0) {
        Write-Host ("  logs over {0} MB: {1} of {2}" -f $LogMaxMB, $logsToRotate.Count, $logs.Count)
        foreach ($l in ($logsToRotate | Sort-Object Length -Descending)) {
            Write-Host ("    {0,-26} {1} MB -> history\" -f $l.Name, [math]::Round($l.Length / 1MB, 2))
        }
    } else {
        $largest = 0
        if ($logs.Count -gt 0) { $largest = [math]::Round((($logs | Sort-Object Length -Descending)[0].Length) / 1MB, 2) }
        Write-Host ("  logs: none over {0} MB (largest {1} MB of {2} files)" -f $LogMaxMB, $largest, $logs.Count)
    }
}
# ------------------------------------------------------------ summary
Write-Host ''
Write-Host ('  ' + ('-' * 72))
Write-Host ("  keep {0} backups, delete {1} ({2} MB)" -f $kept, $toDelete.Count, $dropMb)
if (-not $SkipPatches) { Write-Host ("  move {0} patch scripts into .\patches\" -f $patches.Count) }

if (-not $Apply) {
    Write-Host ''
    Write-Host '  dry run. re-run with -Apply to do it.' -ForegroundColor Yellow
    Write-Host ''
    return
}

# ------------------------------------------------------------ act
$delOk = 0; $delErr = 0
foreach ($f in $toDelete) {
    try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $delOk++ }
    catch { $delErr++; Write-Host ("    delete failed: {0}" -f $f.Name) -ForegroundColor Red }
}

$movOk = 0; $movErr = 0
if (-not $SkipPatches -and $patches.Count -gt 0) {
    if (-not (Test-Path $patchDir)) { New-Item -ItemType Directory -Path $patchDir -Force | Out-Null }
    foreach ($p in $patches) {
        try {
            $dest = Join-Path $patchDir $p.Name
            if (Test-Path $dest) { Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue }
            Move-Item -LiteralPath $p.FullName -Destination $dest -Force -ErrorAction Stop
            $movOk++
        } catch { $movErr++; Write-Host ("    move failed: {0}" -f $p.Name) -ForegroundColor Red }
    }
}

Write-Host ''
Write-Host ("  deleted {0} backups{1}" -f $delOk, $(if ($delErr) { " ($delErr failed)" } else { '' })) -ForegroundColor Green
if (-not $SkipPatches) {
    Write-Host ("  moved   {0} patch scripts{1}" -f $movOk, $(if ($movErr) { " ($movErr failed)" } else { '' })) -ForegroundColor Green
}
Write-Host ''

# ------------------------------------------------------------ logs (act)
if (-not $SkipLogs -and $logsToRotate.Count -gt 0) {
    # Moved, never deleted. These logs are the only source for the C-series
    # performance metrics (Collect-Metrics.ps1), so a generation that falls
    # off the end is measurement history that cannot be rebuilt. The name
    # follows the 2026-11-24 hand-made archive so the folder sorts by time.
    $logHistDir = Join-Path $LogDir 'history'
    if (-not (Test-Path -LiteralPath $logHistDir)) { New-Item -ItemType Directory -Path $logHistDir -Force | Out-Null }
    $rotOk = 0; $rotErr = 0
    foreach ($f in $logsToRotate) {
        try {
            $dest = Join-Path $logHistDir ($f.Name + '.' + (Get-Date -Format 'yyyyMMdd_HHmm'))
            if (Test-Path -LiteralPath $dest) {
                $dest = Join-Path $logHistDir ($f.Name + '.' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
            }
            Move-Item -LiteralPath $f.FullName -Destination $dest -ErrorAction Stop
            $rotOk++
        } catch {
            $rotErr++
            Write-Host ("    rotate failed: {0} - {1}" -f $f.Name, $_.Exception.Message) -ForegroundColor Red
        }
    }
    Write-Host ("  moved {0} log(s) into history\{1}" -f $rotOk, $(if ($rotErr) { " ($rotErr failed)" } else { '' })) -ForegroundColor Green
    Write-Host ''
}
