<#
    Backup-SecLogArchive.ps1
    =========================================================================
    Copies .\seclog-archive to a network share. Add-only: a file
    that already exists on the share with the same size is skipped, and
    nothing on the share is ever deleted.

    Why this exists: A_Archive-SecLog.ps1 collects the servers' security
    logs and then clears the sealed originals on the servers, so this
    monitoring PC holds the only copy. A single disk failure would lose the
    whole security-log history.

    Why add-only and never a mirror: a mirror would propagate a local
    deletion to the share. Since the share holds the only other copy, a
    mirror turns one accident into total loss. Retention on the share is a
    deliberate manual decision, not something this script does.

    Why name+size and not timestamp: archive files are written once and
    never edited. SMB timestamps drift between filesystems, so comparing
    them re-uploads gigabytes for no reason. A differing size means the
    previous upload was cut short and the file is sent again.

    IMPORTANT - the archive contains personal data. The CSV columns are
    Time, Id, LogonType, Account, SourceIP, Process. Account names and
    source addresses are in there. Only put this on a share whose read
    access is known and intended. Never upload the contents to Notion.

    IMPORTANT - the scheduled task must run as a password-logon user
    account, not SYSTEM. A SYSTEM task has no network credentials and
    cannot reach a share; it would fail every time.

    Run:
        .\Backup-SecLogArchive.ps1 -Share '<공유폴더 UNC 경로>'
        .\Backup-SecLogArchive.ps1 -Share '...' -WhatIf     # list only
        .\Backup-SecLogArchive.ps1 -Share '...' -MaxMB 500  # cap one run

    Exit codes:  0 ok, 1 failed (so the task result and the log agree)
#>

param(
    [Parameter(Mandatory)][string]$Share,
    [string]$SourceDir = (Join-Path $PSScriptRoot 'seclog-archive'),
    [string]$SubDir    = 'seclog-archive',
    [string]$LogPath   = (Join-Path $PSScriptRoot 'seclog-backup.log'),
    [int]$MaxMB        = 0,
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
    Write-BackupLog ('seclog backup FAILED: ' + $Reason)
    exit 1
}

# ---------------------------------------------------------------- checks
if (-not (Test-Path -LiteralPath $SourceDir)) { Stop-WithFailure ('source not found: ' + $SourceDir) }

# The share is checked first. On a disconnected share the error should say
# so plainly instead of failing later on the first copy.
if (-not (Test-Path -LiteralPath $Share)) {
    Stop-WithFailure 'share not reachable - check cmdkey for the share host under the task account (an interactive session reaching the share is not proof)'
}

$dest = Join-Path $Share $SubDir
if (-not (Test-Path -LiteralPath $dest)) {
    if ($WhatIf) {
        Write-BackupLog ('[preview] destination folder would be created: ' + $dest)
    }
    else {
        # New-Item has no -LiteralPath (only -Path), and -Path would read
        # [ ] in a folder name as a wildcard. The .NET call takes the string
        # exactly as given. These paths are absolute, so the working-folder
        # trap in chapter 11 does not apply.
        try { [void][IO.Directory]::CreateDirectory($dest) }
        catch { Stop-WithFailure ('could not create destination - ' + $_.Exception.Message) }
    }
}

$started = [Diagnostics.Stopwatch]::StartNew()

# ---------------------------------------------------------------- compare
$src = @(Get-ChildItem -LiteralPath $SourceDir -File -Recurse -ErrorAction SilentlyContinue)
if ($src.Count -lt 1) { Stop-WithFailure ('no files under ' + $SourceDir) }

# One listing of the destination, keyed by path relative to the root, so
# the comparison does not hit the network once per file.
$have = @{}
if (Test-Path -LiteralPath $dest) {
    foreach ($f in @(Get-ChildItem -LiteralPath $dest -File -Recurse -ErrorAction SilentlyContinue)) {
        $rel = $f.FullName.Substring($dest.Length).TrimStart('\')
        $have[$rel] = $f.Length
    }
}

$todo    = New-Object System.Collections.ArrayList
$skipped = 0
foreach ($f in $src) {
    $rel = $f.FullName.Substring($SourceDir.Length).TrimStart('\')
    if ($have.ContainsKey($rel) -and $have[$rel] -eq $f.Length) { $skipped++; continue }
    [void]$todo.Add([pscustomobject]@{ Rel = $rel; Full = $f.FullName; Bytes = $f.Length })
}
$todo = @($todo | Sort-Object Bytes)   # small files first, so a cut-off run still makes progress

$totalMB = [math]::Round((($todo | Measure-Object Bytes -Sum).Sum) / 1MB, 1)
Write-BackupLog ('{0} files on disk, {1} already on the share, {2} to send ({3} MB)' -f `
    $src.Count, $skipped, $todo.Count, $totalMB)

if ($todo.Count -lt 1) {
    $started.Stop()
    Write-BackupLog ('seclog backup ok, nothing to send, {0} files already there' -f $skipped)
    exit 0
}

if ($WhatIf) {
    foreach ($t in $todo) { Write-BackupLog ('  [preview] {0}  {1} MB' -f $t.Rel, [math]::Round($t.Bytes / 1MB, 1)) }
    $started.Stop()
    Write-BackupLog ('[preview] {0} files / {1} MB would be sent - nothing written' -f $todo.Count, $totalMB)
    exit 0
}

# ---------------------------------------------------------------- send
$sent      = 0
$sentBytes = 0
$failed    = 0
foreach ($t in $todo) {

    if ($MaxMB -gt 0 -and ($sentBytes / 1MB) -ge $MaxMB) {
        Write-BackupLog ('  stopping early: -MaxMB {0} reached, {1} files left for the next run' -f $MaxMB, ($todo.Count - $sent))
        break
    }

    $target = Join-Path $dest $t.Rel
    $parent = Split-Path $target -Parent
    if (-not (Test-Path -LiteralPath $parent)) {
        try { [void][IO.Directory]::CreateDirectory($parent) } catch { }
    }

    try {
        Copy-Item -LiteralPath $t.Full -Destination $target -Force -ErrorAction Stop
    }
    catch {
        $failed++
        Write-BackupLog ('  send failed: ' + $t.Rel + ' - ' + $_.Exception.Message)
        continue
    }

    # Confirm the uploaded size. A share that silently truncates is better
    # found here than on the day the archive is needed.
    $up = Get-Item -LiteralPath $target -ErrorAction SilentlyContinue
    if (-not $up -or $up.Length -ne $t.Bytes) {
        $failed++
        Write-BackupLog ('  size mismatch: {0} sent {1} got {2} - removing the partial copy' -f `
            $t.Rel, $t.Bytes, $(if ($up) { $up.Length } else { 0 }))
        try { Remove-Item -LiteralPath $target -Force -ErrorAction Stop } catch { }
        continue
    }

    $sent++
    $sentBytes += $t.Bytes
}

$started.Stop()
$sentMB = [math]::Round($sentBytes / 1MB, 1)

# Total size now on the share, for the log only.
$onShare = 0
try { $onShare = (Get-ChildItem -LiteralPath $dest -File -Recurse -ErrorAction Stop | Measure-Object Length -Sum).Sum } catch { }
$onShareGB = [math]::Round($onShare / 1GB, 2)

if ($failed -gt 0) {
    Stop-WithFailure ('{0} of {1} files could not be sent ({2} ok, {3} MB, {4:N1}s)' -f `
        $failed, $todo.Count, $sent, $sentMB, $started.Elapsed.TotalSeconds)
}

Write-BackupLog ('seclog backup ok, {0} files, {1} MB in {2:N1}s, {3} GB on the share' -f `
    $sent, $sentMB, $started.Elapsed.TotalSeconds, $onShareGB)
exit 0