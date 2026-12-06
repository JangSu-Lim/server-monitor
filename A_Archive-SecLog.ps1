<#
    A_Archive-SecLog.ps1   (security log archiving)

    Why this exists
      The Security log on every server is Circular: when it fills, the
      oldest events are overwritten and gone. WEBSRV, the public web
      server, churns fastest and kept about a week - the 10/22
      investigation traced two months of connections from one address,
      and the same question about WEBSRV could not have been answered.

      Each server now seals its log instead of overwriting (AutoBackup).
      This collects the sealed files, converts them to CSV, and keeps
      the original .evtx compressed alongside.

    2026-11-10 rewrite - the first real 512 MB file exposed three things
      1. Copy-Item -FromSession moved the raw .evtx over WinRM. Slow,
         and a 4 GB file would be far worse. Now the server zips it
         first; evtx compresses to roughly a tenth.
      2. Get-WinEvent piped into Export-Csv built the whole result in
         memory before writing a byte. Now it streams through a
         StreamWriter, so memory stays flat and the file grows as it
         goes.
      3. Nothing was visible while it ran - no way to tell working from
         hung. Now progress is logged every 20k events.

    How it works
      1. Windows seals a full log as Archive-Security-<stamp>.evtx.
         On top of that this seals once a month regardless - a 16 GB log
         would otherwise take about eight months to fill, producing one
         huge conversion and months of events in a single CSV.
      2. Weekly (Sunday 02:00) this zips each sealed file on the server,
         pulls the zip, expands it, converts to CSV, and appends to one
         CSV per server per month
      3. The server's copy is removed only after both the CSV and the
         kept zip are in place

      -NoSeal skips step 1's monthly seal and only collects what is
      already sealed.

    Why CSV as well as evtx
      .evtx files cannot be merged - there is no supported way to join
      them and a hand-stitched file will not open. CSV appends forever,
      so a month of events ends up in one searchable file. The evtx
      originals stay for anything CSV cannot answer.

    Fields
      Time, Id, LogonType, Account, SourceIP, Process

      Read from the event XML by name, not by Properties[n] - the index
      of a field differs between event IDs, so position-based reads put
      the wrong value in the column.

      Process is NewProcessName from 4688, which is two thirds of the
      volume on WEBSRV - "what ran, and when". SourceIP is empty for local
      and service logons; on the first 512 MB file only 3.9% of rows had
      one, and those are exactly the rows an investigation wants.

      The formatted message is not kept. Building it cost 5.7 ms per
      event - 49 minutes for half a million - and 300 characters of
      English prose answers less than these six columns do.

    The task must run as a named user: cred.xml can only be decrypted by
    the account that wrote it, so SYSTEM cannot open the sessions.
    (2026-11-07: registered as SYSTEM, sat at 267009 writing nothing.)

    Params
      -Setup         switch the servers to AutoBackup (run once)
      -RegisterTask  create the scheduled task
      -Only <code>   collect from one server
      -NoSeal        do not seal; collect only what is already sealed
      -WhatIf        report what would be collected, change nothing

    Usage:
        .\A_Archive-SecLog.ps1 -Setup
        .\A_Archive-SecLog.ps1 -RegisterTask
        .\A_Archive-SecLog.ps1 -WhatIf
        .\A_Archive-SecLog.ps1 -Only WEBSRV
#>
param(
    [switch]$Setup,
    [switch]$RegisterTask,
    [string]$Only,
    [switch]$NoSeal,
    [switch]$WhatIf
)

$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
if (-not $here) { $here = (Get-Location).Path }

$cfg  = Import-PowerShellDataFile -Path "$here\config.psd1"
foreach ($__cfgKey in @('DbPath', 'CredentialPath')) { if ($cfg[$__cfgKey] -and -not [IO.Path]::IsPathRooted($cfg[$__cfgKey])) { $cfg[$__cfgKey] = Join-Path (Split-Path -Parent "$here\config.psd1") $cfg[$__cfgKey] } }   # config.psd1 의 상대 경로 = config.psd1 폴더 기준
$cred = Import-Clixml $cfg.CredentialPath

$root    = Join-Path (Split-Path -Parent $cfg.DbPath) 'seclog-archive'
$workDir = Join-Path $root '_work'

# 2026-11-16: how many files this run was supposed to fold. Compared with
# $totalFiles in the summary - if fewer came through, the completion line is
# not written, so 6_Check-Automation.ps1 cannot call a partial run healthy.
$totalExpected = 0
foreach ($d in $root, $workDir) {
    if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}

$logFile = Join-Path (Split-Path -Parent $cfg.DbPath) 'seclog-archive.log'
function Log($m) {
    Add-Content -Path $logFile -Value ("{0}  {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m)
    Write-Host ("  {0}" -f $m)
}

Write-Host ''
Write-Host ("  seclog archive   {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm'))
Write-Host ("  store: {0}" -f $root)
Write-Host ('  ' + ('-' * 72))

# ------------------------------------------------------------ register
if ($RegisterTask) {
    $ps   = "$PSHOME\powershell.exe"
    $me   = Join-Path $here 'A_Archive-SecLog.ps1'
    $name = 'ServerMon-SecLogArchive'

    $who = Get-Credential -UserName $env:USERNAME -Message 'Account to run the archive task as'
    if (-not $who) { Write-Host '  cancelled' -ForegroundColor Yellow; return }

    try {
        $a = New-ScheduledTaskAction -Execute $ps -WorkingDirectory $here `
             -Argument ("-NoProfile -ExecutionPolicy Bypass -File `"$me`"")
        $t = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At '02:00'
        $g = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 6) -StartWhenAvailable

        Register-ScheduledTask -TaskName $name -Action $a -Trigger $t -Settings $g `
            -User $who.UserName -Password $who.GetNetworkCredential().Password `
            -RunLevel Highest -Description 'collect sealed Security logs from all servers' `
            -Force -ErrorAction Stop | Out-Null

        $reg = Get-ScheduledTask -TaskName $name
        Log ("task registered: {0} as {1} ({2})" -f $name, $reg.Principal.UserId, $reg.Principal.LogonType)
        if ($reg.Principal.LogonType -ne 'Password') {
            Write-Host '  WARNING: logon type is not Password - it will not run' -ForegroundColor Red
            Write-Host '  while logged off. Fix it in Task Scheduler.' -ForegroundColor Red
        }
    } catch {
        Log ("task FAILED {0}: {1}" -f $name, $_.Exception.Message)
    }
    Write-Host ''
    Write-Host '  runs every Sunday 02:00 for all eight servers.' -ForegroundColor Green
    Write-Host ''
    return
}

# ------------------------------------------------------------ setup
if ($Setup) {
    # wevtutil cannot do this over a remoting session - "sl" goes through
    # RPC and comes back "RPC server is unavailable" even though "gl"
    # reads fine. The .NET EventLogConfiguration class writes directly.
    # WEBSRV reports an access error while still applying the change, so
    # the result is always re-read rather than trusted.
    Write-Host ''
    Write-Host '  switching Security logs to AutoBackup'
    $ok = 0; $bad = 0
    foreach ($t in $cfg.Servers) {
        try {
            $r = Invoke-Command -ComputerName $t.Host -Credential $cred -ErrorAction Stop -ScriptBlock {
                $err = ''
                try {
                    $s = New-Object System.Diagnostics.Eventing.Reader.EventLogSession
                    $c = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration 'Security', $s
                    if ($c.LogMode -ne 'AutoBackup') { $c.LogMode = 'AutoBackup'; $c.SaveChanges() }
                } catch { $err = $_.Exception.Message }
                $n = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration 'Security',
                     (New-Object System.Diagnostics.Eventing.Reader.EventLogSession)
                [pscustomobject]@{
                    Mode   = "$($n.LogMode)"
                    SizeGB = [math]::Round($n.MaximumSizeInBytes/1GB,1)
                    FreeGB = [math]::Round((Get-PSDrive C).Free/1GB)
                    Err    = $err
                }
            }
            if ("$($r.Mode)" -eq 'AutoBackup') {
                $ok++
                Log ("setup {0,-12} AutoBackup / {1} GB / C free {2} GB" -f $t.Code, $r.SizeGB, $r.FreeGB)
            } else {
                $bad++
                Log ("setup {0,-12} STILL {1} - {2}" -f $t.Code, $r.Mode, $(if ($r.Err) { $r.Err } else { 'no error reported' }))
            }
        } catch {
            $bad++
            Log ("setup {0,-12} FAILED: {1}" -f $t.Code, $_.Exception.Message)
        }
    }
    Write-Host ''
    Write-Host ("  {0} of {1} on AutoBackup" -f $ok, @($cfg.Servers).Count)
    if ($bad -gt 0) {
        Write-Host '  servers still on Circular keep overwriting - set them by hand:' -ForegroundColor Red
        Write-Host '  Event Viewer > Security > Properties > Archive the log when full' -ForegroundColor Red
    }
    Write-Host ''
    Write-Host '  NOTE: raising the maximum size does not resize the file in use.' -ForegroundColor Yellow
    Write-Host '  The new size applies once the log is sealed or cleared.' -ForegroundColor Yellow
    Write-Host ''
    return
}

# ------------------------------------------------------------ helper
function Convert-EvtxToCsv {
    param([string]$EvtxPath, [string]$CsvPath)

    # Streams straight to disk. The first version piped Get-WinEvent into
    # Export-Csv, which holds every row in memory and writes nothing until
    # the end - on a 512 MB log that is half a million rows and no sign of
    # progress.
    #
    # 2026-11-10, second pass: that first stream took 49 minutes for
    # 519,887 events (5.7 ms each). Almost all of it was FormatDescription(),
    # which assembles the human-readable message - expensive, and we kept
    # only 300 characters of it.
    #
    # The message is dropped. What an investigation actually needs is when,
    # what event, which account, from where, and - for 4688, two thirds of
    # the volume - which executable. Those come straight out of the XML.
    $new = -not (Test-Path $CsvPath)
    $sw  = New-Object IO.StreamWriter($CsvPath, $true, [Text.UTF8Encoding]::new($true))
    $rd  = $null
    $n = 0
    try {
        if ($new) { $sw.WriteLine('"Time","Id","LogonType","Account","SourceIP","Process"') }

        $q  = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery(
                 $EvtxPath, [System.Diagnostics.Eventing.Reader.PathType]::FilePath)
        $rd = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q)

        while ($true) {
            $e = $rd.ReadEvent()
            if (-not $e) { break }
            try {
                # Read the Data nodes once into a hashtable rather than
                # filtering the collection per field.
                $x = [xml]$e.ToXml()
                $d = @{}
                foreach ($nd in $x.Event.EventData.Data) {
                    if ($nd.Name) { $d[$nd.Name] = [string]$nd.'#text' }
                }

                $f = @(
                    $e.TimeCreated.ToString('s')
                    "$($e.Id)"
                    $d['LogonType']
                    $d['TargetUserName']
                    $d['IpAddress']
                    $d['NewProcessName']
                ) | ForEach-Object {
                    $v = [string]$_
                    # '-' is how Windows writes "not applicable here".
                    if ($v -eq '-') { $v = '' }
                    '"' + ($v -replace '"', '""') + '"'
                }

                $sw.WriteLine($f -join ',')
                $n++
                if ($n % 50000 -eq 0) {
                    $sw.Flush()
                    Write-Host ("    ... {0:N0} events" -f $n)
                }
            } catch {} finally { $e.Dispose() }
        }
    } finally {
        $sw.Flush(); $sw.Close(); $sw.Dispose()
        # The reader keeps a handle on the .evtx. Without disposing it the
        # next step - zipping or deleting that same file - fails with
        # "being used by another process", and the handle is only released
        # when the whole PowerShell session ends. (2026-11-10)
        if ($rd) { $rd.Dispose(); $rd = $null }
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    }
    return $n
}

# ------------------------------------------------------------ collect
$targets = @($cfg.Servers)
if ($Only) {
    $targets = @($cfg.Servers | Where-Object { $_.Code -eq $Only })
    if ($targets.Count -eq 0) { Write-Host ("  unknown server: {0}" -f $Only) -ForegroundColor Red; exit 1 }
}

$totalFiles = 0
$totalMb = 0

foreach ($t in $targets) {
    $code = $t.Code
    $sess = $null
    try {
        $sess = New-PSSession -ComputerName $t.Host -Credential $cred -ErrorAction Stop
    } catch {
        Log ("{0,-12} session failed: {1}" -f $code, $_.Exception.Message)
        continue
    }

    try {
        $srvDir = Join-Path $root $code
        if (-not (Test-Path $srvDir)) { New-Item -ItemType Directory -Path $srvDir -Force | Out-Null }

        # Names already folded into a CSV. Without this, a file left on
        # the server by a failed step is collected again next run and its
        # events land in the CSV twice. It also records which months have
        # been sealed, which is what the monthly seal below checks.
        $manifest = Join-Path $srvDir 'processed.txt'
        $done = @()
        if (Test-Path $manifest) { $done = @(Get-Content $manifest -ErrorAction SilentlyContinue) }

        # Seal once a month even when the log is nowhere near full.
        #
        # Waiting for a 16 GB log to fill would mean one sealed file every
        # eight months or so: a single enormous conversion, and months of
        # events sitting in one CSV. Monthly keeps each batch small, each
        # CSV to its own month, and the archive moving steadily.
        #
        # Sealing writes the current log to an Archive- file and starts a
        # fresh one - nothing is lost, and this run collects it below.
        #
        # The guard reads the manifest, not the server: a sealed file is
        # deleted once collected, so checking the server would seal again
        # the following week.
        $tag = Get-Date -Format 'yyyyMM'
        $sealName = "Archive-Security-monthly-$tag.evtx"
        if (-not $NoSeal -and -not $WhatIf -and ($done -notcontains $sealName)) {
            $sealed = Invoke-Command -Session $sess -ArgumentList $sealName -ScriptBlock {
                param($name)
                $dir = 'C:\Windows\System32\winevt\Logs'
                $to  = Join-Path $dir $name
                if (Test-Path $to) { return 'already sealed, not yet collected' }
                $l = Get-WinEvent -ListLog Security
                if ($l.RecordCount -lt 1000) { return "only $($l.RecordCount) records - skipped" }
                wevtutil cl Security /bu:"$to" 2>&1 | Out-Null
                if (Test-Path $to) {
                    "sealed {0} MB" -f [math]::Round((Get-Item $to).Length/1MB)
                } else { 'seal failed' }
            }
            Log ("{0,-12} monthly seal: {1}" -f $code, $sealed)
        }

        $files = @(Invoke-Command -Session $sess -ScriptBlock {
            Get-ChildItem 'C:\Windows\System32\winevt\Logs' -Filter 'Archive-Security-*.evtx' -ErrorAction SilentlyContinue |
                Select-Object Name, FullName, Length, LastWriteTime
        })
        if ($files.Count -eq 0) { Log ("{0,-12} nothing sealed yet" -f $code); continue }

        $mb = [math]::Round((($files | Measure-Object Length -Sum).Sum)/1MB, 1)
        Log ("{0,-12} {1} sealed file(s), {2} MB" -f $code, $files.Count, $mb)
        if ($WhatIf) { $totalFiles += $files.Count; $totalMb += $mb; continue }

        # Files already in processed.txt are not folded again - the loop
        # below only retries deleting them - so they are not expected.
        $totalExpected += @($files | Where-Object { $done -notcontains $_.Name }).Count

        foreach ($f in $files) {
            if ($done -contains $f.Name) {
                Log ("  {0} already archived - retrying removal only" -f $f.Name)
                try {
                    Invoke-Command -Session $sess -ScriptBlock {
                        param($p) Remove-Item -LiteralPath $p -Force -ErrorAction Stop
                    } -ArgumentList $f.FullName -ErrorAction Stop
                } catch {}
                continue
            }

            # --- zip on the server, then pull the zip ---------------
            $t0 = Get-Date
            $remoteZip = $null
            try {
                $remoteZip = Invoke-Command -Session $sess -ArgumentList $f.FullName -ScriptBlock {
                    param($src)
                    # 2026-11-16: Compress-Archive on PowerShell 5.1 cannot
                    # write an entry over 2 GB, and it fails silently - no
                    # exception, no file, so Get-Item below returned null and
                    # MB came out 0. Four sealed logs of 2.2 - 4.1 GB were
                    # lost that way on 2026-11-15. tar.exe (bsdtar) is on
                    # every server here and has no such limit.
                    $z = Join-Path $env:TEMP ((Split-Path $src -Leaf) + '.tar.gz')
                    if (Test-Path $z) { Remove-Item $z -Force -ErrorAction SilentlyContinue }
                    $tarOut  = & tar.exe -czf $z -C (Split-Path $src) (Split-Path $src -Leaf) 2>&1 | Out-String
                    $tarCode = $LASTEXITCODE
                    $zi  = Get-Item -LiteralPath $z -ErrorAction SilentlyContinue
                    $zmb = 0
                    if ($zi) { $zmb = [math]::Round($zi.Length/1MB,1) }
                    [pscustomobject]@{ Path = $z; MB = $zmb; Code = $tarCode; Err = ('' + $tarOut).Trim() }
                }
                # A 0 MB archive used to pass straight through to the copy,
                # which then failed on a path that was never written. Decide
                # here instead, so the catch below logs it and the file is
                # skipped rather than counted as collected.
                if (-not $remoteZip -or $remoteZip.Code -ne 0 -or $remoteZip.MB -le 0) {
                    throw ("tar failed - exit {0}, result {1} MB. {2}" -f $remoteZip.Code, $remoteZip.MB, $remoteZip.Err)
                }
                Log ("  {0}: zipped {1} MB -> {2} MB on server ({3}s)" -f $f.Name,
                     [math]::Round($f.Length/1MB), $remoteZip.MB, [int]((Get-Date)-$t0).TotalSeconds)
            } catch {
                Log ("  zip failed {0}: {1}" -f $f.Name, $_.Exception.Message)
                continue
            }

            $localZip = Join-Path $workDir (Split-Path $remoteZip.Path -Leaf)
            $t1 = Get-Date
            try {
                Copy-Item -FromSession $sess -Path $remoteZip.Path -Destination $localZip -ErrorAction Stop
                Log ("  transferred {0} MB ({1}s)" -f $remoteZip.MB, [int]((Get-Date)-$t1).TotalSeconds)
            } catch {
                Log ("  copy failed {0}: {1}" -f $f.Name, $_.Exception.Message)
                continue
            } finally {
                Invoke-Command -Session $sess -ArgumentList $remoteZip.Path -ScriptBlock {
                    param($p) Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
                } -ErrorAction SilentlyContinue
            }

            $local = Join-Path $workDir $f.Name
            try {
                if ($localZip -like '*.tar.gz') {
                    $null = & tar.exe -xzf $localZip -C $workDir 2>&1
                    if ($LASTEXITCODE -ne 0) { throw ("tar -x failed - exit {0}" -f $LASTEXITCODE) }
                } else {
                    # archives stored before 2026-11-16 are .zip (WEBSRV has two)
                    Expand-Archive -LiteralPath $localZip -DestinationPath $workDir -Force -ErrorAction Stop
                }
                if (-not (Test-Path -LiteralPath $local)) {
                    throw ("extracted file missing: {0}" -f $local)
                }
            } catch {
                Log ("  expand failed {0}: {1}" -f $f.Name, $_.Exception.Message)
                continue
            }

            # Month from the newest event, not the file name - a log
            # sealed on the 1st mostly holds the previous month.
            $month = $f.LastWriteTime.ToString('yyyy-MM')
            try {
                $last = Get-WinEvent -Path $local -MaxEvents 1 -ErrorAction Stop
                if ($last) { $month = $last.TimeCreated.ToString('yyyy-MM') }
            } catch {}

            $csv = Join-Path $srvDir ("{0}_{1}.csv" -f $code, $month)
            $t2 = Get-Date
            $n = 0
            try {
                $n = Convert-EvtxToCsv -EvtxPath $local -CsvPath $csv
                Add-Content -Path $manifest -Value $f.Name
                $done += $f.Name
                Log ("  {0} -> {1} ({2:N0} events, {3}s)" -f $f.Name, (Split-Path $csv -Leaf), $n,
                     [int]((Get-Date)-$t2).TotalSeconds)
            } catch {
                Log ("  convert failed {0}: {1}" -f $f.Name, $_.Exception.Message)
                continue
            }

            # Keep the original beside the CSV - the zip we already have.
            $keep = Join-Path $srvDir ("{0}_{1}_evtx" -f $code, $month)
            if (-not (Test-Path $keep)) { New-Item -ItemType Directory -Path $keep -Force | Out-Null }
            try {
                Move-Item -LiteralPath $localZip -Destination (Join-Path $keep (Split-Path $localZip -Leaf)) -Force -ErrorAction Stop
            } catch {
                Log ("  keep failed {0}: {1}" -f $f.Name, $_.Exception.Message)
                continue
            }

            try {
                Invoke-Command -Session $sess -ScriptBlock {
                    param($p) Remove-Item -LiteralPath $p -Force -ErrorAction Stop
                } -ArgumentList $f.FullName -ErrorAction Stop
            } catch {
                Log ("  remote delete failed {0} - retried next run" -f $f.Name)
            }
            Remove-Item -LiteralPath $local -Force -ErrorAction SilentlyContinue
            $totalFiles++
            $totalMb += [math]::Round($f.Length/1MB, 1)
        }
    } finally {
        if ($sess) { Remove-PSSession $sess -ErrorAction SilentlyContinue }
    }
}

# ------------------------------------------------------------ summary
Write-Host ''
Write-Host ('  ' + ('-' * 72))
if ($WhatIf) {
    Write-Host ("  would collect {0} file(s), {1} MB" -f $totalFiles, $totalMb)
    Write-Host '  dry run. run without -WhatIf to collect.' -ForegroundColor Yellow
} else {
    if ($totalFiles -lt $totalExpected) {
        # Not the word the automation job watches for. A run that lost
        # files must not read as finished.
        Log ("INCOMPLETE - {0} of {1} file(s) folded, {2} MB - see the lines above" -f $totalFiles, $totalExpected, $totalMb)
    } else {
        Log ("collected {0} file(s), {1} MB" -f $totalFiles, $totalMb)
    }
    $size = 0
    if (Test-Path $root) {
        $size = [math]::Round((Get-ChildItem $root -Recurse -File -ErrorAction SilentlyContinue |
                 Measure-Object Length -Sum).Sum/1GB, 2)
    }
    Write-Host ("  archive now holds {0} GB" -f $size)
}
Write-Host ''