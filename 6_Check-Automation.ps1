<#
    6_Check-Automation.ps1  (Step 6 - are the automation jobs actually running)
    --------------------------------------------------------------------------
    Everything we automate fails silently. The record so far:

        07-27  sheet tab renamed, upload stopped   found by marketing team   7 days
        08-17  log file lock, exit 1               found at weekly check     7 days
        08-24  Google API 503, sheet not updated   found next day            1 day

    Weekly and monthly jobs are the worst of it: miss one and the next
    chance is a week or a month away.

    All of it moved onto the monitoring PC on 2026-10-28, so a local file
    read is enough to judge.

    Two signals, never one
      Exit code alone lies in both directions:
        08-24 dropout wrote the sheet fine and failed on the last log line
              -> exit 1 but the work was done
        07-27 modudoc exited 0 and put no data in the sheet
      So this reads LastTaskResult AND the log, and only calls it OK when
      both agree.

    Job definitions live in automation-jobs.json (UTF-8, Korean task names)
    so this file can stay ASCII - the same split messages.ko.json uses.

    Params:
      -AsJson   emit JSON instead of a table (for the dashboard / Run-Cycle)
      -Quiet    no console output, objects only

    Manual test:
      .\6_Check-Automation.ps1
      .\6_Check-Automation.ps1 -AsJson
#>
param(
    [switch]$AsJson,
    [switch]$Quiet
)

$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
if (-not $here) { $here = (Get-Location).Path }

$defPath = Join-Path $here 'automation-jobs.json'
if (-not (Test-Path $defPath)) {
    Write-Error "automation-jobs.json not found next to this script"
    exit 1
}
$def = Get-Content $defPath -Raw -Encoding UTF8 | ConvertFrom-Json
$T   = $def.text

# ---------------------------------------------------------------- helpers

function Get-LastExpected {
    <#
        The most recent moment this job should already have finished,
        allowing for the grace period. Returns $null when the job has
        never been due yet.

        weekly  = Monday, monthly = the 1st. Checking a weekly job on a
        Thursday against "last Monday" is correct, not late.
    #>
    param([string]$Schedule, [string]$At, [int]$GraceMin, [string]$WeekDay)

    $now = Get-Date
    $hhmm = $At -split ':'
    $h = [int]$hhmm[0]; $m = [int]$hhmm[1]

    switch ($Schedule) {
        'daily' {
            $c = [datetime]::new($now.Year, $now.Month, $now.Day, $h, $m, 0)
            if ($now -lt $c.AddMinutes($GraceMin)) { $c = $c.AddDays(-1) }
            return $c
        }
        'weekly' {
            # Walk back to the most recent run day. Monday unless the job
            # says otherwise - the seclog archive runs on Sunday.
            $want = [DayOfWeek]::Monday
            if ($WeekDay) { try { $want = [DayOfWeek]$WeekDay } catch {} }
            $d = [datetime]::new($now.Year, $now.Month, $now.Day, $h, $m, 0)
            while ($d.DayOfWeek -ne $want) { $d = $d.AddDays(-1) }
            if ($now -lt $d.AddMinutes($GraceMin)) { $d = $d.AddDays(-7) }
            return $d
        }
        'monthly' {
            $d = [datetime]::new($now.Year, $now.Month, 1, $h, $m, 0)
            if ($now -lt $d.AddMinutes($GraceMin)) { $d = $d.AddMonths(-1) }
            return $d
        }
    }
    return $null
}

function Get-LogLines {
    param([string]$Path, [int]$Tail)
    # automation-jobs.json 의 상대 경로 = 이 스크립트 폴더 기준
    if (-not [IO.Path]::IsPathRooted($Path)) { $Path = Join-Path $PSScriptRoot $Path }
    if (-not (Test-Path $Path)) { return $null }
    try {
        # -Encoding UTF8 is not optional: without it the Korean turns to
        # mojibake and every pattern match silently fails.
        return @(Get-Content -Path $Path -Tail $Tail -Encoding UTF8 -ErrorAction Stop)
    } catch { return $null }
}

function Get-LineStamp {
    <#
        Pulls a timestamp out of a log line. Two shapes in use:
          [2026-10-31 09:00:21] ...
          2026-10-31 01:00:44,467 INFO ...
    #>
    param([string]$Line)
    $m = [regex]::Match($Line, '(\d{4}-\d{2}-\d{2})[\s T]+(\d{1,2}:\d{2}:\d{2})')
    if (-not $m.Success) { return $null }
    try { return [datetime]::Parse("$($m.Groups[1].Value) $($m.Groups[2].Value)") } catch { return $null }
}

# ---------------------------------------------------------------- check

$results = @()

foreach ($j in $def.jobs) {

    # ---- resident process ------------------------------------------------
    if ($j.kind -eq 'resident') {
        $n = 0
        try {
            $pname = $(if ($j.proc) { $j.proc } else { 'python.exe' })
            $n = @(Get-CimInstance Win32_Process -Filter "Name='$pname'" -ErrorAction Stop |
                   Where-Object { $_.CommandLine -like $j.match }).Count
        } catch {}
        $results += [pscustomobject]@{
            Name    = $j.name
            Kind    = 'resident'
            Status  = $(if ($n -ge 1) { 'ok' } else { 'fail' })
            LastRun = $null
            Detail  = $(if ($n -ge 1) { $T.resident_ok } else { $T.resident_down })
            Expected= $null
            Exit    = $null
        }
        continue
    }

    # ---- scheduled task --------------------------------------------------
    $task = Get-ScheduledTask -TaskName $j.task -ErrorAction SilentlyContinue
    if (-not $task) {
        $results += [pscustomobject]@{
            Name = $j.name; Kind = $j.schedule; Status = 'fail'
            LastRun = $null; Detail = $T.no_task; Expected = $null; Exit = $null
        }
        continue
    }

    $info     = $task | Get-ScheduledTaskInfo
    $expected = Get-LastExpected -Schedule $j.schedule -At $j.at -GraceMin $j.graceMin -WeekDay $j.day
    $lastRun  = $info.LastRunTime
    # 1999-11-30 is what Windows reports for "never ran"
    if ($lastRun -and $lastRun.Year -lt 2000) { $lastRun = $null }

    # A job registered on the 28th cannot have missed the 26th. Without
    # this every newly created weekly or monthly task reports missed
    # until its first real run. (All six marketing jobs moved onto this
    # PC on 2026-10-28 and showed exactly that.)
    $started = $null
    try {
        $sb = @($task.Triggers | ForEach-Object { $_.StartBoundary } | Where-Object { $_ })
        if ($sb.Count -gt 0) { $started = ($sb | ForEach-Object { [datetime]$_ } | Sort-Object | Select-Object -First 1) }
    } catch {}
    if ($expected -and $started -and $expected -lt $started) { $expected = $null }

    # The scheduler is not the only witness. On 2026-11-25 LastRunTime came back
    # empty for a single cycle while the eye-exam collector had in fact run at
    # 01:00:37 and collected 846 records. This checker called it "missed" without
    # ever opening the log, because the log is only read in the else branch below.
    # Two signals, never one - on the failure path too, not just on success.
    if ($expected -and (-not $lastRun -or $lastRun -lt $expected) -and $j.log -and $j.ok) {
        $pLines = Get-LogLines -Path $j.log -Tail $j.tail
        if ($pLines) {
            foreach ($pLn in $pLines) {
                if ($pLn -match $j.ok) {
                    $pTs = Get-LineStamp $pLn
                    if ($pTs -and $pTs -ge $expected) { $lastRun = $pTs }
                }
            }
        }
    }

    # The scheduler is not the only witness. On 2026-11-25 LastRunTime came back
    # empty for a single cycle while the eye-exam collector had in fact run at
    # 01:00:37 and collected 846 records. This checker called it "missed" without
    # ever opening the log, because the log is only read in the else branch below.
    # Two signals, never one - on the failure path too, not just on success.
    if ($expected -and (-not $lastRun -or $lastRun -lt $expected) -and $j.log -and $j.ok) {
        $pLines = Get-LogLines -Path $j.log -Tail $j.tail
        if ($pLines) {
            foreach ($pLn in $pLines) {
                if ($pLn -match $j.ok) {
                    $pTs = Get-LineStamp $pLn
                    if ($pTs -and $pTs -ge $expected) { $lastRun = $pTs }
                }
            }
        }
    }

    $status = 'ok'
    $detail = ''

    if (-not $expected) {
        $status = 'pending'; $detail = $T.pending
    }
    elseif (-not $lastRun -or $lastRun -lt $expected) {
        # Due, and the scheduler says it did not run.
        $status = 'missed'
        $detail = '{0} ({1} {2})' -f $T.missed, $expected.ToString('MM-dd HH:mm'),
                  $(if ($lastRun) { $lastRun.ToString('MM-dd HH:mm') } else { $T.never })
    }
    else {
        # It ran. Now ask the log whether the work actually happened.
        $lines = Get-LogLines -Path $j.log -Tail $j.tail
        if ($null -eq $lines) {
            $status = 'fail'; $detail = $T.no_log
        }
        else {
            $okLine = $null
            foreach ($ln in $lines) {
                if ($ln -match $j.ok) {
                    $ts = Get-LineStamp $ln
                    if ($ts -and $ts -ge $expected) { $okLine = $ln }
                }
            }

            # lines belonging to this run, for warning scan
            $recent = @()
            foreach ($ln in $lines) {
                $ts = Get-LineStamp $ln
                if ($ts -and $ts -ge $expected) { $recent += $ln }
            }

            $failHit = @($recent | Where-Object { $ln = $_; ($def.failPatterns | Where-Object { $ln -match $_ }) })
            $warnHit = @($recent | Where-Object { $ln = $_; ($def.warnPatterns | Where-Object { $ln -match $_ }) })

            if (-not $okLine -or $failHit.Count -gt 0) {
                $status = 'fail'
                $detail = $(if ($failHit.Count -gt 0) { ($failHit[-1] -replace '^\s+','') } else { "$($T.fail) ($($T.no_ok))" })
            }
            elseif ([int]$info.LastTaskResult -ne 0 -and
                    @(267009, 267045) -notcontains [int]$info.LastTaskResult) {
                # Work looks done but the task reported a non-zero code -
                # the 08-24 shape. Worth a look, not a failure.
                #
                # 2026-11-23: two of those codes are status, not failure.
                #   267009  0x41301  SCHED_S_TASK_RUNNING  still running
                #   267045  0x41325  SCHED_S_TASK_QUEUED   waiting to start
                # The checker can land while a job is mid-run. That is what happened
                # to the eye-exam collector at 01:03 on 11-22: the run had not written
                # its line yet, the previous day's line was still the newest, and the
                # code said RUNNING. It cleared by itself one minute later.
                #
                # Codes that do mean trouble still fall through to here:
                #   267010 disabled, 267011 never ran, 267014 terminated.
                # And a job that really fails while running is caught on the next pass
                # by the log check above, which is untouched.
                $status = 'warn'
                  $okTs = Get-LineStamp $okLine
                  $body = ($okLine -replace '^\[[^\]]+\]\s*','')
                  if ($okTs -and $info.LastRunTime -and $okTs -lt $info.LastRunTime) {
                      $detail = 'scheduled run exit={0}; the success line is older ({1}) - it came from an earlier or manual run: {2}' -f $info.LastTaskResult, $okTs.ToString('MM-dd HH:mm:ss'), $body
                  } else {
                      $detail = 'exit={0}, work looks done: {1}' -f $info.LastTaskResult, $body
                  }
            }
            elseif ($warnHit.Count -gt 0) {
                $status = 'warn'
                $detail = ($warnHit[-1] -replace '^\s+','')
            }
            else {
                $status = 'ok'
                $detail = ($okLine -replace '^\[[^\]]+\]\s*','')
            }
        }
    }

    $results += [pscustomobject]@{
        Name     = $j.name
        Kind     = $j.schedule
        Status   = $status
        LastRun  = $(if ($lastRun) { $lastRun.ToString('s') } else { $null })
        Detail   = $detail
        Expected = $(if ($expected) { $expected.ToString('s') } else { $null })
        Exit     = $info.LastTaskResult
    }
}

# ---------------------------------------------------------------- output

if ($AsJson) {
    $results | ConvertTo-Json -Depth 4
    return
}

if (-not $Quiet) {
    $icon = @{ ok = '[ OK ]'; warn = '[WARN]'; fail = '[FAIL]'; missed = '[MISS]'; pending = '[ -- ]' }
    Write-Host ''
    Write-Host ("  automation check   {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm'))
    Write-Host ('  ' + ('-' * 76))
    foreach ($r in $results) {
        $d = $r.Detail
        if ($d.Length -gt 46) { $d = $d.Substring(0, 46) + '..' }
        Write-Host ("  {0} {1,-22} {2,-11} {3}" -f $icon[$r.Status], $r.Name,
                    $(if ($r.LastRun) { ([datetime]$r.LastRun).ToString('MM-dd HH:mm') } else { '' }), $d)
    }
    $bad = @($results | Where-Object { $_.Status -in 'fail','missed' }).Count
    $wrn = @($results | Where-Object { $_.Status -eq 'warn' }).Count
    Write-Host ('  ' + ('-' * 76))
    Write-Host ("  fail/missed {0}   warn {1}   of {2}" -f $bad, $wrn, $results.Count)
    Write-Host ''
}

$results


