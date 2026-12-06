<#
    Register-Task.ps1   (rebuild every ServerMon scheduled task)
    -------------------------------------------------------------------------
    2026-11-24 rewrite.

    The old version registered only 2 of the 12 tasks, and its defaults did
    NOT match what is actually running:

        cycle interval    old default 3 min   /  actual 2 min  (comment: 1)
        daily summary     old default 09:00   /  actual 20:00

    So running the old file would have CHANGED a working setup instead of
    restoring it. Every value below was read off the live tasks on
    2026-11-24 with Get-ScheduledTask (action, trigger, principal, settings).

    Run in an ADMIN PowerShell, from this folder:

        .\Register-Task.ps1 -List           # show what would be registered
        .\Register-Task.ps1                 # register all
        .\Register-Task.ps1 -Account 'DOMAIN\svc_mon'   # run the tasks as a named account
        .\Register-Task.ps1 -Only Cycle     # one task, by short name
        .\Register-Task.ps1 -Only Cycle,Daily

    TASK ACCOUNT
    Tasks run as SYSTEM by default. To use a named account instead, set
    TaskAccount in config.psd1 or pass -Account (the parameter wins).
    With a named account the script asks for its password once, at run time.
    It is never written to this file and never saved to disk.
    ThreatFeed and Dashboard always run as SYSTEM.

    ServerMon-DbBackup and ServerMon-SecLogBackup MUST run as a password
    account. They write to a network share, and a SYSTEM task has no network
    credentials - registering them as SYSTEM would make them fail every night
    with no other symptom. So while the task account is SYSTEM, those two
    are skipped with a warning.

    ONE DELIBERATE DIFFERENCE from the live tasks - item 1 below. Item 2
    was a difference on 2026-11-24 and has since been applied to the live
    task, so it is kept here only for the reasoning. Everything else is a
    faithful copy.

    1) WorkingDirectory is set for every task. Seven of them have it empty
       right now, which makes any relative path inside those scripts resolve
       against C:\Windows\System32. The scripts all use $PSScriptRoot today,
       so this changes nothing now and removes a trap later.

    2) APPLIED to the live task on 2026-11-24 - no longer a difference.
       ServerMon-HeldAlerts gets StartWhenAvailable on and a 30-minute time
       limit, instead of off and 72 hours. This is the job that sends the
       alerts held overnight, and both live values could silently stop it:
         - StartWhenAvailable off: if the PC is asleep or off at 09:30 the
           run is skipped outright and never caught up, so a whole night of
           held alerts is never sent.
         - 72-hour limit with MultipleInstances IgnoreNew: one hung run sits
           for three days and blocks each following day's run.
       Losing held alerts is the single worst failure of that feature, so
       these two are changed here on purpose. Every other task keeps its
       live values, because a day's delay on an audit costs nothing.

    NOT REGISTERED HERE (on purpose):
      - B_Check-LoginAudit.ps1 has no scheduled task at all. Left as is
        until someone decides whether it should have one.

    Remove one task:
        Unregister-ScheduledTask -TaskName 'ServerMon-Cycle' -Confirm:$false
#>
[CmdletBinding()]
param(
    [string[]]$Only,
    [string]$Account,    # 작업 실행 계정. 비우면 config.psd1 의 TaskAccount, 그것도 없으면 SYSTEM
    [switch]$List
)

$ErrorActionPreference = 'Stop'

$here = $PSScriptRoot
if (-not $here) { $here = (Get-Location).Path }

$PS32    = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
$NODE    = 'C:\Program Files\nodejs\node.exe'
# 예약 작업을 돌릴 계정: -Account > config.psd1 TaskAccount > 'SYSTEM'
$ACCOUNT = 'SYSTEM'
try {
    $__cfg = Import-PowerShellDataFile -Path (Join-Path $PSScriptRoot 'config.psd1')
    if ($__cfg.TaskAccount) { $ACCOUNT = [string]$__cfg.TaskAccount }
} catch {}
if ($Account) { $ACCOUNT = $Account }
$SHARE   = ''   # DB 백업을 복사할 공유폴더(UNC). 비우면 백업 작업 2개를 등록하지 않는다

# ---- argument builders -------------------------------------------------
# Built with string concatenation, not interpolation. A variable followed
# directly by a letter inside a double-quoted string is parsed as a longer
# variable name, which silently swallows the text after it.

function Get-HiddenArg {
    param([string]$ScriptPath, [string]$Extra)
    # conhost --headless keeps the console window from flashing every run
    $a = '--headless powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $ScriptPath + '"'
    if ($Extra) { $a = $a + ' ' + $Extra }
    return $a
}

function Get-PlainArg {
    param([string]$ScriptPath, [string]$Extra)
    $a = '-NoProfile -ExecutionPolicy Bypass -File "' + $ScriptPath + '"'
    if ($Extra) { $a = $a + ' ' + $Extra }
    return $a
}

# ---- task definitions --------------------------------------------------
# Limit / Avail / AllowBattery / Restart are the live values. Where a flag
# is $false the matching switch is simply not passed, which reproduces the
# Windows default (DisallowStartIfOnBatteries = StopIfGoingOnBatteries = on,
# StartWhenAvailable = off).

$defs = @(

    @{  Short = 'Metrics'; Name = 'ServerMon-Metrics'
        Execute = 'powershell.exe'
        Arguments = ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + (Join-Path $here 'Collect-Metrics.ps1') + '" -Backfill')
        WorkDir = $here
        Trigger = @{ Kind = 'Daily'; At = '07:40' }
        Account = $ACCOUNT
        Limit = (New-TimeSpan -Minutes 10); Avail = $true; AllowBattery = $false
        Desc = 'ServerMon: metric snapshots, daily 07:40' }
    @{  Short = 'Cycle'; Name = 'ServerMon-Cycle'
        Execute = 'conhost.exe'
        Arguments = (Get-HiddenArg (Join-Path $here 'Run-Cycle.ps1'))
        WorkDir = $here
        Trigger = @{ Kind = 'Repeat'; Every = (New-TimeSpan -Minutes 2) }
        Account = $ACCOUNT
        Limit = (New-TimeSpan -Minutes 10); Avail = $true; AllowBattery = $true
        Desc = 'ServerMon: collect + evaluate every 2 minutes (headless)' }

    @{  Short = 'Daily'; Name = 'ServerMon-Daily'
        Execute = 'conhost.exe'
        Arguments = (Get-HiddenArg (Join-Path $here '4_Daily-Summary.ps1'))
        WorkDir = $here
        Trigger = @{ Kind = 'Daily'; At = '20:00' }
        Account = $ACCOUNT
        Limit = (New-TimeSpan -Minutes 5); Avail = $true; AllowBattery = $false
        Desc = 'ServerMon: daily summary at 20:00' }

    @{  Short = 'WeeklySummary'; Name = 'ServerMon-WeeklySummary'
        Execute = 'conhost.exe'
        Arguments = (Get-HiddenArg (Join-Path $here '5_Weekly-Summary.ps1'))
        WorkDir = $here
        Trigger = @{ Kind = 'Weekly'; Day = 'Monday'; At = '08:00' }
        Account = $ACCOUNT
        Limit = (New-TimeSpan -Hours 72); Avail = $false; AllowBattery = $false
        Desc = 'ServerMon: weekly summary, Monday 08:00' }

    @{  Short = 'ThreatFeed'; Name = 'ServerMon-ThreatFeed'
        Execute = 'powershell.exe'
        Arguments = (Get-PlainArg (Join-Path $here '7_Update-ThreatFeed.ps1'))
        WorkDir = $here
        Trigger = @{ Kind = 'Daily'; At = '03:30' }
        Account = 'SYSTEM'
        Limit = (New-TimeSpan -Hours 72); Avail = $false; AllowBattery = $false
        Desc = 'ServerMon: refresh threat IP feed, daily 03:30' }

    @{  Short = 'WeeklyAudit'; Name = 'ServerMon-WeeklyAudit'
        Execute = 'powershell.exe'
        Arguments = (Get-PlainArg (Join-Path $here '9_Weekly-Audit.ps1') '-Telegram')
        WorkDir = $here
        Trigger = @{ Kind = 'Weekly'; Day = 'Monday'; At = '08:30' }
        Account = $ACCOUNT
        Limit = (New-TimeSpan -Minutes 30); Avail = $false; AllowBattery = $false
        Desc = 'ServerMon: weekly security audit, Monday 08:30' }

    @{  Short = 'LiveAudit'; Name = 'ServerMon-LiveAudit'
        Execute = 'powershell.exe'
        Arguments = (Get-PlainArg (Join-Path $here '9b_Audit-Live.ps1') '-Telegram')
        WorkDir = $here
        Trigger = @{ Kind = 'Weekly'; Day = 'Monday'; At = '08:50' }
        Account = $ACCOUNT
        Limit = (New-TimeSpan -Minutes 30); Avail = $false; AllowBattery = $false
        Desc = 'ServerMon: live audit, Monday 08:50' }

    @{  Short = 'MonthlyAudit'; Name = 'ServerMon-MonthlyAudit'
        Execute = 'powershell.exe'
        Arguments = (Get-PlainArg (Join-Path $here '9b_Audit-Live.ps1') '-Monthly -Telegram')
        WorkDir = $here
        Trigger = @{ Kind = 'Daily'; At = '09:10' }
        Account = $ACCOUNT
        Limit = (New-TimeSpan -Minutes 30); Avail = $false; AllowBattery = $false
        # Fires daily on purpose. The script returns immediately unless it is
        # the 1st, because PowerShell cannot build a "monthly on day 1" trigger.
        Desc = 'ServerMon: monthly audit - runs daily, acts on the 1st' }

    @{  Short = 'HeldAlerts'; Name = 'ServerMon-HeldAlerts'
        Execute = 'powershell.exe'
        Arguments = (Get-PlainArg (Join-Path $here 'Send-HeldAlerts.ps1') '-Quiet')
        WorkDir = $here
        Trigger = @{ Kind = 'Daily'; At = '09:30' }
        Account = $ACCOUNT
        # CHANGED on purpose - see difference 2 in the header.
        # live values on 2026-11-24 were: Limit PT72H, Avail $false
        Limit = (New-TimeSpan -Minutes 30); Avail = $true; AllowBattery = $false
        Desc = 'ServerMon: send alerts held overnight, daily 09:30' }

    @{  Short = 'SSLCheck'; Name = 'ServerMon-SSLCheck'
        Execute = $PS32
        Arguments = (Get-PlainArg (Join-Path $here 'A_Check-SSL.ps1') '-Quiet')
        WorkDir = $here
        Trigger = @{ Kind = 'Daily'; At = '07:30' }
        Account = $ACCOUNT
        Limit = (New-TimeSpan -Hours 72); Avail = $false; AllowBattery = $false
        Desc = 'ServerMon: certificate expiry check, daily 07:30' }

    @{  Short = 'DbBackup'; Name = 'ServerMon-DbBackup'
        Execute = 'powershell.exe'
        Arguments = (Get-PlainArg (Join-Path $here 'Backup-Monitoring.ps1') ('-Share "' + $SHARE + '"'))
        WorkDir = $here
        Trigger = @{ Kind = 'Daily'; At = '20:30' }
        Account = $ACCOUNT
        # Must run as a password-logon account. A SYSTEM task has no network
        # credentials and cannot reach a share - it would fail every night.
        Limit = (New-TimeSpan -Minutes 30); Avail = $true; AllowBattery = $false
        Desc = 'ServerMon: copy monitoring.db to the team share, daily 20:30' }

    @{  Short = 'SecLogBackup'; Name = 'ServerMon-SecLogBackup'
        Execute = 'powershell.exe'
        Arguments = (Get-PlainArg (Join-Path $here 'Backup-SecLogArchive.ps1') ('-Share "' + $SHARE + '"'))
        WorkDir = $here
        Trigger = @{ Kind = 'Daily'; At = '21:10' }
        Account = $ACCOUNT
        # Same password-logon requirement as DbBackup above - a SYSTEM task
        # has no network credentials and cannot reach the share.
        # 60 minutes, not 30: the first run sends the whole archive (3.5 GB
        # took 33s on 2026-11-26, but a slow link needs the headroom).
        Limit = (New-TimeSpan -Minutes 60); Avail = $true; AllowBattery = $false
        Desc = 'ServerMon: copy seclog-archive to the team share, daily 21:10' }

    @{  Short = 'SecLogArchive'; Name = 'ServerMon-SecLogArchive'
        Execute = $PS32
        Arguments = (Get-PlainArg (Join-Path $here 'A_Archive-SecLog.ps1'))
        WorkDir = $here
        Trigger = @{ Kind = 'Weekly'; Day = 'Sunday'; At = '02:00' }
        Account = $ACCOUNT
        Limit = (New-TimeSpan -Hours 6); Avail = $true; AllowBattery = $false
        Desc = 'ServerMon: archive security logs, Sunday 02:00' }

    @{  Short = 'Dashboard'; Name = 'ServerMon-Dashboard'
        Execute = $NODE
        Arguments = 'server.js'
        WorkDir = (Join-Path $here 'dashboard')
        Trigger = @{ Kind = 'Startup' }
        Account = 'SYSTEM'
        # Resident process: no time limit, restarted up to 3 times if it dies.
        Limit = [TimeSpan]::Zero; Avail = $true; AllowBattery = $true
        RestartCount = 3; RestartInterval = (New-TimeSpan -Minutes 1)
        Desc = 'ServerMon: dashboard web server (resident, starts at boot)' }

)

# ---- builders ----------------------------------------------------------

function New-Trig {
    param($Spec)
    if ($Spec.Kind -eq 'Repeat') {
        $t = New-ScheduledTaskTrigger -Once -At (Get-Date)
        $t.Repetition = (New-ScheduledTaskTrigger -Once -At (Get-Date) `
            -RepetitionInterval $Spec.Every `
            -RepetitionDuration (New-TimeSpan -Days 3650)).Repetition
        return $t
    }
    if ($Spec.Kind -eq 'Daily')   { return New-ScheduledTaskTrigger -Daily -At $Spec.At }
    if ($Spec.Kind -eq 'Weekly')  { return New-ScheduledTaskTrigger -Weekly -DaysOfWeek $Spec.Day -At $Spec.At }
    if ($Spec.Kind -eq 'Startup') { return New-ScheduledTaskTrigger -AtStartup }
    throw ('unknown trigger kind: ' + $Spec.Kind)
}

function New-Set {
    param($Def)
    $p = @{ MultipleInstances = 'IgnoreNew'; ExecutionTimeLimit = $Def.Limit }
    if ($Def.Avail)        { $p['StartWhenAvailable'] = $true }
    if ($Def.AllowBattery) { $p['AllowStartIfOnBatteries'] = $true; $p['DontStopIfGoingOnBatteries'] = $true }
    if ($Def.RestartCount) { $p['RestartCount'] = $Def.RestartCount; $p['RestartInterval'] = $Def.RestartInterval }
    return (New-ScheduledTaskSettingsSet @p)
}

function Test-InScope {
    param($Def)
    # 공유폴더($SHARE)를 정하지 않았으면 공유폴더로 복사하는 백업 작업은 등록하지 않는다
    if (-not $SHARE -and $Def.Short -in @('DbBackup', 'SecLogBackup')) { return $false }
    # 공유폴더 백업은 네트워크 자격증명이 있어야 한다. 실행 계정이 SYSTEM 이면 등록하지 않는다
    if ($ACCOUNT -eq 'SYSTEM' -and $Def.Short -in @('DbBackup', 'SecLogBackup')) { return $false }
    if (-not $Only) { return $true }
    if ($Only -contains $Def.Short) { return $true }
    if ($Only -contains $Def.Name)  { return $true }
    return $false
}

# ---- list mode ---------------------------------------------------------

if ($List) {
    $defs | Where-Object { Test-InScope $_ } | ForEach-Object {
        $tr = $_.Trigger
        $when = switch ($tr.Kind) {
            'Repeat'  { 'every ' + $tr.Every.TotalMinutes + ' min' }
            'Daily'   { 'daily ' + $tr.At }
            'Weekly'  { $tr.Day + ' ' + $tr.At }
            'Startup' { 'at boot' }
        }
        [pscustomobject]@{
            Short   = $_.Short
            Task    = $_.Name
            When    = $when
            Account = $_.Account
            Limit   = $(if ($_.Limit -eq [TimeSpan]::Zero) { 'none' } else { $_.Limit.ToString() })
            Avail   = $_.Avail
            Battery = $(if ($_.AllowBattery) { 'allowed' } else { 'blocked' })
        }
    } | Format-Table -AutoSize
    Write-Host 'List only - nothing was registered.' -ForegroundColor DarkGray
    return
}

# ---- admin check -------------------------------------------------------

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this in an elevated (Administrator) PowerShell.' }

# ---- password, asked once, kept in memory only -------------------------

$inScope = @($defs | Where-Object { Test-InScope $_ })
if ($SHARE -and $ACCOUNT -eq 'SYSTEM') {
    Write-Host '  [skip] DbBackup / SecLogBackup: 공유폴더 복사에는 암호 계정이 필요합니다 (-Account 또는 config.psd1 TaskAccount)' -ForegroundColor Yellow
}
if ($inScope.Count -eq 0) { throw ('nothing matched -Only: ' + ($Only -join ', ')) }

$plain = $null
if (@($inScope | Where-Object { $_.Account -ne 'SYSTEM' }).Count -gt 0) {
    $cred = Get-Credential -UserName $ACCOUNT -Message 'Password of the account that runs the ServerMon tasks'
    if (-not $cred) { throw 'cancelled - no password given' }
    $plain = $cred.GetNetworkCredential().Password
}

# ---- register ----------------------------------------------------------

$ok = 0
$bad = 0
foreach ($d in $inScope) {
    try {
        $action   = New-ScheduledTaskAction -Execute $d.Execute -Argument $d.Arguments -WorkingDirectory $d.WorkDir
        $trigger  = New-Trig $d.Trigger
        $settings = New-Set $d

        if ($d.Account -eq 'SYSTEM') {
            Register-ScheduledTask -TaskName $d.Name -Action $action -Trigger $trigger `
                -Settings $settings -User 'SYSTEM' -RunLevel Highest -Force `
                -Description $d.Desc | Out-Null
        }
        else {
            Register-ScheduledTask -TaskName $d.Name -Action $action -Trigger $trigger `
                -Settings $settings -User $cred.UserName -Password $plain -RunLevel Highest -Force `
                -Description $d.Desc | Out-Null
        }
        Write-Host ('  OK   ' + $d.Name) -ForegroundColor Green
        $ok++
    }
    catch {
        Write-Host ('  FAIL ' + $d.Name + ' -> ' + $_.Exception.Message) -ForegroundColor Red
        $bad++
    }
}

$plain = $null
if (Get-Variable cred -ErrorAction SilentlyContinue) { Remove-Variable cred }

Write-Host ''
Write-Host ('registered ' + $ok + ' / failed ' + $bad) -ForegroundColor Cyan
Write-Host ''
Write-Host 'Next:' -ForegroundColor DarkGray
Write-Host '  Get-ScheduledTask | Where-Object { $_.TaskName -match ''ServerMon'' } | Select-Object TaskName,State' -ForegroundColor DarkGray
Write-Host '  .\6_Check-Automation.ps1' -ForegroundColor DarkGray
Write-Host '  Get-Content .\run-cycle.log -Tail 10' -ForegroundColor DarkGray