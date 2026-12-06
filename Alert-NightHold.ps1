<#
    Alert-NightHold.ps1   night hold state - queue alerts outside work hours

    Why
      Of 39 alerts in the week to 2026-11-23, three were marked immediate and
      all three were test sends. Nothing that arrived overnight needed anyone
      out of bed:

        new_exec_path     19   five of them were our own 11-21 inspection
        threat_outbound    6   BrowserCat - not an attack
        automation_job_warn 5  included a false alarm that cleared by itself
        unsigned_binary    5   vendor updates
        firewall_rule_added 1  a rule we had just created ourselves

      disable_notification already silences non-critical messages, but a
      message sitting there at 3am still gets read and still costs a night.
      Silence is not the same as waiting.

    What this does
      Outside work hours, only the few rules that genuinely need someone awake
      are delivered. Everything else is written to a queue and sent as one
      message at 09:30 by Send-HeldAlerts.ps1.

        work hours      09:00 - 18:29   everything goes through
        outside         18:30 - 08:59   wake list + summaries only
        09:30           the queue goes out in one message

      Collection and evaluation are untouched, exactly like Alert-Mute. Only
      delivery waits.

    Why the decision is by rule id and not by severity
      32 of the 58 rules are marked critical, and that set includes
      firewall_rule_added (fires on rules we create), new_service_installed
      (fires on vendor updates) and removable_drive (fires on a USB stick).
      Severity says "important", not "worth waking someone". Those are
      different questions, so the wake list is its own list.

      Summaries pass regardless: the 20:00 daily summary is a scheduled,
      expected message, not a surprise.

    Safety
      A held alert that never gets sent is worse than one that arrives late.
      So: the sender is registered in automation-jobs.json and watched like any
      other job; the queue is capped so it cannot grow without limit; and
      Send-HeldAlerts can be run at any time, not only at 09:30.

    Load it from Notify-Telegram.ps1, guarded, the same way Alert-Mute is:

        $nh = Join-Path $PSScriptRoot 'Alert-NightHold.ps1'
        if (Test-Path $nh) { . $nh }

    Then in Send-Telegram, right after the mute check:

        if (Get-Command Test-NightHold -ErrorAction SilentlyContinue) {
            if (Test-NightHold -Config $Config -Severity $Severity -RuleId $RuleId) {
                Add-HeldAlert -Config $Config -Severity $Severity `
                              -Title $Title -Body $Body -RuleId $RuleId | Out-Null
                return $false
            }
        }

    PowerShell
        Test-NightHold -RuleId new_exec_path          # would it be held now
        Get-HeldAlerts | Format-Table                 # what is waiting
        Clear-HeldAlerts                              # drop the queue
        Get-WakeRules                                 # the wake list in force

    This file is deliberately ASCII only. Korean belongs in messages.ko.json.
#>

$script:HoldFile = (Join-Path $PSScriptRoot 'alert-hold.json')

# Work hours in minutes from midnight. 09:00 = 540, 18:30 = 1110.
$script:WorkStartMin = 540
$script:WorkEndMin   = 1110

# Hard cap. If the queue ever reaches this the oldest entries are dropped and
# the count of dropped ones is reported with the batch, so a flood cannot
# consume the disk or produce a message nobody can read.
$script:HoldMax = 200

# Rules that go through at any hour. The test is one question: if nobody acts
# now, is this worse by morning?
#
#   the clinic stops          server_down, core_service_down, network_down,
#                             boot_loop, disk_critical, service_ip_moved,
#                             standby_service_started
#   monitoring goes blind     collect_failed
#   signs of intrusion        malware_detected, admin_group_added,
#                             account_created, defender_tampered,
#                             watch_ip_logon_fail
#
# Override in config.psd1 with a WakeRules entry if this list needs changing;
# that keeps rules.psd1 (58 entries) untouched.
$script:WakeRulesDefault = @(
    'server_down'
    'core_service_down'
    'network_down'
    'boot_loop'
    'disk_critical'
    'service_ip_moved'
    'standby_service_started'
    'collect_failed'
    'malware_detected'
    'admin_group_added'
    'account_created'
    'defender_tampered'
    'watch_ip_logon_fail'
)


function Get-HoldPath {
    param($Config)
    if ($Config -and $Config.DbPath) {
        return (Join-Path (Split-Path -Parent $Config.DbPath) 'alert-hold.json')
    }
    return $script:HoldFile
}


function Get-WakeRules {
    <# The wake list in force: config.psd1 WakeRules if present, else default. #>
    param($Config)
    if ($Config -and $Config.WakeRules -and @($Config.WakeRules).Count -gt 0) {
        return @($Config.WakeRules)
    }
    return @($script:WakeRulesDefault)
}


function Test-WorkHours {
    param([datetime]$When = (Get-Date))
    $m = $When.Hour * 60 + $When.Minute
    return ($m -ge $script:WorkStartMin -and $m -lt $script:WorkEndMin)
}


function Test-NightHold {
    <# True when this alert should wait for the morning batch. #>
    param(
        $Config,
        [string]$Severity = 'info',
        [string]$RuleId = '',
        [datetime]$When = (Get-Date)
    )

    if (Test-WorkHours -When $When) { return $false }

    # Scheduled summaries are expected, not startling.
    if ($Severity -eq 'summary') { return $false }

    # Sends with no rule id are system messages (burst notices, manual tests).
    # Let them through rather than swallowing something unexplained.
    if (-not $RuleId) { return $false }

    if ((Get-WakeRules -Config $Config) -contains $RuleId) { return $false }

    return $true
}


function Get-HeldAlerts {
    param($Config)
    $p = Get-HoldPath -Config $Config
    if (-not (Test-Path $p)) { return @() }
    try {
        # ConvertFrom-Json -AsHashtable needs PS6+. The scheduled tasks run on
        # Windows PowerShell 5.1, so read the objects as they come.
        $o = Get-Content $p -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch { return @() }
    if (-not $o) { return @() }
    if ($o.items) { return @($o.items) }
    return @($o)
}


function Get-HeldDropped {
    <# How many entries were dropped at the cap since the last send. #>
    param($Config)
    $p = Get-HoldPath -Config $Config
    if (-not (Test-Path $p)) { return 0 }
    try {
        $o = Get-Content $p -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($o -and $o.dropped) { return [int]$o.dropped }
    } catch { }
    return 0
}


function Save-HeldAlerts {
    param($Config, $Items, [int]$Dropped = 0)
    $p = Get-HoldPath -Config $Config
    $dir = Split-Path -Parent $p
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $doc = [ordered]@{ saved = (Get-Date).ToString('s'); dropped = $Dropped; items = @($Items) }
    try {
        $doc | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $p -Encoding UTF8
        return $true
    } catch { return $false }
}


function Add-HeldAlert {
    param(
        $Config,
        [string]$Severity = 'info',
        [Parameter(Mandatory)][string]$Title,
        [string]$Body = '',
        [string]$RuleId = ''
    )
    $items = @(Get-HeldAlerts -Config $Config)
    $dropped = Get-HeldDropped -Config $Config

    $items += [pscustomobject]@{
        at       = (Get-Date).ToString('s')
        severity = $Severity
        ruleId   = $RuleId
        title    = $Title
        body     = $Body
    }

    if ($items.Count -gt $script:HoldMax) {
        $cut = $items.Count - $script:HoldMax
        $items = @($items | Select-Object -Last $script:HoldMax)
        $dropped += $cut
    }

    return (Save-HeldAlerts -Config $Config -Items $items -Dropped $dropped)
}


function Clear-HeldAlerts {
    param($Config)
    $p = Get-HoldPath -Config $Config
    if (Test-Path $p) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
}


function Get-HeldSummary {
    <# Counts per rule and the age of the oldest entry, for the morning batch. #>
    param($Config)
    $items = @(Get-HeldAlerts -Config $Config)
    $oldest = $null
    if ($items.Count -gt 0) {
        $ts = @($items | ForEach-Object { try { [datetime]$_.at } catch { $null } } | Where-Object { $_ })
        if ($ts.Count -gt 0) { $oldest = ($ts | Sort-Object)[0] }
    }
    return [pscustomobject]@{
        Count   = $items.Count
        Dropped = (Get-HeldDropped -Config $Config)
        Oldest  = $oldest
        ByRule  = @($items | Group-Object ruleId | Sort-Object Count -Descending |
                    ForEach-Object { [pscustomobject]@{ RuleId = $_.Name; Count = $_.Count } })
        Items   = $items
    }
}