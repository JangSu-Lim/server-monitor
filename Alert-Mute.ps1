<#
    Alert-Mute.ps1   alert mute state + Telegram command handling

    Why mute instead of Disable-ScheduledTask:
      Disabling the cycle stops collection too, so the baseline goes stale and
      the change cursor must be re-synced by hand on resume. Forgetting that
      cost 119 idle minutes on 2026-09-03. Muting only blocks delivery -
      collection and evaluation keep running, the cursor advances normally,
      and nothing floods when the mute expires.

    Mute levels (chosen per mute, not fixed):
      all        block everything
      critical   let severity=critical through
      down       let server_down through only

    Commands (Korean keywords come from messages.ko.json, so this file stays
    pure ASCII):
      /mute 2h      /mute 30m critical      /unmute      /status      /help
      Korean equivalents are matched too - see the "cmd" block in
      messages.ko.json. Slash is optional for the Korean forms.
      Sending the help word lists every accepted alias.

    PowerShell:
      Set-AlertMute -Minutes 120 -Keep critical
      Clear-AlertMute
      Get-AlertMute
#>

$script:MuteFile   = (Join-Path $PSScriptRoot 'alert-mute.json')
$script:OffsetFile = (Join-Path $PSScriptRoot 'tg-offset.txt')

function Get-MuteMsg {
    param($Config, [string]$Key, [string]$Fallback)
    if ($Config -and $Config.Msg -and $Config.Msg.mute -and $Config.Msg.mute.$Key) {
        return $Config.Msg.mute.$Key
    }
    return $Fallback
}

function Get-CmdAliases {
    <# Returns the alias list for a command, always including the English form. #>
    param($Config, [string]$Key, [string]$English)
    $out = @($English)
    if ($Config -and $Config.Msg -and $Config.Msg.mute -and $Config.Msg.mute.cmd) {
        $v = $Config.Msg.mute.cmd.$Key
        if ($v) { foreach ($a in @($v)) { $out += $a } }
    }
    return $out
}

# ---------------------------------------------------------------- state ----
function Get-AlertMute {
    <# $null when not muted. Expired mutes read as inactive but the file stays
       so the resume notice can still fire once. #>
    if (-not (Test-Path $script:MuteFile)) { return $null }
    try {
        $s = Get-Content $script:MuteFile -Raw | ConvertFrom-Json
        if (-not $s.until) { return $null }
        if ((Get-Date) -ge [datetime]$s.until) { return $null }
        return $s
    } catch { return $null }
}

function Set-AlertMute {
    param(
        [int]$Minutes = 60,
        [ValidateSet('all','critical','down')][string]$Keep = 'all',
        [string]$By = $env:USERNAME
    )
    $state = [ordered]@{
        until      = (Get-Date).AddMinutes($Minutes).ToString('o')
        keep       = $Keep
        started    = (Get-Date).ToString('o')
        by         = $By
        suppressed = 0
        notified   = $false
    }
    $dir = Split-Path -Parent $script:MuteFile
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $state | ConvertTo-Json -Compress | Set-Content -Path $script:MuteFile -Encoding ASCII
    return [pscustomobject]$state
}

function Clear-AlertMute {
    if (Test-Path $script:MuteFile) { Remove-Item $script:MuteFile -Force -ErrorAction SilentlyContinue }
}

function Add-MuteSuppressed {
    <# Counts what was swallowed so the resume notice can report it. #>
    try {
        if (-not (Test-Path $script:MuteFile)) { return }
        $s = Get-Content $script:MuteFile -Raw | ConvertFrom-Json
        $n = 0; if ($s.suppressed) { $n = [int]$s.suppressed }
        $s.suppressed = $n + 1
        $s | ConvertTo-Json -Compress | Set-Content -Path $script:MuteFile -Encoding ASCII
    } catch {}
}

function Test-AlertMuted {
    <# $true when this alert should be swallowed right now. #>
    param([string]$Severity = 'info', [string]$RuleId = '')
    $m = Get-AlertMute
    if (-not $m) { return $false }
    switch ($m.keep) {
        'critical' { if ($Severity -eq 'critical') { return $false } }
        'down'     { if ($RuleId -match 'server_down') { return $false } }
    }
    Add-MuteSuppressed
    return $true
}

# ------------------------------------------------------------ duration ----
function ConvertTo-Minutes {
    <#
        30m / 2h / 90 and the Korean forms 30bun / 2sigan.
        Korean unit characters are matched by code point so this file stays
        ASCII:  BD84 = minute, C2DC AC04 = hour, C2DC = hour (short)
    #>
    param([string]$Text)
    if (-not $Text) { return 0 }
    $t = $Text.Trim().ToLower()

    $uMin  = [char]0xBD84                          # bun
    $uHour = [string]::Concat([char]0xC2DC, [char]0xAC04)   # sigan
    $uH    = [char]0xC2DC                          # si

    if ($t -match "^(\d+)\s*$([regex]::Escape($uHour))$") { return [int]$Matches[1] * 60 }
    if ($t -match "^(\d+)\s*$([regex]::Escape($uH))$")    { return [int]$Matches[1] * 60 }
    if ($t -match "^(\d+)\s*$([regex]::Escape($uMin))$")  { return [int]$Matches[1] }
    if ($t -match '^(\d+)\s*m(in)?$')  { return [int]$Matches[1] }
    if ($t -match '^(\d+)\s*h(our)?$') { return [int]$Matches[1] * 60 }
    if ($t -match '^(\d+)$')           { return [int]$Matches[1] }
    return 0
}

function Resolve-KeepLevel {
    <# Maps the second argument to a keep level. Korean words come from config. #>
    param($Config, [string]$Text)
    if (-not $Text) { return 'all' }
    $t = $Text.Trim().ToLower()
    foreach ($a in (Get-CmdAliases $Config 'keep_critical' 'critical')) {
        if ($t -eq $a.ToLower()) { return 'critical' }
    }
    foreach ($a in (Get-CmdAliases $Config 'keep_down' 'down')) {
        if ($t -eq $a.ToLower()) { return 'down' }
    }
    return 'all'
}

# ------------------------------------------------ resume / expiry notice ----
function Send-MuteExpiredNotice {
    <# Called once per cycle. Fires when a mute has just run out. #>
    param($Config)
    if (-not (Test-Path $script:MuteFile)) { return }
    try {
        $s = Get-Content $script:MuteFile -Raw | ConvertFrom-Json
        if (-not $s.until) { return }
        if ((Get-Date) -lt [datetime]$s.until) { return }   # still muted
        if ($s.notified) { return }                          # already told

        $n = 0; if ($s.suppressed) { $n = [int]$s.suppressed }
        $title = Get-MuteMsg $Config 'resumed_title' 'Alerts resumed'
        $body  = Get-MuteMsg $Config 'resumed_body' 'Mute expired. Alerts are live again.'
        if ($n -gt 0) {
            $fmt  = Get-MuteMsg $Config 'resumed_count' 'Suppressed while muted: {n}'
            $body = $body + "`n" + ($fmt -replace '\{n\}', $n)
        }
        Send-TelegramRaw -Config $Config -Title $title -Text $body

        $s.notified = $true
        $s | ConvertTo-Json -Compress | Set-Content -Path $script:MuteFile -Encoding ASCII
    } catch {}
}

# ------------------------------------------------------------- help ----
function Get-HelpText {
    <#
        Builds the command list from messages.ko.json so the aliases shown are
        always the ones actually accepted. Falls back to English.
    #>
    param($Config)

    $lines = @()
    $body = Get-MuteMsg $Config 'help_body' ''
    if ($body) { $lines += $body; $lines += '' }

    $rows = @(
        @{ Key='mute';   Eng='mute';   Desc=(Get-MuteMsg $Config 'help_mute'   'mute alerts for a while') }
        @{ Key='unmute'; Eng='unmute'; Desc=(Get-MuteMsg $Config 'help_unmute' 'resume alerts now') }
        @{ Key='status'; Eng='status'; Desc=(Get-MuteMsg $Config 'help_status' 'show current state') }
        @{ Key='help';   Eng='help';   Desc=(Get-MuteMsg $Config 'help_help'   'show this list') }
    )
    foreach ($r in $rows) {
        $al = (Get-CmdAliases $Config $r.Key $r.Eng) -join ' / '
        $lines += ("- {0}`n    {1}" -f $al, $r.Desc)
    }

    $ex = Get-MuteMsg $Config 'help_examples' ''
    if ($ex) { $lines += ''; $lines += $ex }
    return ($lines -join "`n")
}

# --------------------------------------------------- Telegram commands ----
function Invoke-TelegramCommands {
    <#
        Polls getUpdates once and handles mute / unmute / status.
        Only messages from the configured chat are accepted - the bot must not
        take orders from anyone who finds it.
    #>
    param($Config)

    $tg = $Config.Telegram
    if (-not $tg -or -not $tg.ChatId) { return }

    # Commands come in on a separate bot. The alert bot's getUpdates queue is
    # already drained by the daily-report poller on another PC, so this side
    # would always see zero.
    $cmdToken = $tg.CmdBotToken
    if (-not $cmdToken) { return }

    $offset = 0
    if (Test-Path $script:OffsetFile) {
        try { $offset = [int]((Get-Content $script:OffsetFile -Raw).Trim()) } catch {}
    }

    try {
        $uri = "https://api.telegram.org/bot$cmdToken/getUpdates?timeout=0&offset=$($offset + 1)"
        $res = Invoke-RestMethod -Uri $uri -TimeoutSec 15 -ErrorAction Stop
    } catch { return }
    if (-not $res.ok -or -not $res.result) { return }

    $muteWords   = Get-CmdAliases $Config 'mute'   'mute'
    $unmuteWords = Get-CmdAliases $Config 'unmute' 'unmute'
    $statusWords = Get-CmdAliases $Config 'status' 'status'
    $helpWords   = Get-CmdAliases $Config 'help'   'help'
    $helpWords  += '?'

    $maxId = $offset
    foreach ($u in $res.result) {
        if ($u.update_id -gt $maxId) { $maxId = $u.update_id }
        $msg = $u.message
        if (-not $msg -or -not $msg.text) { continue }
        if ("$($msg.chat.id)" -ne "$($tg.ChatId)") { continue }

        $parts = ($msg.text.Trim() -split '\s+')
        # Slash is optional, and /cmd@botname is stripped.
        $cmd = (($parts[0] -replace '^/', '') -split '@')[0].ToLower()

        if ($muteWords -contains $cmd) {
            $mins = ConvertTo-Minutes $parts[1]
            if ($mins -le 0) { $mins = 60 }
            if ($mins -gt 1440) { $mins = 1440 }        # a day is the ceiling
            $keep = Resolve-KeepLevel $Config $parts[2]

            $who = $msg.from.first_name
            if (-not $who) { $who = 'telegram' }
            $st = Set-AlertMute -Minutes $mins -Keep $keep -By $who

            $keepText = switch ($keep) {
                'critical' { Get-MuteMsg $Config 'keep_critical' 'critical alerts still delivered' }
                'down'     { Get-MuteMsg $Config 'keep_down'     'server_down still delivered' }
                default    { Get-MuteMsg $Config 'keep_all'      'all alerts blocked' }
            }
            $title = Get-MuteMsg $Config 'muted_title' 'Alerts muted'
            $body  = ((Get-MuteMsg $Config 'muted_body' 'Muted for {m} minutes. Resumes at {t}.') `
                        -replace '\{m\}', $mins `
                        -replace '\{t\}', ([datetime]$st.until).ToString('MM-dd HH:mm')) +
                     "`n" + $keepText
            Send-TelegramRaw -Config $Config -Title $title -Text $body
            continue
        }

        if ($unmuteWords -contains $cmd) {
            Clear-AlertMute
            Send-TelegramRaw -Config $Config `
                -Title (Get-MuteMsg $Config 'unmuted_title' 'Alerts resumed') `
                -Text  (Get-MuteMsg $Config 'unmuted_body' 'Mute cleared manually.')
            continue
        }

        if ($helpWords -contains $cmd) {
            Send-TelegramRaw -Config $Config `
                -Title (Get-MuteMsg $Config 'help_title' 'Commands') `
                -Text  (Get-HelpText $Config)
            continue
        }

        if ($statusWords -contains $cmd) {
            $m = Get-AlertMute
            if ($m) {
                $left = [int]([datetime]$m.until - (Get-Date)).TotalMinutes
                $body = (Get-MuteMsg $Config 'status_muted' 'Muted. {m} minutes left, keep={k}, suppressed={n}') `
                          -replace '\{m\}', $left -replace '\{k\}', $m.keep -replace '\{n\}', ([int]$m.suppressed)
            } else {
                $body = Get-MuteMsg $Config 'status_active' 'Monitoring active. No mute.'
            }
            Send-TelegramRaw -Config $Config `
                -Title (Get-MuteMsg $Config 'status_title' 'Monitor status') -Text $body
            continue
        }
    }

    try { $maxId | Set-Content -Path $script:OffsetFile -Encoding ASCII } catch {}
}

function Send-TelegramRaw {
    <# Bypasses the mute check - command replies must always go out. #>
    param($Config, [string]$Title, [string]$Text)
    $tg = $Config.Telegram
    if (-not $tg -or -not $tg.BotToken -or -not $tg.ChatId) { return }
    $stamp = Get-Date -Format 'MM-dd HH:mm'
    $body  = "$([char]::ConvertFromUtf32(0x1F507)) [$Title]`n$Text`n`n$stamp"
    $payload = @{ chat_id = $tg.ChatId; text = $body; disable_notification = $true }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes(($payload | ConvertTo-Json -Compress))
    try {
        Invoke-RestMethod -Uri "https://api.telegram.org/bot$($tg.BotToken)/sendMessage" `
            -Method Post -Body $bytes -ContentType 'application/json; charset=utf-8' -TimeoutSec 15 | Out-Null
    } catch {}
}