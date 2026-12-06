<#
    Notify-Telegram.ps1  (shared alert sender)
    - Severity label comes from $Config.Msg.severity (Korean, loaded from
      messages.ko.json) when available; ASCII fallback otherwise.
    - Body is sent as UTF-8 JSON so Korean text transmits correctly.
    - Rate limit guard: >=1.5s between sends, 429 handled with retry_after.
    - When Telegram fails, falls back to e-mail so an outage does not swallow
      alerts silently. See Send-MailFallback below.
    - This file stays pure ASCII (emoji via unicode escape).
#>

$nh = Join-Path $PSScriptRoot 'Alert-NightHold.ps1'
if (Test-Path $nh) { . $nh }

function Send-MailFallback {
    <#
        Last-resort delivery when Telegram is unreachable.

        Rules:
          - Never throws. An alert-delivery failure must not stop collection.
          - Deduplicates: the same subject within $QuietMinutes is skipped, or a
            2-minute cycle with a stuck Telegram would flood the mailbox.
          - Reads SMTP settings from .env next to this script.
    #>
    param(
        [Parameter(Mandatory)][string]$Subject,
        [string]$Body = '',
        [int]$QuietMinutes = 30
    )

    try {
        $envFile = Join-Path $PSScriptRoot '.env'
        if (-not (Test-Path $envFile)) { return $false }

        $cfg = @{}
        Get-Content $envFile -ErrorAction Stop | ForEach-Object {
            if ($_ -match '^\s*([^#=]+)=(.*)$') { $cfg[$Matches[1].Trim()] = $Matches[2].Trim() }
        }

        $smtpHost = $cfg['SMTP_HOST']; $smtpUser = $cfg['SMTP_USER']
        $smtpPass = $cfg['SMTP_PASS']; $mailTo   = $cfg['MAIL_TO']
        $mailFrom = $cfg['MAIL_FROM']
        if (-not $smtpHost -or -not $smtpUser -or -not $smtpPass -or -not $mailTo) { return $false }
        if (-not $mailFrom) { $mailFrom = $smtpUser }
        $smtpPort = 587
        if ($cfg['SMTP_PORT']) { $smtpPort = [int]$cfg['SMTP_PORT'] }

        # ---- dedupe -------------------------------------------------------
        # Key on the subject only. Bodies carry timestamps and would never match.
        $stateFile = (Join-Path $PSScriptRoot 'mail-fallback.json')
        $state = @{}
        if (Test-Path $stateFile) {
            try { (Get-Content $stateFile -Raw | ConvertFrom-Json).PSObject.Properties |
                    ForEach-Object { $state[$_.Name] = $_.Value } } catch {}
        }
        $md5 = [System.Security.Cryptography.MD5]::Create()
        $key = [BitConverter]::ToString(
                 $md5.ComputeHash([Text.Encoding]::UTF8.GetBytes($Subject))).Replace('-','')
        if ($state[$key]) {
            try {
                if (((Get-Date) - [datetime]$state[$key]).TotalMinutes -lt $QuietMinutes) { return $false }
            } catch {}
        }

        # ---- send ---------------------------------------------------------
        $sec  = ConvertTo-SecureString $smtpPass -AsPlainText -Force
        $mcr  = New-Object System.Management.Automation.PSCredential($smtpUser, $sec)
        $note = "`n`n---`n" +
                "This message was sent because Telegram delivery failed.`n" +
                "Host: $env:COMPUTERNAME  Time: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"

        Send-MailMessage -SmtpServer $smtpHost -Port $smtpPort -UseSsl `
            -Credential $mcr -From $mailFrom -To $mailTo `
            -Subject $Subject -Body ($Body + $note) `
            -Encoding ([System.Text.Encoding]::UTF8) -ErrorAction Stop

        $state[$key] = (Get-Date).ToString('o')
        # Keep the state file from growing forever.
        if ($state.Count -gt 200) {
            $keep = $state.GetEnumerator() | Sort-Object { [datetime]$_.Value } -Descending |
                    Select-Object -First 100
            $state = @{}
            foreach ($k in $keep) { $state[$k.Key] = $k.Value }
        }
        $state | ConvertTo-Json -Compress | Set-Content -Path $stateFile -Encoding ASCII
        Write-Host "[Mail] fallback sent: $Subject" -ForegroundColor DarkYellow
        return $true
    }
    catch {
        Write-Host "[Mail] fallback failed: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

function Send-Telegram {
    param(
        [Parameter(Mandatory)] $Config,
        [ValidateSet('critical','warning','summary','info')] [string]$Severity = 'info',
        [Parameter(Mandatory)][string]$Title,
        [string]$Body = '',
        [string]$RuleId = '',
        [string]$LabelOverride = ''
    )
    # Mute check. Collection and evaluation keep running - only delivery stops.
    if (Get-Command Test-AlertMuted -ErrorAction SilentlyContinue) {
        if (Test-AlertMuted -Severity $Severity -RuleId $RuleId) { return $false }
    }
    # Night hold. Outside work hours a non-wake alert waits for the 09:30 batch.
    if (Get-Command Test-NightHold -ErrorAction SilentlyContinue) {
        if (Test-NightHold -Config $Config -Severity $Severity -RuleId $RuleId) {
            Add-HeldAlert -Config $Config -Severity $Severity -Title $Title -Body $Body -RuleId $RuleId | Out-Null
            return $false
        }
    }
    $tg = $Config.Telegram
    if (-not $tg -or -not $tg.BotToken -or -not $tg.ChatId) {
        Write-Host "[Telegram] not configured - skipped: $Title" -ForegroundColor DarkYellow
        try { Add-Content -LiteralPath (Join-Path $PSScriptRoot 'notify-telegram.log') -Encoding UTF8 -Value ('[{0}] [FAIL] Telegram not configured - alert dropped: {1}' -f (Get-Date -f 'yyyy-MM-dd HH:mm:ss'), $Title) } catch { }
        return $false
    }
    $emoji = switch ($Severity) {
        'critical' { [char]::ConvertFromUtf32(0x1F534) }
        'warning'  { [char]::ConvertFromUtf32(0x1F7E1) }
        'summary'  { [char]::ConvertFromUtf32(0x1F7E2) }
        default    { [char]::ConvertFromUtf32(0x2139) }
    }
    # info is for things we want recorded but not pushed. A rule still in its
    # learning period should fill the baseline quietly - new_exec_path sent
    # 40 messages its first night before this existed.
    if ($Severity -eq 'info') { return }

    # Burst suppression. A rule that fires dozens of times in a few minutes is
    # telling us one thing, not forty - new_exec_path sent 40 messages in one
    # night. Send the first few, then count the rest and report once.
    # critical is never suppressed; a real incident must not be batched away.
    $burstDir = $PSScriptRoot
    if ($Config.DbPath) { $burstDir = Split-Path -Parent $Config.DbPath }
    $burstFile = Join-Path $burstDir 'alert-burst.json'
    $burstWinMin = 10
    $burstMax    = 3
    if ($RuleId -and $Severity -ne 'critical' -and $Severity -ne 'summary') {
        $st = @{}
        # ConvertFrom-Json -AsHashtable needs PS6+. The scheduled tasks run
        # under Windows PowerShell 5.1, so convert manually.
        try {
            if (Test-Path $burstFile) {
                $o = Get-Content $burstFile -Raw | ConvertFrom-Json
                foreach ($p in $o.PSObject.Properties) {
                    $st[$p.Name] = @{ windowStart = $p.Value.windowStart; sent = [int]$p.Value.sent; suppressed = [int]$p.Value.suppressed }
                }
            }
        } catch { $st = @{} }
        if (-not $st) { $st = @{} }
        $now = Get-Date
        $e = $st[$RuleId]
        if ($e -and $e.windowStart -and ($now - [datetime]$e.windowStart).TotalMinutes -lt $burstWinMin) {
            $e.sent = [int]$e.sent + 1
            if ([int]$e.sent -gt $burstMax) {
                $e.suppressed = [int]$e.suppressed + 1
                $st[$RuleId] = $e
                try { $st | ConvertTo-Json -Depth 5 | Set-Content $burstFile -Encoding UTF8 } catch {}
                return
            }
        } else {
            # Window expired. If we held anything back, say so once.
            if ($e -and [int]$e.suppressed -gt 0) {
                $n = [int]$e.suppressed
                $sTitle = if ($Config.Msg -and $Config.Msg.burst -and $Config.Msg.burst.title) { $Config.Msg.burst.title } else { 'Alerts suppressed' }
                $sBody  = if ($Config.Msg -and $Config.Msg.burst -and $Config.Msg.burst.body)  { $Config.Msg.burst.body }  else { '{rule}: {n} more in the last {m} minutes' }
                $sBody  = $sBody -replace '\{rule\}', $RuleId -replace '\{n\}', $n -replace '\{m\}', $burstWinMin
                Send-Telegram -Config $Config -Severity summary -Title $sTitle -Body $sBody
            }
            $e = @{ windowStart = $now.ToString('s'); sent = 1; suppressed = 0 }
        }
        $st[$RuleId] = $e
        try { $st | ConvertTo-Json -Depth 5 | Set-Content $burstFile -Encoding UTF8 } catch {}
    }

    # ---- work-hours immediate judging (2026-12-02) ------------------------
    # Warnings only, with a rule id, and not on the wake list. info has
    # already returned above; summary is a scheduled digest; critical must
    # not wait on anything, which also keeps the five intrusion rules out of
    # here without copying their list from Diagnose-HeldAlerts.ps1. The wake
    # list is read through Get-WakeRules rather than copied.
    #
    # The switch is a file: judging runs only while
    # <db folder>\judge-now.enabled exists. Delete it and judging stops on
    # the next alert, with no code change and no restart.
    #
    # $Body is touched only after a result file reads back clean. Any other
    # outcome leaves the alert exactly as it would have gone out - this
    # function is the single road every alert takes.
    try {
        # Get-Command guards this the way line 109 guards Test-NightHold:
        # Alert-NightHold.ps1 is loaded conditionally, so an undefined
        # Get-WakeRules would raise a terminating error right here - on the
        # one path every alert takes. The try wraps the whole block for the
        # same reason: a condition that throws is not caught by a try that
        # sits inside it.
        if ($Severity -eq 'warning' -and $RuleId -and
            (Get-Command Get-WakeRules -ErrorAction SilentlyContinue) -and
            -not ((Get-WakeRules -Config $Config) -contains $RuleId)) {
            $jDir = $PSScriptRoot
            if ($Config.DbPath) { $jDir = Split-Path -Parent $Config.DbPath }
            if (Test-Path -LiteralPath (Join-Path $jDir 'judge-now.enabled')) {
                $jExe = $null
                $jCmd = Get-Command pwsh.exe -ErrorAction SilentlyContinue
                if ($jCmd) { $jExe = $jCmd.Source }
                $jPs1 = Join-Path $PSScriptRoot 'Judge-Alert.ps1'
                if ($jExe -and (Test-Path -LiteralPath $jPs1)) {
                    # One file pair per call, so two alerts in the same cycle
                    # cannot read each other''s result, and neither touches
                    # judge-result.json - that one belongs to the 09:30 batch.
                    $jTag = '{0}-{1}' -f $PID, (Get-Date -Format 'HHmmssfff')
                    $jIn  = Join-Path $jDir ('judge-now-in-'  + $jTag + '.json')
                    $jRes = Join-Path $jDir ('judge-now-res-' + $jTag + '.json')
                    # Field names are the ones Add-HeldAlert writes, so the
                    # judge sees the same shape as the nightly queue.
                    @([pscustomobject]@{
                        ruleId   = $RuleId
                        severity = $Severity
                        title    = $Title
                        body     = $Body
                        at       = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
                    }) | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $jIn -Encoding UTF8
                    # ProcessStartInfo rather than Start-Process: the script
                    # path holds a space, and 5.1 does not quote ArgumentList
                    # entries. Quoting it here is explicit and gives a hard
                    # parent-side timeout.
                    $psi = New-Object System.Diagnostics.ProcessStartInfo
                    $psi.FileName  = $jExe
                    $psi.Arguments = '-NoProfile -File "{0}" -InputFile "{1}" -ResultFile "{2}" -TimeoutSec 25' -f $jPs1, $jIn, $jRes
                    $psi.UseShellExecute = $false
                    $psi.CreateNoWindow  = $true
                    $jProc = [System.Diagnostics.Process]::Start($psi)
                    if (-not $jProc.WaitForExit(35000)) { try { $jProc.Kill() } catch {} }
                    if (Test-Path -LiteralPath $jRes) {
                        $jr = Get-Content -LiteralPath $jRes -Raw -Encoding UTF8 | ConvertFrom-Json
                        # A single item comes back as an object, not an array.
                        # @() makes both shapes indexable - $jr.items[0] alone
                        # would break on the common case of one alert.
                        $jItems = @($jr.items)
                        if ($jr.ok -and $jItems.Count -ge 1 -and $jItems[0].verdict) {
                            $jWhy = "$($jItems[0].reason)"
                            if ($jWhy.Length -gt 150) { $jWhy = $jWhy.Substring(0,150) + '...' }
                            $jHead = '[판정] ' + $jItems[0].verdict
                            if ($jWhy) { $jHead = $jHead + ' - ' + $jWhy }
                            $Body = $jHead + "`n" + $Body
                        }
                    }
                    Remove-Item -LiteralPath $jIn  -Force -ErrorAction SilentlyContinue
                    Remove-Item -LiteralPath $jRes -Force -ErrorAction SilentlyContinue
                }
            }
        }
    } catch { }

    $label = switch ($Severity) { 'critical' {'CRITICAL'} 'warning' {'WARNING'} 'summary' {'DAILY'} default {'INFO'} }
    if ($Config.Msg -and $Config.Msg.severity.$Severity) { $label = $Config.Msg.severity.$Severity }
    if ($LabelOverride) { $label = $LabelOverride }   # caller can override the severity label
    $stamp = Get-Date -Format 'MM-dd HH:mm'
    # Send the guide link with the alert so the reader does not have to hunt for the next step.
    $text  = "$emoji [$label] $Title`n$Body`n`n$stamp"
    if ($Config.GuideUrl -and $Severity -ne 'summary') {
        $text += "`n$($Config.GuideUrl)#$RuleId"
    }

    $uri = "https://api.telegram.org/bot$($tg.BotToken)/sendMessage"
    $payload = @{ chat_id = $tg.ChatId; text = $text; disable_notification = ($Severity -ne 'critical') }
    $json  = $payload | ConvertTo-Json -Compress
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)

    $gapDir = $PSScriptRoot
    if ($Config.DbPath) { $gapDir = Split-Path -Parent $Config.DbPath }
    $gapFile = Join-Path $gapDir 'tg-last.txt'
    try {
        if (Test-Path $gapFile) {
            $last = [datetime]((Get-Content $gapFile -Raw).Trim())
            $wait = 1.5 - ((Get-Date) - $last).TotalSeconds
            if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]($wait * 1000)) }
        }
    } catch {}

    for ($try = 1; $try -le 3; $try++) {
        try {
            Invoke-RestMethod -Uri $uri -Method Post -Body $bytes -ContentType 'application/json; charset=utf-8' -TimeoutSec 15 | Out-Null
            try { (Get-Date).ToString('o') | Set-Content -Path $gapFile -Encoding ASCII } catch {}
            return $true
        }
        catch {
            $retryAfter = 0
            $resp = $_.Exception.Response
            if ($resp -and $resp.StatusCode.value__ -eq 429) {
                try {
                    $sr  = New-Object System.IO.StreamReader($resp.GetResponseStream())
                    $err = $sr.ReadToEnd() | ConvertFrom-Json
                    if ($err.parameters.retry_after) { $retryAfter = [int]$err.parameters.retry_after }
                } catch {}
                if ($retryAfter -le 0) { $retryAfter = 5 * $try }
                Write-Host "[Telegram] 429 - waiting ${retryAfter}s (try $try/3)" -ForegroundColor DarkYellow
                Start-Sleep -Seconds $retryAfter
                continue
            }
            if ($try -lt 3) { Start-Sleep -Seconds 2; continue }

            # All retries exhausted. Fall back to e-mail so the alert is not lost.
            Write-Host "[Telegram] send failed: $($_.Exception.Message)" -ForegroundColor Red
            $mailSubject = "[Monitor] $label - $Title"
            $mailBody    = "$Body`n`nSeverity: $Severity`nTelegram error: $($_.Exception.Message)"
            Send-MailFallback -Subject $mailSubject -Body $mailBody | Out-Null
            return $false
        }
    }
    return $false
}
