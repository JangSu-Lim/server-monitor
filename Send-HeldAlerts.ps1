<#
    Send-HeldAlerts.ps1   send the overnight queue as one message

    Runs at 09:30, half an hour after the daily work report, so the two do not
    arrive together and are easy to tell apart.

    Can be run at any time, not only at 09:30. If the scheduled run is missed
    the next one still clears the queue, and a queue that has been waiting too
    long says so at the top of the message.

    Language
      Strings in this file are ASCII only. Comments are not - some are
      Korean, and this file carries a byte order mark so PowerShell 5.1
      reads them correctly. The earlier wording claimed the whole file was
      ASCII; that stopped being true some time ago and 2026-11-27 added
      more. Korean strings
      live in messages.ko.json under a "held" block and are read at run time;
      the English text below is only the fallback for when that block is
      missing. Putting Korean in the script itself is what broke the first
      version of this file - without a byte order mark PowerShell 5.1 reads it
      as ANSI and the parse fails.

      Add this to messages.ko.json (the applier does it):

        "held": {
          "title":   "밤사이 알림 {n}건",
          "byRule":  "--- 규칙별 ---",
          "byTime":  "--- 시각순 ---",
          "stale":   "[주의] 가장 오래된 건이 {h}시간 전입니다 - 아침 발송이 빠졌습니다",
          "dropped": "[주의] 큐 한도를 넘어 오래된 {n}건이 버려졌습니다",
          "window":  "보류 구간 {from} ~ 지금"
        }

    Register on the monitoring PC (run once, as administrator):
        $a = New-ScheduledTaskAction -Execute 'powershell.exe' `
             -Argument '-NoProfile -ExecutionPolicy Bypass -File "<설치 폴더>\Send-HeldAlerts.ps1" -Quiet'
        $t = New-ScheduledTaskTrigger -Daily -At 09:30
        Register-ScheduledTask -TaskName 'ServerMon-HeldAlerts' -Action $a -Trigger $t `
             -User 'SYSTEM' -RunLevel Highest -Description 'night-held alert batch'

    Then add to automation-jobs.json, so a sender that stops is itself caught:
        name : "야간 보류 알림 발송"
        task : "ServerMon-HeldAlerts"
        log  : ".\\held-alerts.log"
        ok   : "sent \\d+ held alert|nothing held"
        schedule : "daily",  at : "09:30",  graceMin : 60

    Without that entry a broken sender would be silent, which is the one
    failure that matters here: an alert that is held and never delivered is
    worse than one that arrives at 3am.

    Usage
        .\Send-HeldAlerts.ps1              # send, write the log
        .\Send-HeldAlerts.ps1 -Quiet       # log only, no console output
        .\Send-HeldAlerts.ps1 -WhatIf      # show what would go, send nothing
#>
param(
    [string]$ConfigPath = "$PSScriptRoot\config.psd1",
    [string]$LogPath    = (Join-Path $PSScriptRoot 'held-alerts.log'),
    # 2026-12-04: 6 -> 18. The hold window runs 18:30 to 09:30, so a queue     # can legitimately be 15 hours old at send time. At 6 hours anything     # that arrived before 03:30 was reported as a missed send - that is the     # normal case, not an exception, and it fired on 12-03 and 12-04.     # 18 leaves three hours over the longest honest wait, so the warning now     # only appears when a send really was skipped and yesterday is still in     # the queue.
    [int]$StaleHours    = 18,
    [switch]$Quiet,
    [switch]$WhatIf
)

$ErrorActionPreference = 'Stop'

$StampFmt = 'yyyy-MM-dd HH:mm:ss'
$logDir = Split-Path -Parent $LogPath
if ($logDir -and -not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }

function Log {
    param([string]$Text)
    $line = '{0}  {1}' -f (Get-Date -Format $StampFmt), $Text
    Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8
    if (-not $Quiet) { Write-Host $line }
}

# ------------------------------------------------------------------ load
try {
    $cfg = Import-PowerShellDataFile -LiteralPath $ConfigPath
    foreach ($__cfgKey in @('DbPath', 'CredentialPath')) { if ($cfg[$__cfgKey] -and -not [IO.Path]::IsPathRooted($cfg[$__cfgKey])) { $cfg[$__cfgKey] = Join-Path (Split-Path -Parent $ConfigPath) $cfg[$__cfgKey] } }   # config.psd1 의 상대 경로 = config.psd1 폴더 기준
} catch {
    Log ('[FAIL] cannot read config: {0} - {1}' -f $ConfigPath, $_.Exception.Message)
    exit 1
}

# 토큰은 config.psd1 이 아니라 .env 에 있다. 다른 발송 스크립트
# (3_Evaluate-Rules, 4_Daily-Summary, 5_Weekly-Summary)와 같은 방식으로
# 덮어쓰지 않으면 BotToken 이 비어 Send-Telegram 이 전송 전에 false 를
# 돌려준다. 2026-11-27 에 야간 보류 첫 발송이 이것으로 실패했다.
. "$PSScriptRoot\Load-DotEnv.ps1"
$envmap = Import-DotEnv "$PSScriptRoot\.env"
if (-not $cfg.Telegram) { $cfg.Telegram = @{} }
if ($envmap['TELEGRAM_BOT_TOKEN']) { $cfg.Telegram.BotToken = $envmap['TELEGRAM_BOT_TOKEN'] }
if ($envmap['TELEGRAM_CHAT_ID'])   { $cfg.Telegram.ChatId   = $envmap['TELEGRAM_CHAT_ID'] }

# Korean message strings live with the rest of them, not in this file.
$msgPath = Join-Path $PSScriptRoot 'messages.ko.json'
if (Test-Path $msgPath) {
    try { $cfg.Msg = Get-Content $msgPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { }
}

function M {
    <# A "held" string from messages.ko.json, or the English fallback. #>
    param([string]$Key, [string]$Fallback)
    if ($cfg.Msg -and $cfg.Msg.held -and $cfg.Msg.held.$Key) { return "$($cfg.Msg.held.$Key)" }
    return $Fallback
}

. "$PSScriptRoot\Notify-Telegram.ps1"

$nh = Join-Path $PSScriptRoot 'Alert-NightHold.ps1'
if (-not (Test-Path $nh)) {
    Log ('[FAIL] Alert-NightHold.ps1 not found: {0}' -f $nh)
    exit 1
}
. $nh

# ------------------------------------------------------------------ read
$s = Get-HeldSummary -Config $cfg

if ($s.Count -eq 0) {
    Log 'nothing held'
    exit 0
}

# ----------------------------------------------------------------- judge
# 09:00 판정 결과를 덧붙이기만 한다. 판정은 참고다.
# 없거나 어긋나면 판정 없이 큐만 보낸다 - 판정이 발송을 막아선 안 된다.
$JudgeFile  = (Join-Path $PSScriptRoot 'judge-result.json')
$jr         = $null
$judgeItems = $null
$judgeNote  = ''
$judgeCnt   = @{ '확인 필요' = 0; '조치 불필요' = 0; '판단 불가' = 0 }

if (Test-Path -LiteralPath $JudgeFile) {
    try { $jr = Get-Content -LiteralPath $JudgeFile -Raw -Encoding UTF8 | ConvertFrom-Json } catch { }

    if ($null -eq $jr) {
        $judgeNote = '[판정 실패: 결과 파일을 읽을 수 없음]'
    } elseif (-not $jr.ok) {
        $why = "$($jr.reason)"
        if (-not $why) { $why = '사유 없음' }
        $judgeNote = '[판정 실패: ' + $why + ']'
    } else {
        # 번호만 믿지 않는다. 09:00 판정과 09:30 발송 사이에 큐가 바뀌면
        # 번호가 밀려 엉뚱한 알림에 판정이 붙는다. 룰 이름을 통째로
        # 대조해 하나라도 어긋나면 판정 전체를 버린다.
        $ji = @($jr.items)
        $fit = ($ji.Count -eq $s.Items.Count)
        if ($fit) {
            for ($i = 0; $i -lt $ji.Count; $i++) {
                if ("$($ji[$i].rule)" -ne "$($s.Items[$i].ruleId)") { $fit = $false; break }
            }
        }
        if ($fit) {
            $judgeItems = $ji
        } else {
            $judgeNote = ('[판정 버림: 큐가 바뀌어 번호가 맞지 않음 - 판정 {0}건 / 큐 {1}건]' -f $ji.Count, $s.Items.Count)
        }
    }
} else {
    $judgeNote = '[판정 없음: 결과 파일이 아직 없음]'
}

# 판정을 항목에 단다. 아래에서 시간순으로 다시 정렬하므로,
# 번호가 아니라 항목 자체에 붙여야 따라간다.
for ($i = 0; $i -lt $s.Items.Count; $i++) {
    $v = ''
    if ($judgeItems) { $v = "$($judgeItems[$i].verdict)" }
    if ($judgeCnt.ContainsKey($v)) { $judgeCnt[$v] = $judgeCnt[$v] + 1 }
    $s.Items[$i] | Add-Member -NotePropertyName '_verdict' -NotePropertyValue $v -Force
}

# ---------------------------------------------------------------- compose
# A queue older than StaleHours means a send was missed. Say so first - the
# reader needs to know these are not all from last night.
$ageH = 0
$stale = $false
if ($s.Oldest) {
    $ageH = ((Get-Date) - $s.Oldest).TotalHours
    if ($ageH -gt $StaleHours) { $stale = $true }
}

$head = @()
if ($stale) {
    $t = M 'stale' '[WARN] oldest entry is {h} hours old - a morning send was missed'
    $head += ($t -replace '\{h\}', ('{0:N0}' -f $ageH))
}
if ($s.Dropped -gt 0) {
    $t = M 'dropped' '[WARN] queue cap reached - {n} oldest entries were dropped'
    $head += ($t -replace '\{n\}', $s.Dropped)
}
if ($s.Oldest) {
    $t = M 'window' 'held from {from} until now'
    $head += ($t -replace '\{from\}', ('{0:MM-dd HH:mm}' -f $s.Oldest))
}

if ($judgeNote) {
    $head += $judgeNote
} elseif ($judgeItems) {
    $head += ('[판정] 확인 필요 {0} / 조치 불필요 {1} / 판단 불가 {2}' -f `
        $judgeCnt['확인 필요'], $judgeCnt['조치 불필요'], $judgeCnt['판단 불가'])
    if ($jr.suppress) {
        $head += '[주의] 보류 전환이 켜져 있습니다 - 조치 불필요로 판정된 항목은 다음부터 묶입니다.'
    } else {
        $head += '[관찰 기간] 판정은 표시만 하고 아무것도 빼지 않습니다.'
    }
}

$lines = @()
$lines += (M 'byRule' '--- by rule ---')
foreach ($g in $s.ByRule) {
    $lines += ('  {0}  x{1}' -f $g.RuleId, $g.Count)
}
$lines += ''
$lines += (M 'byTime' '--- in order ---')
foreach ($it in @($s.Items | Sort-Object at)) {
    # try cannot be used as an expression on PowerShell 5.1, which is what the
    # scheduled tasks run under. Assign first, then overwrite on success.
    $when = "$($it.at)"
    try { $when = ([datetime]$it.at).ToString('MM-dd HH:mm') } catch { }
    $one = "$($it.title) $($it.body)" -replace '\s+', ' '
    if ($one.Length -gt 110) { $one = $one.Substring(0, 110) + '...' }
    $mark = ''
    if ($it.PSObject.Properties['_verdict'] -and $it._verdict) { $mark = '[' + $it._verdict + '] ' }
    $lines += ('  {0}  {1}{2}' -f $when, $mark, $one.Trim())
}

$body = (@($head) + @('') + $lines) -join "`n"

$title = (M 'title' 'Held overnight: {n} alert(s)') -replace '\{n\}', $s.Count

# ------------------------------------------------------------------ send
if ($WhatIf) {
    Write-Host ''
    Write-Host ('=== ' + $title + ' ===')
    Write-Host $body
    Write-Host ''
    Log ('[preview] {0} held alert(s) - nothing sent' -f $s.Count)
    exit 0
}

# Sent as summary on purpose: summary is exempt from night hold and from burst
# suppression, so the batch cannot be held or trimmed by the very machinery it
# exists to serve.
$ok = $false
try {
    $ok = Send-Telegram -Config $cfg -Severity summary -Title $title -Body $body -RuleId 'held_alerts'
} catch {
    Log ('[FAIL] send error - {0}' -f $_.Exception.Message)
    exit 1
}

if ($ok -eq $false) {
    # Send-Telegram returns false when Telegram is not configured or muted.
    # The queue is kept: better a repeat tomorrow than a silent loss.
    $why = 'mute, or Telegram send failure after retries'
    if (-not $cfg.Telegram -or -not $cfg.Telegram.BotToken -or -not $cfg.Telegram.ChatId) {
        $why = 'Telegram token or chat id missing - check the .env load in this script'
    }
    Log ('[FAIL] not delivered - {0} alert(s) kept in queue. Send-Telegram returned false: {1}' -f $s.Count, $why)
    exit 1
}

Clear-HeldAlerts -Config $cfg
Log ('sent {0} held alert(s) in one message, queue cleared' -f $s.Count)
exit 0
