<#
    Test-TelegramWindow.ps1
    ------------------------------------------------------------------
    VIP app has failed its Telegram calls every day between 10:10:50 and
    10:12 since 10/17 - 502 Bad Gateway, once a 429. Collection, network
    probes and firewall were all clean at that exact time on all six days,
    so the next step is to call Telegram from the monitoring PC in the same
    window and compare.

    Two call shapes, because they fail differently:
      getMe        short request, finishes immediately
      getUpdates   long poll, holds the connection for up to 25 seconds

    When a Telegram front-end restarts, connections already held open are
    cut with a 502 while fresh short requests still succeed. The VIP app
    uses the long-poll shape, so testing only getMe can come back clean and
    prove nothing. Both are run in parallel.

    Uses the MONITORING bot token only. The VIP bot must not be used -
    getUpdates on that token would collide with the VIP server's own poller
    (409) and the test itself would cause an outage.
    Checked 2026-10-22: the monitoring bot has no webhook set, so getUpdates
    is safe here.

    On failure it records the second, the HTTP status code and the response
    body. A Telegram-shaped body ({"ok":false,"error_code":502,...}) came
    from Telegram; an HTML error page points at something in between.

    Usage:
      .\Test-TelegramWindow.ps1                 # 10:08:00 - 10:13:00
      .\Test-TelegramWindow.ps1 -StartNow       # start immediately (rehearsal)
      .\Test-TelegramWindow.ps1 -Minutes 3      # shorter run
#>
param(
    [string]$StartAt = '10:08:00',
    [int]$Minutes    = 5,
    [switch]$StartNow,
    [string]$OutDir  = (Join-Path $PSScriptRoot 'tgtest')
)

$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
if (-not $here) { $here = (Get-Location).Path }

# ---- token (monitoring bot) ---------------------------------------------
$tok = ((Get-Content "$here\.env" | Where-Object { $_ -match '^TELEGRAM_BOT_TOKEN' }) -split '=',2 |
        Select-Object -Last 1).Trim()
if (-not $tok) { Write-Host "TELEGRAM_BOT_TOKEN not found in .env" -ForegroundColor Red; exit 1 }

# A webhook makes getUpdates fail with 409 - that would be our own doing,
# not the fault we are looking for.
try {
    $wh = (Invoke-RestMethod "https://api.telegram.org/bot$tok/getWebhookInfo" -TimeoutSec 15).result
    $useUpdates = [string]::IsNullOrWhiteSpace($wh.url)
    if (-not $useUpdates) { Write-Host "  webhook is set - getUpdates will be skipped" -ForegroundColor Yellow }
} catch {
    $useUpdates = $false
    Write-Host "  getWebhookInfo failed - getUpdates will be skipped" -ForegroundColor Yellow
}

if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd_HHmm'
$log   = Join-Path $OutDir "tgtest_$stamp.csv"

# ---- wait for the window ------------------------------------------------
if (-not $StartNow) {
    $target = [datetime]::Today.Add([timespan]::Parse($StartAt))
    if ($target -lt (Get-Date)) { $target = $target.AddDays(1) }
    $wait = [int]($target - (Get-Date)).TotalSeconds
    Write-Host ("  waiting until {0} ({1}s)" -f $target.ToString('yyyy-MM-dd HH:mm:ss'), $wait)
    while ((Get-Date) -lt $target) { Start-Sleep -Milliseconds 200 }
}

$stop = (Get-Date).AddMinutes($Minutes)
Write-Host ""
Write-Host ("=== telegram window test  {0} -> {1} ===" -f (Get-Date -Format 'HH:mm:ss'), $stop.ToString('HH:mm:ss'))
Write-Host ("  log: {0}" -f $log)
Write-Host ""

# ---- the worker both jobs run -------------------------------------------
# Invoke-WebRequest is used rather than Invoke-RestMethod so the status code
# and the raw body survive an error.
$worker = {
    param($tok, $method, $query, $timeoutSec, $gapSec, $stopAt, $log)

    function Write-Row($row) {
        $line = '{0},{1},{2},{3},"{4}"' -f $row.ts, $row.call, $row.result, $row.code, ($row.body -replace '"','""')
        for ($i = 0; $i -lt 5; $i++) {
            try { Add-Content -Path $log -Value $line -Encoding UTF8; return } catch { Start-Sleep -Milliseconds 120 }
        }
    }

    while ((Get-Date) -lt $stopAt) {
        $t0 = Get-Date
        $ts = $t0.ToString('HH:mm:ss.fff')
        $uri = "https://api.telegram.org/bot$tok/$method$query"
        try {
            $r = Invoke-WebRequest -Uri $uri -TimeoutSec $timeoutSec -UseBasicParsing
            $ms = [int]((Get-Date) - $t0).TotalMilliseconds
            Write-Row @{ ts=$ts; call=$method; result='ok'; code=$r.StatusCode; body="${ms}ms" }
            Write-Host ("  {0}  {1,-10} ok    {2}ms" -f $ts, $method, $ms)
        } catch {
            $ms   = [int]((Get-Date) - $t0).TotalMilliseconds
            $code = ''
            $body = ''
            try { $code = [int]$_.Exception.Response.StatusCode } catch {}
            try {
                $s = $_.Exception.Response.GetResponseStream()
                $sr = New-Object IO.StreamReader($s)
                $body = $sr.ReadToEnd()
                $sr.Close()
            } catch {}
            if (-not $body) { $body = $_.Exception.Message }
            if ($body.Length -gt 300) { $body = $body.Substring(0,300) }
            Write-Row @{ ts=$ts; call=$method; result='FAIL'; code=$code; body=$body }
            Write-Host ("  {0}  {1,-10} FAIL  code={2}  {3}ms  {4}" -f $ts, $method, $code, $ms, $body) -ForegroundColor Red
        }
        if ($gapSec -gt 0) { Start-Sleep -Seconds $gapSec }
    }
}

Add-Content -Path $log -Value 'ts,call,result,code,body' -Encoding UTF8

$jobs = @()
$jobs += Start-Job -ScriptBlock $worker -ArgumentList $tok, 'getMe', '', 15, 10, $stop, $log

if ($useUpdates) {
    # offset=-1 asks for the last update only, so nothing is consumed from
    # the queue in a way that matters. timeout=25 matches what the VIP app does.
    $jobs += Start-Job -ScriptBlock $worker -ArgumentList $tok, 'getUpdates', '?timeout=25&offset=-1&limit=1', 40, 0, $stop, $log
}

Write-Host ("  running {0} job(s) - getMe every 10s{1}" -f $jobs.Count, $(if ($useUpdates) { ', getUpdates long-poll 25s' } else { '' }))
Write-Host ""

$jobs | ForEach-Object { Receive-Job -Job $_ -Wait -AutoRemoveJob }

# ---- summary ------------------------------------------------------------
Write-Host ""
Write-Host "=== summary ==="
$rows = Import-Csv $log
$rows | Group-Object call, result | ForEach-Object {
    "  {0,-22} {1}" -f $_.Name, $_.Count
}
$fails = @($rows | Where-Object { $_.result -eq 'FAIL' })
if ($fails.Count -gt 0) {
    Write-Host ""
    Write-Host "  failures" -ForegroundColor Red
    $fails | ForEach-Object { "    {0}  {1,-10} code={2}  {3}" -f $_.ts, $_.call, $_.code, $_.body }
    Write-Host ""
    Write-Host "  a body like {""ok"":false,""error_code"":502,...} came from Telegram;"
    Write-Host "  an HTML error page points at something between us and them."
} else {
    Write-Host "  no failures in this window" -ForegroundColor Green
}
Write-Host ""
Write-Host ("  saved -> {0}" -f $log)
Write-Host "  compare these seconds with the VIP app log ([tg-actions] first failure / recovery)."