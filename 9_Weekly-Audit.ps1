<#
  9_Weekly-Audit.ps1
  Weekly full audit against the monitoring baseline.

  Why this exists:
    Rules only fire on CHANGE. Anything that already existed at onboarding
    time was learned as normal. Anything planted before onboarding stays
    invisible to change-based rules for exactly that reason.
    This script re-examines the CURRENT state, not the delta.

  Usage:
    .\9_Weekly-Audit.ps1                 # console report
    .\9_Weekly-Audit.ps1 -Telegram       # also send summary to telegram
#>

param(
    [string]$Db       = (Join-Path $PSScriptRoot 'monitoring.db'),
    [switch]$Telegram
)

$ErrorActionPreference = 'Stop'
Import-Module PSSQLite -ErrorAction SilentlyContinue

function Q($sql) { Invoke-SqliteQuery -DataSource $Db -Query $sql }

# 백업·복제 제품의 실행 파일·포트 (config.psd1 ServiceNames). 없으면 기본값.
$snReplProcs = @('repl_engine.exe', 'repl_manager.exe', 'repl_console.exe')
$snReplPort  = 25000
try {
    $__cfg = Import-PowerShellDataFile -Path (Join-Path $PSScriptRoot 'config.psd1')
    if ($__cfg.ServiceNames) {
        if ($__cfg.ServiceNames.ReplicationProcesses) { $snReplProcs = @($__cfg.ServiceNames.ReplicationProcesses) }
        if ($__cfg.ServiceNames.ReplicationPort)      { $snReplPort  = [int]$__cfg.ServiceNames.ReplicationPort }
    }
} catch {}

$findings = New-Object System.Collections.ArrayList
function Add-Finding($sev, $cat, $server, $detail) {
    [void]$findings.Add([pscustomobject]@{
        Severity = $sev; Category = $cat; Server = $server; Detail = $detail
    })
}

$line = '=' * 78
Write-Host ""
Write-Host $line
Write-Host ("  WEEKLY AUDIT   {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm'))
Write-Host $line

# ---------------------------------------------------------------- 1. services
# Services whose binary lives outside Program Files / Windows.
# Legit exceptions are whitelisted below - keep this list SHORT and reviewed.

$svcIgnore = @(
    '\\ProgramData\\Microsoft\\Windows Defender\\'
    '\\ProgramData\\RemoteSupportTool\\'
    '\\Users\\Public\\Documents\\VendorAgent\\'
) -join '|'

Write-Host "`n[1] Services in unusual locations"
$rows = Q @"
SELECT server, item_key FROM baseline
WHERE kind='service_path'
  AND ( item_key LIKE '%ProgramData%'
     OR item_key LIKE '%\Users\%'
     OR item_key LIKE '%\Temp\%'
     OR item_key LIKE '%\AppData\%'
     OR item_key LIKE '%\Public\%' )
ORDER BY server, item_key
"@
$hit = 0
foreach ($r in $rows) {
    if ($r.item_key -match $svcIgnore) { continue }
    $hit++
    Add-Finding 'HIGH' 'service_location' $r.server $r.item_key
    Write-Host ("    [HIGH] {0,-12} {1}" -f $r.server, $r.item_key) -ForegroundColor Red
}
if ($hit -eq 0) { Write-Host "    clean" -ForegroundColor Green }

# ------------------------------------------------------------- 3. unsigned
Write-Host "`n[3] Unsigned binaries (excluding known business apps)"
$sigWhitelist = @(
    'EmrClient.exe','OrderClient.exe','ImageViewer.exe','ClaimClient.exe','DurClient.exe'
    'MsgService.exe','MsgSend.exe','CloudBackup.exe'
    'WEBAPP.exe','httpd.exe'
    $snReplProcs
    'rotatelogs.exe','java.exe','BACSTray.exe','hpepqiesrv.exe','ClientProxy.exe'
    'ssacli.exe','sum_service_x64.exe','mysqld.exe','tomcat8.exe'
    'DbMonitor.exe','CrmClient.exe','MsgControl.exe','DismHost.exe',
    'AcroDiff.exe','AcroEdit.exe','CloudBackup_4.5.exe'
)
$rows = Q "SELECT server, path, status FROM file_signature WHERE status <> 'Valid' ORDER BY server, path"
$hit = 0
foreach ($r in $rows) {
    $leaf = Split-Path $r.path -Leaf
    if ($sigWhitelist -contains $leaf) { continue }
    $hit++
    Add-Finding 'MED' 'unsigned' $r.server ("{0}  [{1}]" -f $r.path, $r.status)
    Write-Host ("    [MED ] {0,-12} {1} [{2}]" -f $r.server, $r.path, $r.status) -ForegroundColor Yellow
}
if ($hit -eq 0) { Write-Host "    clean" -ForegroundColor Green }

# --------------------------------------------------------- 4. admin members
Write-Host "`n[4] Local Administrators members"
$rows = Q "SELECT server, item_key FROM baseline WHERE kind='admin_member' ORDER BY server, item_key"
$expected = @('Administrator','svc_monitor','Domain Admins')
foreach ($r in $rows) {
    $known = $false
    foreach ($e in $expected) { if ($r.item_key -match [regex]::Escape($e)) { $known = $true; break } }
    if ($known) {
        Write-Host ("           {0,-12} {1}" -f $r.server, $r.item_key)
    } else {
        Add-Finding 'HIGH' 'admin_member' $r.server $r.item_key
        Write-Host ("    [HIGH] {0,-12} {1}" -f $r.server, $r.item_key) -ForegroundColor Red
    }
}

Write-Host "`n[4b] Disabled accounts still in Administrators"
$rows = Q "SELECT server, item_key FROM baseline WHERE kind='admin_disabled' ORDER BY server, item_key"
$hit = 0
foreach ($r in $rows) {
    $known = $false
    foreach ($e in $expected) { if ($r.item_key -match [regex]::Escape($e)) { $known = $true; break } }
    if ($known) { continue }
    $hit++
    Add-Finding 'HIGH' 'admin_disabled' $r.server $r.item_key
    Write-Host ("    [HIGH] {0,-12} {1}" -f $r.server, $r.item_key) -ForegroundColor Red
}
if ($hit -eq 0) { Write-Host "    clean" -ForegroundColor Green }
# ------------------------------------------------------ 5. listening ports
# Ports open to 0.0.0.0 / :: that are not part of the approved set.
Write-Host "`n[5] Listening ports exposed to all interfaces"
$portOk = @(
    135,139,443,445,80,1433,1434,3389,5985,47001,1311
    $snReplPort
    8005,8009,8014,8015,8016,9191,5306,2179,5000,7788,24000
    15002,15003,18005,18007,8029,8030,8088,8012,8332,8568,8958,9280,9680
)
$rows = Q "SELECT server, item_key FROM baseline WHERE kind='listen_port' ORDER BY server"
$hit = 0
foreach ($r in $rows) {
    if ($r.item_key -notmatch '^(0\.0\.0\.0|::)\|(\d+)') { continue }
    $port = [int]$Matches[2]
    if ($port -ge 49000) { continue }          # ephemeral RPC range
    if ($portOk -contains $port) { continue }
    $hit++
    Add-Finding 'MED' 'open_port' $r.server $r.item_key
    Write-Host ("    [MED ] {0,-12} {1}" -f $r.server, $r.item_key) -ForegroundColor Yellow
}
if ($hit -eq 0) { Write-Host "    clean" -ForegroundColor Green }

# ------------------------------------------------------- 6. outbound / C2
Write-Host "`n[6b] External connections to service processes (inbound)"
$rows = Q @"
SELECT server, item_key FROM baseline
WHERE kind='outbound' AND item_key LIKE '%:dyn|%'
ORDER BY server, item_key
"@
# 확인 완료된 정상 연결만 제외한다. 프로세스 단위로 빼면 8009 같은 건이 묻히므로
# 반드시 "IP 단위"로 추가할 것. 확인 날짜와 사유를 주석으로 남긴다.
$inboundIgnore = @(
    'MsMpEng|MpDefenderCoreService|SearchApp|svchost|OneDrive|msedge|chrome'
    # 예) '^203\.0\.113\.10:'   # 확인 날짜 / 사유 (외부 연동 서버 등)
) -join '|'
$hit = 0
foreach ($r in $rows) {
    if ($r.item_key -match $inboundIgnore) { continue }
    $hit++
    Add-Finding 'MED' 'inbound_conn' $r.server $r.item_key
    Write-Host ("    [MED ] {0,-12} {1}" -f $r.server, $r.item_key) -ForegroundColor Yellow
}
if ($hit -eq 0) { Write-Host "    clean" -ForegroundColor Green }

# ------------------------------------------------- 7. scheduled tasks
Write-Host "`n[7] Scheduled tasks pointing outside Program Files / Windows"
$rows = Q @"
SELECT server, item_key FROM baseline
WHERE kind='sched_task'
  AND ( item_key LIKE '%ProgramData%' OR item_key LIKE '%\Users\%'
     OR item_key LIKE '%\Temp\%' OR item_key LIKE '%\Public\%' )
ORDER BY server
"@
# 운영 환경에서 정상으로 확인한 예약 작업은 아래 패턴에 | 로 이어 붙인다
$taskIgnore = '\\ProgramData\\Microsoft\\Windows Defender\\|^\\Microsoft\\Windows\\'
$hit = 0
foreach ($r in $rows) {
    if ($r.item_key -match $taskIgnore) { continue }
    $hit++
    Add-Finding 'MED' 'sched_task' $r.server $r.item_key
    Write-Host ("    [MED ] {0,-12} {1}" -f $r.server, $r.item_key) -ForegroundColor Yellow
}
if ($hit -eq 0) { Write-Host "    clean" -ForegroundColor Green }

# ------------------------------------------------------------- 8. staleness
Write-Host "`n[8] Baseline freshness"
$rows = Q "SELECT server, MAX(seen_ts) AS last FROM baseline GROUP BY server ORDER BY server"
foreach ($r in $rows) {
    $age = [int]((Get-Date) - [datetime]$r.last).TotalHours
    if ($age -gt 24) {
        Add-Finding 'MED' 'stale_baseline' $r.server ("last update {0}h ago" -f $age)
        Write-Host ("    [MED ] {0,-12} {1}h ago" -f $r.server, $age) -ForegroundColor Yellow
    } else {
        Write-Host ("           {0,-12} {1}h ago" -f $r.server, $age)
    }
}
# Keep the last 60 audit files (about a year of weekly runs) and drop the rest.
try {
    $old = Get-ChildItem $out -Filter '*.csv' -ErrorAction SilentlyContinue |
           Sort-Object LastWriteTime -Descending | Select-Object -Skip 60
    if ($old) {
        $old | Remove-Item -Force -ErrorAction SilentlyContinue
        Write-Host ("  cleaned {0} old audit files" -f $old.Count)
    }
} catch {}

# ----------------------------------------------------------------- summary
Write-Host "`n$line"
$high = @($findings | Where-Object Severity -eq 'HIGH').Count
$med  = @($findings | Where-Object Severity -eq 'MED').Count
Write-Host ("  RESULT   HIGH={0}   MED={1}" -f $high, $med)
Write-Host $line

if ($high -gt 0) {
    Write-Host "`n  HIGH findings:"
    $findings | Where-Object Severity -eq 'HIGH' |
        Group-Object Category | ForEach-Object {
            Write-Host ("    {0} ({1})" -f $_.Name, $_.Count)
            $_.Group | ForEach-Object { Write-Host ("      {0,-12} {1}" -f $_.Server, $_.Detail) }
        }
}

# save to file
$out = (Join-Path $PSScriptRoot 'audit')
if (-not (Test-Path $out)) { New-Item -ItemType Directory -Path $out -Force | Out-Null }
$file = Join-Path $out ("audit_{0}.csv" -f (Get-Date -Format 'yyyyMMdd_HHmm'))
$findings | Export-Csv -Path $file -NoTypeInformation -Encoding UTF8
Write-Host ("`n  saved -> {0}" -f $file)

# optional telegram
if ($Telegram) {
    $envFile = Join-Path $PSScriptRoot '.env'
    if (Test-Path $envFile) {
        $cfg = @{}
        Get-Content $envFile | ForEach-Object {
            if ($_ -match '^\s*([^#=]+)=(.*)$') { $cfg[$Matches[1].Trim()] = $Matches[2].Trim() }
        }
        $token = $cfg['TELEGRAM_BOT_TOKEN']; $chat = $cfg['TELEGRAM_CHAT_ID']
        if ($token -and $chat) {
            $icon = if ($high -gt 0) { [char]0xD83D + [char]0xDD34 } else { [char]0xD83D + [char]0xDFE2 }
                        $lines = New-Object System.Collections.ArrayList
            foreach ($g in ($findings | Group-Object Category)) {
                $sev = ($g.Group | Select-Object -First 1).Severity
                [void]$lines.Add(("[{0}] {1}  {2}건" -f $sev, $g.Name, $g.Count))
                foreach ($d in ($g.Group | Group-Object Detail)) {
                    $srv = ($d.Group | ForEach-Object { $_.Server }) -join ', '
                    [void]$lines.Add(("  {0}" -f $d.Name))
                    [void]$lines.Add(("    -> {0}" -f $srv))
                }
            }
            $body = "{0} [{1}] HIGH={2} MED={3}`n`n{4}" -f `
                $icon, ([char]0xC8FC + [char]0xAC04 + [char]0xC810 + [char]0xAC80), $high, $med,
                ($lines -join "`n")
            Invoke-RestMethod -Method Post -Uri "https://api.telegram.org/bot$token/sendMessage" `
                -Body @{ chat_id = $chat; text = $body } | Out-Null
            Write-Host "  telegram sent"
        }
    }
}

Write-Host ""
Add-Content -LiteralPath "$PSScriptRoot\weekly-audit.log" -Value ("{0}  weekly audit done, HIGH {1} MED {2}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $high, $med) -Encoding UTF8
