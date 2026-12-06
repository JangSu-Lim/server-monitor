<#
    3_Evaluate-Rules.ps1  (Step 3+4 - anomaly rules + Telegram alerts)
    ------------------------------------------------------------------
    Reads monitoring.db (from 2_Collect-ServerStatus.ps1), evaluates
    rules.psd1, sends Telegram alerts. Korean alert text is loaded from
    messages.ko.json (pure-ASCII \uXXXX file) so encoding never breaks.

    Alert-fatigue control:
      - diff rules: walk baseline_change by rowid cursor, alert new changes once
      - absence/threshold/pattern: alert on transition-in, recover when cleared,
        stay silent while condition persists (dedup)

    2026-09-19 sec_event 개선:
      - SuppressAfterIds / SuppressWithinMin : 선행 이벤트(예: 2014 플랫폼
        업데이트 성공) 직후 N분 내에 발생한 오류는 교체 과도기로 보고 억제
      - ResolveOnIds        : 복구 이벤트(예: 1150) 수신 시 즉시 해제
      - ResolveWhenRtpOk    : defender_status.rtp 가 정상이면 해제
      - NoTimeoutResolve    : 윈도우 이탈만으로는 해제하지 않음
        (기존에는 WindowMin 이 지나면 실제 상태와 무관하게 "정상 복구됨"이
         나갔다. 2026-09-18 CRMSRV1 3002 건이 19:43 발생 -> 20:43 자동 해제로
         나갔지만 NIS 는 그때도 꺼져 있었다.)

    2026-10-14 sec_event 재발화 방지:
      - 이벤트 단위 룰은 한 번 해제한 item 을 다시 발화하지 않는다. item 에
        이벤트 시각이 들어 있어 같은 item = 같은 이벤트이기 때문이다.
        (CRMSRV1 3002 가 25회 반복된 원인: ResolveWhenRtpOk 로 해제해도 그
         이벤트가 WindowMin 안에 남아 매 사이클 재발화)
      - MinCount 모드는 item 이 고정이라 이 검사를 적용하지 않는다.

    2026-09-19 signature 개선:
      - ScopedIgnore : 이름·경로·상태가 모두 일치할 때만 무시한다.
        Whitelist 는 파일명만 보므로(Split-Path -Leaf) 임시 폴더에 시스템
        실행파일 이름으로 위장해 두는 수법에 취약하다. DISM 이
        %TEMP%\<GUID>\ 에 자기 자신을 복사해 실행하고 끝나면 폴더째 지워
        서명 검사 시점에 status='Error' 가 되는 건만 정확히 걸러내기 위한 것.
        파일이 실제로 남아 있으면 status 는 NotSigned 가 되므로 같은 경로에
        위장 파일을 둬도 알림은 그대로 뜬다. 숨김 속성이면 예외를 타지 않는다.

    2026-09-22 diff 개선:
      - OnlyFirstSeen : 이 서버에서 과거에 한 번이라도 added 된 적 있는
        항목은 다시 알리지 않는다. exec_path 기준선이 "현재 실행 중" 스냅샷이라
        짧게 떴다 사라지는 정기 작업 프로세스(백업 제품의 vds/VSSVC 등,
        SQL Agent 의 SQLPS/DTExec, 배치의 cmd/forfiles 등)가
        매일 added -> removed 를 반복하며 주 531건(전체 알림의 96%)을 만들었다.
        룰 메시지는 원래 "first time seen" 이었으므로 의도대로 맞춘 것.
        조회 속도를 위해 baseline_change 에 인덱스를 만든다.

    2026-09-22 평가 속도 개선:
      - 프로세스·예약작업 룰이 이력 테이블(processes 220만 행, tasks 88만 행)
        에서 MAX(ts) 로 최신 스냅샷을 찾느라 매번 전체를 훑었다. 서버당
        processes 0.5초 x 2쿼리 x 3룰, tasks 0.2초 x 2쿼리 - 평가 35초 중
        약 27초. 수집기가 채우는 proc_current / task_current(최신 스냅샷만)
        에서 읽도록 바꾸고, 서버당 한 번만 조회해 룰끼리 재사용한다.

    2026-09-29 Tags:
      - diff 룰에 Tags 를 두면 항목이 그 패턴에 맞을 때 메시지 앞에 [라벨]이
        붙는다. 알림을 막지 않고 "무엇인지"만 표시하는 용도 - 업데이터나
        백신 정의처럼 정상이지만 계속 처음 보이는 경로를 구분하기 위한 것.
        라벨의 한글 표기는 messages.ko.json 의 tags 에서 찾고, 없으면 룰에
        적힌 영문 라벨을 그대로 쓴다.

    2026-10-12 추가 분기:
      - Check='collect_fail' : run_log 의 최근 N회가 모두 실패면 발화하고
        실패 사유를 메시지에 담는다. 수집이 끊긴 것과 서버가 죽은 것을
        구분하기 위한 룰(2026-10-09 비밀번호 만료 3일 방치 사례).
      - Check='log_stale'    : log_age 테이블을 보고 로그 폴더가 갱신을
        멈췄는지 판정한다. age_min = -1 은 폴더 없음/빈 폴더.

    Run:
      .\3_Evaluate-Rules.ps1          # evaluate once
      .\3_Evaluate-Rules.ps1 -Test    # Telegram plumbing test
#>
param(
    [string]$ConfigPath = "$PSScriptRoot\config.psd1",
    [string]$RulesPath  = "$PSScriptRoot\rules.psd1",
    [string]$MsgPath    = "$PSScriptRoot\messages.ko.json",
    [switch]$Test
)

Import-Module PSSQLite -ErrorAction Stop
. "$PSScriptRoot\Notify-Telegram.ps1"
. "$PSScriptRoot\Load-DotEnv.ps1"
. "$PSScriptRoot\Alert-Mute.ps1"

$cfg   = Import-PowerShellDataFile -Path $ConfigPath
foreach ($__cfgKey in @('DbPath', 'CredentialPath')) { if ($cfg[$__cfgKey] -and -not [IO.Path]::IsPathRooted($cfg[$__cfgKey])) { $cfg[$__cfgKey] = Join-Path (Split-Path -Parent $ConfigPath) $cfg[$__cfgKey] } }   # config.psd1 의 상대 경로 = config.psd1 폴더 기준
$rules = (Import-PowerShellDataFile -Path $RulesPath).Rules

# guard: duplicate rule Id causes double alerts and self-resolving loops
$dupIds = @($rules | Group-Object -Property { $_.Id } | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
if ($dupIds.Count -gt 0) {
    Write-Host "  !! DUPLICATE RULE ID: $($dupIds -join ', ')" -ForegroundColor Red
    Write-Host "  !! fix rules.psd1 before continuing. aborting." -ForegroundColor Red
    exit 1
}

$rules = $rules | Where-Object { $_.Enabled -ne $false }   # allow disabling a rule with Enabled=$false

# 복제 제품 실행 파일(config.psd1 ServiceNames.ReplicationProcesses)은 서명 없는 업무 프로그램으로 보고
# unknown_process / unsigned_binary 룰의 Whitelist 에 더한다.
$snReplProcs = @('repl_engine.exe', 'repl_manager.exe', 'repl_console.exe')
if ($cfg.ServiceNames -and $cfg.ServiceNames.ReplicationProcesses) { $snReplProcs = @($cfg.ServiceNames.ReplicationProcesses) }
foreach ($r in $rules) {
    if ($r.Id -in @('unknown_process', 'unsigned_binary') -and $r.Whitelist) { $r.Whitelist = @($r.Whitelist) + $snReplProcs }
}
$db    = $cfg.DbPath
$conn = New-SQLiteConnection -DataSource $db

# ---- load secrets from .env (kept out of config/git) --------------------
$envmap = Import-DotEnv "$PSScriptRoot\.env"
if (-not $cfg.Telegram) { $cfg.Telegram = @{} }
if ($envmap['TELEGRAM_BOT_TOKEN']) { $cfg.Telegram.BotToken = $envmap['TELEGRAM_BOT_TOKEN'] }
if ($envmap['TELEGRAM_CMD_BOT_TOKEN']) { $cfg.Telegram.CmdBotToken = $envmap['TELEGRAM_CMD_BOT_TOKEN'] }
if ($envmap['TELEGRAM_CHAT_ID'])   { $cfg.Telegram.ChatId   = $envmap['TELEGRAM_CHAT_ID'] }

# ---- load Korean messages (ascii \uXXXX -> Hangul in memory) -------------
$MSG = $null
if (Test-Path $MsgPath) { try { $MSG = Get-Content $MsgPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $MSG = $null } }
if ($MSG) { $cfg.Msg = $MSG }

# resolve a rule's Title/Message to Korean if present, else rule's own text
# JSON PSCustomObject 에 .() 동적 접근을 반복하면 두 번째부터 실패하는 경우가 있어
# 시작 시 해시테이블로 한 번만 펼쳐 둔다.
$MSGMAP = @{}
if ($MSG -and $MSG.rules) {
    foreach ($p in $MSG.rules.PSObject.Properties) {
        $MSGMAP[$p.Name] = @{ title = $p.Value.title; message = $p.Value.message }
    }
}
function Resolve-Rule($rule) {
    $title = $rule.Title; $tmpl = $rule.Message
    if ($MSGMAP.ContainsKey($rule.Id)) { $title = $MSGMAP[$rule.Id].title; $tmpl = $MSGMAP[$rule.Id].message }
    return @{ Title = $title; Message = $tmpl }
}

# 태그 라벨도 한글은 messages.ko.json 에 둔다. JSON PSCustomObject 동적 접근을
# 반복하면 실패하는 경우가 있어 시작 시 해시테이블로 펼쳐 둔다(위 MSGMAP 과 동일).
$TAGMAP = @{}
if ($MSG -and $MSG.tags) {
    foreach ($p in $MSG.tags.PSObject.Properties) { $TAGMAP[$p.Name] = "$($p.Value)" }
}
function Get-ItemTag($rule, $item) {
    if (-not $rule.Tags -or -not $item) { return $null }
    foreach ($t in $rule.Tags) {
        if (-not $t.Match) { continue }
        if ($item -notmatch $t.Match) { continue }
        $label = "$($t.Label)"
        if ($TAGMAP.ContainsKey($label)) { $label = $TAGMAP[$label] }
        return $label
    }
    return $null
}

if ($Test) {
    if ($MSG) {
        Send-Telegram -Config $cfg -Severity critical -Title $MSG.test.plumbing_title -Body $MSG.test.plumbing_body
        Send-Telegram -Config $cfg -Severity summary  -Title $MSG.test.daily_title    -Body $MSG.test.daily_body
    } else {
        Send-Telegram -Config $cfg -Severity critical -Title 'plumbing test' -Body 'Telegram path works.'
        Send-Telegram -Config $cfg -Severity summary  -Title 'daily tone'     -Body 'green: no issues'
    }
    Write-Host "test sent. check Telegram." -ForegroundColor Green
    return
}

function Q($sql, $p = @{}) { Invoke-SqliteQuery -SQLiteConnection $conn -Query $sql -SqlParameters $p }

Q "CREATE TABLE IF NOT EXISTS eval_state(k TEXT PRIMARY KEY, v TEXT)" | Out-Null
Q @"
CREATE TABLE IF NOT EXISTS alerts(
  ts TEXT, server TEXT, rule_id TEXT, severity TEXT,
  state TEXT, message TEXT, resolved_ts TEXT, item TEXT);
"@ | Out-Null
# in case an older alerts table exists without the item column, add it
$cols = (Q "PRAGMA table_info(alerts)").name
if ($cols -notcontains 'item') { try { Q "ALTER TABLE alerts ADD COLUMN item TEXT" | Out-Null } catch {} }
# 최신 스냅샷 테이블. 수집기가 만들지만, 평가가 먼저 배포돼도 오류 없이
# "데이터 없음"으로 넘어가도록 여기서도 만들어 둔다.
Q @"
CREATE TABLE IF NOT EXISTS proc_current(
  server TEXT, name TEXT, pid INTEGER, path TEXT, ppid INTEGER, ts TEXT);
CREATE TABLE IF NOT EXISTS task_current(
  server TEXT, name TEXT, path TEXT, last_run TEXT,
  last_result INTEGER, next_run TEXT, ts TEXT);
"@ | Out-Null
# OnlyFirstSeen 조회용 인덱스. 변경 1건마다 과거 이력을 찾으므로 없으면 느려진다.
# 수집기의 기준선 비교가 대소문자를 구분하지 않으므로 여기도 NOCASE 로 맞춘다.
try { Q "CREATE INDEX IF NOT EXISTS ix_bc_seen_nc ON baseline_change(server, kind, item_key COLLATE NOCASE, change)" | Out-Null } catch {}

function Get-State($k, $def) { $r = Q "SELECT v FROM eval_state WHERE k=@k" @{k=$k}; if ($r) { $r.v } else { $def } }
function Set-State($k, $v) { Q "INSERT OR REPLACE INTO eval_state VALUES(@k,@v)" @{k=$k; v="$v"} | Out-Null }
function Fmt($tpl, $map) { foreach ($e in $map.GetEnumerator()) { $tpl = $tpl -replace [regex]::Escape("{$($e.Key)}"), [string]$e.Value }; $tpl }

$now = (Get-Date).ToString('s')

function Fire-Stateful($rule, $server, $item, $title, $msg) {
    $act = Q "SELECT rowid FROM alerts WHERE server=@s AND rule_id=@r AND state='active' AND IFNULL(item,'')=@i" @{s=$server; r=$rule.Id; i=[string]$item}
    if ($act) {
        # Already active: refresh the stored message so the number stays
        # current. No Telegram, no new row - the alert is unchanged, only
        # its text. Without this a threshold alert keeps the figure it was
        # created with (disk_climb sat on a six-day-old number, 2026-11-09).
        Q "UPDATE alerts SET message=@m WHERE server=@s AND rule_id=@r AND state='active' AND IFNULL(item,'')=@i" `
          @{m=$msg; s=$server; r=$rule.Id; i=[string]$item} | Out-Null
        return $false
    }
    Q "INSERT INTO alerts(ts,server,rule_id,severity,state,message,item) VALUES(@t,@s,@r,@sv,'active',@m,@i)" @{t=$now; s=$server; r=$rule.Id; sv=$rule.Severity; m=$msg; i=[string]$item} | Out-Null
    Send-Telegram -Config $cfg -Severity $rule.Severity -Title $title -Body $msg -RuleId $rule.Id
    Write-Host "  >> ALERT(in): [$($rule.Id)] $server $item" -ForegroundColor Yellow
    return $true
}
function Resolve-Stateful($rule, $server, $item) {
    $act = Q "SELECT rowid FROM alerts WHERE server=@s AND rule_id=@r AND state='active' AND IFNULL(item,'')=@i" @{s=$server; r=$rule.Id; i=[string]$item}
    if (-not $act) { return }
    Q "UPDATE alerts SET state='resolved', resolved_ts=@t WHERE server=@s AND rule_id=@r AND state='active' AND IFNULL(item,'')=@i" @{t=$now; s=$server; r=$rule.Id; i=[string]$item} | Out-Null
    $rt = Resolve-Rule $rule
    $pfx = if ($MSG) { $MSG.recovered_prefix } else { 'recovered' }
    $bdy = if ($MSG) { $MSG.recovered_body } else { 'back to normal' }
    # 앵커 룰(automation, threat_feed, network_down)은 서버별 룰이 아니다.
    # 앵커 서버 이름을 복구 메시지에 넣으면 그 서버의 문제로 읽힌다. 2026-11-27
    $bodyTxt = "$item $bdy"
    if (-not $rule.AnchorServer) { $bodyTxt = "$server $item $bdy" }
    Send-Telegram -Config $cfg -Severity summary -Title "${pfx}: $($rt.Title)" -Body $bodyTxt
    Write-Host "  << RESOLVED: [$($rule.Id)] $server $item" -ForegroundColor Green
}

$servers = Q "SELECT code, name FROM servers"

# 서버별 최신 스냅샷 캐시. process / temp_exec / process_name 세 룰이
# 같은 데이터를 쓰므로 서버당 한 번만 읽는다.
# 주의: PowerShell 변수는 대소문자를 구분하지 않는다. $PROCS 로 이름을
# 지으면 룰 안의 $procs 와 같은 변수가 되어 캐시가 덮어써진다.
$procCache = @{}
$taskCache = @{}

# ---- 1) diff rules ------------------------------------------------------
$lastRow = [int](Get-State 'last_change_rowid' 0)
$maxRow  = $lastRow
$diffRules = $rules | Where-Object { $_.Type -eq 'diff' }
$changes = Q "SELECT rowid, ts, server, kind, change, item_key FROM baseline_change WHERE rowid > @r ORDER BY rowid" @{r=$lastRow}
foreach ($c in $changes) {
    if ($c.rowid -gt $maxRow) { $maxRow = $c.rowid }
    foreach ($rule in $diffRules) {
        if ($rule.OnlyServers -and ($rule.OnlyServers -notcontains $c.server)) { continue }
        if ($rule.Kind -ne $c.kind) { continue }
        if ($rule.Change -and $rule.Change -ne $c.change) { continue }
        if ($rule.ItemMatch -and $c.item_key -notmatch $rule.ItemMatch) { continue }
        if ($rule.IgnoreItems -and ($rule.IgnoreItems | Where-Object { $c.item_key -like "$_*" })) { continue }
        if ($rule.IgnoreMatch -and $c.item_key -match $rule.IgnoreMatch) { continue }
        # OnlyFirstSeen: 이 서버에서 처음 보는 항목일 때만 알린다.
        # 이 변경보다 앞선 rowid 에 같은 항목의 added 기록이 있으면 재등장이다.
        if ($rule.OnlyFirstSeen) {
            $seen = Q "SELECT 1 AS x FROM baseline_change WHERE server=@s AND kind=@k AND item_key=@i COLLATE NOCASE AND change='added' AND rowid < @r LIMIT 1" `
                      @{s=$c.server; k=$c.kind; i=$c.item_key; r=$c.rowid}
            if ($seen) { continue }
        }
        $rt = Resolve-Rule $rule
        $msg = Fmt $rt.Message @{ server=$c.server; item=$c.item_key }
        # DowngradeMatch: 정상인 줄 아는 항목은 알림을 막지 않고 등급만 내린다.
        # 막아 버리면 그 프로그램이 돌았는지 아예 모르게 되는데, 우리가 띄운 적
        # 없을 때 뜨는 것이 정작 봐야 하는 신호다. 그래서 등급만 내리고 Tags 로
        # 라벨을 붙여서, 평소에는 조용히 지나가고 이상할 때만 눈에 걸리게 한다.
        $sev = $rule.Severity
        if ($rule.DowngradeMatch -and $c.item_key -match $rule.DowngradeMatch) { $sev = 'warning' }
        # Tags: 알림을 막지 않고 앞에 [라벨]만 붙인다.
        $tag = Get-ItemTag $rule $c.item_key
        if ($tag) { $msg = "[$tag] $msg" }
        Q "INSERT INTO alerts(ts,server,rule_id,severity,state,message,item) VALUES(@t,@s,@r,@sv,'event',@m,@i)" @{t=$c.ts; s=$c.server; r=$rule.Id; sv=$sev; m=$msg; i=$c.item_key} | Out-Null
        Send-Telegram -Config $cfg -Severity $sev -Title $rt.Title -Body $msg -RuleId $rule.Id
        Write-Host "  ** EVENT: [$($rule.Id)] $($c.server) $($c.item_key)" -ForegroundColor Magenta
    }
}
Set-State 'last_change_rowid' $maxRow

# ---- 2) absence / threshold / pattern -----------------------------------
foreach ($srv in $servers) {
    $code = $srv.code
        foreach ($rule in ($rules | Where-Object { $_.Type -in 'absence','threshold','pattern','trend' })) {
        $rt = Resolve-Rule $rule
        switch ($rule.Type) {

            'absence' {
                if ($rule.Check -eq 'heartbeat') {
                    $last = (Q "SELECT MAX(ts) AS t FROM metrics WHERE server=@s" @{s=$code}).t
                    if (-not $last) { continue }
                    $ageMin = [int]((Get-Date) - [datetime]$last).TotalMinutes
                    if ($ageMin -ge $rule.MaxAgeMin) { Fire-Stateful $rule $code '' $rt.Title (Fmt $rt.Message @{server=$code; age=$ageMin}) | Out-Null }
                    else { Resolve-Stateful $rule $code '' }
                }
                elseif ($rule.Check -eq 'boot_loop') {
                    $ws = (Get-Date).AddMinutes(-1 * $rule.WindowMin).ToString('s')
                    $cnt = (Q "SELECT COUNT(*) AS n FROM metrics WHERE server=@s AND ts>@w AND uptime_sec<@u" @{s=$code; w=$ws; u=$rule.UptimeMaxSec}).n
                    if ([int]$cnt -ge $rule.Repeat) { Fire-Stateful $rule $code '' $rt.Title (Fmt $rt.Message @{server=$code}) | Out-Null }
                    else { Resolve-Stateful $rule $code '' }
                }
                elseif ($rule.Check -eq 'reboot') {
                    $rows = Q "SELECT ts, uptime_sec FROM metrics WHERE server=@s ORDER BY ts DESC LIMIT 2" @{s=$code}
                    if (@($rows).Count -lt 2) { continue }
                    $cur = [int]$rows[0].uptime_sec
                    $prev = [int]$rows[1].uptime_sec
                    if ($cur -lt $prev -and $cur -lt ($rule.MaxUptimeSec)) {
                                                # item must stay stable or Resolve-Stateful cannot match
                        # what Fire-Stateful created. Uptime goes in the message.
                        $mins = [math]::Round($cur / 60, 0)
                        $detail = "uptime ${mins}min (was $([math]::Round($prev/3600,1))h)"
                        Fire-Stateful $rule $code 'reboot' $rt.Title (Fmt $rt.Message @{server=$code; item=$detail}) | Out-Null
                    }
                    elseif ($cur -ge $rule.MaxUptimeSec) { Resolve-Stateful $rule $code 'reboot' }
                }                
                elseif ($rule.Check -eq 'core_service') {
                    $want = @()
                    if ($cfg.CoreServices -and $cfg.CoreServices[$code]) { $want = @($cfg.CoreServices[$code]) }
                    if ($want.Count -eq 0) { continue }
                    $running = @((Q "SELECT item_key FROM baseline WHERE server=@s AND kind='service'" @{s=$code}) |
                                 Select-Object -ExpandProperty item_key)
                    if ($running.Count -eq 0) { continue }
                    $downKeys = @()
                    foreach ($w in $want) {
                        if ($running -notcontains $w) {
                            $downKeys += $w
                            Fire-Stateful $rule $code $w $rt.Title (Fmt $rt.Message @{server=$code; item=$w}) | Out-Null
                        }
                    }
                    $activeItems = Q "SELECT item FROM alerts WHERE server=@s AND rule_id=@r AND state='active'" @{s=$code; r=$rule.Id}
                    foreach ($a in $activeItems) { if ($a.item -and ($downKeys -notcontains $a.item)) { Resolve-Stateful $rule $code $a.item } }
                }
                elseif ($rule.Check -eq 'collect_fail') {
                    # 수집 자체가 실패하면 run_log 에만 남고 룰로 평가되지 않았다.
                    # 2026-10-09 CRMSRV1·CRMSRV2 가 비밀번호 만료로 3일간 끊겼는데
                    # server_down 만 떠서 "서버가 죽은 것"처럼 보였고, 원인 파악이
                    # 늦었다. 연속 실패 횟수를 세어 실패 사유를 그대로 알린다.
                    $n = if ($rule.Repeat) { [int]$rule.Repeat } else { 5 }
                    $rows = Q "SELECT ok, message FROM run_log WHERE server=@s ORDER BY ts DESC LIMIT @n" @{s=$code; n=$n}
                    $rows = @($rows)
                    if ($rows.Count -lt $n) { continue }
                    $fails = @($rows | Where-Object { [int]$_.ok -eq 0 })
                    if ($fails.Count -eq $n) {
                        $why = "$($rows[0].message)"
                        if ($why.Length -gt 120) { $why = $why.Substring(0,120) }
                        Fire-Stateful $rule $code 'collect' $rt.Title `
                            (Fmt $rt.Message @{server=$code; value=$n; item=$why}) | Out-Null
                    } else { Resolve-Stateful $rule $code 'collect' }
                }
                elseif ($rule.Check -eq 'log_stale') {
                    # 로그 폴더가 갱신을 멈춘 것. age_min = -1 은 폴더 없음/빈 폴더.
                    $rows = Q "SELECT target, age_min, newest FROM log_age WHERE server=@s" @{s=$code}
                    $stale = @()
                    foreach ($r in @($rows)) {
                        $age = [int]$r.age_min
                        $bad = ($age -lt 0) -or ($age -ge [int]$rule.MaxAgeMin)
                        if (-not $bad) { continue }
                        $item = "$($r.target)"
                        $stale += $item
                        $detail = if ($age -lt 0) { "$($r.newest)" } else { "{0}h / {1}" -f [math]::Round($age/60,1), $r.newest }
                        Fire-Stateful $rule $code $item $rt.Title `
                            (Fmt $rt.Message @{server=$code; item=$item; detail=$detail}) | Out-Null
                    }
                    $activeItems = Q "SELECT item FROM alerts WHERE server=@s AND rule_id=@r AND state='active'" @{s=$code; r=$rule.Id}
                    foreach ($a in $activeItems) { if ($a.item -and ($stale -notcontains $a.item)) { Resolve-Stateful $rule $code $a.item } }
                }
                elseif ($rule.Check -eq 'backup_stale') {
                    $rows = Q "SELECT target, age_min FROM backup_age WHERE server=@s" @{s=$code}
                    $stale = @()
                    foreach ($r in $rows) {
                        # Retired backup folders - see the note on this rule in rules.psd1.
                        if ($rule.IgnoreItems -and ($rule.IgnoreItems -contains "$($r.target)")) { continue }
                        if ([int]$r.age_min -lt [int]$rule.MaxAgeMin) { continue }
                        # Elapsed hours change every cycle, so keying on it makes
                        # each cycle look like a new alert. Key on target only.
                        $h = [math]::Round([int]$r.age_min / 60, 1)
                        $item = "$($r.target)"
                        $stale += $item
                        Fire-Stateful $rule $code $item $rt.Title (Fmt $rt.Message @{server=$code; item="$($r.target) (${h}h)"}) | Out-Null
                    }
                    $activeItems = Q "SELECT item FROM alerts WHERE server=@s AND rule_id=@r AND state='active'" @{s=$code; r=$rule.Id}
                    foreach ($a in $activeItems) { if ($a.item -and ($stale -notcontains $a.item)) { Resolve-Stateful $rule $code $a.item } }
                }
		                elseif ($rule.Check -eq 'net_probe') {
                    # 앵커가 없는 net_probe 룰을 나중에 추가하면 이 비교가
                    # 모든 서버에서 참이 되어 한 번도 발화하지 않는다. 539/561/575행과
                    # 같은 형태로 맞춘다. 2026-11-27
                    if ($rule.AnchorServer -and $code -ne $rule.AnchorServer) { continue }
                    $rows = Q "SELECT name, host, ok, rtt_ms FROM net_probe WHERE ts=(SELECT MAX(ts) FROM net_probe)" @{}
                    $down = @()
                    foreach ($r in $rows) {
                        if ([int]$r.ok -eq 1) { continue }
                        $item = "$($r.name) ($($r.host))"
                        # 2026-12-02: let a rule pick which targets it covers. A rule with
                        # neither property behaves exactly as before, so the five original
                        # targets are unaffected. This has to sit before $down is built:
                        # an item skipped here must not look resolved to the other rule.
                        if ($rule.Match       -and $item -notmatch $rule.Match)       { continue }
                        if ($rule.IgnoreMatch -and $item -match    $rule.IgnoreMatch) { continue }
                        $down += $item
                        Fire-Stateful $rule $code $item $rt.Title (Fmt $rt.Message @{server=$code; item=$item}) | Out-Null
                    }
                    $activeItems = Q "SELECT item FROM alerts WHERE server=@s AND rule_id=@r AND state='active'" @{s=$code; r=$rule.Id}
                    foreach ($a in $activeItems) { if ($a.item -and ($down -notcontains $a.item)) { Resolve-Stateful $rule $code $a.item } }
                }                
                elseif ($rule.Check -eq 'repl_peers') {
                    # Peer sessions on the replication port. The collector has
                    # recorded this per server all along; nothing read it until
                    # 2026-12-04. Only the real-time pairs are listed, because a
                    # file-level DR scenario is not continuous and reads 0 while
                    # perfectly healthy.
                    if ($rule.WatchServers -and ($rule.WatchServers -notcontains $code)) { continue }
                    $rows = @(Q "SELECT peers FROM replication_status WHERE server=@s" @{s=$code})
                    if ($rows.Count -eq 0) { continue }
                    $pc = [int]$rows[0].peers
                    if ($pc -le 0) {
                        Fire-Stateful $rule $code 'peers' $rt.Title (Fmt $rt.Message @{server=$code; value=$pc}) | Out-Null
                    } else {
                        Resolve-Stateful $rule $code 'peers'
                    }
                }
                elseif ($rule.Check -eq 'repl_lag') {
                    # Master and replica each report the mtime of the same busy
                    # folder. Comparing the two is the only way to see whether
                    # data is actually flowing - a stopped replication can sit
                    # behind a nightly image backup that keeps running and
                    # looks normal.
                    # Anchored like net_probe so it is evaluated once, not once
                    # per server.
                    if ($rule.AnchorServer -and $code -ne $rule.AnchorServer) { continue }
                    if (-not $rule.Master -or -not $rule.Replica) { continue }
                    $mr = @(Q "SELECT mtime FROM replication_status WHERE server=@s" @{s="$($rule.Master)"})
                    $rr = @(Q "SELECT mtime FROM replication_status WHERE server=@s" @{s="$($rule.Replica)"})
                    if ($mr.Count -eq 0 -or $rr.Count -eq 0) { continue }
                    $ms = "$($mr[0].mtime)"; $rs = "$($rr[0].mtime)"
                    # An empty value means the collector found no such folder on
                    # that host. Staying silent is right: a missing measurement
                    # is not evidence of a lag.
                    if ([string]::IsNullOrWhiteSpace($ms) -or [string]::IsNullOrWhiteSpace($rs)) { continue }
                    $md = $null; $rd = $null
                    try { $md = [datetime]::Parse($ms); $rd = [datetime]::Parse($rs) } catch { }
                    if ($null -eq $md -or $null -eq $rd) { continue }
                    $maxH = 72.0
                    if ($rule.MaxLagHours) { $maxH = [double]$rule.MaxLagHours }
                    $lagH = [math]::Round(($md - $rd).TotalHours, 1)
                    $item = "$($rule.Master) -> $($rule.Replica)"
                    if ($lagH -ge $maxH) {
                        Fire-Stateful $rule $code $item $rt.Title (Fmt $rt.Message @{server=$code; item=$item; value=$lagH}) | Out-Null
                    } else {
                        Resolve-Stateful $rule $code $item
                    }
                }
            }

            'threshold' {
                # An account already in Administrators when monitoring started is only
                # found it in a weekly audit - the diff rule never fired
                # because we started watching afterwards. This checks the
                # current membership every cycle, regardless of when it
                # was added.
                if ($rule.Check -eq 'admin_allowed') {
                    $allow = @()
                    if ($cfg.AdminAllowed) { $allow = @($cfg.AdminAllowed) }
                    $mem = @(Q "SELECT item_key FROM baseline WHERE server=@s AND kind='admin_member'" @{s=$code})
                    $badKeys = @()
                    foreach ($m in $mem) {
                        $leaf = ($m.item_key -split '\\')[-1]
                        if ($allow -contains $leaf) { continue }
                        $badKeys += $m.item_key
                        Fire-Stateful $rule $code $m.item_key $rt.Title `
                            (Fmt $rt.Message @{server=$code; item=$m.item_key}) | Out-Null
                    }
                    $activeItems = Q "SELECT item FROM alerts WHERE server=@s AND rule_id=@r AND state='active'" @{s=$code; r=$rule.Id}
                    foreach ($a in $activeItems) { if ($a.item -and ($badKeys -notcontains $a.item)) { Resolve-Stateful $rule $code $a.item } }
                }
                # Defender state lives in its own table. The event-based
                # defender_tampered only catches the moment it is switched
                # off - an engine that is already dead stays invisible.
                elseif ($rule.Check -eq 'defender') {
                    $ds = Q "SELECT running, rtp, sig_age FROM defender_status WHERE server=@s" @{s=$code}
                    if ($ds) {
                        $bad = ($ds.running -ne 'Normal') -or ([int]$ds.rtp -ne 1)
                        if ($bad) {
                            Fire-Stateful $rule $code 'defender' $rt.Title `
                                (Fmt $rt.Message @{server=$code; item=$ds.running; value=$ds.rtp}) | Out-Null
                        } else { Resolve-Stateful $rule $code 'defender' }
                    }
                }
                # Certificate expiry lives in its own table, not metrics.
                # win-acme renews at 30 days left; if we are under the
                # threshold the renewal has failed and HTTPS will break.
                elseif ($rule.Check -eq 'cert') {
                    $cs = Q "SELECT subject, days_left FROM cert_status WHERE server=@s" @{s=$code}
                    if ($cs) {
                        $dl = [int]$cs.days_left
                        if ($dl -le [int]$rule.DaysLeft) {
                            Fire-Stateful $rule $code 'cert' $rt.Title `
                                (Fmt $rt.Message @{server=$code; item=$cs.subject; value=$dl}) | Out-Null
                        } else { Resolve-Stateful $rule $code 'cert' }
                    }
                }
                elseif ($rule.Check -eq 'watch_ip_logon') {
                    # 媛먯떆 ???IP ?먯꽌 ??濡쒓렇???ㅽ뙣. ?뺤긽 ?곕룞?대씪硫?
                    # ?ㅽ뙣???댁쑀媛 ?놁쑝誘濡?1?뚮쭔 ?덉뼱???뚮┛??
                    # (10.0.10.104 ??2026-08-30~10-07 ?숈븞 ?ㅽ뙣 0嫄?
                    if (-not $cfg.WatchIps) { continue }
                    $wmin = if ($rule.WindowMin) { [int]$rule.WindowMin } else { 60 }
                    $w = (Get-Date).AddMinutes(-1 * $wmin).ToString('s')
                    $hits = @()
                    foreach ($e in $cfg.WatchIps.GetEnumerator()) {
                        $lbl = "$($e.Key)"; $wip = "$($e.Value)"
                        $rows = Q "SELECT COUNT(*) AS n, MAX(ts) AS last FROM sec_event WHERE server=@s AND event_id=4625 AND src_ip=@ip AND ts > @w" `
                                  @{s=$code; ip=$wip; w=$w}
                        $n = [int]($rows | Select-Object -First 1).n
                        if ($n -le 0) { continue }
                        $item = "$lbl($wip)"
                        $hits += $item
                        Fire-Stateful $rule $code $item $rt.Title `
                            (Fmt $rt.Message @{server=$code; item=$item; detail="${n}??/ ${wmin}min"}) | Out-Null
                    }
                    $act = Q "SELECT item FROM alerts WHERE server=@s AND rule_id=@r AND state='active'" @{s=$code; r=$rule.Id}
                    foreach ($a in $act) { if ($a.item -and ($hits -notcontains $a.item)) { Resolve-Stateful $rule $code $a.item } }
                }
                elseif ($rule.Check -eq 'watch_ip_port') {
                    # 媛먯떆 ???IP 媛 ?덉슜 ?ы듃 ?몄쓽 怨녹뿉 遺숈? 寃쎌슦.
                    # item_key ??"<ip>:<port>|<?꾨줈?몄뒪>" ?뺥깭?닿퀬, 10000 ??
                    # ?섎뒗 ?먭꺽 ?ы듃???섏쭛 ?④퀎?먯꽌 dyn ?쇰줈 移섑솚???덈떎.
                    # 1433 ?묒냽? 濡쒖뺄 ?ы듃媛 1433 ?대씪 ?꾨줈?몄뒪媛 sqlservr 濡?
                    # 李랁엺??- 洹?議고빀留??뺤긽?쇰줈 蹂몃떎.
                    if (-not $cfg.WatchIps) { continue }
                    $allow = @()
                    if ($rule.AllowPorts) { $allow = @("$($rule.AllowPorts)" -split '\s*,\s*') }
                    $hits = @()
                    foreach ($e in $cfg.WatchIps.GetEnumerator()) {
                        $lbl = "$($e.Key)"; $wip = "$($e.Value)"
                        $rows = Q "SELECT item_key FROM baseline WHERE server=@s AND kind='outbound' AND item_key LIKE @p" `
                                  @{s=$code; p="$wip`:%"}
                        foreach ($r in @($rows)) {
                            $k = "$($r.item_key)"
                            $okPort = $false
                            foreach ($p in $allow) { if ($k -match "\|.*sqlservr" -and $p -eq '1433') { $okPort = $true } }
                            foreach ($p in $allow) { if ($k -match ":$p\|") { $okPort = $true } }
                            if ($okPort) { continue }
                            $item = "$lbl($wip)"
                            if ($hits -notcontains $item) { $hits += $item }
                            Fire-Stateful $rule $code $item $rt.Title `
                                (Fmt $rt.Message @{server=$code; item=$item; detail=$k}) | Out-Null
                        }
                    }
                    $act = Q "SELECT item FROM alerts WHERE server=@s AND rule_id=@r AND state='active'" @{s=$code; r=$rule.Id}
                    foreach ($a in $act) { if ($a.item -and ($hits -notcontains $a.item)) { Resolve-Stateful $rule $code $a.item } }
                }                elseif ($rule.Check -eq 'threat_outbound') {
                    # outbound 기준선의 원격 IP ∩ threat_ip.
                    # item_key 는 "<ip>:<port>|<프로세스>" 형태라 첫 ':' 앞까지가 IP.
                    $rows = Q @"
SELECT b.item_key AS item, t.ip AS ip, t.score AS score, IFNULL(t.country,'') AS country
FROM baseline b JOIN threat_ip t
  ON substr(b.item_key, 1, instr(b.item_key, ':') - 1) = t.ip
WHERE b.kind = 'outbound' AND b.server = @s
"@ @{s=$code}
                    # MinHits: count how many times this IP appeared in the last 24h and
                    # stay quiet below the threshold. Two weeks of data: 30 alerts, 30
                    # distinct IPs, 26 of them seen exactly once; the one that mattered
                    # (10.0.10.105, blocked 10/16) had hit 42 times. WEBSRV is a public
                    # web server, so a single sighting is background weather.
                    $minHits = if ($rule.MinHits) { [int]$rule.MinHits } else { 1 }
                    $hw = if ($rule.HitsWindowMin) { [int]$rule.HitsWindowMin } else { 1440 }
                    $hwFrom = (Get-Date).AddMinutes(-1 * $hw).ToString('s')
                    $hits = @()
                    foreach ($r in @($rows)) {
                        if ($minHits -gt 1) {
                            $cnt = Q "SELECT COUNT(*) AS n FROM baseline_change WHERE server=@s AND kind='outbound' AND change='added' AND ts > @w AND substr(item_key, 1, instr(item_key, ':') - 1) = @ip" @{s=$code; w=$hwFrom; ip="$($r.ip)"}
                            if ([int]($cnt | Select-Object -First 1).n -lt $minHits) { continue }
                        }
                        $hits += "$($r.ip)"
                        # 2026-11-23: the baseline key now ends with |in or |out (added 11-20).
                        # Say which one it was. Outbound means our server reached a reported
                        # address - that is the infection-shaped case. Inbound means one reached
                        # us, which on a public web server is ordinary background traffic.
                        # Reading both as outbound made inbound noise look like a compromise.
                        #
                        # Korean labels live in messages.ko.json (tags), same as Get-ItemTag,
                        # because this file has to stay ASCII.
                        $dir = 'direction unknown'
                        if ("$($r.item)" -match '\|in$')  { $dir = 'inbound' }
                        if ("$($r.item)" -match '\|out$') { $dir = 'outbound' }
                        if ($TAGMAP.ContainsKey($dir)) { $dir = $TAGMAP[$dir] }
                        Fire-Stateful $rule $code "$($r.ip)" $rt.Title `
                            (Fmt $rt.Message @{server=$code; dir=$dir; item="$($r.item)"; detail="score=$($r.score) $($r.country)"}) | Out-Null
                    }
                    $act = Q "SELECT item FROM alerts WHERE server=@s AND rule_id=@r AND state='active'" @{s=$code; r=$rule.Id}
                    foreach ($a in $act) { if ($a.item -and ($hits -notcontains $a.item)) { Resolve-Stateful $rule $code $a.item } }
                }
                elseif ($rule.Check -eq 'threat_logon') {
                    # 4625 소스 IP ∩ threat_ip. src_ip 는 2026-10-15 부터 수집된다.
                    $wmin = if ($rule.WindowMin) { [int]$rule.WindowMin } else { 1440 }
                    $w = (Get-Date).AddMinutes(-1 * $wmin).ToString('s')
                    $rows = Q @"
SELECT e.src_ip AS ip, COUNT(*) AS n, t.score AS score, IFNULL(t.country,'') AS country
FROM sec_event e JOIN threat_ip t ON e.src_ip = t.ip
WHERE e.server = @s AND e.ts > @w AND e.src_ip IS NOT NULL AND e.src_ip <> ''
GROUP BY e.src_ip
"@ @{s=$code; w=$w}
                    $hits = @()
                    foreach ($r in @($rows)) {
                        $hits += "$($r.ip)"
                        Fire-Stateful $rule $code "$($r.ip)" $rt.Title `
                            (Fmt $rt.Message @{server=$code; item="$($r.ip)"; detail="$($r.n)회 / score=$($r.score) $($r.country)"}) | Out-Null
                    }
                    $act = Q "SELECT item FROM alerts WHERE server=@s AND rule_id=@r AND state='active'" @{s=$code; r=$rule.Id}
                    foreach ($a in $act) { if ($a.item -and ($hits -notcontains $a.item)) { Resolve-Stateful $rule $code $a.item } }
                }
                elseif ($rule.Check -eq 'automation') {
                    # Snapshot written by 6_Check-Automation.ps1 each cycle.
                    if ($rule.AnchorServer -and $code -ne $rule.AnchorServer) { continue }
                    $apath = Join-Path (Split-Path -Parent $db) 'automation-state.json'
                    if (-not (Test-Path $apath)) { continue }
                    $auto = $null
                    try { $auto = Get-Content $apath -Raw -Encoding UTF8 | ConvertFrom-Json } catch {}
                    if (-not $auto) { continue }
                    $want = @($rule.MatchStatus)
                    $hit = @()
                    foreach ($j in @($auto.jobs)) {
                        if ($want -contains $j.Status) {
                            $hit += "$($j.Name)"
                            Fire-Stateful $rule $code "$($j.Name)" $rt.Title `
                                (Fmt $rt.Message @{server=$code; item="$($j.Name)"; detail="$($j.Detail)"}) | Out-Null
                        }
                    }
                    # Clear anything no longer in this state.
                    $act = Q "SELECT item FROM alerts WHERE server=@s AND rule_id=@r AND state='active'" @{s=$code; r=$rule.Id}
                    foreach ($a in $act) { if ($a.item -and ($hit -notcontains $a.item)) { Resolve-Stateful $rule $code $a.item } }
                }
                elseif ($rule.Check -eq 'automation_stale') {
                    # The checker itself can stop. Without this the dashboard would
                    # keep showing the last good snapshot and look healthy.
                    if ($rule.AnchorServer -and $code -ne $rule.AnchorServer) { continue }
                    $apath = Join-Path (Split-Path -Parent $db) 'automation-state.json'
                    $maxM = if ($rule.MaxAgeMin) { [int]$rule.MaxAgeMin } else { 30 }
                    if (-not (Test-Path $apath)) {
                        Fire-Stateful $rule $code 'automation' $rt.Title (Fmt $rt.Message @{value='never'}) | Out-Null
                    } else {
                        $ageM = [int]((Get-Date) - (Get-Item $apath).LastWriteTime).TotalMinutes
                        if ($ageM -ge $maxM) {
                            Fire-Stateful $rule $code 'automation' $rt.Title (Fmt $rt.Message @{value="$ageM min ago"}) | Out-Null
                        } else { Resolve-Stateful $rule $code 'automation' }
                    }
                }
                elseif ($rule.Check -eq 'threat_feed') {
                    # 피드 자체의 건강. 서버별이 아니므로 AnchorServer 에서만 평가한다.
                    if ($rule.AnchorServer -and $code -ne $rule.AnchorServer) { continue }
                    $maxH = if ($rule.MaxAgeHours) { [int]$rule.MaxAgeHours } else { 72 }
                    $okTs = (Q "SELECT v FROM collect_state WHERE k='last_feed_ok'").v
                    $cnt  = (Q "SELECT v FROM collect_state WHERE k='last_feed_count'").v
                    if (-not $okTs) {
                        Fire-Stateful $rule $code 'feed' $rt.Title `
                            (Fmt $rt.Message @{value='never'; item='7_Update-ThreatFeed.ps1'}) | Out-Null
                    } else {
                        $ageH = [math]::Round(((Get-Date) - [datetime]$okTs).TotalHours, 1)
                        if ($ageH -ge $maxH) {
                            Fire-Stateful $rule $code 'feed' $rt.Title `
                                (Fmt $rt.Message @{value="${ageH}h ago"; item="$cnt ip"}) | Out-Null
                        } else { Resolve-Stateful $rule $code 'feed' }
                    }
                }
                elseif ($rule.Check -eq 'seclog_mode') {
                    # 보안 기록을 순환(Circular)으로 두면 가장 오래된 기록을 말없이 덮어쓴다.
                    # 그러면 「마지막 보관 후 며칠」이 오히려 줄어들어 seclog_full 이 못 잡는다 —
                    # 기록을 잃는 일이 스스로를 가리는 셈이다. 그래서 모드 자체를 본다.
                    # Retain 은 가득 차면 아예 기록을 멈추므로, 자동 백업이 아니면 모두 경고한다.
                    $good = if ($rule.GoodMode) { "$($rule.GoodMode)" } else { 'AutoBackup' }
                    $sm = Q "SELECT log_mode, max_mb FROM seclog_status WHERE server=@s" @{s=$code}
                    if ($sm -and $sm.log_mode) {
                        if ("$($sm.log_mode)" -ne $good) {
                            Fire-Stateful $rule $code 'seclog_mode' $rt.Title `
                                (Fmt $rt.Message @{server=$code; value="$($sm.log_mode)"; item="max $($sm.max_mb)MB"}) | Out-Null
                        } else { Resolve-Stateful $rule $code 'seclog_mode' }
                    }
                }
                elseif ($rule.Check -eq 'seclog') {
                    $sl = Q "SELECT pct, oldest FROM seclog_status WHERE server=@s" @{s=$code}
                    if ($sl) {
                        $pct = [int]$sl.pct
                        # Judge on how far back the log reaches, not on how full it is -
                        # a Circular log sits near full when it is working properly.
                        # Usage stays in the message as context.
                        $maxDays = if ($rule.MaxSinceArchiveDays) { [int]$rule.MaxSinceArchiveDays } else { 40 }; $maxPct = if ($rule.MaxUsedPct) { [int]$rule.MaxUsedPct } else { 95 }
                        $days = -1
                        if ($sl.oldest) {
                            try { $days = [int]((Get-Date) - [datetime]$sl.oldest).TotalDays } catch {}
                        }
                        if (($days -ge 0 -and $days -gt $maxDays) -or ($pct -ge $maxPct)) {
                            Fire-Stateful $rule $code 'seclog' $rt.Title `
                                (Fmt $rt.Message @{server=$code; value=$days; item="$pct% used, oldest $($sl.oldest)"}) | Out-Null
                        } else { Resolve-Stateful $rule $code 'seclog' }
                    }
                }
                # Everything else reads a metrics column. Keeping this in an
                # else branch means the two table-backed checks above never
                # fall through into a query for a column they do not have.
                else {
                    if ($rule.ExcludeServers -and ($rule.ExcludeServers -contains $code)) { Resolve-Stateful $rule $code ''; continue }
                    $row = Q "SELECT $($rule.Column) AS val, disk_detail FROM metrics WHERE server=@s ORDER BY ts DESC LIMIT 1" @{s=$code}
                    if (-not $row) { continue }
                    $val = [double]$row.val
                    # CPU is a point-in-time sample every 2 minutes. CRMSRV1 hit
                    # 100% once on 2026-09-15 and was back to 15% when we
                    # looked - a query finishing, not a problem. Average the
                    # recent samples so only sustained load fires.
                    if ($rule.AvgSamples -and [int]$rule.AvgSamples -gt 1) {
                        $avg = Q "SELECT AVG(val) AS a FROM (SELECT $($rule.Column) AS val FROM metrics WHERE server=@s ORDER BY ts DESC LIMIT $([int]$rule.AvgSamples))" @{s=$code}
                        if ($avg -and $null -ne $avg.a) { $val = [math]::Round([double]$avg.a, 1) }
                    }
                    $hit = switch ($rule.Op) { 'ge' {$val -ge $rule.Value} 'gt' {$val -gt $rule.Value} 'le' {$val -le $rule.Value} default {$false} }
                    if ($hit) { Fire-Stateful $rule $code '' $rt.Title (Fmt $rt.Message @{server=$code; value=$val; detail=$row.disk_detail}) | Out-Null }
                    else { Resolve-Stateful $rule $code '' }
                }
            }

            'trend' {
                if ($rule.ExcludeServers -and ($rule.ExcludeServers -contains $code)) { Resolve-Stateful $rule $code "surge / $($rule.WindowHours)h"; continue }
                # Mode=sustained: a slope, not a jump. Also look at the lowest
                # point in the window - a disk that rose and fell back dips well
                # below where it started and is not a climb. Rules without Mode
                # keep the original two-point surge comparison.
                if ($rule.Mode -eq 'sustained') {
                    $item = "climb / $([int]($rule.WindowHours/24))d"
                    if ($rule.ExcludeServers -and ($rule.ExcludeServers -contains $code)) { Resolve-Stateful $rule $code $item; continue }
                    $ws = (Get-Date).AddHours(-1 * $rule.WindowHours).ToString('s')
                    $agg = Q "SELECT MIN($($rule.Column)) AS lo, MAX($($rule.Column)) AS hi FROM metrics WHERE server=@s AND ts > @w" @{s=$code; w=$ws}
                    # Endpoints are the LOWEST value in a band, not a single sample.
                    # CRMSRV2 spikes 4.2% for one cycle at 03:02 nightly while the backup
                    # rotates; a single reading at either end flipped the verdict and
                    # produced a resolve and a re-fire three minutes apart every night.
                    $bandH = if ($rule.BandHours) { [double]$rule.BandHours } else { 2 }
                    $wsEnd = (Get-Date).AddHours(-1 * $rule.WindowHours).AddHours($bandH).ToString('s')
                    $bandFrom = (Get-Date).AddHours(-1 * $bandH).ToString('s')
                    $first = Q "SELECT MIN($($rule.Column)) AS val FROM metrics WHERE server=@s AND ts > @w AND ts <= @e" @{s=$code; w=$ws; e=$wsEnd}
                    $last  = Q "SELECT MIN($($rule.Column)) AS val FROM metrics WHERE server=@s AND ts > @b" @{s=$code; b=$bandFrom}
                    if (-not $first -or -not $last -or -not $agg) { continue }
                    $rise = [math]::Round([double]$last.val - [double]$first.val, 1)
                    $dip  = [math]::Round([double]$first.val - [double]$agg.lo, 1)
                    $maxDip = if ($rule.MaxDipPct) { [double]$rule.MaxDipPct } else { 2 }
                    if ($rise -ge [double]$rule.DeltaValue -and $dip -le $maxDip) {
                        $perDay = [math]::Round($rise / ($rule.WindowHours / 24), 2)
                        $detail = "$($first.val)% -> $($last.val)% (+$rise, ${perDay}%/day)"
                        Fire-Stateful $rule $code $item $rt.Title (Fmt $rt.Message @{server=$code; item=$item; value=$last.val; detail=$detail}) | Out-Null
                    }
                    else { Resolve-Stateful $rule $code $item }
                    continue
                }
                $cur = Q "SELECT $($rule.Column) AS val FROM metrics WHERE server=@s ORDER BY ts DESC LIMIT 1" @{s=$code}
                if (-not $cur) { continue }
                $ws = (Get-Date).AddHours(-1 * $rule.WindowHours).ToString('s')
                $old = Q "SELECT $($rule.Column) AS val FROM metrics WHERE server=@s AND ts <= @w ORDER BY ts DESC LIMIT 1" @{s=$code; w=$ws}
                if (-not $old) { continue }
                $delta = [math]::Round([double]$cur.val - [double]$old.val, 1)
                if ($delta -ge [double]$rule.DeltaValue) {
                    $item = "surge / $($rule.WindowHours)h"
                    Fire-Stateful $rule $code $item $rt.Title (Fmt $rt.Message @{server=$code; item=$item; value=$cur.val; detail="$($old.val)% -> $($cur.val)%"}) | Out-Null
                }
                # Resolve must use the same item Fire created, not empty string.
                else { Resolve-Stateful $rule $code "surge / $($rule.WindowHours)h" }
            }            

            'pattern' {
                if ($rule.Check -eq 'process') {
                    if (-not $procCache.ContainsKey($code)) { $procCache[$code] = @(Q "SELECT name, pid, path FROM proc_current WHERE server=@s" @{s=$code}) }
                    $procs = $procCache[$code]
                    if ($procs.Count -eq 0) { continue }
                    $flaggedKeys = @()
                    foreach ($p in $procs) {
                        if (-not $p.path) { continue }
                        if ($rule.Whitelist -contains $p.name) { continue }
                        $allowed = $false
                        foreach ($pre in $rule.AllowedPathPrefix) { if ($p.path.StartsWith($pre, 'OrdinalIgnoreCase')) { $allowed = $true; break } }
                        if ($allowed) { continue }
                        $sev = if ($p.path -match $rule.SuspiciousPathMatch) { 'critical' } else { 'warning' }
                        $item = "$($p.name)  ($($p.path))"
                        $flaggedKeys += $item
                        $r2 = $rule.Clone(); $r2.Severity = $sev
                        Fire-Stateful $r2 $code $item $rt.Title (Fmt $rt.Message @{server=$code; item=$item}) | Out-Null
                    }
                    $activeItems = Q "SELECT item FROM alerts WHERE server=@s AND rule_id=@r AND state='active'" @{s=$code; r=$rule.Id}
                    foreach ($a in $activeItems) { if ($a.item -and ($flaggedKeys -notcontains $a.item)) { Resolve-Stateful $rule $code $a.item } }
                }
                elseif ($rule.Check -eq 'task_result') {
                    if (-not $taskCache.ContainsKey($code)) { $taskCache[$code] = @(Q "SELECT name, path, last_result FROM task_current WHERE server=@s" @{s=$code}) }
                    $tasks = $taskCache[$code]
                    if ($tasks.Count -eq 0) { continue }
                    $failKeys = @()
                    foreach ($tk in $tasks) {
                        if ($rule.WatchOnly -and $rule.WatchOnly.Count -gt 0 -and ($rule.WatchOnly -notcontains $tk.name)) { continue }
                        if ($rule.AllowedResults -contains [int64]$tk.last_result) { continue }
                        $item = "$($tk.path)$($tk.name) (code $($tk.last_result))"
                        $failKeys += $item
                        Fire-Stateful $rule $code $item $rt.Title (Fmt $rt.Message @{server=$code; item=$item}) | Out-Null
                    }
                    $activeItems = Q "SELECT item FROM alerts WHERE server=@s AND rule_id=@r AND state='active'" @{s=$code; r=$rule.Id}
                    foreach ($a in $activeItems) { if ($a.item -and ($failKeys -notcontains $a.item)) { Resolve-Stateful $rule $code $a.item } }
                }
                elseif ($rule.Check -eq 'sec_event') {
                    $since = (Get-Date).AddMinutes(-1 * $rule.WindowMin).ToString('s')
                    $evs = Q "SELECT event_id, ts, message FROM sec_event WHERE server=@s AND log=@l AND ts > @w" @{s=$code; l=$rule.Log; w=$since}

                    # 복구 이벤트(ResolveOnIds)는 WatchIds 필터에 걸러지므로
                    # 필터 전 목록을 따로 보관해 둔다.
                    $evsAll = @($evs)

                    if ($rule.WatchIds) { $evs = @($evs | Where-Object { $rule.WatchIds -contains [int]$_.event_id }) }
                    $keys = @()

                    if ($rule.MinCount -and [int]$rule.MinCount -gt 1) {
                        # threshold mode: alert once when count in window reaches MinCount
                        $n = @($evs).Count
                        if ($n -ge [int]$rule.MinCount) {
                            # Count changes every cycle, so putting it in $item
                            # makes each cycle look like a new alert and the old
                            # one resolved - an endless fire/resolve loop.
                            # Keep $item stable; the count goes in the message.
                            $item = "$($rule.WatchIds -join ',')"
                            $keys += $item
                            $body = Fmt $rt.Message @{server=$code; item="count=$n / $($rule.WindowMin)min"}
                            Fire-Stateful $rule $code $item $rt.Title $body | Out-Null
                        }
                    }
                    else {
                        foreach ($e in $evs) {
                            # --- 억제: 선행 이벤트 직후 N분 내 오류는 과도기로 본다 ---
                            # 2026-09-18 CRMSRV1: 19:42:06 에 2014(플랫폼 업데이트
                            # 성공) -> 6초 뒤 3002. 플랫폼 폴더가 교체되면서
                            # NisSrv.exe 경로가 바뀌는 동안 나는 정상적인 오류라
                            # 알림 대상이 아니다. 매달 재발한다.
                            if ($rule.SuppressAfterIds) {
                                $win  = if ($rule.SuppressWithinMin) { [int]$rule.SuppressWithinMin } else { 10 }
                                $from = ([datetime]$e.ts).AddMinutes(-1 * $win).ToString('s')
                                $pre  = Q "SELECT event_id FROM sec_event WHERE server=@s AND log=@l AND ts > @f AND ts <= @t" `
                                          @{s=$code; l=$rule.Log; f=$from; t=$e.ts}
                                $hit  = @($pre | Where-Object { $rule.SuppressAfterIds -contains [int]$_.event_id })
                                if ($hit.Count -gt 0) {
                                    Write-Host "  -- suppressed: [$($rule.Id)] $code [$($e.event_id)] $($e.ts) (after $($rule.SuppressAfterIds -join ',') within ${win}min)" -ForegroundColor DarkGray
                                    continue
                                }
                            }
                            $item = "[$($e.event_id)] $($e.ts)"
                            # --- 이미 해제한 이벤트는 다시 울리지 않는다 ---
                            # 2026-10-14 CRMSRV1: 3002 하나로 19:55~20:52 동안 25회
                            # 발화·해제를 반복했다. ResolveWhenRtpOk 가 rtp=1 을
                            # 보고 해제해도 그 이벤트는 WindowMin(60분) 안에 그대로
                            # 남아 있어 다음 사이클에 또 발화했기 때문이다.
                            # $item 에 이벤트 시각이 들어 있으므로 한 번 해제된
                            # item 은 같은 이벤트다. 새 이벤트는 ts 가 달라 새 item
                            # 이 되므로 정상적으로 발화한다.
                            $done = Q "SELECT rowid FROM alerts WHERE server=@s AND rule_id=@r AND state='resolved' AND IFNULL(item,'')=@i LIMIT 1" `
                                      @{s=$code; r=$rule.Id; i=$item}
                            if ($done) { continue }
                            $keys += $item
                            Fire-Stateful $rule $code $item $rt.Title (Fmt $rt.Message @{server=$code; item=$item; detail=$e.message}) | Out-Null
                        }
                    }

                    # --- 해제 판정 -----------------------------------------
                    # 기존에는 $keys 에서 빠지면(= WindowMin 이탈) 무조건 해제해
                    # "정상 복구됨"을 보냈다. 실제 상태를 보지 않으므로 2026-09-18
                    # CRMSRV1 건은 19:43 발생 -> 20:43 자동 해제로 나갔지만 NIS 는
                    # 그때도 꺼져 있었다. 아래 두 조건으로 실제 복구를 확인한다.
                    $resolveAll = $false

                    # (1) 복구 이벤트 수신 (예: 1150 Endpoint Protection 정상)
                    if ($rule.ResolveOnIds) {
                        $ok = @($evsAll | Where-Object { $rule.ResolveOnIds -contains [int]$_.event_id })
                        if ($ok.Count -gt 0) { $resolveAll = $true }
                    }
                    # (2) 현재 Defender 상태가 정상
                    if ($rule.ResolveWhenRtpOk) {
                        $ds = Q "SELECT rtp FROM defender_status WHERE server=@s" @{s=$code}
                        if ($ds -and [int]$ds.rtp -eq 1) { $resolveAll = $true }
                    }

                    $activeItems = Q "SELECT item FROM alerts WHERE server=@s AND rule_id=@r AND state='active'" @{s=$code; r=$rule.Id}
                    foreach ($a in $activeItems) {
                        if (-not $a.item) { continue }
                        if ($resolveAll) { Resolve-Stateful $rule $code $a.item; continue }
                        # NoTimeoutResolve 룰은 윈도우 이탈만으로 해제하지 않는다.
                        if ($rule.NoTimeoutResolve) { continue }
                        if ($keys -notcontains $a.item) { Resolve-Stateful $rule $code $a.item }
                    }
                }
                elseif ($rule.Check -eq 'signature') {
                    $rows = Q "SELECT path, status, IFNULL(hidden,0) AS hidden FROM file_signature WHERE server=@s" @{s=$code}
                    $flagged = @()
                    foreach ($r in $rows) {
                        $isHidden = ([int]$r.hidden -eq 1)
                        $badSig   = ($rule.AllowStatus -notcontains $r.status)
                        if (-not $isHidden -and -not $badSig) { continue }
                        $leaf = Split-Path $r.path -Leaf
                        if (-not $isHidden -and ($rule.Whitelist -contains $leaf)) { continue }

                        # ScopedIgnore: 이름·경로·상태가 모두 맞을 때만 무시한다.
                        # DISM 은 %TEMP%\<GUID>\ 에 자기 자신을 복사해 실행하고
                        # 끝나면 폴더째 지운다. 서명 검사 시점에 파일이 없어
                        # status='Error' 가 되는 것이라 미서명과는 다르다.
                        # 파일이 실제로 남아 있으면 status 가 NotSigned 가 되므로
                        # 같은 경로에 위장 파일을 둬도 알림은 그대로 뜬다.
                        # 숨김 속성이면 이 예외를 타지 않는다.
                        if (-not $isHidden -and $rule.ScopedIgnore) {
                            $skip = $false
                            foreach ($si in $rule.ScopedIgnore) {
                                if ($si.Name      -and $leaf     -ne $si.Name)            { continue }
                                if ($si.PathMatch -and $r.path   -notmatch $si.PathMatch) { continue }
                                if ($si.Status    -and $r.status -ne $si.Status)          { continue }
                                $skip = $true; break
                            }
                            if ($skip) {
                                Write-Host "  -- scoped-ignore: [$($rule.Id)] $code $leaf ($($r.status))" -ForegroundColor DarkGray
                                continue
                            }
                        }

                        $tag = if ($isHidden -and $badSig) { 'HIDDEN+NotSigned' }
                               elseif ($isHidden) { 'HIDDEN' }
                               else { $r.status }
                        $sev = if ($isHidden) { 'critical' } else { $rule.Severity }
                        $item = "$leaf ($($r.path)) [$tag]"
                        $flagged += $item
                        $r2 = $rule.Clone(); $r2.Severity = $sev
                        Fire-Stateful $r2 $code $item $rt.Title (Fmt $rt.Message @{server=$code; item=$item}) | Out-Null
                    }
                    $activeItems = Q "SELECT item FROM alerts WHERE server=@s AND rule_id=@r AND state='active'" @{s=$code; r=$rule.Id}
                    foreach ($a in $activeItems) { if ($a.item -and ($flagged -notcontains $a.item)) { Resolve-Stateful $rule $code $a.item } }
                }
                elseif ($rule.Check -eq 'temp_exec') {
                    if (-not $procCache.ContainsKey($code)) { $procCache[$code] = @(Q "SELECT name, pid, path FROM proc_current WHERE server=@s" @{s=$code}) }
                    $procs = $procCache[$code]
                    if ($procs.Count -eq 0) { continue }
                    $flagged = @()
                    foreach ($p in $procs) {
                        if (-not $p.path) { continue }
                        if ($p.path -notmatch $rule.PathMatch) { continue }
                        $ok = $false
                        foreach ($w in $rule.AllowPathMatch) { if ($p.path -match $w) { $ok = $true; break } }
                        if ($ok) { continue }
                        $item = "$($p.name)  ($($p.path))"
                        $flagged += $item
                        Fire-Stateful $rule $code $item $rt.Title (Fmt $rt.Message @{server=$code; item=$item}) | Out-Null
                    }
                    $activeItems = Q "SELECT item FROM alerts WHERE server=@s AND rule_id=@r AND state='active'" @{s=$code; r=$rule.Id}
                    foreach ($a in $activeItems) { if ($a.item -and ($flagged -notcontains $a.item)) { Resolve-Stateful $rule $code $a.item } }
                }
                elseif ($rule.Check -eq 'process_name') {
                    if (-not $procCache.ContainsKey($code)) { $procCache[$code] = @(Q "SELECT name, pid, path FROM proc_current WHERE server=@s" @{s=$code}) }
                    $procs = $procCache[$code]
                    if ($procs.Count -eq 0) { continue }
                    $flagged = @()
                    foreach ($p in $procs) {
                        if ($p.name -notmatch $rule.NameMatch) { continue }
                        $item = "$($p.name)  ($($p.path))"
                        $flagged += $item
                        Fire-Stateful $rule $code $item $rt.Title (Fmt $rt.Message @{server=$code; item=$item}) | Out-Null
                    }
                    $activeItems = Q "SELECT item FROM alerts WHERE server=@s AND rule_id=@r AND state='active'" @{s=$code; r=$rule.Id}
                    foreach ($a in $activeItems) { if ($a.item -and ($flagged -notcontains $a.item)) { Resolve-Stateful $rule $code $a.item } }
                }                                
            }
        }
    }
}

Write-Host ""
Write-Host "eval done ($(Get-Date -Format 'HH:mm:ss'))." -ForegroundColor Cyan
$activeCount = (Q "SELECT COUNT(*) AS n FROM alerts WHERE state='active'").n
Write-Host "  active alerts: $activeCount" -ForegroundColor DarkGray
$conn.Close()
$conn.Dispose()

# ---- Telegram commands + mute expiry -------------------------------------
# Runs every cycle. Failures here must never affect evaluation.
try {
    Invoke-TelegramCommands -Config $cfg
    Send-MuteExpiredNotice  -Config $cfg
} catch {
    Write-Host "[Mute] command poll failed: $($_.Exception.Message)" -ForegroundColor DarkYellow
}
