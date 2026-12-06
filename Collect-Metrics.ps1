<#
    Collect-Metrics.ps1   지표 스냅샷 수집 (읽기 전용 집계)

    운영 DB(monitoring.db)는 읽기만 한다. 결과는 metrics.db 에만 쓴다.
    같은 기간을 다시 돌려도 행이 늘지 않는다 - 키가 같으면 덮어쓴다.

      -Backfill   과거분을 한 번에 훑는다. 첫 실행에만 쓴다(큰 테이블을 전부 읽는다).
      -Preview    아무것도 쓰지 않고 계산 결과만 보여준다.

    측정 방법이 바뀌면 METHOD_VER 를 올린다. 버전이 다른 값끼리는 비교하지 않는다.
    A3(1회성 비율)은 일부러 빠져 있다 - 10/30 수작업 집계의 모집단 정의가
    확정되지 않아, 지금 계산하면 나중에 그 값과 비교할 수 없다.
#>
param(
    [string]$Db       = (Join-Path $PSScriptRoot 'monitoring.db'),
    [string]$Out      = (Join-Path $PSScriptRoot 'metrics.db'),
    [string]$CycleLog = (Join-Path $PSScriptRoot 'run-cycle.log'),
    [string]$LogFile  = (Join-Path $PSScriptRoot 'metrics.log'),
    [switch]$Backfill,
    [switch]$Preview
)

$ErrorActionPreference = 'Stop'
$METHOD_VER = 'v1'
$MEASURED   = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')

function Log($m) {
    $line = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  ' + $m
    Write-Host $line
    if (-not $Preview) { Add-Content -LiteralPath $LogFile -Value $line -Encoding Default }
}

Import-Module PSSQLite -ErrorAction Stop
$cs = New-SQLiteConnection -DataSource $Db
function Q($sql, $p = @{}) { Invoke-SqliteQuery -SQLiteConnection $cs -Query $sql -SqlParameters $p }

# 수집기가 2분마다 쓰기를 건다. 대기 없이 읽으면 즉시 database is locked 로
# 실패한다. 상황판과 같은 이유로 10초까지 기다린다. (2026-11-27)
Q "PRAGMA busy_timeout = 10000" | Out-Null

$rows = New-Object System.Collections.ArrayList
function Snap($id, $scope, $ps, $pe, $val, $n) {
    if ($null -eq $val) { return }
    [void]$rows.Add([pscustomobject]@{ metric_id=$id; scope=$scope; period_start=$ps; period_end=$pe; value=[double]$val; n=[int]$n })
}
function Pct($v, $p) {
    $a = @($v | Sort-Object)
    if ($a.Count -eq 0) { return $null }
    $i = [math]::Ceiling($p * $a.Count) - 1
    if ($i -lt 0) { $i = 0 }
    if ($i -ge $a.Count) { $i = $a.Count - 1 }
    return [double]$a[$i]
}

$from = (Get-Date).AddDays(-2).ToString('yyyy-MM-dd')
if ($Backfill) { $from = '0000-00-00' }
Log ('start / backfill=' + [bool]$Backfill + ' / from=' + $from + ' / method=' + $METHOD_VER)

# ---- A. 알림 발화 통계 (alerts 보관 기간까지 소급) --------------------
foreach ($r in Q "SELECT substr(ts,1,10) d, rule_id, COUNT(*) c FROM alerts WHERE substr(ts,1,10) >= @f GROUP BY 1,2" @{f=$from}) {
    Snap 'A1' $r.rule_id $r.d $r.d $r.c $r.c
}
foreach ($r in Q "SELECT substr(ts,1,10) d, COUNT(*) c, COUNT(DISTINCT server || '|' || rule_id || '|' || COALESCE(item,'')) u FROM alerts WHERE substr(ts,1,10) >= @f GROUP BY 1" @{f=$from}) {
    Snap 'A1' 'ALL' $r.d $r.d $r.c $r.c
    Snap 'A2' 'ALL' $r.d $r.d $r.u $r.c
}
foreach ($r in Q "SELECT d, COUNT(*) c FROM (SELECT substr(ts,1,10) d, server || '|' || rule_id || '|' || COALESCE(item,'') k FROM alerts WHERE substr(ts,1,10) >= @f GROUP BY 1,2 HAVING COUNT(*) >= 3) GROUP BY d" @{f=$from}) {
    Snap 'A4' 'ALL' $r.d $r.d $r.c $r.c
}
$dur = @{}
foreach ($r in Q "SELECT substr(resolved_ts,1,10) d, (julianday(resolved_ts) - julianday(ts)) * 1440.0 m FROM alerts WHERE resolved_ts IS NOT NULL AND resolved_ts <> '' AND substr(resolved_ts,1,10) >= @f" @{f=$from}) {
    if ($null -eq $r.m) { continue }
    if (-not $dur.ContainsKey($r.d)) { $dur[$r.d] = New-Object System.Collections.ArrayList }
    [void]$dur[$r.d].Add([double]$r.m)
}
foreach ($d in $dur.Keys) {
    Snap 'A5_median' 'ALL' $d $d (Pct $dur[$d] 0.5) $dur[$d].Count
    Snap 'A5_p95'    'ALL' $d $d (Pct $dur[$d] 0.95) $dur[$d].Count
}

# ---- B1. 기준선 행수 (현재 상태라 오늘부터만 쌓인다) ------------------
$today = (Get-Date -Format 'yyyy-MM-dd')
foreach ($r in Q "SELECT server, kind, COUNT(*) c FROM baseline GROUP BY 1,2") {
    Snap 'B1' ($r.server + '/' + $r.kind) $today $today $r.c $r.c
}

# ---- C. 사이클 성능 (텍스트 로그에서. 로그가 잘리면 그만큼만 남는다) --
# history\ holds the rotated pieces; they do not overlap the live log because
# rotation moves rather than copies. That matters: the loop below APPENDS to
# $cyc[$d], so a date present in two files would be counted twice.
#
# Past pieces are read only with -Backfill. This section is not filtered by
# $from, so reading history on every run would re-parse the whole archive at
# 07:40 every day for nothing.
$cycFiles = @()
if ($Backfill) {
    $hdir = Join-Path (Split-Path -Parent $CycleLog) 'history'
    $base = Split-Path -Leaf $CycleLog
    $cycFiles += @(Get-ChildItem -LiteralPath $hdir -Filter "$base.*" -File -ErrorAction SilentlyContinue |
                   Sort-Object Name | ForEach-Object { $_.FullName })
}
if (Test-Path $CycleLog) { $cycFiles += $CycleLog }
if ($cycFiles.Count -gt 0) {
    $cyc = @{}
    $spanF = @{}
    $spanL = @{}
    $open = $null
    foreach ($cf in $cycFiles) {
        $open = $null
        foreach ($ln in (Get-Content -LiteralPath $cf -Encoding Default)) {
        if ($ln -match '^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})\s+cycle start') {
            $open = [datetime]($matches[1] + ' ' + $matches[2])
            $dd = $matches[1]
            if (-not $spanF.ContainsKey($dd)) { $spanF[$dd] = $open }
            $spanL[$dd] = $open
            continue
        }
        if ($ln -match '^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})\s+cycle done' -and $open) {
            $end = [datetime]($matches[1] + ' ' + $matches[2])
            $d = $matches[1]
            if (-not $cyc.ContainsKey($d)) { $cyc[$d] = New-Object System.Collections.ArrayList }
            [void]$cyc[$d].Add(($end - $open).TotalSeconds)
            $open = $null
        }
    }
    }
    foreach ($d in $cyc.Keys) {
        $v = $cyc[$d]
        Snap 'C1_median' 'ALL' $d $d (Pct $v 0.5) $v.Count
        Snap 'C1_p95'    'ALL' $d $d (Pct $v 0.95) $v.Count
        $over = @($v | Where-Object { $_ -gt 120 }).Count
        Snap 'C2' 'ALL' $d $d ([math]::Round($over * 100.0 / $v.Count, 2)) $v.Count
        # 로그가 그날의 일부만 덮는 날(로그 첫날, 오늘)은 720 으로 빼면 틀린다.
        # 그날 로그가 실제로 덮은 구간에서 기대 횟수를 구한다.
        $mins = ($spanL[$d] - $spanF[$d]).TotalMinutes
        $exp  = [math]::Floor($mins / 2) + 1
        Snap 'C3' 'ALL' $d $d ($exp - $v.Count) $v.Count
    }
}

# ---- D. 용량 ---------------------------------------------------------
if (Test-Path $Db) { Snap 'D1' 'monitoring.db' $today $today ([math]::Round((Get-Item $Db).Length/1MB,1)) 1 }
foreach ($t in 'alerts','baseline_change','metrics','net_probe','processes','run_log','sec_event','tasks') {
    foreach ($r in Q ("SELECT substr(ts,1,10) d, COUNT(*) c FROM " + $t + " WHERE substr(ts,1,10) >= @f GROUP BY 1") @{f=$from}) {
        Snap 'D2' $t $r.d $r.d $r.c $r.c
    }
}
$cs.Close()

# ---- 저장 ------------------------------------------------------------
Log ('계산 완료 - 스냅샷 ' + $rows.Count + '행')
if ($Preview) {
    $rows | Group-Object metric_id | Sort-Object Name |
      ForEach-Object { Write-Host ('    ' + $_.Name.PadRight(12) + $_.Count + '행') }
    $rows | Where-Object { $_.metric_id -like 'C*' } | Sort-Object metric_id, period_start |
      ForEach-Object { Write-Host ('      ' + $_.metric_id.PadRight(12) + $_.period_start + '  값=' + $_.value + '  n=' + $_.n) }
    Log '검토 모드 - 쓰지 않았습니다'
    return
}
$cd = New-SQLiteConnection -DataSource $Out
function W($sql, $p = @{}) { Invoke-SqliteQuery -SQLiteConnection $cd -Query $sql -SqlParameters $p }
W "PRAGMA busy_timeout = 10000" | Out-Null
W "CREATE TABLE IF NOT EXISTS snapshots(metric_id TEXT, scope TEXT, period_start TEXT, period_end TEXT, value REAL, n INTEGER, method_ver TEXT, measured_at TEXT)" | Out-Null
W "CREATE UNIQUE INDEX IF NOT EXISTS ix_snap ON snapshots(metric_id, scope, period_start, period_end, method_ver)" | Out-Null
foreach ($r in $rows) {
    W "INSERT OR IGNORE INTO snapshots(metric_id,scope,period_start,period_end,value,n,method_ver,measured_at) VALUES(@a,@b,@c,@d,@e,@f,@g,@h)" `
      @{ a=$r.metric_id; b=$r.scope; c=$r.period_start; d=$r.period_end; e=$r.value; f=$r.n; g=$METHOD_VER; h=$MEASURED } | Out-Null
}
$tot = (W "SELECT COUNT(*) c FROM snapshots").c
$cd.Close()
Log ('[OK metrics] ' + $rows.Count + ' snapshot(s) written, table total ' + $tot)
