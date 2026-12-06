<#
    Judge-Alert.ps1   근무시간 즉시 판정 (2026-12-02)

    발송(Windows PowerShell 5.1)이 알림을 파일로 써서 이 스크립트를 pwsh 로
    부르고, 결과 파일을 읽어 판정을 붙여 보낸다.

    왜 별도 프로세스인가
      판정은 PowerShell 7 이 필수다. 5.1 은 빈 문자열 인수를 자식 프로그램에
      넘기지 못해 --tools "" 가 사라지고, 그러면 내장 도구 차단과 MCP 도구
      차단이 동시에 빠진 채로 오류 없이 돌아간다. 2026-11-30 에 발송 함수
      안에 직접 넣어 봤다가 되돌린 이유가 이것이다.

    왜 파일로 주고받는가
      5.1 은 자식 프로세스의 표준입력 인코딩을 지정하지 못해 한글이 물음표로
      깨진다. 명령줄로 제목·본문을 넘기는 것도 같은 위험이 있다. 파일 경로는
      영문이라 안전하고 내용은 UTF-8 로 주고받으면 깨지지 않는다.

    규칙문·스키마·검증·침해 룰 고정은 Judge-Library.ps1 을 -AsLibrary
    로 불러 그대로 쓴다. 두 벌로 만들면 한쪽만 고쳐지는 날이 반드시 온다.

    사용법
      pwsh -NoProfile -File Judge-Alert.ps1 -InputFile .\judge-now-in.json

    입력 파일 — 알림 항목의 JSON 배열. Add-HeldAlert 가 쓰는 이름을 그대로.
      [ { "ruleId": "disk_warn", "severity": "warning",
          "title": "...", "body": "...", "at": "2026-12-02 15:40:00" } ]
#>

param(
    # 판정할 알림이 담긴 JSON 배열 파일.
    [Parameter(Mandatory = $true)][string]$InputFile,

    # 야간 취합과 다른 파일을 쓴다. judge-result.json 을 덮으면 09:30 발송이
    # 엉뚱한 판정을 읽는다.
    [string]$ResultFile = (Join-Path $PSScriptRoot 'judge-now-result.json'),

    # 연속 실패 집계도 따로 센다. 즉시 판정이 한 번 실패했다고 야간 취합의
    # 「2일 연속 실패」 알림이 나가면 안 된다.
    [string]$StateFile  = (Join-Path $PSScriptRoot 'judge-now-state.json'),

    # 로그는 한 줄기로 본다. 시각이 찍히므로 섞여도 읽힌다.
    [string]$LogPath    = (Join-Path $PSScriptRoot 'judge.log'),

    # 야간 취합은 300초지만 여기는 2분 사이클 안이다.
    [int]$TimeoutSec    = 30,

    # 한 번에 받는 건수 상한. 넘으면 판정하지 않고 그대로 보내게 한다 -
    # 알림이 몰린 사이클에서 판정이 주기를 밀어내는 쪽이 더 나쁘다.
    [int]$MaxItems      = 4,

    [string]$Library    = ''
)

$ErrorActionPreference = 'Stop'
$OutputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)

# ---- 라이브러리 적재 -------------------------------------------------------
# 점 소스로 부르면 상수와 함수가 이 스코프에 그대로 들어온다. 매개변수를
# 같이 넘겨야 ResultFile·StateFile·TimeoutSec 이 이 스크립트 값으로 잡힌다 -
# 안 넘기면 라이브러리의 기본값(야간 취합용)이 조용히 쓰인다.
if (-not $Library) {
    $root = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    $Library = Join-Path $root 'Judge-Library.ps1'
}
if (-not (Test-Path -LiteralPath $Library)) {
    Write-Host ('판정 실패: 라이브러리 없음 - {0}' -f $Library)
    exit 1
}

$libArgs = @{
    AsLibrary  = $true
    ResultFile = $ResultFile
    StateFile  = $StateFile
    LogPath    = $LogPath
    TimeoutSec = $TimeoutSec
}
. $Library @libArgs

# ---- 입력 ------------------------------------------------------------------
$items  = $null
$reason = ''
$judged = $null
$forced = 0
$count  = 0

try {
    if (-not (Test-Path -LiteralPath $InputFile)) { throw '판정 실패: 입력 파일 없음' }

    $raw = Get-Content -LiteralPath $InputFile -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($raw)) { throw '판정 실패: 입력 파일이 비어 있음' }

    # 빈 문자열을 ConvertFrom-Json 하면 오류 없이 $null 이 나온다. 야간 취합의
    # 검증 (2) 와 같은 함정이라 여기서도 null 을 따로 본다.
    $parsed = $null
    try { $parsed = $raw | ConvertFrom-Json } catch { throw '판정 실패: 입력이 JSON 이 아님' }
    if ($null -eq $parsed) { throw '판정 실패: 입력이 비었음' }

    # 1건일 때 ConvertFrom-Json 은 배열이 아니라 객체 하나를 준다.
    $items = @($parsed)
    $count = $items.Count

    if ($count -eq 0) {
        Write-JudgeLog 'now: nothing to judge - 판정할 것이 없습니다'
        Save-JudgeResult -Ok $true -Reason '' -Judged ([pscustomobject]@{ items = @() }) -Count 0 -Forced 0
        Save-JudgeState  -Ok $true -Reason '' | Out-Null
        return
    }

    if ($count -gt $MaxItems) {
        # 실패로 기록한다. 발송 쪽은 ok=false 를 「판정 없음」으로 읽고
        # 알림을 그대로 보낸다 - 판정이 발송을 막아서는 안 된다.
        throw ('판정 생략: {0}건으로 상한 {1}건 초과 - 판정 없이 발송' -f $count, $MaxItems)
    }

    # 선행 조건. 규칙 없이 돌아가는 것이 가장 나쁘다 - 인젝션 방어가 전부
    # 사라진 상태로 판정이 나오고 겉보기에는 정상이다.
    if (-not (Test-Path -LiteralPath $JUDGE_DIR)) { throw '판정 실패: 작업 폴더 없음' }
    try { $SCHEMA | ConvertFrom-Json | Out-Null } catch { throw '판정 실패: 스키마가 JSON 이 아님' }
    if (-not (Test-Path -LiteralPath $CLAUDE_EXE) -or
        [IO.Path]::GetExtension($CLAUDE_EXE) -ne '.exe') {
        throw '판정 실패: claude.exe 없음'
    }

    $queue = Build-Queue $items

    $rulesFile = Join-Path $env:TEMP ('judge-rules-{0}.txt' -f [guid]::NewGuid())
    try {
        $RULES | Set-Content -LiteralPath $rulesFile -Encoding UTF8
        if (-not (Test-Path -LiteralPath $rulesFile) -or
            (Get-Item -LiteralPath $rulesFile).Length -lt 100) {
            throw '판정 실패: 규칙 파일 생성 실패'
        }

        $run    = Invoke-Judge -Queue $queue -RulesFile $rulesFile
        $judged = Test-JudgeOutput -Run $run -Items $items
        $forced = Set-AlwaysCheck -Judged $judged -Items $items
    }
    finally {
        Remove-Item -LiteralPath $rulesFile -Force -ErrorAction SilentlyContinue
    }

    $byVerdict = $judged.items | Group-Object verdict |
        ForEach-Object { '{0} {1}건' -f $_.Name, $_.Count }
    Write-JudgeLog ('now: judged {0} alert(s) in {1:N1}s - {2}{3}' -f $count, $run.Sec, ($byVerdict -join ' / '),
        $(if ($forced) { ' / 침해 룰 고정 ' + $forced + '건' } else { '' }))

    Save-JudgeResult -Ok $true -Reason '' -Judged $judged -Count $count -Forced $forced
    Save-JudgeState  -Ok $true -Reason '' | Out-Null
}
catch {
    $reason = $_.Exception.Message
    Write-JudgeLog ('now: ' + $reason)
    try {
        Save-JudgeResult -Ok $false -Reason $reason -Judged $null -Count $count -Forced 0
        Save-JudgeState  -Ok $false -Reason $reason | Out-Null
    } catch {
        # 결과 파일조차 못 쓰면 발송 쪽은 「판정 파일 없음」으로 읽고 그대로
        # 보낸다. 그 길이 설계상 이미 있으므로 여기서 더 할 일이 없다.
        Write-Host ('판정 결과 기록 실패: ' + $_.Exception.Message)
    }
    exit 1
}