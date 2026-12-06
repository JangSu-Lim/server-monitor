<#
    1_Test-Connectivity.ps1  (0단계 — 연결 점검)
    각 서버에 WinRM이 뚫려 있고 원격 명령이 되는지 확인합니다.
    수집 스크립트를 돌리기 전에 여기서 초록불부터 확인하세요.

    실행:  .\1_Test-Connectivity.ps1
    내 PC만 먼저 볼 때는 config 없이도 됩니다 → 아래 -Local 로 대체 가능
#>
param(
    [string]$ConfigPath = "$PSScriptRoot\config.psd1"
)

$cfg = Import-PowerShellDataFile -Path $ConfigPath
foreach ($__cfgKey in @('DbPath', 'CredentialPath')) { if ($cfg[$__cfgKey] -and -not [IO.Path]::IsPathRooted($cfg[$__cfgKey])) { $cfg[$__cfgKey] = Join-Path (Split-Path -Parent $ConfigPath) $cfg[$__cfgKey] } }   # config.psd1 의 상대 경로 = config.psd1 폴더 기준

# 자격증명 (있으면 사용, 없으면 현재 계정으로 시도)
$cred = $null
if (Test-Path $cfg.CredentialPath) {
    $cred = Import-Clixml -Path $cfg.CredentialPath
    Write-Host "자격증명 로드됨: $($cred.UserName)" -ForegroundColor DarkGray
} else {
    Write-Host "저장된 자격증명 없음 → 현재 로그인 계정으로 시도합니다. (Save-MonCredential.ps1 로 지정 가능)" -ForegroundColor Yellow
}

Write-Host "`n=== 연결 점검 시작 ($(Get-Date -Format 'HH:mm:ss')) ===`n"

foreach ($srv in $cfg.Servers) {
    $line = "{0,-12} ({1,-12})" -f $srv.Name, $srv.Host
    try {
        # 1) WinRM 응답 확인
        $wsmanParams = @{ ComputerName = $srv.Host; ErrorAction = 'Stop' }
        Test-WSMan @wsmanParams | Out-Null

        # 2) 실제 원격 명령 1회 (hostname 회수)
        $icmParams = @{ ComputerName = $srv.Host; ScriptBlock = { $env:COMPUTERNAME }; ErrorAction = 'Stop' }
        if ($cred) { $icmParams.Credential = $cred }
        $remoteName = Invoke-Command @icmParams

        Write-Host "$line  ✅ OK  (원격 응답: $remoteName)" -ForegroundColor Green
    }
    catch {
        Write-Host "$line  ❌ FAIL  → $($_.Exception.Message)" -ForegroundColor Red
    }
}

Write-Host "`n=== 점검 끝 ===" -ForegroundColor Cyan
Write-Host @"

FAIL이 나오면 대상 서버에서 (관리자 PowerShell) 아래를 확인하세요:
  Enable-PSRemoting -Force                    # WinRM 활성화
  Get-Service WinRM                           # 실행 중인지
  # 작업그룹(비도메인) 환경이면 내 PC에서 TrustedHosts 설정 필요:
  Set-Item WSMan:\localhost\Client\TrustedHosts -Value 'EXAMSRV1,CRMSRV1,...' -Concatenate
"@ -ForegroundColor DarkGray
