<#
    Save-MonCredential.ps1
    대상 서버 접속용 자격증명을 암호화해서 저장합니다.
    - Export-Clixml 은 DPAPI로 암호화 → "이 PC + 이 Windows 계정"에서만 복호화됩니다.
      (파일이 유출돼도 다른 PC/계정에선 못 품 — 자격증명 볼트 역할)
    - 여기에는 되도록 '읽기전용 서비스 계정'을 넣으세요. (관리자 계정 상시 저장 지양)
    실행: 우클릭 실행 말고, PowerShell 창에서  .\Save-MonCredential.ps1
#>
param(
    [string]$ConfigPath = "$PSScriptRoot\config.psd1"
)

$cfg = Import-PowerShellDataFile -Path $ConfigPath
foreach ($__cfgKey in @('DbPath', 'CredentialPath')) { if ($cfg[$__cfgKey] -and -not [IO.Path]::IsPathRooted($cfg[$__cfgKey])) { $cfg[$__cfgKey] = Join-Path (Split-Path -Parent $ConfigPath) $cfg[$__cfgKey] } }   # config.psd1 의 상대 경로 = config.psd1 폴더 기준
$dir = Split-Path -Parent $cfg.CredentialPath
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }

Write-Host "대상 서버 접속 계정을 입력하세요 (예: DOMAIN\svc_monitor 또는 .\svc_monitor)" -ForegroundColor Cyan
$cred = Get-Credential
$cred | Export-Clixml -Path $cfg.CredentialPath
Write-Host "저장 완료 → $($cfg.CredentialPath)" -ForegroundColor Green
Write-Host "이 파일은 현재 PC/계정에서만 복호화됩니다." -ForegroundColor DarkGray
