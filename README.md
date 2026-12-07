# server-monitor — Windows 서버 통합 관제

여러 대의 Windows 서버를 PowerShell 원격(WinRM)으로 주기적으로 수집해 SQLite(`monitoring.db`)에 쌓고,
기준선과 비교해 이상을 판정한 뒤 텔레그램으로 알리는 관제 도구입니다. 로컬 웹 대시보드로 현재 상태를 봅니다.

![예시 화면 (가짜 데이터)](docs/example_dashboard.png)

## 구성
| 단계 | 파일 | 하는 일 |
|---|---|---|
| 설정 | `config.psd1`, `rules.psd1`, `messages.ko.json` | 서버 목록·임계값·판정 룰·알림 문구 |
| 0 | `Save-MonCredential.ps1`, `1_Test-Connectivity.ps1` | 접속 계정 암호화 저장(DPAPI), WinRM 연결 점검 |
| 1 | `2_Collect-ServerStatus.ps1`, `Collect-Metrics.ps1` | 상태 수집·기준선 저장, 지표 스냅샷 |
| 2 | `3_Evaluate-Rules.ps1`, `Run-Cycle.ps1` | 기준선 비교·룰 판정·알림 (2분 주기) |
| 알림 | `Notify-Telegram.ps1`, `Alert-Mute.ps1`, `Alert-NightHold.ps1`, `Send-HeldAlerts.ps1` | 발송, 일시 음소거, 야간 보류·아침 일괄 발송 |
| 판정 보조 | `Judge-Alert.ps1`, `Judge-Library.ps1` | (선택) AI CLI로 보류 알림 1차 판정 |
| 요약·점검 | `4_Daily-Summary.ps1` ~ `9b_Audit-Live.ps1`, `A_*`, `B_Check-LoginAudit.ps1` | 일·주간 요약, 자동화 점검, 위협 IP 피드, 보안 점검, SSL 만료, 보안로그 보관 |
| 백업 | `Backup-Monitoring.ps1`, `Backup-SecLogArchive.ps1` | DB·보안로그 보관본을 공유 폴더로 복사 |
| 등록 | `Register-Task.ps1` | 위 작업을 작업 스케줄러에 등록 |
| 화면 | `dashboard/` | 로컬 웹 대시보드 (Node.js) — `dashboard/README.md` |

모든 데이터·로그·상태 파일은 **스크립트 폴더 기준 상대 경로**에 생깁니다. 원하는 폴더에 통째로 두고 실행하세요.

## 준비물
- Windows PowerShell 5.1 이상
- PSSQLite 모듈: `Install-Module PSSQLite -Scope CurrentUser`
- (대시보드) Node.js 22.5 이상
- 대상 서버마다 WinRM 활성화: 관리자 PowerShell에서 `Enable-PSRemoting -Force`
  작업그룹 환경이면 수집 PC에서 `Set-Item WSMan:\localhost\Client\TrustedHosts -Value '<서버 이름들>' -Concatenate`

## 설정
1. `config.psd1` — 서버 목록(이름·코드·호스트), 임계값, 백업 경로를 내 환경에 맞게 바꿉니다.
   예시 서버 이름(`EMRSRV1`, `CRMSRV1` …)과 IP(10.0.10.x)는 가짜입니다.
2. `REPLACE_WITH_*` 로 된 값은 모두 실제 값으로 채웁니다. 찾기: `Select-String -Path *.ps1,*.psd1,*.json -Pattern REPLACE_WITH_`
3. `.env.example` 을 `.env` 로 복사해 텔레그램 봇 토큰·대화방 ID·대시보드 계정을 넣습니다.
4. `automation-jobs.json` — 자동화 점검 대상 작업 목록. 예시 작업은 지우거나 바꾸세요.
5. 예약 작업 실행 계정 — `config.psd1` 의 `TaskAccount` (기본값 `'SYSTEM'`).
   - 기본값 그대로면 모든 작업이 SYSTEM 으로 등록되고 암호를 묻지 않습니다.
   - 이름 있는 계정으로 돌리려면 `TaskAccount = 'DOMAIN\svc_mon'` 처럼 바꾸거나, 한 번만 `.\Register-Task.ps1 -Account 'DOMAIN\svc_mon'` 으로 실행합니다(매개변수가 설정보다 우선). 이때 암호를 한 번 묻고, 저장하지 않습니다.
   - 위협 IP 피드 갱신(ThreatFeed)과 대시보드(Dashboard) 작업은 계정 설정과 관계없이 항상 SYSTEM 으로 등록됩니다.
6. `Register-Task.ps1` 의 `$SHARE` 에 백업용 공유 폴더(UNC)를 채웁니다.
   - 비워 두면 공유 폴더 백업 작업 2개(DbBackup, SecLogBackup)를 등록하지 않습니다.
   - SYSTEM 계정은 네트워크 자격증명이 없어 공유 폴더에 쓸 수 없으므로, 실행 계정이 SYSTEM 이면 이 2개는 경고와 함께 건너뜁니다.
7. 백업·복제 제품 이름 — `config.psd1` 의 `ServiceNames`.
   - 복제 엔진·관리 서비스, 서명 없는 복제 프로그램 실행 파일, 복제 포트, 백업 서비스, 백업 트레이 항목을 운영 환경 제품에 맞게 바꿉니다.
   - 기본값은 `ReplicationService`, `ReplicationManager`, `BackupAgent` 같은 일반 이름입니다.
   - 같은 파일의 `CoreServices`(서버별 필수 서비스)에도 같은 서비스 이름을 직접 적어야 합니다.
8. 알림 대응 가이드 — `alert-guide.example.md` 를 `alert-guide.md` 로 복사해 운영 절차로 바꿉니다.
   - 대시보드 `/guide.html` 이 이 파일을 보여 주고, 텔레그램 알림의 링크(`config.psd1` 의 `GuideUrl` + `#룰ID`)가 해당 룰 제목으로 이동합니다.
   - 형식은 예시 파일 첫머리를 보세요.

## 실행 순서
```powershell
cd <설치 폴더>
.\2_Collect-ServerStatus.ps1 -Local   # 1) 내 PC만으로 수집 로직 확인 → monitoring.db 생성
.\Save-MonCredential.ps1              # 2) 접속 계정 저장 (가능하면 읽기전용 서비스 계정)
.\1_Test-Connectivity.ps1             # 3) 모든 서버 연결 확인
.\2_Collect-ServerStatus.ps1          # 4) 전체 수집 (첫 수집 = 기준선)
.\3_Evaluate-Rules.ps1                # 5) 판정·알림
.\Register-Task.ps1                   # 6) 작업 스케줄러 등록 (관리자)
```

## 알아둘 것
- **첫 수집이 기준선**입니다. 상태가 깨끗하다고 확인된 서버부터 수집하세요.
- 읽기전용 계정은 일부 항목(관리자 그룹, 예약 작업 정보) 조회가 막힐 수 있습니다. 막히면 `<권한부족>` 으로 표시됩니다.
- 업무 프로그램 실행 파일·서명 허용 목록(`9b_Audit-Live.ps1`, `rules.psd1`)은 예시 이름만 들어 있습니다. 운영 환경에 맞게 추가하세요.
- `Judge-Alert.ps1` 은 선택 기능입니다. `Judge-Library.ps1` 의 `$CLAUDE_EXE` 를 채우지 않으면 쓰지 않습니다.
- `.env`, `cred*.xml`, `*.db`, 로그는 `.gitignore` 로 제외됩니다. 공유하지 마세요.

## 저장된 데이터 보기
```powershell
Import-Module PSSQLite
$db = '.\monitoring.db'
Invoke-SqliteQuery -DataSource $db -Query 'SELECT * FROM metrics ORDER BY ts DESC LIMIT 10'
Invoke-SqliteQuery -DataSource $db -Query 'SELECT * FROM alerts WHERE state=''active'''
```

변경 이력은 `CHANGELOG.md` 를 보세요.

## 설계 노트

설계 판단(결정 / 대안 / 선택과 이유 / 트레이드오프 / 검증 / 처음엔 몰랐던 것)은 [docs/DESIGN_NOTES.md](docs/DESIGN_NOTES.md) 에 정리했다.
