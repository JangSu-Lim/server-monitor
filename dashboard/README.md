# ServerMon 대시보드 (실데이터 연결)

monitoring.db 를 읽어 실시간 화면으로 보여주는 로컬 웹 대시보드.

## 준비물
- Node.js (LTS). 확인:  node -v
  없으면 https://nodejs.org 에서 LTS 설치.

## 설치 (최초 1회)
```
cd dashboard
npm install
```
DB 읽기는 Node 내장 `node:sqlite` 를 씁니다(Node 22.5 이상). 별도 네이티브 모듈 빌드는 필요 없습니다.

## 실행
```
npm start
```
그러면 콘솔에:  ServerMon dashboard -> http://localhost:8787
브라우저에서 http://localhost:8787 열기.

## DB 경로가 다르면
기본값은 .\monitoring.db 입니다. 다르면:
```
set SERVERMON_DB=<경로>\monitoring.db
npm start
```

## 화면 구성
- 상단: 수집기 상태(최근 수집 시각 · 5분 넘으면 경고)
- 활성 알림: alerts 테이블 state=active (없으면 🟢 이상 없음)
- 서버 현황: 서버별 최신 CPU/메모리/디스크/가동시간 (오래되면 노란 테두리)
- 최근 변화: baseline_change 최근 30건
- 15초마다 자동 새로고침

## 접속 계정
상위 폴더의 `.env` 에 `DASHBOARD_USER`, `DASHBOARD_PASS` 를 넣으면 기본 인증이 걸립니다. 예시는 `../.env.example`.

## 참고
- 알림 대응 가이드 화면(`/guide.html`)은 상위 폴더의 `alert-guide.md` 를 읽습니다. 상위 폴더의 `alert-guide.example.md`(가짜 예시)를 복사해 운영 절차로 바꿔 쓰세요.
- DB는 read-only 로만 엽니다. 대시보드가 수집/판정에 영향 주지 않음.
- 이 대시보드는 "보기 전용". 알림 발송은 폴러(3_Evaluate-Rules)가 담당.
