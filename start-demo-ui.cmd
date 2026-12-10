@echo off
rem 마스킹 과정 데모 UI: 이 저장소의 실제 탐지기로 http://127.0.0.1:8787 을 띄워요.
rem 기본 모델은 v6 번들이에요. 팀 드라이브 publish-v6에서 받아 옆 폴더 promptguard-model\models 에 풀어 둬요.
rem install.cmd로 만든 .venv의 Python을 쓰고, 없으면 py / python을 써요.
setlocal
cd /d "%~dp0"
rem 이미 가린 접속 주소의 포트와 경로를 다시 잡는 오탐을 걸러요. 제품 기본값은 꺼짐이고 시연에서만 켜요.
if not defined PG_DETECTOR_PLACEHOLDER_KEY_FILTER set "PG_DETECTOR_PLACEHOLDER_KEY_FILTER=on"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" src\demo-ui\server.py %*
) else (
  py -3 src\demo-ui\server.py %* || python src\demo-ui\server.py %*
)
