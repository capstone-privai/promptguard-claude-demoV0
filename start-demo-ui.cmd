@echo off
rem 마스킹 과정 데모 UI: 이 저장소의 실제 탐지기로 http://127.0.0.1:8787 을 띄워요.
rem install.cmd로 만든 .venv의 Python을 쓰고, 없으면 py / python을 써요.
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" src\demo-ui\server.py %*
) else (
  py -3 src\demo-ui\server.py %* || python src\demo-ui\server.py %*
)
