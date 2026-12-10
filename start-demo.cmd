@echo off
chcp 65001 >nul
rem 시연 실행 (데모 전용): 데모 화면과 PromptGuard 세션을 같은 탐지기 설정으로 함께 띄워요.
rem 세션에서 보낸 프롬프트와 도구 출력의 원문이 데모 화면(http://127.0.0.1:8787)에 자동으로 떠요.
rem
rem   start-demo.cmd                ML 기반 detector + Verifier (v6 번들. 팀 드라이브 publish-v6에서 받아
rem                                 옆 폴더 promptguard-model\models 에 풀어 둬야 해요)
rem   start-demo.cmd --rules-only   규칙 모듈만 (모델 없이)
rem   start-demo.cmd --rules-only --examples
rem                                 규칙만 세션에 더해, ML+Verifier 예시 화면을 하나 더 띄워요 (포트 8788, 세션과 연결 안 됨)
rem   그 뒤에 적은 인자는 Claude Code로 그대로 넘겨요. 예: start-demo.cmd --rules-only --model sonnet
rem
rem 합성 프로젝트(sample-protected-project) 전용이에요. 가리기 전 원문을 화면에 띄우는 기능이라
rem 실제 프로젝트나 실제 비밀값이 있는 폴더에서는 쓰지 마세요. 이 스크립트로 띄울 때만 켜져요.
setlocal
set "ROOT=%~dp0"
cd /d "%ROOT%"

set "MODE="
if /i "%~1"=="--rules-only" (
  set "MODE=--rules-only"
  shift
)
rem --examples: ML+Verifier 데모 서버를 하나 더 띄워요. 예시 버튼 전용이고 세션과 연결하지 않아요. --rules-only와 함께 써요.
set "EXAMPLES="
if /i "%~1"=="--examples" (
  set "EXAMPLES=1"
  shift
)
rem 남은 인자는 Claude Code로 넘겨요.
set "REST="
:rest
if "%~1"=="" goto rest_done
set REST=%REST% %1
shift
goto rest
:rest_done

rem ===== 설정: 탐지기와 포트는 여기 한곳에서 정해요. 데모 서버와 세션이 같은 값을 써요. =====
rem 같은 이름의 환경 변수를 미리 주면 그 값이 우선이에요. --rules-only면 모델 설정을 모두 비워요.
if defined MODE (
  set "PG_DETECTOR_ENABLE="
  set "PG_ML_CHECKPOINT="
  set "PG_DETECTOR_CANDIDATE_POLICY="
  set "PG_VERIFIER_BUNDLE="
) else (
  if not defined PG_DETECTOR_ENABLE set "PG_DETECTOR_ENABLE=ml-span"
  if not defined PG_ML_CHECKPOINT set "PG_ML_CHECKPOINT=models/span-traj-combined-v6-mmbert-base"
  if not defined PG_DETECTOR_CANDIDATE_POLICY set "PG_DETECTOR_CANDIDATE_POLICY=verifier"
  if not defined PG_VERIFIER_BUNDLE set "PG_VERIFIER_BUNDLE=models/verifier-traj-combined-v6-mmbert-small"
  rem Final Guard가 탐지기를 기다리는 시간(ms). 모델을 쓰면 세션의 첫 요청 검사가 제품 기본값(5초)보다 오래 걸릴 수 있어요.
  rem 시연에서만 늘려요. 제품 기본값(promptguard.config.json)은 그대로예요.
  if not defined PG_DETECTOR_TIMEOUT_MS set "PG_DETECTOR_TIMEOUT_MS=60000"
)
rem 이미 가린 접속 주소(user:[PASSWORD_1]@host:5440/orders)의 포트와 경로를 다시 잡는 오탐을 걸러요. 제품 기본값은 꺼짐이고
rem 시연에서만 켜요. 데모 서버와 세션의 탐지기 두 개가 모두 이 값을 읽어요.
if not defined PG_DETECTOR_PLACEHOLDER_KEY_FILTER set "PG_DETECTOR_PLACEHOLDER_KEY_FILTER=on"
rem Claude Code 자동 업데이트를 꺼요. 업데이트가 고정해 둔 엔진의 claude.exe를 다른 이름으로 바꿔 놓고 새 파일을 채우지 못해
rem 실행 파일이 사라진 일이 있었어요. 이미 정해 둔 값이 있으면 그대로 둬요.
if not defined DISABLE_AUTOUPDATER set "DISABLE_AUTOUPDATER=1"
rem 시연 세션이 쓰는 도구 목록. 실제 로그인 환경에서는 Claude Code의 내장 도구 설명(PowerShell, Artifact)과 커넥터 도구
rem 설명에서 Final Guard가 오탐을 내 첫 요청부터 막아요. 그래서 시연에 쓰는 도구만 싣고(--tools), MCP 서버도 런처가 주는
rem 것만 써요(--strict-mcp-config). Final Guard는 그대로 모든 글을 검사해요. Bash는 뺐어요: 모델이 명령을 직접 짜면 그 코드와
rem 자동 모드 분류기 요청에서도 오탐이 나요.
if not defined PG_DEMO_TOOLS set "PG_DEMO_TOOLS=Read,Grep,Glob"
rem gitleaks 실행 파일 경로. 비워 두면 PATH의 gitleaks를 쓰고, 없으면 그 모듈만 건너뛰어요.
rem   예: set "PG_GITLEAKS_BIN=C:\tools\gitleaks\gitleaks.exe"
if not defined PG_GITLEAKS_BIN set "PG_GITLEAKS_BIN="
if not defined PG_DEMO_PORT set "PG_DEMO_PORT=8787"
rem --examples로 띄우는 예시 화면의 포트.
if not defined PG_DEMO_EXAMPLES_PORT set "PG_DEMO_EXAMPLES_PORT=8788"
rem PG_DEMO_NO_BROWSER=1 이면 데모 화면을 브라우저로 자동으로 열지 않아요.
set "SERVER_ARGS=%MODE%"
if defined PG_DEMO_NO_BROWSER set "SERVER_ARGS=%MODE% --no-browser"
rem ===== 설정 끝 =====

set "PY=%ROOT%.venv\Scripts\python.exe"
if not exist "%PY%" (
  echo .venv가 없어요. 먼저 install.cmd를 실행해 주세요.
  exit /b 1
)
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js를 찾지 못했어요.
  exit /b 1
)

rem 이번 실행에만 쓰는 임의 토큰. 파일에 쓰지 않고 환경 변수로만 넘겨요.
set "PG_DEMO_URL=http://127.0.0.1:%PG_DEMO_PORT%"
set "PG_DEMO_TOKEN="
for /f "delims=" %%t in ('node "%ROOT%src\demo-ui\live-hook\settings.cjs" --new-token') do set "PG_DEMO_TOKEN=%%t"
if not defined PG_DEMO_TOKEN (
  echo 토큰을 만들지 못했어요.
  exit /b 1
)
set "HOOKS=%ROOT%.runtime\demo-live\settings.json"
node "%ROOT%src\demo-ui\live-hook\settings.cjs" --url "%PG_DEMO_URL%" --out "%HOOKS%"
if errorlevel 1 exit /b 1

echo [1/3] 데모 서버를 새 창에서 띄워요: %PG_DEMO_URL%
start "PromptGuard demo server" cmd /k ""%PY%" "%ROOT%src\demo-ui\server.py" --port %PG_DEMO_PORT% %SERVER_ARGS%"
rem 예시 화면: 모델 설정을 비워 둔 채로 띄우면 서버가 자기 기본값(v6 ML+Verifier)을 써요. 세션의 토큰은 쓰지 않아요.
set "EXAMPLES_ARGS="
if defined PG_DEMO_NO_BROWSER set "EXAMPLES_ARGS=--no-browser"
if defined EXAMPLES if not defined MODE echo --examples는 --rules-only와 함께 쓸 때만 예시 화면을 띄워요.
if defined EXAMPLES if defined MODE (
  echo [예시] ML+Verifier 예시 화면을 새 창에서 띄워요. 세션과 연결하지 않아요: http://127.0.0.1:%PG_DEMO_EXAMPLES_PORT%
  start "PromptGuard examples" cmd /k ""%PY%" "%ROOT%src\demo-ui\server.py" --port %PG_DEMO_EXAMPLES_PORT% --examples-only %EXAMPLES_ARGS%"
)
node "%ROOT%src\demo-ui\live-hook\settings.cjs" --wait "%PG_DEMO_URL%" 240
if errorlevel 1 (
  echo 데모 서버가 뜨지 않았어요. 새 창에 나온 안내를 확인해 주세요.
  exit /b 1
)

rem 모델을 쓸 때만: 세션의 탐지기 두 개(Mod용, Final Guard용)가 준비되는 대로 합성 글로 검사를 한 번씩 보내 모델을 미리 올려 둬요.
rem 런처가 탐지기와 Claude Code를 한 번에 띄우기 때문에, 옆에서 기다렸다가 보내요. 아무것도 출력하지 않아요.
if not defined MODE (
  echo [2/3] 탐지기가 준비되면 합성 글로 한 번 검사해 모델을 미리 올려 둬요 ^(뒤에서^)
  start "" /b node "%ROOT%src\demo-ui\live-hook\warmup.cjs"
)

echo [3/3] 합성 프로젝트에서 PromptGuard 세션을 시작해요: sample-protected-project
cd /d "%ROOT%sample-protected-project"
node "%ROOT%src\launcher\cli.cjs" run -- --strict-mcp-config --tools "%PG_DEMO_TOOLS%" --settings "%HOOKS%"%REST%
exit /b %ERRORLEVEL%
