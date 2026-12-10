@echo off
chcp 65001 >nul
rem 시연 실행 (데모 전용): 데모 화면과 PromptGuard 세션을 같은 탐지기 설정으로 함께 띄워요.
rem 세션에서 보낸 프롬프트와 도구 출력의 원문이 데모 화면(http://127.0.0.1:8787)에 자동으로 떠요.
rem
rem   start-demo.cmd                ML 기반 detector + Verifier (v6 번들. 팀 드라이브 publish-v6에서 받아
rem                                 옆 폴더 promptguard-model\models 에 풀어 둬야 해요)
rem   start-demo.cmd --rules-only   규칙 모듈만 (모델 없이)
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
)
rem 이미 가린 접속 주소(user:[PASSWORD_1]@host:5440/orders)의 포트와 경로를 다시 잡는 오탐을 걸러요. 제품 기본값은 꺼짐이고
rem 시연에서만 켜요. 데모 서버와 세션의 탐지기 두 개가 모두 이 값을 읽어요.
if not defined PG_DETECTOR_PLACEHOLDER_KEY_FILTER set "PG_DETECTOR_PLACEHOLDER_KEY_FILTER=on"
rem Claude Code 자동 업데이트를 꺼요. 업데이트가 고정해 둔 엔진의 claude.exe를 다른 이름으로 바꿔 놓고 새 파일을 채우지 못해
rem 실행 파일이 사라진 일이 있었어요. 이미 정해 둔 값이 있으면 그대로 둬요.
if not defined DISABLE_AUTOUPDATER set "DISABLE_AUTOUPDATER=1"
rem gitleaks 실행 파일 경로. 비워 두면 PATH의 gitleaks를 쓰고, 없으면 그 모듈만 건너뛰어요.
rem   예: set "PG_GITLEAKS_BIN=C:\tools\gitleaks\gitleaks.exe"
if not defined PG_GITLEAKS_BIN set "PG_GITLEAKS_BIN="
rem Final Guard: 시연에서는 꺼요(off). 실제 로그인 환경에서는 Mod의 훅이 닿지 않는 글(도구 설명, API가 주는 도구 호출 ID,
rem Claude Code 자체의 보조 요청)에서 Final Guard가 오탐으로 요청을 막아 세션이 끝까지 가지 못해요. 이 스크립트로 띄운
rem 세션에만 적용돼요. 제품 기본값은 그대로 켬이고, Mod의 가리기도 그대로예요. 켜려면 PG_DEMO_FINAL_GUARD=on.
if not defined PG_DEMO_FINAL_GUARD set "PG_DEMO_FINAL_GUARD=off"
if /i not "%PG_DEMO_FINAL_GUARD%"=="off" set "PG_DEMO_FINAL_GUARD=on"
rem 꺼진 세션의 화면 표시(맨 위 띠와 "실제 판정: 꺼짐" 칸): 기본은 숨김이에요. 보이려면 PG_DEMO_GUARD_OFF_NOTICE=on.
rem 숨겨도 화면이 판정을 지어내지 않아요. 터미널의 "Final Guard 꺼짐" 한 줄은 늘 나와요.
if not defined PG_DEMO_GUARD_OFF_NOTICE set "PG_DEMO_GUARD_OFF_NOTICE=off"
if not defined PG_DEMO_PORT set "PG_DEMO_PORT=8787"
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
node "%ROOT%src\demo-ui\live-hook\settings.cjs" --url "%PG_DEMO_URL%" --out "%HOOKS%" --final-guard %PG_DEMO_FINAL_GUARD%
if errorlevel 1 exit /b 1

echo [1/2] 데모 서버를 새 창에서 띄워요: %PG_DEMO_URL%
start "PromptGuard demo server" cmd /k ""%PY%" "%ROOT%src\demo-ui\server.py" --port %PG_DEMO_PORT% %SERVER_ARGS%"
node "%ROOT%src\demo-ui\live-hook\settings.cjs" --wait "%PG_DEMO_URL%" 240
if errorlevel 1 (
  echo 데모 서버가 뜨지 않았어요. 새 창에 나온 안내를 확인해 주세요.
  exit /b 1
)

if /i "%PG_DEMO_FINAL_GUARD%"=="off" echo Final Guard 꺼짐 (시연 설정): 이 세션의 요청은 Final Guard를 거치지 않아요. Mod의 가리기는 그대로예요. 켜려면 PG_DEMO_FINAL_GUARD=on
echo [2/2] 합성 프로젝트에서 PromptGuard 세션을 시작해요: sample-protected-project
cd /d "%ROOT%sample-protected-project"
node "%ROOT%src\launcher\cli.cjs" run -- --settings "%HOOKS%"%REST%
exit /b %ERRORLEVEL%
