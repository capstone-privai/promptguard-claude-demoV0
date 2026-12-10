#!/usr/bin/env bash
# 시연 실행 (데모 전용): 데모 화면과 PromptGuard 세션을 같은 탐지기 설정으로 함께 띄워요.
# 세션에서 보낸 프롬프트와 도구 출력의 원문이 데모 화면(http://127.0.0.1:8787)에 자동으로 떠요.
#
#   ./start-demo.sh                ML 기반 detector + Verifier (v6 번들. 팀 드라이브 publish-v6에서 받아
#                                  옆 폴더 promptguard-model/models 에 풀어 둬야 해요)
#   ./start-demo.sh --rules-only   규칙 모듈만 (모델 없이)
#   그 뒤에 적은 인자는 Claude Code로 그대로 넘겨요. 예: ./start-demo.sh --rules-only --model sonnet
#
# 합성 프로젝트(sample-protected-project) 전용이에요. 가리기 전 원문을 화면에 띄우는 기능이라
# 실제 프로젝트나 실제 비밀값이 있는 폴더에서는 쓰지 마세요. 이 스크립트로 띄울 때만 켜져요.
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

MODE=""
if [ "${1:-}" = "--rules-only" ]; then MODE="--rules-only"; shift; fi
# --examples: ML+Verifier 데모 서버를 하나 더 띄워요. 예시 버튼 전용이고 세션과 연결하지 않아요. --rules-only와 함께 써요.
EXAMPLES=""
if [ "${1:-}" = "--examples" ]; then
  EXAMPLES=1; shift
fi

# ===== 설정: 탐지기와 포트는 여기 한곳에서 정해요. 데모 서버와 세션이 같은 값을 써요. =====
# 같은 이름의 환경 변수를 미리 주면 그 값이 우선이에요. --rules-only면 모델 설정을 모두 비워요.
if [ -n "$MODE" ]; then
  unset PG_DETECTOR_ENABLE PG_ML_CHECKPOINT PG_DETECTOR_CANDIDATE_POLICY PG_VERIFIER_BUNDLE
else
  export PG_DETECTOR_ENABLE="${PG_DETECTOR_ENABLE:-ml-span}"
  export PG_ML_CHECKPOINT="${PG_ML_CHECKPOINT:-models/span-traj-combined-v6-mmbert-base}"
  export PG_DETECTOR_CANDIDATE_POLICY="${PG_DETECTOR_CANDIDATE_POLICY:-verifier}"
  export PG_VERIFIER_BUNDLE="${PG_VERIFIER_BUNDLE:-models/verifier-traj-combined-v6-mmbert-small}"
  # Final Guard가 탐지기를 기다리는 시간(ms). 모델을 쓰면 세션의 첫 요청 검사가 제품 기본값(5초)보다 오래 걸릴 수 있어요.
  # 시연에서만 늘려요. 제품 기본값(promptguard.config.json)은 그대로예요.
  export PG_DETECTOR_TIMEOUT_MS="${PG_DETECTOR_TIMEOUT_MS:-60000}"
fi
# 이미 가린 접속 주소(user:[PASSWORD_1]@host:5440/orders)의 포트와 경로를 다시 잡는 오탐을 걸러요. 제품 기본값은 꺼짐이고
# 시연에서만 켜요. 데모 서버와 세션의 탐지기 두 개가 모두 이 값을 읽어요.
export PG_DETECTOR_PLACEHOLDER_KEY_FILTER="${PG_DETECTOR_PLACEHOLDER_KEY_FILTER:-on}"
# Claude Code 자동 업데이트를 꺼요. 업데이트가 고정해 둔 엔진의 실행 파일을 다른 이름으로 바꿔 놓고 새 파일을 채우지 못해
# 실행 파일이 사라진 일이 있었어요. 이미 정해 둔 값이 있으면 그대로 둬요.
export DISABLE_AUTOUPDATER="${DISABLE_AUTOUPDATER:-1}"
# 시연 세션이 쓰는 도구 목록. 실제 로그인 환경에서는 Claude Code의 내장 도구 설명(PowerShell, Artifact)과 커넥터 도구
# 설명에서 Final Guard가 오탐을 내 첫 요청부터 막아요. 그래서 시연에 쓰는 도구만 싣고(--tools), MCP 서버도 런처가 주는
# 것만 써요(--strict-mcp-config). Final Guard는 그대로 모든 글을 검사해요. Bash는 뺐어요: 모델이 명령을 직접 짜면 그 코드와
# 자동 모드 분류기 요청에서도 오탐이 나요.
export PG_DEMO_TOOLS="${PG_DEMO_TOOLS:-Read,Grep,Glob}"
# gitleaks 실행 파일 경로. 비워 두면 PATH의 gitleaks를 쓰고, 없으면 그 모듈만 건너뛰어요.
#   예: PG_GITLEAKS_BIN=/usr/local/bin/gitleaks ./start-demo.sh
if [ -n "${PG_GITLEAKS_BIN:-}" ]; then export PG_GITLEAKS_BIN; fi
export PG_DEMO_PORT="${PG_DEMO_PORT:-8787}"
# --examples로 띄우는 예시 화면의 포트.
export PG_DEMO_EXAMPLES_PORT="${PG_DEMO_EXAMPLES_PORT:-8788}"
# 새 창을 열 수 없는 환경이면 PG_DEMO_NO_WINDOW=1 로 서버를 이 터미널 뒤에서 띄워요(서버 출력은 버려요).
NO_WINDOW="${PG_DEMO_NO_WINDOW:-}"
# PG_DEMO_NO_BROWSER=1 이면 데모 화면을 브라우저로 자동으로 열지 않아요.
SERVER_ARGS="$MODE"
if [ -n "${PG_DEMO_NO_BROWSER:-}" ]; then SERVER_ARGS="$SERVER_ARGS --no-browser"; fi
# ===== 설정 끝 =====

PY="${PYTHON:-}"
[ -z "$PY" ] && [ -x "$ROOT/.venv/bin/python" ] && PY="$ROOT/.venv/bin/python"
[ -z "$PY" ] && [ -x "$ROOT/.venv/Scripts/python.exe" ] && PY="$ROOT/.venv/Scripts/python.exe"
if [ -z "$PY" ]; then echo ".venv가 없어요. 먼저 install.sh를 실행해 주세요." >&2; exit 1; fi
if ! command -v node >/dev/null 2>&1; then echo "Node.js를 찾지 못했어요." >&2; exit 1; fi

# 이번 실행에만 쓰는 임의 토큰.
export PG_DEMO_URL="http://127.0.0.1:$PG_DEMO_PORT"
PG_DEMO_TOKEN="$(node "$ROOT/src/demo-ui/live-hook/settings.cjs" --new-token)"
export PG_DEMO_TOKEN
RUN="$ROOT/.runtime/demo-live"
HOOKS="$RUN/settings.json"
node "$ROOT/src/demo-ui/live-hook/settings.cjs" --url "$PG_DEMO_URL" --out "$HOOKS"

SERVER_PID=""
EXAMPLES_PID=""
LAUNCH="$RUN/server.sh"
cleanup() {
  rm -f "$LAUNCH"
  if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null || true; fi
  if [ -n "$EXAMPLES_PID" ]; then kill "$EXAMPLES_PID" 2>/dev/null || true; fi
}
trap cleanup EXIT

# 새 창은 이 셸의 환경 변수를 물려받지 못해서, 설정과 토큰을 담은 실행 파일을 잠깐 만들어요(나만 읽을 수 있고, 끝나면 지워요).
write_launch() {
  ( umask 077
    {
      echo '#!/usr/bin/env bash'
      for name in PG_DETECTOR_ENABLE PG_ML_CHECKPOINT PG_DETECTOR_CANDIDATE_POLICY PG_VERIFIER_BUNDLE PG_DETECTOR_PLACEHOLDER_KEY_FILTER PG_GITLEAKS_BIN PG_AUDIT_PATH PG_DEMO_TOKEN; do
        if [ -n "${!name:-}" ]; then printf 'export %s=%q\n' "$name" "${!name}"; else printf 'unset %s\n' "$name"; fi
      done
      printf 'cd %q && exec %q src/demo-ui/server.py --port %q %s\n' "$ROOT" "$PY" "$PG_DEMO_PORT" "$SERVER_ARGS"
    } > "$LAUNCH" )
  chmod 700 "$LAUNCH"
}

echo "[1/3] 데모 서버를 띄워요: $PG_DEMO_URL"
if [ -n "$NO_WINDOW" ]; then
  "$PY" src/demo-ui/server.py --port "$PG_DEMO_PORT" $SERVER_ARGS >/dev/null 2>&1 &
  SERVER_PID=$!
elif [ "$(uname)" = "Darwin" ]; then
  write_launch
  osascript -e "tell application \"Terminal\" to do script \"bash '$LAUNCH'\"" >/dev/null
elif command -v x-terminal-emulator >/dev/null 2>&1; then
  write_launch; x-terminal-emulator -e bash "$LAUNCH" &
elif command -v gnome-terminal >/dev/null 2>&1; then
  write_launch; gnome-terminal -- bash "$LAUNCH"
elif command -v xterm >/dev/null 2>&1; then
  write_launch; xterm -e bash "$LAUNCH" &
else
  echo "새 창을 열 터미널을 찾지 못해서 서버를 이 터미널 뒤에서 띄워요." >&2
  "$PY" src/demo-ui/server.py --port "$PG_DEMO_PORT" $SERVER_ARGS >/dev/null 2>&1 &
  SERVER_PID=$!
fi
# 예시 화면: 이 터미널 뒤에서 띄워요(출력은 버려요). 모델 설정을 비워 둔 채라 서버가 자기 기본값(v6 ML+Verifier)을 써요.
# 세션의 토큰은 쓰지 않아요. 세션이 끝나면 같이 꺼요.
if [ -n "$EXAMPLES" ] && [ -z "$MODE" ]; then echo "--examples는 --rules-only와 함께 쓸 때만 예시 화면을 띄워요." >&2; fi
if [ -n "$EXAMPLES" ] && [ -n "$MODE" ]; then
  echo "[예시] ML+Verifier 예시 화면을 띄워요. 세션과 연결하지 않아요: http://127.0.0.1:$PG_DEMO_EXAMPLES_PORT"
  "$PY" src/demo-ui/server.py --port "$PG_DEMO_EXAMPLES_PORT" --examples-only ${PG_DEMO_NO_BROWSER:+--no-browser} >/dev/null 2>&1 &
  EXAMPLES_PID=$!
fi
if ! node "$ROOT/src/demo-ui/live-hook/settings.cjs" --wait "$PG_DEMO_URL" 240; then
  echo "데모 서버가 뜨지 않았어요. 서버 창에 나온 안내를 확인해 주세요. (모델 없이 보려면 --rules-only)" >&2
  exit 1
fi

# 모델을 쓸 때만: 세션의 탐지기 두 개(Mod용, Final Guard용)가 준비되는 대로 합성 글로 검사를 한 번씩 보내 모델을 미리 올려 둬요.
# 런처가 탐지기와 Claude Code를 한 번에 띄우기 때문에, 옆에서 기다렸다가 보내요. 아무것도 출력하지 않아요.
if [ -z "$MODE" ]; then
  echo "[2/3] 탐지기가 준비되면 합성 글로 한 번 검사해 모델을 미리 올려 둬요 (뒤에서)"
  node "$ROOT/src/demo-ui/live-hook/warmup.cjs" </dev/null >/dev/null 2>&1 &
fi

echo "[3/3] 합성 프로젝트에서 PromptGuard 세션을 시작해요: sample-protected-project"
cd "$ROOT/sample-protected-project"
node "$ROOT/src/launcher/cli.cjs" run -- --strict-mcp-config --tools "$PG_DEMO_TOOLS" --settings "$HOOKS" "$@"
