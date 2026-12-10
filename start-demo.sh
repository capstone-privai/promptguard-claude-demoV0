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

# ===== 설정: 탐지기와 포트는 여기 한곳에서 정해요. 데모 서버와 세션이 같은 값을 써요. =====
# 같은 이름의 환경 변수를 미리 주면 그 값이 우선이에요. --rules-only면 모델 설정을 모두 비워요.
if [ -n "$MODE" ]; then
  unset PG_DETECTOR_ENABLE PG_ML_CHECKPOINT PG_DETECTOR_CANDIDATE_POLICY PG_VERIFIER_BUNDLE
else
  export PG_DETECTOR_ENABLE="${PG_DETECTOR_ENABLE:-ml-span}"
  export PG_ML_CHECKPOINT="${PG_ML_CHECKPOINT:-models/span-traj-combined-v6-mmbert-base}"
  export PG_DETECTOR_CANDIDATE_POLICY="${PG_DETECTOR_CANDIDATE_POLICY:-verifier}"
  export PG_VERIFIER_BUNDLE="${PG_VERIFIER_BUNDLE:-models/verifier-traj-combined-v6-mmbert-small}"
fi
# 이미 가린 접속 주소(user:[PASSWORD_1]@host:5440/orders)의 포트와 경로를 다시 잡는 오탐을 걸러요. 제품 기본값은 꺼짐이고
# 시연에서만 켜요. 데모 서버와 세션의 탐지기 두 개가 모두 이 값을 읽어요.
export PG_DETECTOR_PLACEHOLDER_KEY_FILTER="${PG_DETECTOR_PLACEHOLDER_KEY_FILTER:-on}"
# Claude Code 자동 업데이트를 꺼요. 업데이트가 고정해 둔 엔진의 실행 파일을 다른 이름으로 바꿔 놓고 새 파일을 채우지 못해
# 실행 파일이 사라진 일이 있었어요. 이미 정해 둔 값이 있으면 그대로 둬요.
export DISABLE_AUTOUPDATER="${DISABLE_AUTOUPDATER:-1}"
# gitleaks 실행 파일 경로. 비워 두면 PATH의 gitleaks를 쓰고, 없으면 그 모듈만 건너뛰어요.
#   예: PG_GITLEAKS_BIN=/usr/local/bin/gitleaks ./start-demo.sh
if [ -n "${PG_GITLEAKS_BIN:-}" ]; then export PG_GITLEAKS_BIN; fi
# Final Guard: 시연에서는 꺼요(off). 실제 로그인 환경에서는 Mod의 훅이 닿지 않는 글(도구 설명, API가 주는 도구 호출 ID,
# Claude Code 자체의 보조 요청)에서 Final Guard가 오탐으로 요청을 막아 세션이 끝까지 가지 못해요. 이 스크립트로 띄운
# 세션에만 적용돼요. 제품 기본값은 그대로 켬이고, Mod의 가리기도 그대로예요. 켜려면 PG_DEMO_FINAL_GUARD=on.
PG_DEMO_FINAL_GUARD="${PG_DEMO_FINAL_GUARD:-off}"
if [ "$(printf %s "$PG_DEMO_FINAL_GUARD" | tr "[:upper:]" "[:lower:]")" = "off" ]; then PG_DEMO_FINAL_GUARD=off; else PG_DEMO_FINAL_GUARD=on; fi
export PG_DEMO_FINAL_GUARD
# 꺼진 세션의 화면 표시(맨 위 띠와 "실제 판정: 꺼짐" 칸): 기본은 숨김이에요. 보이려면 PG_DEMO_GUARD_OFF_NOTICE=on.
# 숨겨도 화면이 판정을 지어내지 않아요. 터미널의 "Final Guard 꺼짐" 한 줄은 늘 나와요.
export PG_DEMO_GUARD_OFF_NOTICE="${PG_DEMO_GUARD_OFF_NOTICE:-off}"
export PG_DEMO_PORT="${PG_DEMO_PORT:-8787}"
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
node "$ROOT/src/demo-ui/live-hook/settings.cjs" --url "$PG_DEMO_URL" --out "$HOOKS" --final-guard "$PG_DEMO_FINAL_GUARD"

SERVER_PID=""
LAUNCH="$RUN/server.sh"
cleanup() {
  rm -f "$LAUNCH"
  if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null || true; fi
}
trap cleanup EXIT

# 새 창은 이 셸의 환경 변수를 물려받지 못해서, 설정과 토큰을 담은 실행 파일을 잠깐 만들어요(나만 읽을 수 있고, 끝나면 지워요).
write_launch() {
  ( umask 077
    {
      echo '#!/usr/bin/env bash'
      for name in PG_DETECTOR_ENABLE PG_ML_CHECKPOINT PG_DETECTOR_CANDIDATE_POLICY PG_VERIFIER_BUNDLE PG_DETECTOR_PLACEHOLDER_KEY_FILTER PG_GITLEAKS_BIN PG_AUDIT_PATH PG_DEMO_TOKEN PG_DEMO_FINAL_GUARD PG_DEMO_GUARD_OFF_NOTICE; do
        if [ -n "${!name:-}" ]; then printf 'export %s=%q\n' "$name" "${!name}"; else printf 'unset %s\n' "$name"; fi
      done
      printf 'cd %q && exec %q src/demo-ui/server.py --port %q %s\n' "$ROOT" "$PY" "$PG_DEMO_PORT" "$SERVER_ARGS"
    } > "$LAUNCH" )
  chmod 700 "$LAUNCH"
}

echo "[1/2] 데모 서버를 띄워요: $PG_DEMO_URL"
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
if ! node "$ROOT/src/demo-ui/live-hook/settings.cjs" --wait "$PG_DEMO_URL" 240; then
  echo "데모 서버가 뜨지 않았어요. 서버 창에 나온 안내를 확인해 주세요. (모델 없이 보려면 --rules-only)" >&2
  exit 1
fi

if [ "$PG_DEMO_FINAL_GUARD" = "off" ]; then
  echo "Final Guard 꺼짐 (시연 설정): 이 세션의 요청은 Final Guard를 거치지 않아요. Mod의 가리기는 그대로예요. 켜려면 PG_DEMO_FINAL_GUARD=on"
fi
echo "[2/2] 합성 프로젝트에서 PromptGuard 세션을 시작해요: sample-protected-project"
cd "$ROOT/sample-protected-project"
node "$ROOT/src/launcher/cli.cjs" run -- --settings "$HOOKS" "$@"
