#!/usr/bin/env sh
# 마스킹 과정 데모 UI: 이 저장소의 실제 탐지기로 http://127.0.0.1:8787 을 띄워요.
# install.sh로 만든 .venv의 Python을 쓰고, 없으면 python3를 써요.
cd "$(dirname "$0")"
PY="${PYTHON:-}"
[ -z "$PY" ] && [ -x .venv/bin/python ] && PY=.venv/bin/python
[ -z "$PY" ] && PY=python3
exec "$PY" src/demo-ui/server.py "$@"
