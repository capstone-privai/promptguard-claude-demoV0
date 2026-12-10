"""PromptGuard 데모 서버: 데모 UI를 띄우고, 실제 pgdetector로 검사한 단계별 결과를 돌려줘요.

    python src/demo-ui/server.py            (저장소 루트에서, .venv의 Python으로)

- 127.0.0.1에만 열려요. 입력 텍스트는 메모리에서만 쓰고 저장하거나 로그로 남기지 않아요.
- 탐지기는 이 저장소의 src/detector/detector.json 설정으로 올라가요. 데모 기본값으로 ML span 모델
  (span-traj-combined-v6-mmbert-base)과 Verifier(verifier-traj-combined-v6-mmbert-small)를 켜요(DEMO_DEFAULTS).
  같은 이름의 환경 변수를 주면 그 값이 우선이고, --rules-only면 detector.json 기본값(규칙만)으로 돌아가요.
  이 두 번들은 GitHub 모델 저장소에 없어요. 팀 드라이브(publish-v6)에서 받아 promptguard-model/models에 풀어요.
- 응답에는 원문 값을 넣지 않고 위치(UTF-16 offset)만 넣어요. 화면이 이미 원문을 갖고 있으니까요.
- 세션 연결(데모 전용, 기본 꺼짐): 환경 변수 PG_DEMO_TOKEN이 있을 때만 /api/live/* 가 생겨요. 시연 실행 스크립트
  (start-demo)가 임의 토큰을 만들어 넘기고, 시연 세션의 훅(src/demo-ui/live-hook)이 프롬프트와 도구 출력 원문을
  보내면 화면에 바로 띄워요. 원문은 메모리에 최근 50개만 두고 파일이나 로그에 쓰지 않아요. 합성 프로젝트
  (sample-protected-project)에서만 쓰세요.
- PG_DEMO_FINAL_GUARD=off (시연 실행 스크립트의 기본값): 세션의 요청이 Final Guard를 거치지 않아요. 서버는 감사 기록을
  읽지 않고 /api/status와 /api/live/events에 final_guard="off"를 실어요. 판정은 싣지 않아요.
- PG_DEMO_GUARD_OFF_NOTICE=on: 꺼진 세션의 화면 맨 위에 "Final Guard 꺼짐 (시연 설정)" 띠와 "실제 판정: 꺼짐" 칸을 보여 줘요.
  기본은 숨김이에요. 숨겨도 판정을 지어내지 않아요: 화면에는 이 서버가 계산한 "이 글만 다시 검사한 결과" 칸만 남아요.
- 세션이 연결되면 Final Guard의 실제 판정도 보여 줘요: 런처의 감사 기록(guard-audit.jsonl, 원문 없음)을 읽기만 해요.
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import hmac
import json
import os
import sys
import threading
import time
import webbrowser
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import live  # noqa: E402

MAX_BODY = 1024 * 1024
# Mod의 탐지기 호출을 그대로 받는 /api/live/hook만 런처의 본문 한도(8MB)까지 받아요. 그 안의 글은 화면에 띄우지 않고
# 번호를 맞추는 데만 쓰고 버려요.
MAX_HOOK_BODY = 8 * 1024 * 1024
# 너무 큰 본문은 여기까지만 읽어 버리고 413으로 답해요(읽지 않고 닫으면 보낸 쪽이 응답을 못 받아요).
DRAIN_LIMIT = 16 * 1024 * 1024
# 세션에서 같은 글이 여러 번 검사돼요(매 턴의 컨텍스트, 도구 결과의 조각과 그 이벤트). 탐지 결과를 글의 해시로
# 기억해 두 번째부터는 다시 돌리지 않아요. 글과 값은 들어 있지 않고 위치와 종류만 있어요.
SCAN_CACHE_SIZE = 512
SCAN_TOOL = "mcp__pgdetector__scan_batch"
# 화면이 이벤트의 검사 결과를 기다리는 최대 시간.
LIVE_WAIT_SECONDS = 120.0
ML_TYPES = {"ml-span", "ml-v9", "ml-qwen"}
# 데모에서 쓰는 모델(v6): ML 기반 detector는 ml_span-mmbert-base, Verifier는 mmbert-small.
DEMO_DEFAULTS = {
    "PG_DETECTOR_ENABLE": "ml-span",
    "PG_ML_CHECKPOINT": "models/span-traj-combined-v6-mmbert-base",
    "PG_DETECTOR_CANDIDATE_POLICY": "verifier",
    "PG_VERIFIER_BUNDLE": "models/verifier-traj-combined-v6-mmbert-small",
}
# 이 번들은 GitHub 모델 저장소에 없어요. 팀 드라이브의 이 폴더에서 tar로 받아요(내려받는 명령은 안내하지 않아요).
TEAM_DRIVE_FOLDER = "publish-v6"
TEAM_DRIVE_BUNDLES = {"span-traj-combined-v6-mmbert-base", "verifier-traj-combined-v6-mmbert-small"}

DETECTOR = None
CONFIG: dict[str, Any] = {}
NORMALIZE = None
# 세션 연결: 토큰이 있을 때만 생겨요(make_server).
LIVE: live.LiveSession | None = None
LIVE_TOKEN = ""
LIVE_WORKER: threading.Thread | None = None
# Final Guard의 감사 기록을 따라 읽는 것. 세션 연결이 켜져 있고 읽을 자리를 알 때만 있어요.
GUARD_AUDIT: live.GuardAudit | None = None
# 시연 설정(PG_DEMO_FINAL_GUARD=off)으로 세션의 Final Guard를 껐을 때 True. 감사 기록을 읽지 않고, 판정을 싣지 않아요.
FINAL_GUARD_OFF = False
# 꺼진 세션의 화면에 "꺼짐" 표시(띠와 판정 칸)를 보여 줄지. PG_DEMO_GUARD_OFF_NOTICE=on일 때만 True.
GUARD_OFF_NOTICE = False


def find_home(arg: str | None) -> Path:
    # 기본: 이 파일이 들어 있는 저장소(src/demo-ui → 저장소 루트).
    candidates = [arg, os.environ.get("PROMPTGUARD_HOME"), HERE.parents[1]]
    for item in candidates:
        if item and (Path(item) / "src" / "detector" / "pgdetector").is_dir():
            return Path(item).resolve()
    sys.exit("promptguard-claude-demoV0 폴더를 못 찾았어요. --promptguard 경로를 주거나 PROMPTGUARD_HOME을 설정해 주세요.")


def load(home: Path) -> None:
    global DETECTOR, CONFIG, NORMALIZE
    sys.path.insert(0, str(home / "src" / "detector"))
    from pgdetector import load_detector  # type: ignore
    from pgdetector.core import normalize  # type: ignore

    config_path = Path(os.environ.get("PG_DETECTOR_CONFIG") or home / "src" / "detector" / "detector.json")
    CONFIG = json.loads(config_path.read_text(encoding="utf-8"))
    try:
        DETECTOR = load_detector(config_path)
    except Exception as exc:  # AdapterUnavailable and friends: explain instead of a traceback
        explain_load_failure(home, exc)
        sys.exit(1)
    NORMALIZE = normalize


def explain_load_failure(home: Path, exc: Exception, windows: bool | None = None, env: dict[str, str] | None = None) -> None:
    """모델을 못 불러올 때 무엇이 없고 어디서 받는지 한국어로 알려줘요. 내려받는 명령은 안내하지 않아요."""
    windows = os.name == "nt" if windows is None else windows
    env = os.environ if env is None else env
    model_repo = (home / "src" / "detector" / "../../../promptguard-model").resolve()
    print(f"\n탐지기를 시작하지 못했어요: {exc}\n", file=sys.stderr)
    if not (model_repo / "src").is_dir():
        print(f"모델 저장소(promptguard-model)가 이 저장소 옆에 없어요. 코드는 저장소에서 받아요(번들은 들어 있지 않아요):\n  cd {home.parent}\n  git clone https://github.com/capstone-privai/promptguard-model.git\n", file=sys.stderr)
    bundles = [env.get("PG_ML_CHECKPOINT"), env.get("PG_VERIFIER_BUNDLE")]
    missing = [b for b in bundles if b and not _weights_ok(model_repo / b)]
    ours = [b for b in missing if Path(b).name in TEAM_DRIVE_BUNDLES]
    if ours:
        print(f"모델 번들이 없어요. 이 번들은 GitHub 모델 저장소에 없어요.\n팀 드라이브의 {TEAM_DRIVE_FOLDER} 폴더에서 tar {len(ours)}개를 받아 아래 폴더에 풀어 주세요:\n  {model_repo / 'models'}", file=sys.stderr)
        for bundle in ours:
            print(f"  - {Path(bundle).name}  (풀면 {model_repo / bundle} 폴더가 생겨요)", file=sys.stderr)
        print("", file=sys.stderr)
    for bundle in missing:
        if bundle not in ours:
            print(f"모델 번들이 없어요: {model_repo / bundle}\n직접 고른 번들이면 그 폴더에 model.safetensors가 있는지 확인해 주세요.\n", file=sys.stderr)
    if "dependencies" in str(exc) or "torch" in str(exc):
        # 진짜 원인(빠진 모듈 이름)은 예외 체인 안에 있어요. 예: Verifier가 쓰는 scikit-learn.
        cause, missing_mod = exc, None
        while cause is not None:
            if isinstance(cause, ImportError) and getattr(cause, "name", None):
                missing_mod = cause.name
            cause = cause.__cause__ or cause.__context__
        if missing_mod:
            print(f"빠진 파이썬 모듈: {missing_mod}", file=sys.stderr)
        pip = f"{home}\\.venv\\Scripts\\pip" if windows else f"{home}/.venv/bin/pip"
        print(f"ML·Verifier 패키지를 설치해 주세요:\n  {pip} install torch \"transformers>=4.51,<5\" numpy scikit-learn pyyaml psutil\n", file=sys.stderr)
    print("모델 없이 규칙 모듈만으로 먼저 보려면:  " + ("start-demo-ui.cmd --rules-only" if windows else "./start-demo-ui.sh --rules-only"), file=sys.stderr)


def guard_audit_file(home: Path, env: dict[str, str] | None = None) -> Path:
    """런처가 Final Guard의 감사 기록을 쓰는 자리: PG_AUDIT_PATH(폴더), 없으면 promptguard.config.json의 auditPath."""
    env = os.environ if env is None else env
    folder = env.get("PG_AUDIT_PATH")
    if not folder:
        try:
            folder = json.loads((home / "promptguard.config.json").read_text(encoding="utf-8")).get("auditPath")
        except (OSError, ValueError, AttributeError):
            folder = None
    path = Path(folder or ".promptguard/audit")
    return (path if path.is_absolute() else home / path) / "guard-audit.jsonl"


def final_guard_off(environ: Any = None) -> bool:
    """시연 실행 스크립트의 스위치. 값이 정확히 off일 때만 꺼진 것으로 봐요."""
    return str((os.environ if environ is None else environ).get("PG_DEMO_FINAL_GUARD", "")).strip().lower() == "off"


def guard_off_notice(environ: Any = None) -> bool:
    """꺼진 세션의 화면에 "꺼짐" 표시를 보여 줄지. 값이 정확히 on일 때만 보여 줘요(기본은 숨김)."""
    return str((os.environ if environ is None else environ).get("PG_DEMO_GUARD_OFF_NOTICE", "")).strip().lower() == "on"


def guard_state() -> dict[str, Any]:
    """들고 있는 이벤트마다 Final Guard의 실제 판정(없으면 None). 판정 필드만 있고 글은 없어요.

    Final Guard를 끈 세션이면 판정이 없어요. final_guard는 늘 사실대로 "off"예요. final_guard_notice가 True면 화면이
    판정 칸에 "꺼짐"을 적고, False면 판정 칸을 아예 그리지 않아요(통과나 차단을 지어내지 않아요)."""
    state = {"final_guard": "off" if FINAL_GUARD_OFF else "on", "final_guard_notice": FINAL_GUARD_OFF and GUARD_OFF_NOTICE}
    if LIVE is None or GUARD_AUDIT is None:
        return {**state, "guard_audit": False, "guards": {}}
    verdicts = live.guard_verdicts(LIVE.times(), GUARD_AUDIT.poll())
    return {**state, "guard_audit": True, "guards": {str(event_id): verdict for event_id, verdict in verdicts.items()}}


def _weights_ok(folder: Path) -> bool:
    weights = folder / "model.safetensors"
    return weights.is_file() and weights.stat().st_size > 1024 * 1024


def utf16_table(text: str) -> list[int]:
    """offs[i] = UTF-16 code units before code point i (offs[len] = total)."""
    offs = [0] * (len(text) + 1)
    total = 0
    for i, ch in enumerate(text):
        offs[i] = total
        total += 2 if ord(ch) > 0xFFFF else 1
    offs[len(text)] = total
    return offs


def modules() -> list[dict[str, Any]]:
    """Every adapter in detector.json with what it is doing right now."""
    active = {adapter.name: adapter for adapter in DETECTOR.adapters}
    skipped = {row["name"]: row["reason"] for row in DETECTOR.skipped}
    rows = []
    for entry in CONFIG.get("adapters", []):
        name = entry["name"]
        kind = entry.get("type", name)
        if name in active:
            status, reason = "active", ""
        elif name in skipped:
            status, reason = "skipped", skipped[name]
        elif name in {x.strip() for x in os.environ.get("PG_DETECTOR_DISABLE", "").split(",")}:
            status, reason = "disabled", "PG_DETECTOR_DISABLE로 꺼짐"
        else:
            status, reason = "disabled", "detector.json에서 꺼짐"
        rows.append({
            "name": name, "type": kind, "family": "ml" if kind in ML_TYPES else "rule",
            "status": status, "reason": reason,
            "candidate_only": bool(entry.get("candidate_only", False)),
            "version": getattr(active.get(name), "version", None),
        })
    return rows


def status() -> dict[str, Any]:
    desc = DETECTOR.describe()
    return {
        "ok": True,
        "candidate_policy": desc["candidate_policy"],
        "consensus": desc["consensus"],
        "required_votes": desc["required_votes"],
        "verifier": desc["verifier"],
        "filters": desc.get("filters", []),
        "filter_settings": desc.get("filter_settings", {}),
        "modules": modules(),
        "live": LIVE is not None,
        "final_guard": "off" if FINAL_GUARD_OFF else "on",
        "final_guard_notice": FINAL_GUARD_OFF and GUARD_OFF_NOTICE,
    }


def raw_ballots(text: str) -> dict[str, list[dict[str, Any]]]:
    """What each active adapter found before the filters, and which filter (if any) removes it."""
    offs = utf16_table(text)

    def run(adapter):
        try:
            found = adapter.scan_many([text])[0]
        except Exception as exc:  # the scan itself reports ADAPTER_FAILURE; here just mark the module
            return adapter.name, {"error": type(exc).__name__, "findings": []}
        rows = []
        for f in found:
            if not (0 <= f.start < f.end <= len(text)):
                continue
            reason = DETECTOR.filters.reason(adapter.name, f, text) if DETECTOR.filters else None
            rows.append({
                "start": offs[f.start], "end": offs[f.end], "rule_id": f.rule_id, "type": f.type,
                "confidence": f.confidence, "family": f.family, "score": f.score,
                "filtered": reason,
                "high_confidence": (adapter.name, f.rule_id) in DETECTOR.high_confidence,
            })
        return adapter.name, {"error": None, "findings": rows}

    with ThreadPoolExecutor(max_workers=max(1, len(DETECTOR.adapters))) as pool:
        return dict(pool.map(run, DETECTOR.adapters))


type_name = live.type_name


def mask(text: str, findings: list[dict[str, Any]], ledger: live.Ledger | None = None) -> tuple[str, list[dict[str, Any]]]:
    """Native Mod의 redactText와 같은 규칙: 위에서부터 번호, 같은 값은 같은 placeholder.

    ledger(세션 금고)를 주면 번호가 앞 이벤트에서 이어지고, 탐지기가 이번에 못 찾았어도 금고에 있는 값은
    다시 가려요(remask: True인 줄). 안 주면 이 텍스트 안에서만 1번부터 세요.
    """
    ordered = sorted(findings, key=lambda f: (f["start"], f["end"]))
    units = text.encode("utf-16-le")
    piece = lambda s, e: units[s * 2:e * 2].decode("utf-16-le")
    book = ledger if ledger is not None else live.Ledger()
    out_rows = [{"start": f["start"], "end": f["end"], "placeholder": book.placeholder(piece(f["start"], f["end"]), f.get("type"))} for f in ordered]
    if ledger is not None:
        offs = utf16_table(text)
        taken = [(bisect.bisect_left(offs, row["start"]), bisect.bisect_left(offs, row["end"])) for row in out_rows]
        for start, end, placeholder in book.remask(text, taken):
            out_rows.append({"start": offs[start], "end": offs[end], "placeholder": placeholder, "remask": True})
        out_rows.sort(key=lambda row: (row["start"], row["end"]))
    masked = units
    for row in reversed(out_rows):
        masked = masked[:row["start"] * 2] + row["placeholder"].encode("utf-16-le") + masked[row["end"] * 2:]
    return masked.decode("utf-16-le"), out_rows


SCAN_CACHE: OrderedDict[str, dict[str, Any]] = OrderedDict()
SCAN_CACHE_LOCK = threading.Lock()


def scan_session(text: str) -> dict[str, Any]:
    """세션에서 온 글의 탐지 결과. 같은 글은 한 번만 검사해요(SCAN_CACHE)."""
    key = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    with SCAN_CACHE_LOCK:
        if key in SCAN_CACHE:
            SCAN_CACHE.move_to_end(key)
            return SCAN_CACHE[key]
    result = DETECTOR.scan(text, "demo")
    if result.get("ok"):
        with SCAN_CACHE_LOCK:
            SCAN_CACHE[key] = result
            while len(SCAN_CACHE) > SCAN_CACHE_SIZE:
                SCAN_CACHE.popitem(last=False)
    return result


def feed_ledger(text: str, ledger: live.Ledger) -> None:
    """화면에 띄우지 않는 글에서 탐지된 값에 세션 번호만 매겨요. Mod와 같은 순서(위에서 아래)로요."""
    result = scan_session(text)
    if not result.get("ok"):
        return
    units = text.encode("utf-16-le")
    for finding in sorted(result.get("findings", []), key=lambda f: (f["start"], f["end"])):
        ledger.placeholder(units[finding["start"] * 2:finding["end"] * 2].decode("utf-16-le"), finding.get("type"))


def explain(text: str, ledger: live.Ledger | None = None) -> dict[str, Any]:
    started = time.perf_counter()
    # 세션 이벤트는 결과를 기억해 둔 검사를 쓰고(값은 같아요), 화면에 직접 넣은 글은 전처럼 매번 검사해요.
    result = dict(scan_session(text)) if ledger is not None else DETECTOR.scan(text, "demo")
    raw = raw_ballots(text)
    masked, placeholders = mask(text, result.get("findings", []), ledger) if result.get("ok") else (None, [])
    guard = None
    if masked is not None:
        again = DETECTOR.scan(masked, "final-guard")
        guard = {"ok": again.get("ok", False), "remaining": again.get("finding_count", 0), "errors": again.get("errors", [])}
    for c in result.get("candidates", []):
        c.pop("value_hash", None)
    for f in result.get("findings", []):
        f.pop("value_hash", None)
    return {
        "ok": True,
        "status": status(),
        "scan": result,
        "raw": raw,
        "placeholders": placeholders,
        "final_guard": guard,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
    }


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(HERE), **kwargs)

    def log_message(self, *_args):  # never log request lines that might matter
        return

    def send_json(self, code: int, value: Any) -> None:
        body = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("content-type", "application/json; charset=utf-8")
        self.send_header("cache-control", "no-store")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_body(self, limit: int = MAX_BODY) -> bytes | None:
        """본문을 읽어요. 길이가 없거나 limit를 넘으면 None(넘친 본문은 읽어서 버려요)."""
        try:
            length = int(self.headers.get("content-length", "0"))
        except ValueError:
            return None
        if length < 0:
            return None
        if length > limit:
            left = min(length, DRAIN_LIMIT)
            while left > 0:
                chunk = self.rfile.read(min(left, 65536))
                if not chunk:
                    break
                left -= len(chunk)
            return None
        return self.rfile.read(length)

    def live_gate(self, token: bool) -> bool:
        """세션 연결 API를 써도 되는 요청인지: 켜져 있고, 이 컴퓨터에서, 이 서버 주소로, (보내는 쪽은) 토큰과 함께."""
        if LIVE is None:
            self.send_json(404, {"ok": False, "error": "LIVE_OFF"})
            return False
        port = self.server.server_address[1]
        error = None
        if self.client_address[0] not in ("127.0.0.1", "::1"):
            error = (403, "NOT_LOCAL")
        elif self.headers.get("host", "") not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            error = (403, "BAD_HOST")
        elif self.headers.get("origin") is not None and self.headers.get("origin") not in (f"http://127.0.0.1:{port}", f"http://localhost:{port}"):
            error = (403, "BAD_ORIGIN")
        elif token and not hmac.compare_digest(self.headers.get("x-pg-demo-token", "").encode("utf-8"), LIVE_TOKEN.encode("utf-8")):
            error = (401, "BAD_TOKEN")
        if error:
            self.send_json(error[0], {"ok": False, "error": error[1]})
        return error is None

    def live_get(self, parts) -> None:
        if not self.live_gate(token=False):
            return
        query = parse_qs(parts.query)
        try:
            number = int(query.get("after" if parts.path == "/api/live/events" else "id", ["0"])[0])
        except ValueError:
            number = -1
        if number < 0:
            return self.send_json(400, {"ok": False, "error": "INVALID_INPUT"})
        if parts.path == "/api/live/events":
            # 판정은 이벤트보다 늦게 정해지므로, 새 이벤트가 없어도 들고 있는 이벤트 전부의 판정을 같이 보내요.
            return self.send_json(200, {**LIVE.after(number), **guard_state()})
        state, event = LIVE.result(number, LIVE_WAIT_SECONDS)
        if state == "missing":
            return self.send_json(404, {"ok": False, "error": "NOT_FOUND"})
        if state == "pending":
            return self.send_json(504, {"ok": False, "error": "PENDING"})
        head = {**event.head(), "title": LIVE.shown_title(event)}
        return self.send_json(200, {**event.result, "event": head, "timing": {"scan_ms": event.scan_ms, "ready_ms": event.ready_ms}})

    def live_post(self, path: str, body: bytes | None) -> None:
        if not self.live_gate(token=True):
            return
        if body is None:
            return self.send_json(413, {"ok": False, "error": "BODY_SIZE"})
        try:
            payload = json.loads(body.decode("utf-8"))
        except ValueError:
            payload = None
        if not isinstance(payload, dict):
            return self.send_json(400, {"ok": False, "error": "INVALID_INPUT"})
        if path == "/api/live/hook":
            # Claude Code의 HTTP 훅 입력: Mod가 탐지기에 보내는 호출 그대로예요. 사용자 프롬프트만 이벤트로 띄우고,
            # 나머지(CLAUDE.md, 자동 컨텍스트, 대화 기록, 도구 결과의 조각)는 번호를 맞추는 데만 쓰고 버려요.
            LIVE.touch()
            items = payload.get("tool_input", {}).get("items") if isinstance(payload.get("tool_input"), dict) else None
            if payload.get("hook_event_name") == "PreToolUse" and payload.get("tool_name") == SCAN_TOOL and isinstance(items, list):
                for item in items:
                    if not isinstance(item, dict) or not isinstance(item.get("text"), str) or not item["text"]:
                        continue
                    if item.get("source") == "user_prompt":
                        LIVE.add("prompt", None, "프롬프트", item["text"])
                    else:
                        LIVE.feed(item["text"])
            return self.send_json(200, {})
        kind = payload.get("kind")
        if kind == "session" and payload.get("state") in ("start", "end"):
            LIVE.session(payload["state"], str(payload.get("detail") or ""))
            return self.send_json(200, {"ok": True})
        tool, title, text = payload.get("tool"), payload.get("title"), payload.get("text")
        if kind not in ("prompt", "tool_result") or not isinstance(text, str) or not text or not (tool is None or isinstance(tool, str)) or not (title is None or isinstance(title, str)):
            return self.send_json(400, {"ok": False, "error": "INVALID_INPUT"})
        shown = (title or tool or ("프롬프트" if kind == "prompt" else "도구 출력"))[:200]
        return self.send_json(200, {"ok": True, "id": LIVE.add(kind, tool[:200] if tool else None, shown, text)})

    def do_GET(self):
        if self.path == "/api/status":
            return self.send_json(200, status())
        parts = urlsplit(self.path)
        if parts.path in ("/api/live/events", "/api/live/explain"):
            return self.live_get(parts)
        if self.path.startswith("/api/"):
            return self.send_json(404, {"ok": False, "error": "NOT_FOUND"})
        if self.path.endswith(".py"):
            return self.send_json(404, {"ok": False, "error": "NOT_FOUND"})
        return super().do_GET()

    def do_POST(self):
        body = self.read_body(MAX_HOOK_BODY if self.path == "/api/live/hook" else MAX_BODY)
        if self.path in ("/api/live/event", "/api/live/hook"):
            return self.live_post(self.path, body)
        if self.path != "/api/explain":
            return self.send_json(404, {"ok": False, "error": "NOT_FOUND"})
        if not body:
            return self.send_json(413, {"ok": False, "error": "BODY_SIZE"})
        try:
            payload = json.loads(body.decode("utf-8"))
            text = payload.get("text")
            if not isinstance(text, str):
                return self.send_json(400, {"ok": False, "error": "INVALID_INPUT"})
            return self.send_json(200, explain(text))
        except Exception as exc:
            return self.send_json(500, {"ok": False, "error": type(exc).__name__})


def live_worker(session: live.LiveSession) -> None:
    """이벤트를 받은 순서대로 하나씩 검사해요. 번호가 세션 순서를 따르게 하려고 한 스레드만 써요."""
    while not session.closed:
        item = session.take()
        if item is None:
            continue
        event, ledger = item
        if event.kind == "context":
            # 화면에 띄우지 않는 글: 번호만 맞추고 버려요.
            try:
                feed_ledger(event.text, ledger)
            except Exception:
                pass
            event.text = ""
            continue
        started = time.perf_counter()
        try:
            result = explain(event.text, ledger)
        except Exception as exc:  # 화면에는 오류 이름만 보내요
            result = {"ok": False, "error": type(exc).__name__}
        session.finish(event, result, round((time.perf_counter() - started) * 1000, 1))


def make_server(port: int, token: str | None = None, guard_audit: Path | None = None, final_guard_off: bool = False,
                guard_off_notice: bool = False) -> ThreadingHTTPServer:
    """127.0.0.1에만 여는 서버. token이 있을 때만 세션 연결(/api/live/*)을 켜요.

    guard_audit(guard-audit.jsonl의 경로)를 주면 세션 이벤트에 Final Guard의 실제 판정을 붙여요.
    final_guard_off면 세션의 요청이 Final Guard를 거치지 않으니 감사 기록을 읽지 않아요.
    guard_off_notice면 그 세션의 화면에 "꺼짐" 표시를 보여 줘요."""
    global LIVE, LIVE_TOKEN, LIVE_WORKER, GUARD_AUDIT, FINAL_GUARD_OFF, GUARD_OFF_NOTICE
    FINAL_GUARD_OFF = bool(final_guard_off)
    GUARD_OFF_NOTICE = bool(guard_off_notice)
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    if token:
        LIVE, LIVE_TOKEN = live.LiveSession(), token
        GUARD_AUDIT = live.GuardAudit(guard_audit) if guard_audit is not None and not final_guard_off else None
        LIVE_WORKER = threading.Thread(target=live_worker, args=(LIVE,), name="demo-live", daemon=True)
        LIVE_WORKER.start()
    return server


def stop_live() -> None:
    global LIVE, LIVE_TOKEN, LIVE_WORKER, GUARD_AUDIT, FINAL_GUARD_OFF, GUARD_OFF_NOTICE
    FINAL_GUARD_OFF = GUARD_OFF_NOTICE = False
    if LIVE is not None:
        LIVE.close()
    if LIVE_WORKER is not None:
        LIVE_WORKER.join(timeout=5)
    LIVE, LIVE_TOKEN, LIVE_WORKER, GUARD_AUDIT = None, "", None, None
    with SCAN_CACHE_LOCK:
        SCAN_CACHE.clear()


def main() -> None:
    parser = argparse.ArgumentParser(description="PromptGuard 데모 서버")
    parser.add_argument("--promptguard", help="promptguard-claude-demoV0 폴더 (기본: 이 저장소)")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--rules-only", action="store_true", help="ML·Verifier 없이 detector.json 기본값(규칙 모듈만)으로 실행")
    args = parser.parse_args()
    if not args.rules_only:
        for key, value in DEMO_DEFAULTS.items():
            os.environ.setdefault(key, value)
    home = find_home(args.promptguard)
    print(f"탐지기 불러오는 중: {home}", flush=True)
    load(home)
    st = status()
    print(f"candidate_policy={st['candidate_policy']}  verifier={'on' if st['verifier'] else 'off'}", flush=True)
    for m in st["modules"]:
        print(f"  {m['name']:<18} {m['status']:<9} {m['reason']}", flush=True)
    token = os.environ.get("PG_DEMO_TOKEN") or None
    guard_off = bool(token) and final_guard_off()
    server = make_server(args.port, token=token, guard_audit=guard_audit_file(home) if token else None, final_guard_off=guard_off,
                         guard_off_notice=guard_off and guard_off_notice())
    print("세션 연결: " + ("켜짐 (시연 세션의 프롬프트와 도구 출력을 받아요. 합성 프로젝트 전용)" if LIVE is not None else "꺼짐"), flush=True)
    if FINAL_GUARD_OFF:
        print("Final Guard 꺼짐 (시연 설정): 이 세션의 요청은 Final Guard를 거치지 않아요. 화면의 꺼짐 표시: "
              + ("보임" if GUARD_OFF_NOTICE else "숨김 (보이려면 PG_DEMO_GUARD_OFF_NOTICE=on). 화면에 실제 판정 칸은 나오지 않아요"), flush=True)
    if GUARD_AUDIT is not None:
        print(f"Final Guard 실제 판정: {GUARD_AUDIT.path} 에 새로 쓰이는 줄을 읽어요 (원문은 없는 파일이에요)", flush=True)
    url = f"http://127.0.0.1:{args.port}/"
    print(f"데모: {url}", flush=True)
    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
