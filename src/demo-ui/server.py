"""PromptGuard 데모 서버: 데모 UI를 띄우고, 실제 pgdetector로 검사한 단계별 결과를 돌려줘요.

    python src/demo-ui/server.py            (저장소 루트에서, .venv의 Python으로)

- 127.0.0.1에만 열려요. 입력 텍스트는 메모리에서만 쓰고 저장하거나 로그로 남기지 않아요.
- 탐지기는 이 저장소의 src/detector/detector.json 설정으로 올라가요. 데모 기본값으로 ML span 모델
  (span-creddata-np-mmbert-base)과 Verifier(verifier-creddata-np-mmbert-small)를 켜요(DEMO_DEFAULTS).
  같은 이름의 환경 변수를 주면 그 값이 우선이고, --rules-only면 detector.json 기본값(규칙만)으로 돌아가요.
- 응답에는 원문 값을 넣지 않고 위치(UTF-16 offset)만 넣어요. 화면이 이미 원문을 갖고 있으니까요.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
MAX_BODY = 1024 * 1024
ML_TYPES = {"ml-span", "ml-v9", "ml-qwen"}
MODEL_REPO_URL = "https://media.githubusercontent.com/media/capstone-privai/promptguard-model/main"
# 데모에서 쓰는 모델: ML 기반 detector는 ml_span-mmbert-base, Verifier는 mmbert-small.
DEMO_DEFAULTS = {
    "PG_DETECTOR_ENABLE": "ml-span",
    "PG_ML_CHECKPOINT": "models/span-creddata-np-mmbert-base",
    "PG_DETECTOR_CANDIDATE_POLICY": "verifier",
    "PG_VERIFIER_BUNDLE": "models/verifier-creddata-np-mmbert-small",
}

DETECTOR = None
CONFIG: dict[str, Any] = {}
NORMALIZE = None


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


def explain_load_failure(home: Path, exc: Exception) -> None:
    """모델을 못 불러올 때 무엇을 받으면 되는지 한국어로 알려줘요."""
    model_repo = (home / "src" / "detector" / "../../../promptguard-model").resolve()
    print(f"\n탐지기를 시작하지 못했어요: {exc}\n", file=sys.stderr)
    if not (model_repo / "src").is_dir():
        print(f"모델 저장소가 없어요. 이 저장소 옆에 받아 주세요:\n  cd {home.parent} && git clone https://github.com/capstone-privai/promptguard-model.git\n", file=sys.stderr)
    bundles = [os.environ.get("PG_ML_CHECKPOINT"), os.environ.get("PG_VERIFIER_BUNDLE")]
    missing = [b for b in bundles if b and not _weights_ok(model_repo / b)]
    if missing:
        print("모델 파일(Git LFS)이 아직 내려받아지지 않았어요. git-lfs 없이 아래 명령으로 받을 수 있어요:", file=sys.stderr)
        for bundle in missing:
            for name in ("model.safetensors", "tokenizer.json"):
                print(f'  curl -L --fail -o "{model_repo / bundle / name}" {MODEL_REPO_URL}/{bundle}/{name}', file=sys.stderr)
        print("", file=sys.stderr)
    if "dependencies" in str(exc) or "torch" in str(exc):
        # 진짜 원인(빠진 모듈 이름)은 예외 체인 안에 있어요. 예: Verifier가 쓰는 scikit-learn.
        cause, missing_mod = exc, None
        while cause is not None:
            if isinstance(cause, ImportError) and getattr(cause, "name", None):
                missing_mod = cause.name
            cause = cause.__cause__ or cause.__context__
        if missing_mod:
            print(f"빠진 파이썬 모듈: {missing_mod}", file=sys.stderr)
        pip = home / ".venv/bin/pip"
        print(f"ML·Verifier 패키지를 설치해 주세요:\n  {pip} install torch \"transformers>=4.51,<5\" numpy scikit-learn pyyaml psutil\n", file=sys.stderr)
    print("모델 없이 규칙 모듈만으로 먼저 보려면:  ./start-demo-ui.sh --rules-only", file=sys.stderr)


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


def type_name(value: str | None) -> str:
    import re
    return re.sub(r"[^A-Z0-9_]", "_", str(value or "CREDENTIAL").upper()) or "CREDENTIAL"


def mask(text: str, findings: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
    """Native Mod의 redactText와 같은 규칙: 위에서부터 번호, 같은 값은 같은 placeholder."""
    ordered = sorted(findings, key=lambda f: (f["start"], f["end"]))
    units = text.encode("utf-16-le")
    piece = lambda s, e: units[s * 2:e * 2].decode("utf-16-le")
    counters: dict[str, int] = {}
    by_value: dict[str, str] = {}
    out_rows = []
    for f in ordered:
        raw = piece(f["start"], f["end"])
        if raw not in by_value:
            kind = type_name(f.get("type"))
            counters[kind] = counters.get(kind, 0) + 1
            by_value[raw] = f"[{kind}_{counters[kind]}]"
        out_rows.append({"start": f["start"], "end": f["end"], "placeholder": by_value[raw]})
    masked = units
    for row in reversed(out_rows):
        masked = masked[:row["start"] * 2] + row["placeholder"].encode("utf-16-le") + masked[row["end"] * 2:]
    return masked.decode("utf-16-le"), out_rows


def explain(text: str) -> dict[str, Any]:
    started = time.perf_counter()
    result = DETECTOR.scan(text, "demo")
    raw = raw_ballots(text)
    masked, placeholders = mask(text, result.get("findings", [])) if result.get("ok") else (None, [])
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

    def do_GET(self):
        if self.path == "/api/status":
            return self.send_json(200, status())
        if self.path.startswith("/api/"):
            return self.send_json(404, {"ok": False, "error": "NOT_FOUND"})
        if self.path.endswith(".py"):
            return self.send_json(404, {"ok": False, "error": "NOT_FOUND"})
        return super().do_GET()

    def do_POST(self):
        if self.path != "/api/explain":
            return self.send_json(404, {"ok": False, "error": "NOT_FOUND"})
        length = int(self.headers.get("content-length", "0"))
        if length <= 0 or length > MAX_BODY:
            return self.send_json(413, {"ok": False, "error": "BODY_SIZE"})
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            text = payload.get("text")
            if not isinstance(text, str):
                return self.send_json(400, {"ok": False, "error": "INVALID_INPUT"})
            return self.send_json(200, explain(text))
        except Exception as exc:
            return self.send_json(500, {"ok": False, "error": type(exc).__name__})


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
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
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
