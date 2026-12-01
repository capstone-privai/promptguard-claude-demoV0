"""Whether one whole detector call gets faster with the detector's process on the performance cores and PyTorch on
fewer threads, with the verifier on (candidate policy "verifier", model adapters off).

verifier_equal.py timed the verifier alone. Here the timed thing is detector.scan: CredSweeper, gitleaks,
promptguard-rules, shell-aware and, when the text has ambiguous candidates, the verifier.

    python tests/performance/verifier_scan.py run      # settings A B C D in turn, three rounds, each cell its own process
    python tests/performance/verifier_scan.py report   # the tables, as markdown

    A  the product as it is: nothing set (PyTorch on every logical core, no core binding)
    B  PyTorch on 2 threads, no core binding
    C  the process bound to the performance cores, PyTorch on 2 threads
    D  the process bound to the performance cores, PyTorch on 4 threads

Needs what verifier_bench.py needs (PG_VERIFIER_BUNDLE, gitleaks on PATH, `model-src`). Texts are verifier_bench's 200
synthetic ones. Results stay in .runtime/verifier-bench/scan (git-ignored): timings, counts and digests of where the
findings are, never text.

The detector is the product's own (ensemble.load_detector). Two things are done around it and nothing in it is changed:
the verifier class comes from the copy of promptguard-model's src that `model-src` made (the checkout next to this
repository is behind main and has no verifier), and the verifier's score method is wrapped to note that it ran and for
how long. A thread count is given as OMP_NUM_THREADS and MKL_NUM_THREADS before the process starts and as
torch.set_num_threads(N), set_num_interop_threads(1) before the detector loads.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import verifier_bench as vb  # noqa: E402  (neither imports torch when loaded: thread settings come first)
import verifier_equal as eq  # noqa: E402

OUT = vb.OUT / "scan"
WARMUP, CALLS, PAUSE, ROUNDS = 20, 100, 0.5, 3
SETTINGS = {"A": {"threads": None, "bind": False}, "B": {"threads": 2, "bind": False},
            "C": {"threads": 2, "bind": True}, "D": {"threads": 4, "bind": True}}
NAMES = {"A": "A 제품 설정", "B": "B 2스레드", "C": "C 성능 코어 + 2스레드", "D": "D 성능 코어 + 4스레드"}


def save(name: str, value: Any) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{name}.json").write_text(json.dumps(value, indent=1, ensure_ascii=False), encoding="utf-8")


def load(name: str) -> Any:
    return json.loads((OUT / f"{name}.json").read_text(encoding="utf-8"))


def product_detector() -> Any:
    source = str(vb.model_src())
    if source not in sys.path:
        sys.path.insert(0, source)
    from pgdetector import ensemble
    from privai_model.verifier.runtime import CandidateVerifier
    stage = ensemble.VerifierStage
    patched = {"PG_DETECTOR_CANDIDATE_POLICY": "verifier", "PG_DETECTOR_DISABLE": "ml-v9,ml-span,ml-qwen"}
    with mock.patch.dict(os.environ, patched), mock.patch.object(ensemble, "VerifierStage", lambda options, folder: stage(options, folder, factory=CandidateVerifier)):
        os.environ.pop("PG_DETECTOR_ENABLE", None)
        return ensemble.load_detector()


class Children:
    """The processes this one started, with the cores each may run on, looked at every 20 ms while it is on."""

    def __init__(self) -> None:
        self.seen: set[tuple[str, tuple[int, ...]]] = set()
        self.on = False

    def look(self) -> None:
        import psutil
        for child in psutil.Process().children(recursive=True):
            try:
                self.seen.add((child.name(), tuple(child.cpu_affinity())))
            except psutil.Error:  # it ended between the listing and the question
                pass

    def watch(self) -> threading.Thread:
        def loop() -> None:
            while self.on:
                self.look()
                time.sleep(0.02)

        self.on = True
        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        return thread

    def rows(self) -> list[dict[str, Any]]:
        return [{"name": name, "cores": list(cores)} for name, cores in sorted(self.seen)]


def where(result: dict[str, Any]) -> str:
    """A digest of what a scan protects: each finding's place, type, rule and detectors, and the scan's error codes."""
    rows = sorted((f["start"], f["end"], f["type"], f["rule_id"], f["confidence"], ",".join(sorted(f.get("detectors") or []))) for f in result["findings"])
    return hashlib.sha256(json.dumps([rows, result["errors"]]).encode()).hexdigest()[:16]


def spread(values: list[float]) -> dict[str, Any]:
    return {"n": len(values), **(vb.percentiles(values) if values else {})}


def run_cell(text: str) -> None:
    spec = json.loads(text)
    cores = eq.affinity(eq.performance_cores() if spec["bind"] else None)
    import torch
    if spec["threads"]:
        torch.set_num_threads(spec["threads"])
        torch.set_num_interop_threads(1)
    started = time.perf_counter()
    detector = product_detector()
    model = detector.verifier.model
    inner = model.score
    seen: dict[str, Any] = {"ms": 0.0, "calls": 0, "threads": None}

    def score(text: str, source: str, rows: list[dict[str, Any]]) -> list[float]:
        begun = time.perf_counter()
        try:
            return inner(text, source, rows)
        finally:
            seen["ms"] += (time.perf_counter() - begun) * 1000
            seen["calls"] += 1
            seen["threads"] = torch.get_num_threads()  # as the verifier's own thread sees it

    model.score = score
    texts = vb.texts()
    row: dict[str, Any] = {"label": spec["label"], "spec": spec, "cores": cores, "torch_threads": torch.get_num_threads(),
                           "torch_interop_threads": torch.get_num_interop_threads(), "env": {name: os.environ.get(name) for name in eq.THREAD_ENV},
                           "adapters": detector.names, "candidate_policy": detector.candidate_policy, "verifier": detector.verifier.runtime_settings(),
                           "gitleaks_prespawn": next((getattr(adapter, "prespawn", None) for adapter in detector.adapters if adapter.name == "gitleaks"), None),
                           "load_s": round(time.perf_counter() - started, 1), "started": time.strftime("%H:%M:%S"), "power_before": vb.power()}
    children = Children()
    watcher = children.watch()
    scans = []
    for index, body in enumerate(texts):
        if index == spec["warmup"]:  # the child processes are looked at during the warm-up only
            children.on = False
            watcher.join()
            children.look()
        seen.update(ms=0.0, calls=0)
        begun = time.perf_counter()
        result = detector.scan(body, vb.SOURCE)
        elapsed = (time.perf_counter() - begun) * 1000
        scans.append({"ms": round(elapsed, 1), "verifier_ms": round(seen["ms"], 1), "verifier_ran": seen["calls"] > 0, "errors": result["errors"],
                      "findings": result["finding_count"], "candidates": result["candidate_count"], "where": where(result)})
        if index < spec["warmup"] + spec["calls"]:
            time.sleep(spec["pause"])
        if index == spec["warmup"] + spec["calls"] - 1:
            row["power_after"] = vb.power()
    timed_rows = scans[spec["warmup"]:spec["warmup"] + spec["calls"]]
    ran = [scan for scan in timed_rows if scan["verifier_ran"]]
    row.update(children=children.rows(), verifier_thread_sees=seen["threads"],
               with_verifier=spread([scan["ms"] for scan in ran]), without_verifier=spread([scan["ms"] for scan in timed_rows if not scan["verifier_ran"]]),
               every=spread([scan["ms"] for scan in timed_rows]), verifier_part=spread([scan["verifier_ms"] for scan in ran]),
               outside_verifier=spread([scan["ms"] - scan["verifier_ms"] for scan in ran]),
               scans_with_errors=sum(bool(scan["errors"]) for scan in scans), error_codes=sorted({code for scan in scans for code in scan["errors"]}),
               findings=sum(scan["findings"] for scan in scans), candidates=sum(scan["candidates"] for scan in scans), scans=scans)
    save(f"cell-{spec['label']}", row)
    print(spec["label"], row["started"], "cores", cores, "threads", row["torch_threads"], "in verifier thread", seen["threads"], "cpu before", spec["load"],
          "with", row["with_verifier"], "without", row["without_verifier"], "verifier part", row["verifier_part"].get("p50"),
          "errors", row["scans_with_errors"], "children", row["children"], flush=True)


def run(warmup: int = WARMUP, calls: int = CALLS, rounds: int = ROUNDS, prefix: str = "") -> None:
    eq.keep_awake()
    rows = []
    for turn in range(1, rounds + 1):
        for name, setting in SETTINGS.items():
            spec = {**setting, "wait": "default", "pause": PAUSE, "warmup": warmup, "calls": calls, "setting": name, "round": turn,
                    "label": f"{prefix}{name}-{turn}", "load": eq.settle()}
            subprocess.run([sys.executable, str(Path(__file__).resolve()), "cell", json.dumps(spec)], check=True, env=eq.child_env(spec), stdin=subprocess.DEVNULL)
            rows.append(load(f"cell-{spec['label']}"))
    save(f"{prefix}run", {"machine": vb.machine(), "performance_cores": eq.performance_cores(), "rows": rows})


def smoke() -> None:
    run(warmup=3, calls=6, rounds=1, prefix="smoke-")


def report() -> None:
    measured = load("run")
    rows = measured["rows"]
    print("| 설정 | 바퀴 | 시작 | 검증기 돈 호출 수 | p50 | p90 | 그중 검증기 p50 | 검증기 밖 p50 | 검증기 안 돈 호출 수 | p50 | p90 | 시작 전 CPU | 오류 난 호출 |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for row in rows:
        spec, ran, rest = row["spec"], row["with_verifier"], row["without_verifier"]
        mark = " (표시: 5% 초과)" if spec["load"]["marked"] else ""
        print(f"| {NAMES[spec['setting']]} | {spec['round']} | {row['started']} | {ran['n']} | {ran['p50']} | {ran['p90']} | {row['verifier_part']['p50']} | "
              f"{row['outside_verifier']['p50']} | {rest['n']} | {rest['p50']} | {rest['p90']} | {spec['load']['cpu_percent']}%{mark} | {row['scans_with_errors']} |")
    pick = lambda name, part, point: [row[part][point] for row in rows if row["spec"]["setting"] == name]  # noqa: E731
    parts = (("with_verifier", "p50", "검증기 돈 호출 p50"), ("with_verifier", "p90", "검증기 돈 호출 p90"),
             ("without_verifier", "p50", "검증기 안 돈 호출 p50"), ("without_verifier", "p90", "검증기 안 돈 호출 p90"), ("every", "p50", "전체 호출 p50"))
    print("\n| 구간 | " + " | ".join(NAMES[name] for name in SETTINGS) + " |\n|---|---|---|---|---|")
    for part, point, label in parts:
        print(f"| {label} | " + " | ".join(" · ".join(map(str, pick(name, part, point))) for name in SETTINGS) + " |")
    print("\n| 구간 | 비교 | 범위 | 판정 |\n|---|---|---|---|")
    for part, point, label in parts:
        for first, second in (("A", "B"), ("A", "C"), ("A", "D"), ("B", "C"), ("C", "D")):
            one, two = pick(first, part, point), pick(second, part, point)
            apart = max(one) < min(two) or max(two) < min(one)
            word = "차이 없음 (범위가 겹침)" if not apart else f"{second}가 빠름" if max(two) < min(one) else f"{first}가 빠름"
            print(f"| {label} | {first} 대 {second} | {min(one)}~{max(one)} 대 {min(two)}~{max(two)} | {word} |")
    base = [scan["where"] for scan in rows[0]["scans"]]
    print("\n| 설정 | 바퀴 | 묶인 코어 | 검증기 스레드가 본 스레드 수 | 자식 프로세스 (이름: 코어) | 글 200개 중 A 1바퀴와 결과가 다른 글 | findings | candidates |\n|---|---|---|---|---|---|---|---|")
    for row in rows:
        kids = "; ".join(f"{child['name']}: {child['cores'][0]}~{child['cores'][-1]}" for child in row["children"]) or "없음"
        differ = sum(a != b["where"] for a, b in zip(base, row["scans"]))
        print(f"| {NAMES[row['spec']['setting']]} | {row['spec']['round']} | {row['cores'][0]}~{row['cores'][-1]} | {row['verifier_thread_sees']} | {kids} | {differ} | {row['findings']} | {row['candidates']} |")
    print("\n" + json.dumps({key: rows[0][key] for key in ("adapters", "candidate_policy", "verifier", "gitleaks_prespawn")}, ensure_ascii=False))
    print(json.dumps(measured["machine"], ensure_ascii=False, indent=1))


if __name__ == "__main__":
    step = sys.argv[1] if len(sys.argv) > 1 else ""
    steps = {"run": run, "smoke": smoke, "report": report}
    if step == "cell":
        run_cell(sys.argv[2])
    elif step in steps:
        steps[step]()
    else:
        raise SystemExit(__doc__)
