"""Whether one whole detector call gets faster with the detector's process on the performance cores and PyTorch on
fewer threads, with the verifier on (candidate policy "verifier", model adapters off).

verifier_equal.py timed the verifier alone. Here the timed thing is detector.scan: CredSweeper, gitleaks,
promptguard-rules, shell-aware and, when the text has ambiguous candidates, the verifier.

    python tests/performance/verifier_scan.py run      # settings A B C D in turn, three rounds, each cell its own process
    python tests/performance/verifier_scan.py report   # the tables, as markdown
    python tests/performance/verifier_scan.py startup          # how long a gitleaks process takes to start, alone
    python tests/performance/verifier_scan.py prespawn         # A, C, D each with gitleaks pre-spawn on and off, three rounds
    python tests/performance/verifier_scan.py prespawn-report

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
how long (the stage's score for the stage's time, the model's score for the thread count its thread sees). For
`prespawn` the gitleaks adapter's _spawn is wrapped too, to note when each gitleaks process is started, and the CPU
time of the process started during a call is read just before the verifier stage, just after it and before the next
call. A thread count is given as OMP_NUM_THREADS and MKL_NUM_THREADS before the process starts and as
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


class Spawns:
    """When the gitleaks adapter starts a process: (asked at, started at, the process), in order."""

    def __init__(self, adapter: Any) -> None:
        self.rows: list[tuple[float, float, Any]] = []
        inner = adapter._spawn

        def spawn() -> Any:
            asked = time.perf_counter()
            process = inner()
            self.rows.append((asked, time.perf_counter(), process))
            return process

        adapter._spawn = spawn


def cpu_ms(process: Any) -> float | None:
    """CPU time a process has used so far (Windows counts it in steps of about 16 ms); None once it has ended."""
    import psutil
    try:
        times = psutil.Process(process.pid).cpu_times()
    except psutil.Error:
        return None
    return round((times.user + times.system) * 1000, 1)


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
    # The verifier stage as the ensemble calls it (it is called for every text, with no candidates when none is
    # ambiguous), and the gitleaks processes started meanwhile. CPU reads sit outside the stage's own time.
    gitleaks = next(adapter for adapter in detector.adapters if adapter.name == "gitleaks")
    spawns = Spawns(gitleaks)
    prespawn = bool(gitleaks.prespawn)
    stage = detector.verifier.score
    mark: dict[str, Any] = {"first": 0}

    def stage_score(text: str, source: str, candidates: Any) -> list[float]:
        fresh = spawns.rows[mark["first"]:] if prespawn else []
        mark["cpu_begin"] = cpu_ms(fresh[0][2]) if fresh else None
        mark["begin"] = time.perf_counter()
        try:
            return stage(text, source, candidates)
        finally:
            mark["end"] = time.perf_counter()
            fresh = spawns.rows[mark["first"]:] if prespawn else []
            mark["cpu_end"] = cpu_ms(fresh[0][2]) if fresh else None

    detector.verifier.score = stage_score
    texts = vb.texts()[:None if spec.get("rest", True) else spec["warmup"] + spec["calls"]]
    row: dict[str, Any] = {"label": spec["label"], "spec": spec, "cores": cores, "torch_threads": torch.get_num_threads(),
                           "torch_interop_threads": torch.get_num_interop_threads(), "env": {name: os.environ.get(name) for name in eq.THREAD_ENV},
                           "adapters": detector.names, "candidate_policy": detector.candidate_policy, "verifier": detector.verifier.runtime_settings(),
                           "load_s": round(time.perf_counter() - started, 1), "started": time.strftime("%H:%M:%S"), "power_before": vb.power()}
    children = Children()
    watcher = children.watch()
    scans: list[dict[str, Any]] = []

    def close(first: int, last: int) -> None:
        """What became of the gitleaks process started during the previous call, read once that call is long over."""
        fresh = spawns.rows[first:last]
        if not scans or not fresh:
            return
        asked, begun, process = fresh[0]
        scans[-1].update(spawns=len(fresh), spawn_after_stage_begin_ms=round((asked - scans[-1]["_begin"]) * 1000, 1), spawn_call_ms=round((begun - asked) * 1000, 1),
                         startup_cpu_ms=cpu_ms(process) if prespawn else None)

    for index, body in enumerate(texts):
        close(mark["first"], len(spawns.rows))
        mark["first"] = len(spawns.rows)
        if index == spec["warmup"]:  # the child processes are looked at during the warm-up only
            children.on = False
            watcher.join()
            children.look()
        seen.update(ms=0.0, calls=0)
        begun = time.perf_counter()
        result = detector.scan(body, vb.SOURCE)
        elapsed = (time.perf_counter() - begun) * 1000
        scans.append({"ms": round(elapsed, 1), "verifier_ms": round(seen["ms"], 1), "verifier_ran": seen["calls"] > 0, "errors": result["errors"],
                      "rule_ms": round((mark["begin"] - begun) * 1000, 1), "stage_ms": round((mark["end"] - mark["begin"]) * 1000, 1), "_begin": mark["begin"],
                      "cpu_at_stage_begin_ms": mark["cpu_begin"], "cpu_at_stage_end_ms": mark["cpu_end"],
                      "findings": result["finding_count"], "candidates": result["candidate_count"], "where": where(result)})
        if index < spec["warmup"] + spec["calls"]:
            time.sleep(spec["pause"])
        if index == spec["warmup"] + spec["calls"] - 1:
            row["power_after"] = vb.power()
    time.sleep(0.5)
    close(mark["first"], len(spawns.rows))
    for scan in scans:
        scan.pop("_begin", None)
    timed_rows = scans[spec["warmup"]:spec["warmup"] + spec["calls"]]
    ran = [scan for scan in timed_rows if scan["verifier_ran"]]
    row.update(children=children.rows(), verifier_thread_sees=seen["threads"],
               with_verifier=spread([scan["ms"] for scan in ran]), without_verifier=spread([scan["ms"] for scan in timed_rows if not scan["verifier_ran"]]),
               every=spread([scan["ms"] for scan in timed_rows]), verifier_part=spread([scan["verifier_ms"] for scan in ran]),
               outside_verifier=spread([scan["ms"] - scan["verifier_ms"] for scan in ran]),
               rule_stage=spread([scan["rule_ms"] for scan in ran]), verifier_stage=spread([scan["stage_ms"] for scan in ran]),
               rule_stage_without=spread([scan["rule_ms"] for scan in timed_rows if not scan["verifier_ran"]]), gitleaks_prespawn=prespawn,
               scans_with_errors=sum(bool(scan["errors"]) for scan in scans), error_codes=sorted({code for scan in scans for code in scan["errors"]}),
               findings=sum(scan["findings"] for scan in scans), candidates=sum(scan["candidates"] for scan in scans), scans=scans)
    save(f"cell-{spec['label']}", row)
    print(spec["label"], row["started"], "cores", cores, "threads", row["torch_threads"], "in verifier thread", seen["threads"], "cpu before", spec["load"],
          "with", row["with_verifier"], "without", row["without_verifier"], "verifier part", row["verifier_part"].get("p50"),
          "errors", row["scans_with_errors"], "children", row["children"], flush=True)


def child_env(spec: dict[str, Any]) -> dict[str, str]:
    env = eq.child_env(spec)
    env.pop("PG_GITLEAKS_PRESPAWN", None)
    if spec.get("prespawn"):
        env["PG_GITLEAKS_PRESPAWN"] = spec["prespawn"]
    return env


def run(warmup: int = WARMUP, calls: int = CALLS, rounds: int = ROUNDS, prefix: str = "", settings: dict[str, dict[str, Any]] | None = None, name: str = "run") -> None:
    eq.keep_awake()
    rows = []
    for turn in range(1, rounds + 1):
        for key, setting in (settings or SETTINGS).items():
            spec = {**setting, "wait": "default", "pause": PAUSE, "warmup": warmup, "calls": calls, "setting": key, "round": turn,
                    "label": f"{prefix}{key}-{turn}", "load": eq.settle()}
            subprocess.run([sys.executable, str(Path(__file__).resolve()), "cell", json.dumps(spec)], check=True, env=child_env(spec), stdin=subprocess.DEVNULL)
            rows.append(load(f"cell-{spec['label']}"))
    save(f"{prefix}{name}", {"machine": vb.machine(), "performance_cores": eq.performance_cores(), "rows": rows})


def smoke() -> None:
    run(warmup=3, calls=6, rounds=1, prefix="smoke-")


# ---- gitleaks pre-spawn ----------------------------------------------------------------------------------------------

# A, C and D of SETTINGS, each with PG_GITLEAKS_PRESPAWN on and off. Only the texts that are timed are scanned.
PRESPAWN = {f"{key}-{state}": {**SETTINGS[key], "prespawn": state, "rest": False, "base": key} for key in ("A", "C", "D") for state in ("on", "off")}


def prespawn(warmup: int = WARMUP, calls: int = CALLS, rounds: int = ROUNDS, prefix: str = "") -> None:
    run(warmup, calls, rounds, prefix, PRESPAWN, "prespawn")


def prespawn_smoke() -> None:
    prespawn(warmup=3, calls=6, rounds=1, prefix="smoke-")


def startup_one(bind: str) -> None:
    """A gitleaks process started as the adapter starts it, alone: the time until its CPU use stops growing (it then
    waits for input), looked at every 5 ms, and the CPU time it used by then."""
    cores = eq.affinity(eq.performance_cores() if bind == "bound" else None)
    adapter = next(adapter for adapter in vb.rule_detector("union").adapters if adapter.name == "gitleaks")
    rows = []
    for _ in range(12):
        asked = time.perf_counter()
        process = adapter._spawn()
        last, grew, used = time.perf_counter(), asked, 0.0
        while time.perf_counter() - last < 0.3:
            now = cpu_ms(process) or 0.0
            if now > used:
                used, last = now, time.perf_counter()
                grew = last
            time.sleep(0.005)
        process.kill()
        process.communicate()
        rows.append({"wall_ms": round((grew - asked) * 1000), "cpu_ms": used})
        time.sleep(0.5)
    save(f"startup-{bind}", {"cores": cores, "wall_ms": spread([float(row["wall_ms"]) for row in rows[2:]]), "cpu_ms": spread([row["cpu_ms"] for row in rows[2:]])})
    print(bind, cores, load(f"startup-{bind}"), flush=True)


def startup() -> None:
    for bind in ("unbound", "bound"):
        subprocess.run([sys.executable, str(Path(__file__).resolve()), "startup-one", bind], check=True, stdin=subprocess.DEVNULL)


def prespawn_report() -> None:
    rows = load("prespawn")["rows"]
    name = lambda spec: f"{NAMES[spec['base']]}, 예열 {spec['prespawn']}"  # noqa: E731
    print("| 설정 | 바퀴 | 시작 | 검증기 돈 호출 수 | 규칙 단계 p50 | p90 | 검증기 단계 p50 | p90 | 호출 전체 p50 | p90 | 시작 전 CPU | 오류 난 호출 |\n|---|---|---|---|---|---|---|---|---|---|---|---|")
    for row in rows:
        spec = row["spec"]
        mark = " (표시: 5% 초과)" if spec["load"]["marked"] else ""
        print(f"| {name(spec)} | {spec['round']} | {row['started']} | {row['with_verifier']['n']} | {row['rule_stage']['p50']} | {row['rule_stage']['p90']} | "
              f"{row['verifier_stage']['p50']} | {row['verifier_stage']['p90']} | {row['with_verifier']['p50']} | {row['with_verifier']['p90']} | "
              f"{spec['load']['cpu_percent']}%{mark} | {row['scans_with_errors']} |")
    pick = lambda key, part, point: [row[part][point] for row in rows if row["spec"]["setting"] == key]  # noqa: E731
    parts = (("verifier_stage", "p50", "검증기 단계 p50"), ("verifier_stage", "p90", "검증기 단계 p90"), ("rule_stage", "p50", "규칙 단계 p50"),
             ("with_verifier", "p50", "호출 전체 p50"), ("with_verifier", "p90", "호출 전체 p90"), ("rule_stage_without", "p50", "규칙 단계 p50 (검증기 안 돈 호출)"))
    print("\n| 구간 | 설정 | 예열 on (세 번) | 예열 off (세 번) | 판정 |\n|---|---|---|---|---|")
    for part, point, label in parts:
        for base in ("A", "C", "D"):
            on, off = pick(f"{base}-on", part, point), pick(f"{base}-off", part, point)
            apart = max(on) < min(off) or max(off) < min(on)
            word = "차이 없음 (범위가 겹침)" if not apart else "예열 off가 빠름" if max(off) < min(on) else "예열 on이 빠름"
            print(f"| {label} | {NAMES[base]} | {' · '.join(map(str, on))} | {' · '.join(map(str, off))} | {word} |")
    print("\n| 설정 | 바퀴 | 새 gitleaks를 띄운 시각 (검증기 단계 시작 기준, p50) | 범위 | 검증기 단계가 끝나기 전에 띄운 호출 | 시동 CPU p50 | 그중 검증기 단계 동안 쓴 CPU p50 | 검증기 단계 동안 CPU를 쓴 호출 |\n|---|---|---|---|---|---|---|---|")
    for row in rows:
        spec = row["spec"]
        ran = [scan for scan in row["scans"][spec["warmup"]:spec["warmup"] + spec["calls"]] if scan["verifier_ran"] and "spawn_after_stage_begin_ms" in scan]
        if spec["prespawn"] != "on" or not ran:
            continue
        offsets = [scan["spawn_after_stage_begin_ms"] for scan in ran]
        during = [(scan["cpu_at_stage_end_ms"] or 0.0) - (scan["cpu_at_stage_begin_ms"] or 0.0) for scan in ran]
        total = [scan["startup_cpu_ms"] for scan in ran if scan["startup_cpu_ms"] is not None]
        inside = sum(scan["spawn_after_stage_begin_ms"] < scan["stage_ms"] for scan in ran)
        print(f"| {name(spec)} | {spec['round']} | {vb.percentiles(offsets)['p50']:+.1f} | {min(offsets):+.1f} ~ {max(offsets):+.1f} | {inside} / {len(ran)} | "
              f"{vb.percentiles(total)['p50'] if total else '-'} | {vb.percentiles(during)['p50']} | {sum(value > 0 for value in during)} / {len(ran)} |")
    base = [scan["where"] for scan in rows[0]["scans"]]
    print("\nfindings가 첫 칸과 다른 글:", {row["label"]: sum(a != b["where"] for a, b in zip(base, row["scans"])) for row in rows})
    print("예열:", {row["label"]: row["gitleaks_prespawn"] for row in rows})
    for bind in ("unbound", "bound"):
        if (OUT / f"startup-{bind}.json").is_file():
            print("startup", bind, json.dumps(load(f"startup-{bind}"), ensure_ascii=False))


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
    print("\n" + json.dumps({key: rows[0][key] for key in ("adapters", "candidate_policy", "verifier")}, ensure_ascii=False))
    print(json.dumps(measured["machine"], ensure_ascii=False, indent=1))


if __name__ == "__main__":
    step = sys.argv[1] if len(sys.argv) > 1 else ""
    steps = {"run": run, "smoke": smoke, "report": report, "prespawn": prespawn, "prespawn-smoke": prespawn_smoke, "prespawn-report": prespawn_report, "startup": startup}
    if step == "cell":
        run_cell(sys.argv[2])
    elif step == "startup-one":
        startup_one(sys.argv[2])
    elif step in steps:
        steps[step]()
    else:
        raise SystemExit(__doc__)
