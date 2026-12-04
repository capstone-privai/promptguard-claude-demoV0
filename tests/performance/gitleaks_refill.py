"""PG_GITLEAKS_REFILL call against scan: what one detector call costs, by stage, and what scan costs when calls come
close together.

    python tests/performance/gitleaks_refill.py run      # ten settings in turn, three rounds, each cell its own process
    python tests/performance/gitleaks_refill.py report   # the tables, as markdown

    verifier on (candidate policy "verifier", the product's threads and cores), call and scan,
        with 0.5, 0.3, 0.1 and 0 seconds between calls
    the default configuration (no verifier, no model adapter), call and scan, 0.5 seconds between calls

Built on PR #36's scripts, copied here unchanged (verifier_bench.py for the texts and the bundle, verifier_equal.py for
the load check, verifier_scan.py for the detector with the verifier on). Needs what they need: PG_VERIFIER_BUNDLE,
gitleaks on PATH, and promptguard-model's src with the verifier in it (PG_BENCH_MODEL_SRC, or verifier_bench.py's
`model-src`). Results stay in .runtime/verifier-bench/refill (git-ignored): timings, counts and digests of where the
findings are, never text.

The detector is the product's own (ensemble.load_detector). Around it, the verifier stage's score is wrapped to note
when the stage starts and ends, and the gitleaks adapter's _refill_soon to note when the next process is asked for.
The rule stage is the time from the start of the scan to the verifier stage (the adapters and the merging); with no
verifier it is the whole call.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import verifier_bench as vb  # noqa: E402
import verifier_equal as eq  # noqa: E402
import verifier_scan as vs  # noqa: E402

OUT = vb.OUT / "refill"
WARMUP, CALLS, ROUNDS = 20, 100, 3
PAUSES = (0.5, 0.3, 0.1, 0.0)
MODES = ("call", "scan")
# In the order a round runs them: call and scan of one kind next to each other.
SETTINGS: dict[str, dict[str, Any]] = {}
for mode in MODES:
    SETTINGS[f"verifier-{mode}-0.5"] = {"verifier": True, "refill": mode, "pause": 0.5}
for mode in MODES:
    SETTINGS[f"default-{mode}-0.5"] = {"verifier": False, "refill": mode, "pause": 0.5}
for pause in PAUSES[1:]:
    for mode in MODES:
        SETTINGS[f"verifier-{mode}-{pause}"] = {"verifier": True, "refill": mode, "pause": pause}


def save(name: str, value: Any) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{name}.json").write_text(json.dumps(value, indent=1, ensure_ascii=False), encoding="utf-8")


def load(name: str) -> Any:
    return json.loads((OUT / f"{name}.json").read_text(encoding="utf-8"))


def default_detector() -> Any:
    from pgdetector import ensemble
    return ensemble.load_detector()


def run_cell(text: str) -> None:
    spec = json.loads(text)
    import torch
    started = time.perf_counter()
    detector = vs.product_detector() if spec["verifier"] else default_detector()
    gitleaks = next(adapter for adapter in detector.adapters if adapter.name == "gitleaks")
    mark: dict[str, Any] = {"asked": []}
    refill_soon = gitleaks._refill_soon

    def asked() -> None:
        mark["asked"].append(time.perf_counter())
        refill_soon()

    gitleaks._refill_soon = asked
    if detector.verifier is not None:
        stage = detector.verifier.score

        def stage_score(text: str, source: str, candidates: Any) -> list[float]:
            mark["begin"], mark["ran"] = time.perf_counter(), bool(candidates)
            try:
                return stage(text, source, candidates)
            finally:
                mark["end"] = time.perf_counter()

        detector.verifier.score = stage_score
    texts = vb.texts()[:spec["warmup"] + spec["calls"]]
    row: dict[str, Any] = {"label": spec["label"], "spec": spec, "cores": eq.affinity(), "torch_threads": torch.get_num_threads(),
                           "adapters": detector.names, "candidate_policy": detector.candidate_policy, "model_settings": detector.describe()["model_settings"],
                           "gitleaks": {"prespawn": gitleaks.prespawn, "refill": gitleaks.refill},
                           "load_s": round(time.perf_counter() - started, 1), "started": time.strftime("%H:%M:%S"), "power_before": vb.power()}
    scans = []
    for body in texts:
        mark.update(asked=[], begin=None, end=None, ran=False)
        begun = time.perf_counter()
        result = detector.scan(body, vb.SOURCE)
        ended = time.perf_counter()
        rule = (mark["begin"] or ended) - begun
        scans.append({"ms": round((ended - begun) * 1000, 1), "rule_ms": round(rule * 1000, 1),
                      "stage_ms": round((mark["end"] - mark["begin"]) * 1000, 1) if mark["begin"] else 0.0, "verifier_ran": mark["ran"],
                      # When the next gitleaks process was asked for, counted from the end of the scan (negative: before it).
                      "asked_after_scan_end_ms": [round((at - ended) * 1000, 2) for at in mark["asked"]],
                      "asked_after_stage_begin_ms": [round((at - mark["begin"]) * 1000, 2) for at in mark["asked"]] if mark["begin"] else [],
                      "errors": result["errors"], "findings": result["finding_count"], "where": vs.where(result)})
        time.sleep(spec["pause"])
    row["power_after"] = vb.power()
    timed = scans[spec["warmup"]:]
    ran = [scan for scan in timed if scan["verifier_ran"]]
    row.update(every=vs.spread([scan["ms"] for scan in timed]), rule_stage=vs.spread([scan["rule_ms"] for scan in timed]),
               with_verifier=vs.spread([scan["ms"] for scan in ran]), rule_stage_with=vs.spread([scan["rule_ms"] for scan in ran]),
               verifier_stage=vs.spread([scan["stage_ms"] for scan in ran]),
               asked_after_scan_end=vs.spread([scan["asked_after_scan_end_ms"][0] for scan in timed if scan["asked_after_scan_end_ms"]]),
               asked_per_scan=sorted({len(scan["asked_after_scan_end_ms"]) for scan in timed}),
               scans_with_errors=sum(bool(scan["errors"]) for scan in scans), findings=sum(scan["findings"] for scan in scans), scans=scans)
    save(f"cell-{spec['label']}", row)
    print(spec["label"], row["started"], row["gitleaks"], "cpu before", spec["load"], "rule", row["rule_stage"], "verifier", row["verifier_stage"],
          "whole", row["every"], "asked after scan end", row["asked_after_scan_end"].get("p50"), "errors", row["scans_with_errors"], flush=True)


def child_env(spec: dict[str, Any]) -> dict[str, str]:
    env = eq.child_env({"threads": None, "wait": "default"})
    for name in ("PG_GITLEAKS_PRESPAWN", "PG_DETECTOR_CANDIDATE_POLICY", "PG_DETECTOR_ENABLE", "PG_DETECTOR_DISABLE"):
        env.pop(name, None)
    env["PG_GITLEAKS_REFILL"] = spec["refill"]
    return env


def run(warmup: int = WARMUP, calls: int = CALLS, rounds: int = ROUNDS, prefix: str = "") -> None:
    eq.keep_awake()
    rows = []
    for turn in range(1, rounds + 1):
        for key, setting in SETTINGS.items():
            spec = {**setting, "warmup": warmup, "calls": calls, "setting": key, "round": turn, "label": f"{prefix}{key}-{turn}", "load": eq.settle()}
            subprocess.run([sys.executable, str(Path(__file__).resolve()), "cell", json.dumps(spec)], check=True, env=child_env(spec), stdin=subprocess.DEVNULL)
            rows.append(load(f"cell-{spec['label']}"))
    save(f"{prefix}run", {"machine": vb.machine(), "rows": rows})


def smoke() -> None:
    run(warmup=3, calls=8, rounds=1, prefix="smoke-")


def report() -> None:
    measured = load("run")
    rows = measured["rows"]
    pick = lambda key, part, point: [row[part][point] for row in rows if row["spec"]["setting"] == key]  # noqa: E731
    kind = lambda spec: "검증기 켬" if spec["verifier"] else "기본 구성"  # noqa: E731

    def verdict(call: list[float], scan: list[float]) -> str:
        apart = max(call) < min(scan) or max(scan) < min(call)
        return "차이 없음 (범위가 겹침)" if not apart else "scan이 빠름" if max(scan) < min(call) else "call이 빠름"

    print("| 구성 | 간격(초) | 모드 | 바퀴 | 시작 | 규칙 단계 p50 | p90 | 검증기 단계 p50 | p90 | 호출 전체 p50 | p90 | 다음 gitleaks를 부른 시각 (검사 끝 기준, p50) | 시작 전 CPU | 오류 난 호출 |\n" + "|---" * 14 + "|")
    for row in rows:
        spec = row["spec"]
        mark = " (표시: 5% 초과)" if spec["load"]["marked"] else ""
        stage = row["verifier_stage"]
        print(f"| {kind(spec)} | {spec['pause']} | {spec['refill']} | {spec['round']} | {row['started']} | {row['rule_stage']['p50']} | {row['rule_stage']['p90']} | "
              f"{stage.get('p50', '-')} | {stage.get('p90', '-')} | {row['every']['p50']} | {row['every']['p90']} | {row['asked_after_scan_end']['p50']:+.1f} | "
              f"{spec['load']['cpu_percent']}%{mark} | {row['scans_with_errors']} |")
    print("\n| 구성 | 간격(초) | 구간 | call (세 번) | scan (세 번) | 판정 |\n|---|---|---|---|---|---|")
    groups = [("verifier", 0.5, (("rule_stage_with", "p50", "규칙 단계 p50 (검증기 돈 호출)"), ("rule_stage_with", "p90", "규칙 단계 p90 (검증기 돈 호출)"),
                                 ("verifier_stage", "p50", "검증기 단계 p50"), ("verifier_stage", "p90", "검증기 단계 p90"),
                                 ("with_verifier", "p50", "호출 전체 p50 (검증기 돈 호출)"), ("with_verifier", "p90", "호출 전체 p90 (검증기 돈 호출)"),
                                 ("every", "p50", "호출 전체 p50 (모든 호출)"), ("every", "p90", "호출 전체 p90 (모든 호출)"))),
              ("default", 0.5, (("every", "p50", "호출 전체 p50"), ("every", "p90", "호출 전체 p90")))]
    groups += [("verifier", pause, (("rule_stage", "p50", "규칙 단계 p50"), ("rule_stage", "p90", "규칙 단계 p90"), ("verifier_stage", "p50", "검증기 단계 p50"),
                                    ("every", "p50", "호출 전체 p50"), ("every", "p90", "호출 전체 p90"))) for pause in PAUSES]
    for name, pause, parts in groups:
        for part, point, label in parts:
            call, scan = pick(f"{name}-call-{pause}", part, point), pick(f"{name}-scan-{pause}", part, point)
            print(f"| {'검증기 켬' if name == 'verifier' else '기본 구성'} | {pause} | {label} | {' · '.join(map(str, call))} | {' · '.join(map(str, scan))} | {verdict(call, scan)} |")
    for name in ("verifier", "default"):
        same = [row for row in rows if row["spec"]["setting"].startswith(name)]
        base = [scan["where"] for scan in same[0]["scans"]]
        print(f"\n{name}: findings가 첫 칸과 다른 글:", {row["label"]: sum(a != b["where"] for a, b in zip(base, row["scans"])) for row in same})
    print("모드:", {row["label"]: row["gitleaks"]["refill"] for row in rows})
    print(json.dumps({key: rows[0][key] for key in ("adapters", "candidate_policy", "torch_threads", "cores")}, ensure_ascii=False))
    print(json.dumps({key: rows[2][key] for key in ("adapters", "candidate_policy")}, ensure_ascii=False))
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
