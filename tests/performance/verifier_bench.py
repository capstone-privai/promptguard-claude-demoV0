"""What the back-end verifier costs per call on PyTorch and on fp32 ONNX, and whether the two give the same answer.

Measurement only: nothing here changes the detector. The exported model, the recorded calls and the results stay in
.runtime/verifier-bench (git-ignored). Texts are synthetic lines inside tool-output-like text built from this
repository (ml_bench.corpus); only counts, scores' differences and timings are printed.

    python tests/performance/verifier_bench.py model-src [REV]  # promptguard-model's src at REV (default origin/main), copied out of git
    python tests/performance/verifier_bench.py export           # fp32 ONNX, no quantization
    python tests/performance/verifier_bench.py candidates       # the calls the ensemble makes to the verifier on synthetic texts
    python tests/performance/verifier_bench.py identity         # PyTorch and ONNX scores and decisions on those candidates
    python tests/performance/verifier_bench.py latency          # one verifier call, per backend, alone and next to the other detectors
    python tests/performance/verifier_bench.py paired           # the same calls on the three backends in turn, and the forward pass's share
    python tests/performance/verifier_bench.py repeat           # PyTorch and ONNX with two threads, alone, twice each in turn
    python tests/performance/verifier_bench.py report           # the tables, as markdown

Needs: PG_VERIFIER_BUNDLE (the verifier bundle folder), gitleaks on PATH, promptguard-model next to this repository
(only its git objects are read: `model-src` copies src/ of a commit into .runtime, so a checkout that is behind main
is left as it is; PG_BENCH_MODEL_SRC names another src/ folder instead), and on PYTHONPATH what the verifier runtime
imports (scikit-learn) and, for `export`, onnx.

The verifier is called the way the detector calls it: CandidateVerifier.score(text, source, ambiguous candidates), one
call per scanned text. The ONNX backend is the same CandidateVerifier with only the model's forward pass replaced, so
the candidate records, the tokenizer, the batching (8) and the softmax are the code the product runs.
"""

from __future__ import annotations

import ctypes
import io
import json
import math
import os
import platform
import random
import subprocess
import sys
import tarfile
import threading
import time
import types
from pathlib import Path
from typing import Any
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MODEL_REPO = ROOT.parent / "promptguard-model"
OUT = ROOT / ".runtime" / "verifier-bench"
SOURCE = "tool_result"
WARMUP, CALLS, PAUSE = 20, 200, 0.5
# name: (backend, ONNX intra-op threads; None leaves onnxruntime's SessionOptions as they are)
BACKENDS = {"pytorch": ("pt", None), "onnx-default": ("onnx", None), "onnx-2": ("onnx", 2)}
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "src" / "detector"))

import ml_bench  # noqa: E402  (corpus, make_text: the tool-output-like text of PR #19's measurement)


# ---- setup -----------------------------------------------------------------------------------------------------------

def bundle_dir() -> Path:
    value = os.environ.get("PG_VERIFIER_BUNDLE")
    if not value:
        raise SystemExit("PG_VERIFIER_BUNDLE is not set (the verifier bundle folder)")
    path = Path(value).resolve()
    if not (path / "bundle.json").is_file():
        raise SystemExit(f"no bundle.json in {path.name}")
    return path


def model_src() -> Path:
    """The src/ folder privai_model is imported from: PG_BENCH_MODEL_SRC, else what `model-src` copied out, else the
    checkout next to this repository."""
    named = os.environ.get("PG_BENCH_MODEL_SRC")
    pointer = OUT / "model-src.txt"
    path = Path(named) if named else Path(pointer.read_text(encoding="utf-8").strip()) if pointer.is_file() else MODEL_REPO / "src"
    if not (path / "privai_model" / "verifier" / "runtime.py").is_file():
        raise SystemExit(f"{path} has no privai_model/verifier/runtime.py: run `model-src` or set PG_BENCH_MODEL_SRC")
    return path


def copy_model_src(revision: str = "origin/main") -> None:
    """src/ of promptguard-model at a commit, read from its git objects: the checkout and its LFS files are untouched."""
    commit = subprocess.run(["git", "-C", str(MODEL_REPO), "rev-parse", "--short", revision], capture_output=True, check=True, text=True).stdout.strip()
    target = OUT / f"model-src-{commit}"
    target.mkdir(parents=True, exist_ok=True)
    archive = subprocess.run(["git", "-C", str(MODEL_REPO), "archive", "--format=tar", commit, "src"], capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(target, filter="data")
    (OUT / "model-src.txt").write_text(str(target / "src"), encoding="utf-8")
    print(f"promptguard-model {commit}: src copied to .runtime/verifier-bench/{target.name}/src", flush=True)


def bundle_label() -> str:
    """A name for the bundle without its path: its folder, and the folder above it when that says more ("model")."""
    path = bundle_dir()
    return f"{path.parent.name}/{path.name}" if path.name in {"model", "bundle"} else path.name


def onnx_file() -> Path:
    return OUT / "onnx" / bundle_label().replace("/", "-") / "fp32.onnx"


def save(name: str, value: Any) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{name}.json").write_text(json.dumps(value, indent=1, ensure_ascii=False), encoding="utf-8")


def load(name: str) -> Any:
    return json.loads((OUT / f"{name}.json").read_text(encoding="utf-8"))


def power() -> dict[str, Any]:
    """AC or battery, from the operating system (Windows only; elsewhere unknown)."""
    if platform.system() != "Windows":
        return {"ac": None, "battery_percent": None}

    class Status(ctypes.Structure):
        _fields_ = [("ACLineStatus", ctypes.c_byte), ("BatteryFlag", ctypes.c_byte), ("BatteryLifePercent", ctypes.c_byte),
                    ("SystemStatusFlag", ctypes.c_byte), ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]

    status = Status()
    ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(status))
    return {"ac": {0: False, 1: True}.get(status.ACLineStatus), "battery_percent": status.BatteryLifePercent & 0xFF, "power_saver": bool(status.SystemStatusFlag)}


def machine() -> dict[str, Any]:
    import numpy
    import onnxruntime
    import torch
    import transformers
    out: dict[str, Any] = {"platform": platform.platform(), "processor": platform.processor(), "logical_cpus": os.cpu_count(),
                           "python": platform.python_version(), "torch": torch.__version__, "torch_threads": torch.get_num_threads(),
                           "onnxruntime": onnxruntime.__version__, "transformers": transformers.__version__, "numpy": numpy.__version__}
    if platform.system() == "Windows":
        query = ("$c = Get-CimInstance Win32_Processor; $s = Get-CimInstance Win32_ComputerSystem; "
                 "@{cpu=$c.Name; cores=$c.NumberOfCores; logical=$c.NumberOfLogicalProcessors; max_mhz=$c.MaxClockSpeed; "
                 "ram_gb=[math]::Round($s.TotalPhysicalMemory/1GB,1); model=$s.Model; os=(Get-CimInstance Win32_OperatingSystem).Caption; "
                 "power_plan=((powercfg /getactivescheme) -join ' ')} | ConvertTo-Json")
        found = subprocess.run(["powershell", "-NoProfile", "-Command", query], capture_output=True)
        try:
            out.update(json.loads(found.stdout.decode("utf-8", "replace")))
        except ValueError:
            pass
    out["commit"] = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    return out


# ---- backends --------------------------------------------------------------------------------------------------------

def export() -> None:
    import torch
    verifier = build("pt", None)

    class Logits(torch.nn.Module):
        def __init__(self, model: Any) -> None:
            super().__init__()
            self.model = model

        def forward(self, input_ids: Any, attention_mask: Any) -> Any:
            return self.model(input_ids=input_ids, attention_mask=attention_mask).logits

    # Two rows of different length, so that padding and the batch axis are traced.
    sample = verifier.bundle.tokenizer(["export sample text for tracing the graph", "a second, longer row so that padding is traced too, with more tokens"],
                                       padding=True, return_tensors="pt")
    target = onnx_file()
    target.parent.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    torch.onnx.export(Logits(verifier.bundle.model), (sample["input_ids"], sample["attention_mask"]), str(target), dynamo=False, opset_version=18,
                      input_names=["input_ids", "attention_mask"], output_names=["logits"],
                      dynamic_axes={"input_ids": {0: "batch", 1: "tokens"}, "attention_mask": {0: "batch", 1: "tokens"}, "logits": {0: "batch"}})
    model = verifier.bundle.model
    row = {"bundle": bundle_label(), "model_version": verifier.model_version, "class": type(model).__name__,
           "parameters_m": round(sum(p.numel() for p in model.parameters()) / 1e6, 1), "window_size": verifier.bundle.window_size,
           "threshold": verifier.threshold, "exporter": "torch.onnx.export(dynamo=False, opset 18)", "export_s": round(time.perf_counter() - started, 1),
           "fp32_mb": sum(f.stat().st_size for f in target.parent.iterdir()) // 1048576,
           "weights_mb": sum(f.stat().st_size for f in bundle_dir().glob("*.safetensors")) // 1048576}
    save("export", row)
    print(row, flush=True)


class OnnxModel:
    """Stands in for the transformers model inside the verifier's bundle: same call, same output."""

    def __init__(self, path: Path, threads: int | None) -> None:
        import onnxruntime as ort
        options = ort.SessionOptions()
        if threads is not None:
            options.intra_op_num_threads = threads
        self.session = ort.InferenceSession(str(path), options, providers=["CPUExecutionProvider"])
        self.intra_op_threads = options.intra_op_num_threads  # 0: onnxruntime picks (the physical cores)

    def to(self, _device: Any) -> "OnnxModel":
        return self

    def eval(self) -> "OnnxModel":
        return self

    def __call__(self, input_ids: Any, attention_mask: Any, **_unused: Any) -> Any:
        import torch
        logits = self.session.run(None, {"input_ids": input_ids.numpy(), "attention_mask": attention_mask.numpy()})[0]
        return types.SimpleNamespace(logits=torch.from_numpy(logits))


def build(backend: str, threads: int | None) -> Any:
    """privai_model's CandidateVerifier on the bundle, as the detector's verifier stage builds it (cpu, the bundle's
    deployment threshold, batches of 8, three context lines); for "onnx" only the model inside it is the ONNX session."""
    source = str(model_src())
    if source not in sys.path:
        sys.path.insert(0, source)
    from privai_model.inference import predict
    from privai_model.verifier.runtime import CandidateVerifier

    if backend == "pt":
        return CandidateVerifier(bundle_dir(), device="cpu")
    with mock.patch.object(predict, "load_checkpoint", return_value=OnnxModel(onnx_file(), threads)):
        return CandidateVerifier(bundle_dir(), device="cpu")


# ---- candidates ------------------------------------------------------------------------------------------------------

# Lines a coding session's tool output holds, each with one made-up value. Probed one at a time against the rule
# detectors (2026-11-29, main 5013f28): most are strong whatever the value (two detectors agree, or a high-confidence or
# shell-aware rule); a candidate is ambiguous when one detector alone finds it with moderate evidence, which is what a
# short value does on most of these and any value does on pwd=, SSHPASS=, auth:, key=, access_key and credential:.
# The mix is kept as it is so that the verifier sees its candidates inside ordinary text with strong ones around them.
TEMPLATES = (
    "DB_PASSWORD={v}", "password: {v}", 'password = "{v}"', "pwd={v}", "pass: {v}", "passphrase: {v}", "token: {v}",
    "api_key={v}", '  "apiKey": "{v}",', "auth: {v}", "key={v}", "access_key = {v}", "credential: {v}", "db_pass = '{v}'",
    "X-Api-Key: {v}", "Authorization: Bearer {v}", "use this key: {v}", "curl -H 'X-Auth-Token: {v}' https://internal.example/x",
    "export SERVICE_SECRET={v}", "[auth]\nsecret_key = {v}", "set PGPASSWORD={v}", "const cfg = {{ password: '{v}' }}",
    "SSHPASS={v} sshpass -e ssh build-host uptime", "auth ok user=svc token={v} ttl=3600", "tool deploy --password {v} --env staging",
    "postgres://app:{v}@db.internal:5432/orders", "the admin password is {v} until Friday",
)
WORDS = ("Autumn", "Harbor", "Violet", "Maple", "correct", "purple", "silver", "garden", "window")


def synthetic_value(rng: random.Random) -> str:
    pick = lambda n, chars=ml_bench.ALNUM: "".join(rng.choice(chars) for _ in range(n))  # noqa: E731
    style = rng.randrange(8)
    if style < 3:
        return pick(6) if style else pick(6, "0123456789")
    if style == 3:
        return rng.choice(WORDS) + rng.choice(WORDS).lower() + pick(2, "0123456789")
    if style == 4:
        return pick(32, "0123456789abcdef")
    return pick((8, 12, 20)[style - 5])


def texts(count: int = 200) -> list[str]:
    """Tool-output-like text of 600 to 6,000 characters with three to six synthetic lines in it, the same on every run."""
    bodies = ml_bench.corpus()
    out = []
    for index in range(count):
        rng = random.Random(f"verifier-bench:{index}")
        size = (600, 2000, 6000)[index % 3]
        lines = ml_bench.make_text(bodies, size, False, index).split("\n")
        for template in rng.sample(TEMPLATES, rng.randint(3, 6)):
            lines.insert(rng.randrange(0, len(lines) + 1), template.format(v=synthetic_value(rng)))
        out.append("\n".join(lines))
    return out


class Recorder:
    """In the verifier's place while the calls are collected: keeps what the ensemble hands it."""

    threshold = 0.5
    model_version = "recorder"

    def __init__(self, bundle: Any, **_options: Any) -> None:
        self.calls: list[dict[str, Any]] = []

    def score(self, text: str, source: str, candidates: list[dict[str, Any]]) -> list[float]:
        self.calls.append({"text": text, "source": source, "candidates": json.loads(json.dumps(candidates))})
        return [1.0] * len(candidates)


def rule_detector(policy: str) -> Any:
    """The product's detector with the model adapters off (the default): credsweeper, gitleaks, promptguard-rules and
    shell-aware. With "verifier" the stage holds a Recorder, so no model is loaded."""
    from pgdetector import ensemble
    stage = ensemble.VerifierStage
    patched = {"PG_DETECTOR_CANDIDATE_POLICY": policy, "PG_DETECTOR_DISABLE": "ml-v9,ml-span,ml-qwen"}
    with mock.patch.dict(os.environ, patched), mock.patch.object(ensemble, "VerifierStage", lambda options, folder: stage(options, folder, factory=Recorder)):
        os.environ.pop("PG_DETECTOR_ENABLE", None)
        return ensemble.load_detector()


def candidates() -> None:
    bundle_dir()
    detector = rule_detector("verifier")
    names = detector.names
    if "gitleaks" not in names:
        raise SystemExit("gitleaks is not on PATH: the candidates would not be the product's")
    scanned = strong = 0
    for text in texts():
        result = detector.scan(text, SOURCE)
        if not result["ok"]:
            raise SystemExit("a scan failed")
        scanned += 1
        strong += sum(candidate["strength"] == "strong" for candidate in result["candidates"])
    calls = detector.verifier.model.calls
    sizes = sorted(len(call["candidates"]) for call in calls)
    summary = {"adapters": names, "texts": scanned, "texts_with_ambiguous": len(calls), "ambiguous_candidates": sum(sizes), "strong_candidates": strong,
               "per_call": {"min": sizes[0], "median": sizes[len(sizes) // 2], "max": sizes[-1]},
               "text_chars": {"min": min(len(call["text"]) for call in calls), "max": max(len(call["text"]) for call in calls)}}
    save("calls", calls)
    save("candidates", summary)
    print(summary, flush=True)


# ---- identity --------------------------------------------------------------------------------------------------------

def identity() -> None:
    calls = load("calls")
    meta = json.loads((bundle_dir() / "bundle.json").read_text(encoding="utf-8"))
    scores: dict[str, list[float]] = {}
    for name, (backend, threads) in BACKENDS.items():
        verifier = build(backend, threads)
        scores[name] = [score for call in calls for score in verifier.score(call["text"], call["source"], call["candidates"])]
        print(name, len(scores[name]), "scores", flush=True)
        del verifier
    reference = scores["pytorch"]
    rows = []
    for name in ("onnx-default", "onnx-2"):
        differences = [abs(a - b) for a, b in zip(reference, scores[name])]
        row: dict[str, Any] = {"backend": name, "candidates": len(reference), "max_abs_difference": max(differences),
                               "mean_abs_difference": sum(differences) / len(differences), "thresholds": {}}
        for target, threshold in sorted(meta["thresholds"].items()):
            passed = sum(score >= threshold for score in reference)
            row["thresholds"][target] = {"threshold": threshold, "deployment": float(target) == float(meta["deployment_recall_target"]),
                                         "pytorch_pass": passed, "pytorch_reject": len(reference) - passed,
                                         "different_decisions": sum((a >= threshold) != (b >= threshold) for a, b in zip(reference, scores[name])),
                                         "closest_score_to_threshold": min(abs(score - threshold) for score in reference)}
        rows.append(row)
        print(row, flush=True)
    ordered = sorted(reference)
    save("identity", {"rows": rows, "pytorch_scores": {"min": ordered[0], "median": ordered[len(ordered) // 2], "max": ordered[-1],
                                                      "below_0.01": sum(s < 0.01 for s in ordered), "above_0.99": sum(s > 0.99 for s in ordered)}})


# ---- latency ---------------------------------------------------------------------------------------------------------

def percentiles(values: list[float]) -> dict[str, float]:
    ordered = sorted(values)
    rank = lambda q: ordered[max(0, math.ceil(q * len(ordered)) - 1)]  # noqa: E731  (nearest rank)
    return {"p50": round(rank(0.5), 1), "p90": round(rank(0.9), 1), "mean": round(sum(ordered) / len(ordered), 1), "max": round(ordered[-1], 1)}


def run_calls(verifier: Any, calls: list[dict[str, Any]], busy: Any = None, count: int = CALLS) -> list[float]:
    """WARMUP calls, then ``count`` timed ones, PAUSE seconds apart, cycling through the recorded calls in order. With
    ``busy``, each timed call starts while the rule detectors scan a 20 KB tool output in another thread."""
    out = []
    for index in range(WARMUP + count):
        call = calls[index % len(calls)]
        background = threading.Thread(target=busy) if busy else None
        if background:
            background.start()
        started = time.perf_counter()
        verifier.score(call["text"], call["source"], call["candidates"])
        elapsed = (time.perf_counter() - started) * 1000
        if background:
            background.join()
        if index >= WARMUP:
            out.append(elapsed)
        time.sleep(PAUSE)
    return out


def latency_one(name: str) -> None:
    backend, threads = BACKENDS[name]
    calls = load("calls")
    started = time.perf_counter()
    verifier = build(backend, threads)
    row: dict[str, Any] = {"backend": name, "load_s": round(time.perf_counter() - started, 1),
                           "onnx_intra_op_threads": getattr(verifier.bundle.model, "intra_op_threads", None), "power_before": power()}
    row["alone"] = percentiles(run_calls(verifier, calls))
    row["power_between"] = power()
    fast = rule_detector("union")
    large = ml_bench.make_text(ml_bench.corpus(), 20480, False, 1)
    fast.scan(large, SOURCE)
    row["with_detectors"] = percentiles(run_calls(verifier, calls, lambda: fast.scan(large, SOURCE)))
    row["power_after"] = power()
    try:
        import psutil
        row["rss_mb"] = psutil.Process().memory_info().rss // 1048576
    except ImportError:
        pass
    save(f"latency-{name}", row)
    print(row, flush=True)


def latency() -> None:
    """Each backend in its own process, so that one's threads and memory are not there while another is timed."""
    calls = load("calls")
    sizes = sorted(len(call["candidates"]) for call in calls)
    sequence = [len(calls[index % len(calls)]["candidates"]) for index in range(WARMUP, WARMUP + CALLS)]
    for name in BACKENDS:
        subprocess.run([sys.executable, str(Path(__file__).resolve()), "latency-one", name], check=True)
    save("latency", {"machine": machine(), "warmup": WARMUP, "calls": CALLS, "pause_s": PAUSE, "recorded_calls": len(calls),
                     "candidates_per_recorded_call": {"min": sizes[0], "median": sizes[len(sizes) // 2], "max": sizes[-1]},
                     "candidates_in_timed_calls": sum(sequence), "rows": [load(f"latency-{name}") for name in BACKENDS]})


class Timed:
    """Around the model inside a verifier: how much of a call is the forward pass."""

    def __init__(self, model: Any) -> None:
        self.model, self.ms = model, 0.0

    def eval(self) -> "Timed":
        self.model.eval()
        return self

    def __call__(self, **batch: Any) -> Any:
        started = time.perf_counter()
        out = self.model(**batch)
        self.ms += (time.perf_counter() - started) * 1000
        return out


def paired(count: int = 60) -> None:
    """A check on `latency`, whose backends run one after another (heat, battery): the three backends in one process,
    each recorded call given to all three in turn (the order rotates), PAUSE apart. Also the forward pass's share."""
    calls = load("calls")
    verifiers = {name: build(*BACKENDS[name]) for name in BACKENDS}
    for verifier in verifiers.values():
        verifier.bundle.model = Timed(verifier.bundle.model)
        for call in calls[:5]:
            verifier.score(call["text"], call["source"], call["candidates"])
    names = list(BACKENDS)
    total: dict[str, list[float]] = {name: [] for name in names}
    forward: dict[str, list[float]] = {name: [] for name in names}
    # Where in its round a backend ran (0 first): a backend's time may depend on which one ran just before it.
    place: dict[str, list[int]] = {name: [] for name in names}
    before = power()
    for index in range(count):
        call = calls[index % len(calls)]
        for position, name in enumerate(names[index % 3:] + names[:index % 3]):
            verifier = verifiers[name]
            place[name].append(position)
            verifier.bundle.model.ms = 0.0
            started = time.perf_counter()
            verifier.score(call["text"], call["source"], call["candidates"])
            total[name].append((time.perf_counter() - started) * 1000)
            forward[name].append(verifier.bundle.model.ms)
            time.sleep(PAUSE)
    ratio = lambda name: sorted(a / b for a, b in zip(total[name], total["pytorch"]))[count // 2]  # noqa: E731
    result = {"calls": count, "power_before": before, "power_after": power(),
              "rows": [{"backend": name, "total": percentiles(total[name]), "forward": percentiles(forward[name]),
                        "forward_share_of_total": round(sum(forward[name]) / sum(total[name]), 3),
                        "median_ratio_to_pytorch": round(ratio(name), 2),
                        "p50_by_place_in_round": [percentiles([ms for ms, at in zip(total[name], place[name]) if at == position])["p50"] for position in range(3)],
                        "total_ms": [round(ms, 1) for ms in total[name]]} for name in names]}
    save("paired", result)
    for row in result["rows"]:
        print({key: value for key, value in row.items() if key != "total_ms"}, flush=True)
    print(result["power_before"], result["power_after"], flush=True)


def alone_one(name: str, count: str, label: str) -> None:
    verifier = build(*BACKENDS[name])
    row = {"backend": name, "power_before": power(), **percentiles(run_calls(verifier, load("calls"), count=int(count))), "power_after": power()}
    save(f"repeat-{label}", row)
    print(row, flush=True)


def repeat(count: int = 60) -> None:
    """A second check on `latency`: PyTorch and ONNX with two threads, each alone in its own process, twice, in turn
    (A B A B), so that a drift over the half hour `latency` takes would show as the two runs of one backend differing."""
    order = ("onnx-2", "pytorch", "onnx-2", "pytorch")
    for index, name in enumerate(order):
        subprocess.run([sys.executable, str(Path(__file__).resolve()), "alone-one", name, str(count), str(index)], check=True)
    save("repeat", {"calls": count, "warmup": WARMUP, "pause_s": PAUSE, "rows": [load(f"repeat-{index}") for index in range(len(order))]})


# ---- report ----------------------------------------------------------------------------------------------------------

def report() -> None:
    found, same, timed = load("candidates"), load("identity"), load("latency")
    print(f"후보: 글 {found['texts']}개 중 애매한 후보가 있는 글 {found['texts_with_ambiguous']}개, 애매한 후보 {found['ambiguous_candidates']}개 "
          f"(호출당 {found['per_call']['min']}~{found['per_call']['max']}개, 중앙값 {found['per_call']['median']})\n")
    print("| 비교 | 후보 수 | 점수 차이 최댓값 | 점수 차이 평균 | 문턱 | PyTorch 통과 / 기각 | 판정이 다른 후보 |\n|---|---|---|---|---|---|---|")
    for row in same["rows"]:
        for target, cell in row["thresholds"].items():
            label = f"{cell['threshold']:.6g} (recall {target}{', 배포' if cell['deployment'] else ''})"
            print(f"| PyTorch 대 {row['backend']} | {row['candidates']} | {row['max_abs_difference']:.2e} | {row['mean_abs_difference']:.2e} | {label} | "
                  f"{cell['pytorch_pass']} / {cell['pytorch_reject']} | {cell['different_decisions']} |")
    print("\n| 백엔드 | 단독 p50 | 단독 p90 | 탐지기와 함께 p50 | 탐지기와 함께 p90 | 전원 (시작 → 끝) |\n|---|---|---|---|---|---|")
    for row in timed["rows"]:
        state = lambda p: "AC" if p["ac"] else "배터리" if p["ac"] is False else "모름"  # noqa: E731
        print(f"| {row['backend']} | {row['alone']['p50']} ms | {row['alone']['p90']} ms | {row['with_detectors']['p50']} ms | {row['with_detectors']['p90']} ms | "
              f"{state(row['power_before'])} {row['power_before']['battery_percent']}% → {state(row['power_after'])} {row['power_after']['battery_percent']}% |")
    print("\n" + json.dumps(timed["machine"], ensure_ascii=False, indent=1))


if __name__ == "__main__":
    step = sys.argv[1] if len(sys.argv) > 1 else ""
    steps = {"export": export, "candidates": candidates, "identity": identity, "latency": latency, "paired": paired, "repeat": repeat, "report": report}
    if step == "model-src":
        copy_model_src(*sys.argv[2:3])
    elif step == "latency-one":
        latency_one(sys.argv[2])
    elif step == "alone-one":
        alone_one(*sys.argv[2:5])
    elif step in steps:
        steps[step]()
    else:
        raise SystemExit(__doc__)
