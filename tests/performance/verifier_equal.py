"""The verifier's latency on PyTorch and on fp32 ONNX with everything but the backend made the same.

verifier_bench.py compared PyTorch on eight threads with ONNX on two threads or on onnxruntime's default, so the two had
different resources. Here a cell is one process holding one model, and both backends get the same thread count, the
same cores (the performance cores), the same input tensors and, where it can be set, the same way of waiting for work.

    python tests/performance/verifier_equal.py stage0    # cores, torch's threading, attention, what onnxruntime's optimizer did
    python tests/performance/verifier_equal.py tensors   # tokenizes and batches the recorded calls once; reference scores
    python tests/performance/verifier_equal.py waiting   # CPU time each backend burns while idle, by waiting setting
    python tests/performance/verifier_equal.py main      # 2 backends x 1, 2, 4 threads x 2, in the order A B A B
    python tests/performance/verifier_equal.py aux       # no pause, sleeping waits, unbound, the product's setting, next to the detectors
    python tests/performance/verifier_equal.py grid      # main's cells again with no pause between calls
    python tests/performance/verifier_equal.py report    # the tables, as markdown

Needs what verifier_bench.py needs, after its `export` and `candidates` steps. Results stay in
.runtime/verifier-bench/equal (git-ignored) and hold timings, shapes and scores only, never text.

Each timed round is two measurements PAUSE seconds apart: the model's forward pass alone on the saved tensors, and the
whole verifier call (records, tokenizer, forward pass, softmax) on the recorded call those tensors came from.
"""

from __future__ import annotations

import collections
import ctypes
import inspect
import json
import os
import platform
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ml_bench  # noqa: E402
import verifier_bench as vb  # noqa: E402  (neither imports torch when loaded: thread settings come first)

OUT = vb.OUT / "equal"
WARMUP, CALLS, PAUSE = 20, 100, 0.5
THREADS = (1, 2, 4)
BACKENDS = {"pt": "PyTorch", "onnx": "ONNX fp32"}
BUSY_LIMIT, BUSY_WAIT, BUSY_WINDOW = 5.0, 30, 5.0  # percent of all cores, seconds to wait before a second look, seconds measured
THREAD_ENV = ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "KMP_BLOCKTIME", "OMP_WAIT_POLICY")


def save(name: str, value: Any) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{name}.json").write_text(json.dumps(value, indent=1, ensure_ascii=False), encoding="utf-8")


def load(name: str) -> Any:
    return json.loads((OUT / f"{name}.json").read_text(encoding="utf-8"))


# ---- the machine -----------------------------------------------------------------------------------------------------

def cpu_sets() -> list[dict[str, int]]:
    """Windows' own list of logical processors with each one's efficiency class (GetSystemCpuSetInformation): on a
    hybrid CPU the performance cores have the higher class."""
    if platform.system() != "Windows":
        return []

    class CpuSet(ctypes.Structure):
        _fields_ = [("Size", ctypes.c_ulong), ("Type", ctypes.c_ulong), ("Id", ctypes.c_ulong), ("Group", ctypes.c_ushort),
                    ("LogicalProcessorIndex", ctypes.c_ubyte), ("CoreIndex", ctypes.c_ubyte), ("LastLevelCacheIndex", ctypes.c_ubyte),
                    ("NumaNodeIndex", ctypes.c_ubyte), ("EfficiencyClass", ctypes.c_ubyte), ("AllFlags", ctypes.c_ubyte),
                    ("Reserved", ctypes.c_ulong), ("AllocationTag", ctypes.c_ulonglong)]

    kernel = ctypes.windll.kernel32
    needed = ctypes.c_ulong(0)
    kernel.GetSystemCpuSetInformation(None, 0, ctypes.byref(needed), None, 0)
    buffer = ctypes.create_string_buffer(needed.value)
    if not kernel.GetSystemCpuSetInformation(buffer, needed, ctypes.byref(needed), None, 0):
        raise SystemExit("GetSystemCpuSetInformation failed")
    out, offset = [], 0
    while offset < needed.value:
        item = CpuSet.from_buffer(buffer, offset)
        out.append({"logical": item.LogicalProcessorIndex, "core": item.CoreIndex, "efficiency_class": item.EfficiencyClass,
                    "last_level_cache": item.LastLevelCacheIndex})
        offset += item.Size
    return out


def performance_cores() -> list[int]:
    sets = cpu_sets()
    top = max((row["efficiency_class"] for row in sets), default=0)
    return sorted(row["logical"] for row in sets if row["efficiency_class"] == top)


def affinity(cores: list[int] | None = None) -> list[int] | None:
    """Binds this process (and the processes it starts) to ``cores`` when given; returns the cores it may run on."""
    if platform.system() != "Windows":
        return None
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    kernel.SetProcessAffinityMask.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    kernel.GetProcessAffinityMask.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_size_t)]
    handle = kernel.GetCurrentProcess()
    if cores and not kernel.SetProcessAffinityMask(handle, sum(1 << core for core in cores)):
        raise SystemExit("SetProcessAffinityMask failed")
    mine, system = ctypes.c_size_t(0), ctypes.c_size_t(0)
    kernel.GetProcessAffinityMask(handle, ctypes.byref(mine), ctypes.byref(system))
    return [core for core in range(64) if mine.value >> core & 1]


def busy_percent(seconds: float = BUSY_WINDOW) -> float | None:
    """How busy all cores were over ``seconds``, from the system's idle time (GetSystemTimes)."""
    if platform.system() != "Windows":
        return None

    def read() -> list[int]:
        times = [ctypes.c_ulonglong(0) for _ in range(3)]  # idle, kernel (idle included), user; FILETIME is 64 bits
        ctypes.windll.kernel32.GetSystemTimes(*(ctypes.byref(item) for item in times))
        return [item.value for item in times]

    before = read()
    time.sleep(seconds)
    idle, kernel, user = (b - a for a, b in zip(before, read()))
    return round(100 * (1 - idle / (kernel + user)), 1)


def settle() -> dict[str, Any]:
    """The load before a cell: above BUSY_LIMIT, wait BUSY_WAIT seconds and look once more; still above, the cell is marked."""
    first = busy_percent()
    if first is None or first <= BUSY_LIMIT:
        return {"cpu_percent": first, "marked": False}
    time.sleep(BUSY_WAIT)
    second = busy_percent()
    return {"cpu_percent": second, "first_look": first, "marked": second > BUSY_LIMIT}


def keep_awake() -> None:
    """Asks Windows not to sleep while this process runs (the power plan itself is not changed)."""
    if platform.system() == "Windows":
        ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | 0x00000001)  # ES_CONTINUOUS | ES_SYSTEM_REQUIRED


# ---- one cell --------------------------------------------------------------------------------------------------------

def cell_spec(backend: str, threads: int | None, **changes: Any) -> dict[str, Any]:
    """threads None: torch as the product leaves it (all logical cores, nothing set). wait "default": neither runtime
    told how to wait; "sleep": both told to sleep at once (KMP_BLOCKTIME=0, session.intra_op.allow_spinning=0)."""
    return {"backend": backend, "threads": threads, "bind": True, "wait": "default", "pause": PAUSE, "busy": False,
            "warmup": WARMUP, "calls": CALLS, **changes}


def child_env(spec: dict[str, Any]) -> dict[str, str]:
    """Thread settings are in the environment before the child's Python starts, so before torch is imported."""
    env = {name: value for name, value in os.environ.items() if name not in THREAD_ENV}
    if spec["threads"]:
        env["OMP_NUM_THREADS"] = env["MKL_NUM_THREADS"] = str(spec["threads"])
    if spec["wait"] == "sleep":
        env["KMP_BLOCKTIME"] = "0"
    return env


class Session(vb.OnnxModel):
    """The exported model with every onnxruntime setting that matters here written out."""

    def __init__(self, path: Path, threads: int, sleep: bool) -> None:
        import onnxruntime as ort
        options = ort.SessionOptions()
        options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        options.intra_op_num_threads = threads
        options.inter_op_num_threads = 1
        if sleep:
            options.add_session_config_entry("session.intra_op.allow_spinning", "0")
            options.add_session_config_entry("session.inter_op.allow_spinning", "0")
        self.session = ort.InferenceSession(str(path), options, providers=["CPUExecutionProvider"])
        self.intra_op_threads = threads


def build(spec: dict[str, Any]) -> Any:
    if spec["backend"] == "pt":
        return vb.build("pt", None)
    source = str(vb.model_src())
    if source not in sys.path:
        sys.path.insert(0, source)
    from privai_model.inference import predict
    from privai_model.verifier.runtime import CandidateVerifier
    with mock.patch.object(predict, "load_checkpoint", return_value=Session(vb.onnx_file(), spec["threads"], spec["wait"] == "sleep")):
        return CandidateVerifier(vb.bundle_dir(), device="cpu")


def prepare(spec: dict[str, Any]) -> tuple[Any, Any, list[int] | None]:
    """Cores, then torch's threads, then the model: the order a cell needs."""
    cores = affinity(performance_cores() if spec["bind"] else None)
    import torch
    if spec["threads"]:
        torch.set_num_threads(spec["threads"])
        torch.set_num_interop_threads(1)
    return torch, build(spec), cores


def forward_only(torch: Any, model: Any, batches: list[dict[str, Any]]) -> None:
    with torch.inference_mode():  # as predict_examples calls it
        for batch in batches:
            model(**batch).logits


def timed(work: Any, busy: Any) -> tuple[float, Any]:
    background = threading.Thread(target=busy) if busy else None
    if background:
        background.start()
    started = time.perf_counter()
    out = work()
    elapsed = (time.perf_counter() - started) * 1000
    if background:
        background.join()
    return elapsed, out


def same_scores(scores: list[float]) -> dict[str, Any]:
    reference = load("reference")
    differences = [abs(a - b) for a, b in zip(reference["scores"], scores)]
    return {"candidates": len(scores), "max_abs_difference": max(differences),
            "different_decisions": {target: sum((a >= threshold) != (b >= threshold) for a, b in zip(reference["scores"], scores))
                                    for target, threshold in reference["thresholds"].items()}}


def run_cell(text: str) -> None:
    spec = json.loads(text)
    started = time.perf_counter()
    torch, verifier, cores = prepare(spec)
    model = verifier.bundle.model
    verifier.bundle.model = inside = vb.Timed(model)
    calls = vb.load("calls")
    tensors = torch.load(OUT / "tensors.pt")
    busy = None
    if spec["busy"]:
        fast = vb.rule_detector("union")
        large = ml_bench.make_text(ml_bench.corpus(), 20480, False, 1)
        fast.scan(large, vb.SOURCE)
        busy = lambda: fast.scan(large, vb.SOURCE)  # noqa: E731
    row: dict[str, Any] = {"label": spec["label"], "spec": spec, "cores": cores, "torch_threads": torch.get_num_threads(),
                           "torch_interop_threads": torch.get_num_interop_threads(), "env": {name: os.environ.get(name) for name in THREAD_ENV},
                           "load_s": round(time.perf_counter() - started, 1), "started": time.strftime("%H:%M:%S"), "power_before": vb.power()}
    forward, total, forward_in_call, scores = [], [], [], {}
    cpu, wall = time.process_time(), time.perf_counter()
    for index in range(spec["warmup"] + spec["calls"]):
        call = calls[index]
        alone, _ = timed(lambda: forward_only(torch, model, tensors[index]), busy)
        time.sleep(spec["pause"])
        inside.ms = 0.0
        whole, scores[index] = timed(lambda: verifier.score(call["text"], call["source"], call["candidates"]), busy)
        time.sleep(spec["pause"])
        if index >= spec["warmup"]:
            forward.append(alone)
            total.append(whole)
            forward_in_call.append(inside.ms)
    row["cpu_s_per_wall_s"] = round((time.process_time() - cpu) / (time.perf_counter() - wall), 2)
    row["power_after"] = vb.power()
    for index, call in enumerate(calls):  # the calls the timed part did not reach, so that every candidate is scored in every cell
        if index not in scores:
            scores[index] = verifier.score(call["text"], call["source"], call["candidates"])
    row.update(forward=vb.percentiles(forward), total=vb.percentiles(total), forward_in_call=vb.percentiles(forward_in_call),
               identity=same_scores([score for index in range(len(calls)) for score in scores[index]]),
               forward_ms=[round(ms, 1) for ms in forward], total_ms=[round(ms, 1) for ms in total])
    save(f"cell-{spec['label']}", row)
    print(spec["label"], row["started"], "cores", cores, "threads", row["torch_threads"], "cpu before", spec["load"],
          "forward", row["forward"], "total", row["total"], "identity", row["identity"], flush=True)


def launch(label: str, spec: dict[str, Any]) -> dict[str, Any]:
    spec = {**spec, "label": label, "load": settle()}
    subprocess.run([sys.executable, str(Path(__file__).resolve()), "cell", json.dumps(spec)], check=True, env=child_env(spec), stdin=subprocess.DEVNULL)
    return load(f"cell-{label}")


# ---- stage 0 ---------------------------------------------------------------------------------------------------------

def stage0() -> None:
    import onnx
    import onnxruntime as ort
    import torch
    sets = cpu_sets()
    found: dict[str, Any] = {"cpu_sets": sets, "performance_cores": performance_cores(),
                             "efficiency_cores": sorted(row["logical"] for row in sets if row["logical"] not in performance_cores()),
                             "torch_parallel_info": torch.__config__.parallel_info().strip().splitlines(),
                             "torch_openmp_library": sorted(path.name for path in (Path(torch.__file__).parent / "lib").glob("*omp*")),
                             "env": {name: os.environ.get(name) for name in THREAD_ENV}}
    verifier = vb.build("pt", None)
    model = verifier.bundle.model
    sys.path.insert(0, str(vb.model_src()))
    from privai_model.modeling import model as loader
    found["attention"] = {"class": type(model).__name__, "pytorch": model.config._attn_implementation,
                          "loader_default": str(inspect.signature(loader.load_checkpoint).parameters["attention_implementation"].default),
                          "layers": model.config.num_hidden_layers, "reference_compile_before_first_call": model.config.reference_compile}
    sample = verifier.bundle.tokenizer(["one row"], return_tensors="pt")
    with torch.inference_mode():
        model(**sample)
    found["attention"]["reference_compile_after_first_call"] = model.config.reference_compile
    count = lambda path: collections.Counter(f"{node.domain}:{node.op_type}" if node.domain else node.op_type  # noqa: E731
                                             for node in onnx.load(str(path), load_external_data=False).graph.node)
    exported = count(vb.onnx_file())
    found["attention"]["exported_graph"] = {name: exported[name] for name in ("Softmax", "MatMul", "Attention", "com.microsoft:Attention") if exported[name]}
    options = ort.SessionOptions()
    found["onnxruntime"] = {"version": ort.__version__, "default_level": str(options.graph_optimization_level), "default_mode": str(options.execution_mode),
                            "default_intra_op": options.intra_op_num_threads, "default_inter_op": options.inter_op_num_threads}
    levels = {}
    for level in ("ORT_DISABLE_ALL", "ORT_ENABLE_BASIC", "ORT_ENABLE_EXTENDED", "ORT_ENABLE_ALL"):
        options = ort.SessionOptions()
        options.graph_optimization_level = getattr(ort.GraphOptimizationLevel, level)
        options.log_severity_level = 3
        target = vb.onnx_file().with_name(f"optimized-{level}.onnx")
        options.optimized_model_filepath = str(target)
        ort.InferenceSession(str(vb.onnx_file()), options, providers=["CPUExecutionProvider"])
        ops = count(target)
        levels[level] = {"nodes": sum(ops.values()), "ops": dict(ops.most_common())}
        for leftover in target.parent.glob(f"{target.name}*"):
            leftover.unlink()
    found["onnxruntime"]["exported_nodes"] = sum(exported.values())
    found["onnxruntime"]["levels"] = levels
    save("stage0", found)
    print(json.dumps({**found, "onnxruntime": {**found["onnxruntime"], "levels": {level: row["nodes"] for level, row in levels.items()}}}, indent=1))
    off, on = levels["ORT_DISABLE_ALL"]["ops"], levels["ORT_ENABLE_ALL"]["ops"]
    print("ops changed by ORT_ENABLE_ALL:", {name: (off.get(name, 0), on.get(name, 0)) for name in sorted(set(off) | set(on)) if off.get(name, 0) != on.get(name, 0)})


def tensors() -> None:
    """The recorded calls through the verifier once, as the product would run them, keeping what the model is given."""
    import torch
    verifier = vb.build("pt", None)
    model = verifier.bundle.model

    class Capture:
        def __init__(self) -> None:
            self.batches: list[dict[str, Any]] = []

        def eval(self) -> "Capture":
            return self

        def __call__(self, **batch: Any) -> Any:
            self.batches.append({name: value.clone() for name, value in batch.items()})
            return model(**batch)

    verifier.bundle.model = capture = Capture()
    calls = vb.load("calls")
    kept, scores = [], []
    for call in calls:
        capture.batches = []
        scores.extend(verifier.score(call["text"], call["source"], call["candidates"]))
        kept.append(capture.batches)
    OUT.mkdir(parents=True, exist_ok=True)
    torch.save(kept, OUT / "tensors.pt")
    meta = json.loads((vb.bundle_dir() / "bundle.json").read_text(encoding="utf-8"))
    before = vb.load("identity")
    passes = {target: sum(score >= threshold for score in scores) for target, threshold in meta["thresholds"].items()}
    save("reference", {"scores": scores, "thresholds": meta["thresholds"], "deployment": str(meta["deployment_recall_target"]), "pass": passes,
                       "same_as_identity_step": all(before["rows"][0]["thresholds"][target]["pytorch_pass"] == count for target, count in passes.items())
                       and min(scores) == before["pytorch_scores"]["min"] and max(scores) == before["pytorch_scores"]["max"]})

    def spread(values: list[int]) -> dict[str, int]:
        ordered = sorted(values)
        return {"min": ordered[0], "p50": ordered[len(ordered) // 2], "p90": ordered[int(len(ordered) * 0.9)], "max": ordered[-1]}

    def shapes(batches: list[dict[str, Any]]) -> dict[str, Any]:
        rows = [batch["input_ids"].shape[0] for batch in batches]
        tokens = [batch["input_ids"].shape[1] for batch in batches]
        return {"batches": len(batches), "rows": dict(sorted(collections.Counter(rows).items())), "tokens": spread(tokens),
                "rows_x_tokens": spread([a * b for a, b in zip(rows, tokens)])}

    summary = {"calls": len(calls), "keys": sorted({name for batches in kept for batch in batches for name in batch}),
               "dtype": sorted({str(value.dtype) for batches in kept for batch in batches for value in batch.values()}),
               "batches_per_call": dict(sorted(collections.Counter(len(batches) for batches in kept).items())),
               "all": shapes([batch for batches in kept for batch in batches]),
               "timed": shapes([batch for batches in kept[WARMUP:WARMUP + CALLS] for batch in batches]),
               "padding_share": round(1 - sum(int(batch["attention_mask"].sum()) for batches in kept for batch in batches)
                                      / sum(batch["attention_mask"].numel() for batches in kept for batch in batches), 3),
               "reference_same_as_identity_step": load("reference")["same_as_identity_step"], "reference_pass": passes}
    save("tensors", summary)
    print(json.dumps(summary, indent=1), flush=True)


def waiting_one(text: str) -> None:
    """After a forward pass, how much CPU time the process uses while it only sleeps for a second: threads that spin
    while waiting show here, threads that sleep do not."""
    spec = json.loads(text)
    torch, verifier, cores = prepare(spec)
    model = verifier.bundle.model
    batches = torch.load(OUT / "tensors.pt")[0]
    for _ in range(10):
        forward_only(torch, model, batches)
    burned = []
    for _ in range(7):
        forward_only(torch, model, batches)
        before = time.process_time()
        time.sleep(1.0)
        burned.append(round((time.process_time() - before) * 1000))
    save(f"waiting-{spec['label']}", {"spec": spec, "cores": cores, "idle_cpu_ms_per_second": sorted(burned)})
    print(spec["label"], sorted(burned), flush=True)


def waiting() -> None:
    rows = []
    for threads in (2, 4):
        for wait in ("default", "sleep"):
            for backend in BACKENDS:
                spec = {**cell_spec(backend, threads, wait=wait), "label": f"{backend}-{threads}-{wait}"}
                subprocess.run([sys.executable, str(Path(__file__).resolve()), "waiting-one", json.dumps(spec)], check=True, env=child_env(spec), stdin=subprocess.DEVNULL)
                rows.append(load(f"waiting-{spec['label']}"))
    save("waiting", rows)


# ---- the cells -------------------------------------------------------------------------------------------------------

def main(name: str = "main", **changes: Any) -> None:
    keep_awake()
    rows = []
    for threads in THREADS:
        for run in (1, 2):
            for backend in BACKENDS:
                rows.append(launch(f"{name}-{backend}-{threads}-{run}", cell_spec(backend, threads, **changes)))
    save(name, {"machine": vb.machine(), "performance_cores": performance_cores(), "rows": rows})


def grid() -> None:
    """`aux` runs each backend on its own fastest thread count, which need not be the same number. This is `main`
    with no pause, so that the two backends are also compared on equal threads when calls come one after another."""
    main("grid", pause=0.0)


def fastest() -> dict[str, int]:
    """Per backend, the thread count whose whole call was fastest in `main` (p50, mean of the two runs)."""
    rows = load("main")["rows"]
    mean = lambda backend, threads: sum(row["total"]["p50"] for row in rows if row["spec"]["backend"] == backend and row["spec"]["threads"] == threads) / 2  # noqa: E731
    return {backend: min(THREADS, key=lambda threads: mean(backend, threads)) for backend in BACKENDS}


def aux() -> None:
    keep_awake()
    best = fastest()
    print("fastest thread count:", best, flush=True)
    product = cell_spec("pt", None, bind=False)
    groups = [("continuous", [(backend, cell_spec(backend, best[backend], pause=0.0)) for backend in BACKENDS]),
              ("sleep", [(backend, cell_spec(backend, best[backend], wait="sleep")) for backend in BACKENDS]),
              ("unbound", [(backend, cell_spec(backend, best[backend], bind=False)) for backend in BACKENDS] + [("product", product)]),
              ("detectors", [(backend, cell_spec(backend, best[backend], busy=True)) for backend in BACKENDS] + [("product", {**product, "busy": True})])]
    rows = []
    for group, cells in groups:
        for run in (1, 2):
            for name, spec in cells:
                rows.append({"group": group, "name": name, "run": run, **launch(f"aux-{group}-{name}-{run}", spec)})
    save("aux", {"fastest": best, "rows": rows})


def smoke() -> None:
    for name, spec in (("pt", cell_spec("pt", 2, warmup=2, calls=4)), ("onnx", cell_spec("onnx", 2, warmup=2, calls=4, wait="sleep")),
                       ("product", cell_spec("pt", None, bind=False, busy=True, warmup=2, calls=4))):
        row = launch(f"smoke-{name}", spec)
        print({key: row[key] for key in ("cores", "torch_threads", "torch_interop_threads", "env", "cpu_s_per_wall_s", "forward_in_call")}, flush=True)


# ---- report ----------------------------------------------------------------------------------------------------------

def verdict(first: list[float], second: list[float]) -> tuple[float, list[float], str]:
    """first, second: one backend's two runs each. Noise is the larger gap between two runs of the same cell. The
    backends differ only when both pairs (run 1 against run 1, run 2 against run 2) point the same way and each gap is
    larger than the noise."""
    noise = max(abs(first[0] - first[1]), abs(second[0] - second[1]))
    gaps = [second[0] - first[0], second[1] - first[1]]
    differ = (gaps[0] > 0) == (gaps[1] > 0) and min(abs(gap) for gap in gaps) > noise
    return noise, gaps, ("차이 없음" if not differ else "ONNX가 빠름" if gaps[0] < 0 else "PyTorch가 빠름")


def describe(row: dict[str, Any]) -> str:
    spec = row["spec"]
    threads = f"스레드 {spec['threads']}" if spec["threads"] else f"스레드 {row['torch_threads']} (제품 설정)"
    return f"{BACKENDS[spec['backend']]}, {threads}"


def cells(row: dict[str, Any]) -> str:
    load_ = row["spec"]["load"]
    mark = " (표시: 5% 초과)" if load_["marked"] else ""
    same = row["identity"]
    return (f"{row['forward']['p50']} | {row['forward']['p90']} | {row['total']['p50']} | {row['total']['p90']} | {load_['cpu_percent']}%{mark} | "
            f"{' / '.join(str(count) for count in same['different_decisions'].values())} | {same['max_abs_difference']:.1e}")


def by_threads(rows: list[dict[str, Any]], head: str) -> None:
    print(f"| 스레드 | 순서 | 백엔드 | 시작 | {head} |\n|---|---|---|---|---|---|---|---|---|---|---|")
    for row in rows:
        print(f"| {row['spec']['threads']} | {row['label'].rsplit('-', 1)[1]}번 | {BACKENDS[row['spec']['backend']]} | {row['started']} | {cells(row)} |")
    print("\n| 스레드 | 구간 | PyTorch 1번·2번 | ONNX 1번·2번 | 흔들림 | ONNX − PyTorch (1번, 2번) | 판정 |\n|---|---|---|---|---|---|---|")
    for threads in THREADS:
        for part, label in (("forward", "forward"), ("total", "전체")):
            for point in ("p50", "p90"):
                pick = lambda backend: [row[part][point] for row in rows if row["spec"]["backend"] == backend and row["spec"]["threads"] == threads]  # noqa: E731
                noise, gaps, word = verdict(pick("pt"), pick("onnx"))
                print(f"| {threads} | {label} {point} | {' · '.join(map(str, pick('pt')))} | {' · '.join(map(str, pick('onnx')))} | {noise:.1f} | "
                      f"{gaps[0]:+.1f}, {gaps[1]:+.1f} | {word} |")


def report() -> None:
    measured = load("main")
    head = "forward p50 | forward p90 | 전체 p50 | 전체 p90 | 시작 전 CPU | 판정이 다른 후보 | 점수 차이 최댓값"
    by_threads(measured["rows"], head)
    if (OUT / "grid.json").is_file():
        print("\n쉬는 시간 없이, 같은 스레드 수:\n")
        by_threads(load("grid")["rows"], head)
    if (OUT / "aux.json").is_file():
        extra = load("aux")
        print(f"\n가장 빨랐던 스레드 수: {extra['fastest']}\n")
        print(f"| 측정 | 순서 | 설정 | 시작 | {head} |\n|---|---|---|---|---|---|---|---|---|---|---|")
        for row in extra["rows"]:
            print(f"| {row['group']} | {row['run']}번 | {describe(row)} | {row['started']} | {cells(row)} |")
        print("\n| 측정 | 구간 | PyTorch 1번·2번 | ONNX 1번·2번 | 흔들림 | ONNX − PyTorch (1번, 2번) | 판정 |\n|---|---|---|---|---|---|---|")
        for group in dict.fromkeys(row["group"] for row in extra["rows"]):
            for part, label in (("forward", "forward"), ("total", "전체")):
                pick = lambda name: [row[part]["p50"] for row in extra["rows"] if row["group"] == group and row["name"] == name]  # noqa: E731
                noise, gaps, word = verdict(pick("pt"), pick("onnx"))
                print(f"| {group} | {label} p50 | {' · '.join(map(str, pick('pt')))} | {' · '.join(map(str, pick('onnx')))} | {noise:.1f} | {gaps[0]:+.1f}, {gaps[1]:+.1f} | {word} |")
    print("\n" + json.dumps(measured["machine"], ensure_ascii=False, indent=1))


if __name__ == "__main__":
    step = sys.argv[1] if len(sys.argv) > 1 else ""
    steps = {"stage0": stage0, "tensors": tensors, "waiting": waiting, "main": main, "aux": aux, "grid": grid, "smoke": smoke, "report": report}
    if step == "cell":
        run_cell(sys.argv[2])
    elif step == "waiting-one":
        waiting_one(sys.argv[2])
    elif step in steps:
        steps[step]()
    else:
        raise SystemExit(__doc__)
