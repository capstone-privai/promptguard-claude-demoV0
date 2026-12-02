"""PG_GITLEAKS_REFILL: when the next waiting gitleaks process is started (call: right after the gitleaks call, as
before; scan: after the whole scan, the verifier's verdict included).

Against the real binary (skipped when gitleaks is not installed; set PG_GITLEAKS_BIN when it is not on PATH).
- scan: nothing is started while the stages after gitleaks run (merging, a stub verifier); one is started after the scan
- scan: the scan ending in a verifier error, a verifier timeout or an exception still starts one
- scan: an adapter used without a Detector starts one right after the call
- overlapping scans leave one waiting process and both give the normal result
- call: one is started right after the gitleaks call, as before
- both modes find exactly the same things
Values are synthetic.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "detector"))
sys.path.insert(0, str(ROOT / "scripts" / "latency"))

from pgdetector import ConsensusPolicy, Detector, DetectorAdapter, RawFinding, load_detector  # noqa: E402
from pgdetector.adapters.gitleaks import GitleaksAdapter  # noqa: E402
from pgdetector.verifier import VerifierStage  # noqa: E402
import size_sweep  # noqa: E402

BINARY = os.environ.get("PG_GITLEAKS_BIN") or "gitleaks"
AVAILABLE = shutil.which(BINARY) is not None
CONFIG_DIR = ROOT / "src" / "detector"
GITHUB = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
WEAK = "SyntheticBuildValue_77Q"
TEXT = f"export GITHUB_TOKEN={GITHUB}\nbuild_id={WEAK} done\n"
# Longer than starting a process takes, so a process started at the gitleaks call would be seen by the end of it.
LATER = 0.6


def gitleaks(refill: str | None, prespawn: str = "on") -> GitleaksAdapter:
    env = {"PG_GITLEAKS_PRESPAWN": prespawn, **({"PG_GITLEAKS_REFILL": refill} if refill is not None else {})}
    with mock.patch.dict(os.environ, env):
        if refill is None:
            os.environ.pop("PG_GITLEAKS_REFILL", None)
        return GitleaksAdapter("gitleaks", {"binary": BINARY}, CONFIG_DIR)


def counting(subject: GitleaksAdapter) -> list[subprocess.Popen]:
    spawned: list[subprocess.Popen] = []
    original = subject._spawn

    def spawn() -> subprocess.Popen:
        process = original()
        spawned.append(process)
        return process

    subject._spawn = spawn  # type: ignore[method-assign]
    return spawned


def settle(subject: GitleaksAdapter) -> None:
    """Wait until a process waits and no start is under way."""
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        with subject._lock:
            if subject._idle is not None and not subject._refilling:
                return
        time.sleep(0.02)
    raise AssertionError("no waiting gitleaks process after 10 s")


def waiting(subject: GitleaksAdapter) -> bool:
    with subject._lock:
        return subject._idle is not None or subject._refilling


class Weak(DetectorAdapter):
    """One adapter alone finds WEAK, so the candidate is ambiguous and goes to the verifier."""

    version = "test"

    def __init__(self) -> None:
        super().__init__("weak", {}, ROOT)

    def scan(self, text: str) -> list[RawFinding]:
        start = text.find(WEAK)
        return [RawFinding(start, start + len(WEAK), "PASSWORD", "stub-weak", "moderate")] if start >= 0 else []


class Quiet(DetectorAdapter):
    version = "test"

    def __init__(self) -> None:
        super().__init__("quiet", {}, ROOT)

    def scan(self, text: str) -> list[RawFinding]:
        return []


class SlowVerifier:
    """Stands in for CandidateVerifier: notes how many gitleaks processes had been started when it was called and
    when it is about to answer, LATER seconds on."""

    threshold = 0.5
    model_version = "slow-v0"

    def __init__(self, bundle, device="cpu", recall_target=None, context_lines=3, spawned=None, error=None, delay=LATER) -> None:
        self.spawned, self.error, self.delay = spawned, error, delay
        self.seen: list[tuple[int, int]] = []

    def score(self, text, source, candidates):
        before = len(self.spawned)
        time.sleep(self.delay)
        self.seen.append((before, len(self.spawned)))
        if self.error:
            raise self.error
        return [0.9] * len(candidates)


def verifier_detector(subject: GitleaksAdapter, spawned: list, *, timeout: float | None = None, **model) -> Detector:
    stage = VerifierStage({"bundle": "unused", "timeout_seconds": timeout}, ROOT,
                          factory=lambda bundle, **kw: SlowVerifier(bundle, **kw, spawned=spawned, **model))
    return Detector([subject, Weak(), Quiet()], ConsensusPolicy.parse("majority"), candidate_policy="verifier", verifier=stage)


def untimed(results):
    return [{key: value for key, value in result.items() if not key.endswith("_ms")} for result in results]


@unittest.skipUnless(AVAILABLE, "gitleaks binary not found (set PG_GITLEAKS_BIN)")
class Setting(unittest.TestCase):
    def test_default_is_call(self) -> None:
        subject = gitleaks(None)
        try:
            self.assertEqual(subject.refill, "call")
        finally:
            subject.close()

    def test_scan_is_read_from_the_environment(self) -> None:
        subject = gitleaks("scan")
        try:
            self.assertEqual(subject.refill, "scan")
            self.assertIsNotNone(subject._idle, "a process waits from the start in either mode")
        finally:
            subject.close()

    def test_another_value_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            gitleaks("later")

    def test_the_detector_reports_the_mode_for_the_mod_and_guard_comparison(self) -> None:
        for mode in ("call", "scan"):
            with mock.patch.dict(os.environ, {"PG_GITLEAKS_REFILL": mode, "PG_GITLEAKS_BIN": shutil.which(BINARY)}):
                detector = load_detector()
            try:
                self.assertEqual(detector.describe()["model_settings"]["PG_GITLEAKS_REFILL"], mode)
            finally:
                for each in detector.adapters:
                    if isinstance(each, GitleaksAdapter):
                        each.close()


@unittest.skipUnless(AVAILABLE, "gitleaks binary not found (set PG_GITLEAKS_BIN)")
class ScanMode(unittest.TestCase):
    def setUp(self) -> None:
        self.subject = gitleaks("scan")
        settle(self.subject)
        self.spawned = counting(self.subject)

    def tearDown(self) -> None:
        self.subject.close()

    def test_nothing_is_started_while_the_verifier_runs_and_one_is_started_after_the_scan(self) -> None:
        detector = verifier_detector(self.subject, self.spawned)
        result = detector.scan(TEXT, "tool_output")
        self.assertTrue(result["ok"])
        self.assertEqual(detector.verifier.model.seen, [(0, 0)], "no gitleaks process is started before the verifier answers")
        settle(self.subject)
        self.assertEqual(len(self.spawned), 1)
        self.assertIsNone(self.subject._idle.poll())

    def test_a_verifier_error_still_starts_one(self) -> None:
        detector = verifier_detector(self.subject, self.spawned, error=RuntimeError("synthetic"))
        result = detector.scan(TEXT, "tool_output")
        self.assertEqual(result["errors"], ["ADAPTER_FAILURE:verifier"])
        self.assertEqual(detector.verifier.model.seen, [(0, 0)])
        settle(self.subject)
        self.assertEqual(len(self.spawned), 1)

    def test_a_verifier_timeout_still_starts_one(self) -> None:
        detector = verifier_detector(self.subject, self.spawned, timeout=0.2, delay=1.0)
        began = time.monotonic()
        result = detector.scan(TEXT, "tool_output")
        self.assertLess(time.monotonic() - began, 0.9, "the scan gave up on the verifier")
        self.assertEqual(result["errors"], ["ADAPTER_FAILURE:verifier"])
        settle(self.subject)
        self.assertEqual(len(self.spawned), 1)
        time.sleep(1.0)  # the stub answers in the background after the timeout
        self.assertEqual(detector.verifier.model.seen[0][0], 0, "none had been started when the verifier was called")

    def test_a_scan_that_raises_still_starts_one(self) -> None:
        detector = verifier_detector(self.subject, self.spawned)
        seen: list[int] = []

        def broken(*_args, **_kwargs):
            time.sleep(LATER)
            seen.append(len(self.spawned))
            raise RuntimeError("synthetic")

        with mock.patch.object(detector, "candidate_decide", broken), self.assertRaises(RuntimeError):
            detector.scan(TEXT, "tool_output")
        self.assertEqual(seen, [0], "none is started before the scan ends")
        settle(self.subject)
        self.assertEqual(len(self.spawned), 1)

    def test_the_default_configuration_starts_one_at_the_end_of_the_scan(self) -> None:
        # No verifier and no model adapter: the stages after gitleaks are short, and the start still waits for them.
        detector = Detector([self.subject, Weak(), Quiet()], ConsensusPolicy.parse("majority"), candidate_policy="union")
        seen: list[int] = []
        merge = detector.candidate_decide

        def slow(*args, **kwargs):
            time.sleep(LATER)
            seen.append(len(self.spawned))
            return merge(*args, **kwargs)

        with mock.patch.object(detector, "candidate_decide", slow):
            result = detector.scan(TEXT, "tool_output")
        self.assertTrue(result["ok"])
        self.assertEqual(seen, [0])
        settle(self.subject)
        self.assertEqual(len(self.spawned), 1)

    def test_an_adapter_used_alone_starts_one_right_after_the_call(self) -> None:
        self.assertEqual(len(self.subject.scan(TEXT)), 1)
        settle(self.subject)
        self.assertEqual(len(self.spawned), 1)
        self.subject.scan_many([TEXT, TEXT])
        settle(self.subject)
        self.assertEqual(len(self.spawned), 2)

    def test_collect_without_a_scan_starts_one_right_after_the_call(self) -> None:
        detector = Detector([self.subject, Weak(), Quiet()], ConsensusPolicy.parse("majority"), candidate_policy="union")
        detector.collect([TEXT])
        settle(self.subject)
        self.assertEqual(len(self.spawned), 1)

    def test_a_dead_waiting_process_is_replaced_on_the_spot_and_one_is_started_after_the_scan(self) -> None:
        self.subject._idle.kill()
        self.subject._idle.wait(5)
        detector = verifier_detector(self.subject, self.spawned)
        result = detector.scan(TEXT, "tool_output")
        self.assertTrue(result["ok"])
        self.assertEqual(detector.verifier.model.seen, [(1, 1)], "the call started its own; the next one waits for the scan to end")
        settle(self.subject)
        self.assertEqual(len(self.spawned), 2)

    def test_a_scan_with_nothing_for_gitleaks_starts_none(self) -> None:
        detector = Detector([self.subject, Weak(), Quiet()], ConsensusPolicy.parse("majority"), candidate_policy="union")
        waiting_process = self.subject._idle
        detector.scan("   \n", "tool_output")
        time.sleep(LATER)
        self.assertEqual(len(self.spawned), 0)
        self.assertIs(self.subject._idle, waiting_process)

    def test_closing_after_a_scan_leaves_no_process(self) -> None:
        detector = verifier_detector(self.subject, self.spawned, delay=0.0)
        detector.scan(TEXT, "tool_output")
        settle(self.subject)
        self.subject.close()
        time.sleep(0.3)
        self.assertIsNone(self.subject._idle)
        self.assertTrue(all(process.poll() is not None for process in self.spawned))
        detector.scan(TEXT, "tool_output")  # still answers after close, starting its own process
        time.sleep(LATER)
        self.assertFalse(waiting(self.subject), "no new waiting process after close")


@unittest.skipUnless(AVAILABLE, "gitleaks binary not found (set PG_GITLEAKS_BIN)")
class Overlapping(unittest.TestCase):
    def overlapped(self, mode: str) -> None:
        subject = gitleaks(mode)
        try:
            settle(subject)
            spawned = counting(subject)
            detector = verifier_detector(subject, spawned, delay=0.4)
            expected = untimed([detector.scan(TEXT, "tool_output")])[0]
            settle(subject)
            del spawned[:]
            results: list[dict] = []
            go = threading.Barrier(2)

            def run() -> None:
                go.wait()
                results.append(detector.scan(TEXT, "tool_output"))

            threads = [threading.Thread(target=run) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(30)
            self.assertEqual(untimed(results), [expected, expected])
            settle(subject)
            time.sleep(0.5)
            settle(subject)
            still = [process for process in spawned if process.poll() is None]
            self.assertEqual(still, [subject._idle], "one waiting process, and no other gitleaks process left")
            self.assertLessEqual(len(spawned), 3)
        finally:
            subject.close()

    def test_scan_mode(self) -> None:
        self.overlapped("scan")

    def test_call_mode(self) -> None:
        self.overlapped("call")

    def test_scan_mode_a_scan_ending_while_another_runs_starts_one(self) -> None:
        # Under constant overlap the count of running scans may never reach zero; a waiting process must still appear.
        subject = gitleaks("scan")
        try:
            settle(subject)
            spawned = counting(subject)
            subject.scan_started()   # a long scan that has not reached gitleaks yet
            subject.scan_started()   # a short one
            subject.scan(TEXT)
            time.sleep(LATER)
            self.assertEqual(len(spawned), 0)
            subject.scan_finished()  # the short one ends
            settle(subject)
            self.assertEqual(len(spawned), 1)
            subject.scan_finished()
            time.sleep(0.3)
            self.assertEqual(len(spawned), 1, "the waiting process is there already")
        finally:
            subject.close()


@unittest.skipUnless(AVAILABLE, "gitleaks binary not found (set PG_GITLEAKS_BIN)")
class CallMode(unittest.TestCase):
    def test_one_is_started_right_after_the_gitleaks_call_as_before(self) -> None:
        for mode in (None, "call"):
            subject = gitleaks(mode)
            try:
                settle(subject)
                spawned = counting(subject)
                detector = verifier_detector(subject, spawned)
                self.assertTrue(detector.scan(TEXT, "tool_output")["ok"])
                self.assertEqual(detector.verifier.model.seen[0][1], 1, "started while the verifier ran")
                settle(subject)
                self.assertEqual(len(spawned), 1)
            finally:
                subject.close()

    def test_the_scan_marks_change_nothing(self) -> None:
        subject = gitleaks("call")
        try:
            settle(subject)
            spawned = counting(subject)
            subject.scan_started()
            subject.scan(TEXT)
            settle(subject)
            self.assertEqual(len(spawned), 1)
            subject.scan_finished()
            time.sleep(0.3)
            self.assertEqual(len(spawned), 1)
        finally:
            subject.close()

    def test_prespawn_off_ignores_the_setting(self) -> None:
        subject = gitleaks("scan", prespawn="off")
        try:
            spawned = counting(subject)
            detector = verifier_detector(subject, spawned, delay=0.0)
            self.assertTrue(detector.scan(TEXT, "tool_output")["ok"])
            time.sleep(0.3)
            self.assertEqual(len(spawned), 1, "one process per call and none waiting")
            self.assertIsNone(subject._idle)
        finally:
            subject.close()


@unittest.skipUnless(AVAILABLE, "gitleaks binary not found (set PG_GITLEAKS_BIN)")
class SameFindings(unittest.TestCase):
    """call and scan: every detector result is identical."""

    @classmethod
    def setUpClass(cls) -> None:
        groups: list[list[str]] = [[t for t, _ in size_sweep.make_texts(size_sweep.SEED, size)] for size in size_sweep.SIZES_KB]
        fixtures = [p.read_text(encoding="utf-8") for kind in ("positive", "negative") for p in sorted((ROOT / "fixtures" / kind).iterdir())]
        cases = json.loads((ROOT / "tests" / "detector" / "shell_aware_cases.json").read_text(encoding="utf-8"))["cases"]
        cls.groups = groups + [fixtures, [case["text"] for case in cases]]
        cls.detectors = {}
        for mode in ("call", "scan"):
            with mock.patch.dict(os.environ, {"PG_GITLEAKS_REFILL": mode, "PG_GITLEAKS_BIN": shutil.which(BINARY)}):
                cls.detectors[mode] = load_detector()

    @classmethod
    def tearDownClass(cls) -> None:
        for detector in cls.detectors.values():
            for each in detector.adapters:
                if isinstance(each, GitleaksAdapter):
                    each.close()

    def test_the_modes_are_the_ones_asked_for(self) -> None:
        for mode, detector in self.detectors.items():
            found = [each for each in detector.adapters if isinstance(each, GitleaksAdapter)]
            self.assertEqual([each.refill for each in found], [mode])

    def test_detector_results_match(self) -> None:
        compared = 0
        for texts in self.groups:
            items = [(text, "fixture") for text in texts]
            call, scan = self.detectors["call"].scan_many(items), self.detectors["scan"].scan_many(items)
            self.assertEqual(untimed(call), untimed(scan))
            self.assertTrue(all(result["ok"] for result in call + scan))
            compared += sum(len(result["findings"]) for result in call)
            for text in texts[:3]:  # one text per scan too, so later scans take the process started after the previous one
                self.assertEqual(untimed([self.detectors["call"].scan(text, "fixture")]), untimed([self.detectors["scan"].scan(text, "fixture")]))
        self.assertGreater(compared, 100, "the texts hold findings to compare")


if __name__ == "__main__":
    unittest.main()
