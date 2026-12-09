"""The screen's Final Guard card shows the real verdict of the session's requests (guard-audit.jsonl).

The audit file holds no text: a row per request with the decision, the reason, the finding types and the time.
A request carries every event that arrived since the request before it, so those events share its verdict.
Synthetic values only.

    .venv/Scripts/python.exe -m unittest discover -s tests/demo-ui -p "test_*.py"
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "demo-ui"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import live  # noqa: E402
import server  # noqa: E402
from test_live_server import PW_A, TOKEN, LiveCase  # noqa: E402


def row(at: float, decision: str = "allow", **extra) -> dict:
    """One line as the Final Guard writes it (src/guard/final-guard.cjs)."""
    stamp = datetime.fromtimestamp(at, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    base = {"timestamp": stamp, "request_id": "r", "session_hash": "s", "endpoint": "/v1/messages", "body_size": 1000,
            "finding_count": 0, "finding_types": [], "decision": decision, "reason": "FORWARDED" if decision == "allow" else "DETECTOR_FINDINGS",
            "scan_latency_ms": 12.5, "upstream_status": 200 if decision == "allow" else None}
    return {**base, **extra}


def parsed(*rows: dict) -> list[dict]:
    return [live.parse_guard_row(json.dumps(item).encode("utf-8")) for item in rows]


class Verdicts(unittest.TestCase):
    """live.guard_verdicts(events, rows): events are (id, arrival time), rows are parsed audit rows."""

    def test_an_event_takes_the_request_that_follows_it(self):
        verdicts = live.guard_verdicts([(1, 10.0)], parsed(row(11.0)))
        self.assertEqual(verdicts[1]["decision"], "allow")
        self.assertEqual((verdicts[1]["requests"], verdicts[1]["blocked"]), (1, 0))

    def test_every_event_since_the_request_before_shares_the_verdict(self):
        # One turn with three tool outputs is one request.
        rows = parsed(row(11.0), row(13.0, "block", finding_count=2, finding_types=["PASSWORD", "TOKEN"]))
        verdicts = live.guard_verdicts([(1, 10.0), (2, 12.0), (3, 12.1), (4, 12.2)], rows)
        self.assertEqual(verdicts[1]["decision"], "allow")
        for event_id in (2, 3, 4):
            self.assertEqual(verdicts[event_id]["decision"], "block", event_id)
            self.assertEqual(verdicts[event_id]["reason"], "DETECTOR_FINDINGS")
            self.assertEqual(verdicts[event_id]["finding_types"], ["PASSWORD", "TOKEN"])
            self.assertEqual(verdicts[event_id]["finding_count"], 2)

    def test_an_event_with_no_request_after_it_waits(self):
        verdicts = live.guard_verdicts([(1, 10.0), (2, 12.0)], parsed(row(11.0)))
        self.assertEqual(verdicts[1]["decision"], "allow")
        self.assertIsNone(verdicts[2])

    def test_a_request_before_the_first_event_belongs_to_no_event(self):
        verdicts = live.guard_verdicts([(1, 10.0)], parsed(row(9.0, "block")))
        self.assertIsNone(verdicts[1])

    def test_several_requests_before_the_next_event_one_block_is_a_block(self):
        # A side request (a title, a retry) beside the main one: the event was blocked if any of them was.
        verdicts = live.guard_verdicts([(1, 10.0), (2, 20.0)], parsed(row(10.5), row(11.0, "block", finding_count=1, finding_types=["PASSWORD"]), row(21.0)))
        self.assertEqual((verdicts[1]["decision"], verdicts[1]["requests"], verdicts[1]["blocked"]), ("block", 2, 1))
        self.assertEqual((verdicts[2]["decision"], verdicts[2]["requests"], verdicts[2]["blocked"]), ("allow", 1, 0))

    def test_no_events_no_verdicts(self):
        self.assertEqual(live.guard_verdicts([], parsed(row(1.0))), {})

    def test_only_model_requests_with_a_decision_are_rows(self):
        self.assertIsNone(live.parse_guard_row(json.dumps(row(1.0, endpoint="/v1/messages/count_tokens")).encode()))
        self.assertIsNone(live.parse_guard_row(json.dumps(row(1.0, decision="maybe")).encode()))
        self.assertIsNone(live.parse_guard_row(json.dumps({**row(1.0), "timestamp": "yesterday"}).encode()))
        self.assertIsNone(live.parse_guard_row(b"{not json"))
        self.assertIsNone(live.parse_guard_row(b"[1, 2]"))
        kept = live.parse_guard_row(json.dumps(row(1.5, "block", finding_count=1, finding_types=["password", "x" * 300], reason="DETECTOR_FINDINGS")).encode())
        self.assertEqual(kept["at"], 1.5)
        # Only names of the expected shape and length are kept: nothing a row could smuggle onto the screen.
        self.assertEqual(kept["finding_types"], ["PASSWORD"])
        self.assertEqual(set(kept), {"at", "decision", "reason", "finding_types", "finding_count"})


class AuditFile(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name) / "guard-audit.jsonl"

    def tearDown(self):
        self.folder.cleanup()

    def append(self, *rows: dict, partial: str = "") -> None:
        with self.path.open("a", encoding="utf-8", newline="\n") as handle:
            for item in rows:
                handle.write(json.dumps(item) + "\n")
            handle.write(partial)

    def test_rows_from_before_the_server_started_are_skipped(self):
        self.append(row(1.0, "block"))
        audit = live.GuardAudit(self.path)
        self.assertEqual(audit.poll(), [])
        self.append(row(2.0))
        self.assertEqual([item["at"] for item in audit.poll()], [2.0])
        self.assertEqual([item["at"] for item in audit.poll()], [2.0])

    def test_the_file_may_appear_later_and_a_half_written_line_waits(self):
        audit = live.GuardAudit(self.path)
        self.assertEqual(audit.poll(), [])
        line = json.dumps(row(3.0, "block"))
        self.append(row(2.0), partial=line[:40])
        self.assertEqual([item["at"] for item in audit.poll()], [2.0])
        self.append(partial=line[40:] + "\n")
        self.assertEqual([(item["at"], item["decision"]) for item in audit.poll()], [(2.0, "allow"), (3.0, "block")])

    def test_a_file_that_starts_over_is_read_from_its_start(self):
        self.append(row(1.0), row(2.0))
        audit = live.GuardAudit(self.path)
        self.path.write_text(json.dumps(row(5.0)) + "\n", encoding="utf-8", newline="\n")
        self.assertEqual([item["at"] for item in audit.poll()], [5.0])

    def test_where_the_launcher_writes_it(self):
        home = Path(self.folder.name)
        (home / "promptguard.config.json").write_text(json.dumps({"auditPath": ".promptguard/audit"}), encoding="utf-8")
        self.assertEqual(server.guard_audit_file(home, {}), home / ".promptguard" / "audit" / "guard-audit.jsonl")
        elsewhere = home / "elsewhere"
        self.assertEqual(server.guard_audit_file(home, {"PG_AUDIT_PATH": str(elsewhere)}), elsewhere / "guard-audit.jsonl")
        (home / "promptguard.config.json").unlink()
        self.assertEqual(server.guard_audit_file(home, {}), home / ".promptguard" / "audit" / "guard-audit.jsonl")


class ScreenVerdict(LiveCase):
    """GET /api/live/events carries the real verdict of every event it still holds."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.audit = Path(self.folder.name) / "guard-audit.jsonl"
        self.audit.write_text(json.dumps(row(time.time() - 60, "block")) + "\n", encoding="utf-8", newline="\n")
        self._saved = (server.DETECTOR, server.CONFIG)
        server.DETECTOR, server.CONFIG = __import__("test_live_server").FakeDetector(), {"adapters": []}
        self.httpd = server.make_server(0, token=TOKEN, guard_audit=self.audit)
        self.port = self.httpd.server_address[1]
        import threading
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        super().tearDown()
        self.folder.cleanup()

    def request_row(self, decision: str = "allow", **extra) -> None:
        time.sleep(0.01)
        with self.audit.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(row(time.time(), decision, **extra)) + "\n")
        time.sleep(0.01)

    def guards(self) -> dict:
        status, body = self.request("GET", "/api/live/events?after=0")
        self.assertEqual(status, 200)
        self.assertIs(body["guard_audit"], True)
        return body["guards"]

    def test_the_session_s_requests_decide_the_card(self):
        first = self.post_event(kind="prompt", tool=None, title=None, text="DB 연결이 실패하는 원인을 찾아줘")[1]["id"]
        self.assertEqual(self.guards(), {str(first): None})
        self.request_row("allow")
        second = self.post_event(text=f"DB_PASSWORD={PW_A}", title="Read(.env)")[1]["id"]
        third = self.post_event(text="pool: 5", title="Read(config/database.json)")[1]["id"]
        self.request_row("block", finding_count=1, finding_types=["PASSWORD"])
        guards = self.guards()
        self.assertEqual(guards[str(first)]["decision"], "allow")
        self.assertEqual(guards[str(second)], guards[str(third)])
        self.assertEqual((guards[str(second)]["decision"], guards[str(second)]["reason"], guards[str(second)]["finding_types"]), ("block", "DETECTOR_FINDINGS", ["PASSWORD"]))
        # The verdict comes with new events only too.
        status, body = self.request("GET", f"/api/live/events?after={third}")
        self.assertEqual((status, body["events"], set(body["guards"])), (200, [], {str(first), str(second), str(third)}))
        # The answer holds verdict fields only: no text and no value.
        self.assertNotIn(PW_A, json.dumps(body["guards"]))

    def test_the_explanation_of_the_text_alone_is_still_there(self):
        event = self.post_event(text=f"DB_PASSWORD={PW_A}")[1]["id"]
        self.request_row("block", finding_count=1, finding_types=["PASSWORD"])
        self.assertEqual(self.explained(event)["final_guard"], {"ok": True, "remaining": 0, "errors": []})
        self.assertEqual(self.guards()[str(event)]["decision"], "block")


class NoAuditFile(LiveCase):
    def test_without_an_audit_file_to_follow_the_screen_is_told(self):
        event = self.post_event()[1]["id"]
        status, body = self.request("GET", "/api/live/events?after=0")
        self.assertEqual((status, body["guard_audit"], body["guards"]), (200, False, {}))
        self.assertEqual(body["events"][0]["id"], event)


if __name__ == "__main__":
    unittest.main()
