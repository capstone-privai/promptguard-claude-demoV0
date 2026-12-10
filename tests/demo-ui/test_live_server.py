"""The demo server's live-session endpoints (src/demo-ui/server.py, src/demo-ui/live.py). Synthetic values only.

    .venv/Scripts/python.exe -m unittest discover -s tests/demo-ui -p "test_*.py"

A stand-in detector finds `NAME=SYNTH...` values, so these run without the models; the real detector is covered by
the end-to-end check in docs/DEMO_LIVE_SESSION.md.
"""

from __future__ import annotations

import http.client
import json
import re
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "demo-ui"))

import live  # noqa: E402
import server  # noqa: E402

TOKEN = "tok-synthetic-live-1"
PW_A = "SYNTHpw_aaaaaaaa1"
PW_C = "SYNTHpw_cccccccc3"
TOK_B = "SYNTHtok_bbbbbbbb2"
SCAN_TOOL = "mcp__pgdetector__scan_batch"


class FakeDetector:
    """Finds a SYNTH value only right after `=`; a bare one is "missed", as a real detector misses an echoed value."""

    adapters: list = []
    skipped: list = []
    filters = None
    high_confidence: set = set()

    def describe(self):
        return {"candidate_policy": "union", "consensus": "union", "required_votes": 1, "verifier": None}

    def scan(self, text, source):
        offs = server.utf16_table(text)
        findings = [{
            "start": offs[m.start(1)], "end": offs[m.end(1)], "type": "password" if m.group(1).startswith("SYNTHpw") else "token",
            "rule_id": "fake", "detectors": ["fake"], "confidence": "high", "offset_unit": "utf16_code_units", "value_hash": "h",
        } for m in re.finditer(r"=(SYNTH[A-Za-z0-9_]{8,})", text)]
        return {"ok": True, "findings": findings, "candidates": [dict(f, strength="strong") for f in findings], "finding_count": len(findings), "errors": []}


class LiveCase(unittest.TestCase):
    token: str | None = TOKEN

    def setUp(self):
        self._saved = (server.DETECTOR, server.CONFIG)
        server.DETECTOR, server.CONFIG = FakeDetector(), {"adapters": []}
        self.httpd = server.make_server(0, token=self.token)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        server.stop_live()
        server.DETECTOR, server.CONFIG = self._saved

    def request(self, method, path, body=None, headers=None, raw=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        payload = raw if raw is not None else (json.dumps(body).encode("utf-8") if body is not None else None)
        send = dict(headers or {})
        if payload is not None:
            send.setdefault("content-type", "application/json")
        try:
            connection.request(method, path, body=payload, headers=send)
            response = connection.getresponse()
            data = response.read()
        finally:
            connection.close()
        return response.status, (json.loads(data) if data else None)

    def post_event(self, kind="tool_result", text=f"API_TOKEN={TOK_B}", title="Read(.env)", tool="Read", token=TOKEN, headers=None):
        send = dict(headers or {})
        if token is not None:
            send["X-PG-Demo-Token"] = token
        return self.request("POST", "/api/live/event", {"kind": kind, "tool": tool, "title": title, "text": text}, send)

    def explained(self, event_id):
        status, body = self.request("GET", f"/api/live/explain?id={event_id}")
        self.assertEqual(status, 200, body)
        return body

    def shown(self, event_id):
        return [row["placeholder"] for row in self.explained(event_id)["placeholders"]]


class LiveOff(LiveCase):
    token = None

    def test_live_endpoints_do_not_exist_without_a_token(self):
        self.assertEqual(self.request("GET", "/api/status")[1]["live"], False)
        self.assertEqual(self.post_event()[0], 404)
        self.assertEqual(self.post_event(token=None)[0], 404)
        self.assertEqual(self.request("GET", "/api/live/events?after=0")[0], 404)
        self.assertEqual(self.request("POST", "/api/live/hook", {}, {"X-PG-Demo-Token": TOKEN})[0], 404)

    def test_explain_still_works(self):
        status, body = self.request("POST", "/api/explain", {"text": f"DB_PASSWORD={PW_A}"})
        self.assertEqual(status, 200)
        self.assertEqual([row["placeholder"] for row in body["placeholders"]], ["[PASSWORD_1]"])


class LiveGate(LiveCase):
    def test_no_token_or_a_wrong_token_is_refused(self):
        self.assertEqual(self.post_event(token=None), (401, {"ok": False, "error": "BAD_TOKEN"}))
        self.assertEqual(self.post_event(token="tok-synthetic-live-2")[0], 401)
        self.assertEqual(self.request("POST", "/api/live/hook", {}, {})[0], 401)
        self.assertEqual(self.request("GET", "/api/live/events?after=0")[1]["events"], [])

    def test_another_origin_is_refused(self):
        other = {"Origin": "http://evil.example.test"}
        self.assertEqual(self.post_event(headers=other), (403, {"ok": False, "error": "BAD_ORIGIN"}))
        self.assertEqual(self.request("GET", "/api/live/events?after=0", headers=other)[0], 403)
        self.assertEqual(self.request("GET", "/api/live/explain?id=1", headers=other)[0], 403)
        # A page of another site that resolves to this computer (DNS rebinding) names its own host.
        self.assertEqual(self.request("GET", "/api/live/events?after=0", headers={"Host": f"evil.example.test:{self.port}"}), (403, {"ok": False, "error": "BAD_HOST"}))
        own = {"Origin": f"http://127.0.0.1:{self.port}"}
        self.assertEqual(self.post_event(headers=own)[0], 200)
        self.assertEqual(self.request("GET", "/api/live/events?after=0", headers=own)[0], 200)

    def test_a_body_over_one_megabyte_is_refused(self):
        big = json.dumps({"kind": "tool_result", "tool": "Read", "title": "Read(big.log)", "text": "x" * (1024 * 1024)}).encode("utf-8")
        status, body = self.request("POST", "/api/live/event", raw=big, headers={"X-PG-Demo-Token": TOKEN})
        self.assertEqual((status, body), (413, {"ok": False, "error": "BODY_SIZE"}))
        fits = json.dumps({"kind": "tool_result", "tool": "Read", "title": "Read(ok.log)", "text": "x" * (1024 * 1024 - 200)}).encode("utf-8")
        self.assertEqual(self.request("POST", "/api/live/event", raw=fits, headers={"X-PG-Demo-Token": TOKEN})[0], 200)
        self.assertEqual(len(self.request("GET", "/api/live/events?after=0")[1]["events"]), 1)

    def test_input_of_the_wrong_shape_is_refused(self):
        self.assertEqual(self.post_event(kind="other")[0], 400)
        self.assertEqual(self.post_event(text="")[0], 400)
        self.assertEqual(self.post_event(text=12)[0], 400)
        self.assertEqual(self.request("POST", "/api/live/event", raw=b"not json", headers={"X-PG-Demo-Token": TOKEN})[0], 400)
        self.assertEqual(self.request("GET", "/api/live/events?after=x")[0], 400)
        self.assertEqual(self.request("GET", "/api/live/explain?id=99")[0], 404)


class LiveEvents(LiveCase):
    def test_events_come_back_in_order_and_only_after_the_number(self):
        first = self.post_event(kind="prompt", tool=None, title="프롬프트", text="hello")[1]["id"]
        second = self.post_event(title="Read(.env)")[1]["id"]
        self.assertEqual((first, second), (1, 2))
        body = self.request("GET", "/api/live/events?after=0")[1]
        self.assertEqual([(e["id"], e["kind"], e["tool"], e["title"]) for e in body["events"]], [(1, "prompt", None, "프롬프트"), (2, "tool_result", "Read", "Read(.env)")])
        self.assertEqual(body["events"][1]["text"], f"API_TOKEN={TOK_B}")
        self.assertEqual(body["last_id"], 2)
        self.assertEqual([e["id"] for e in self.request("GET", "/api/live/events?after=1")[1]["events"]], [2])
        self.assertEqual(self.request("GET", "/api/live/events?after=2")[1]["events"], [])

    def test_only_the_latest_fifty_are_kept(self):
        for index in range(55):
            self.assertEqual(self.post_event(text=f"line {index}")[0], 200)
        body = self.request("GET", "/api/live/events?after=0")[1]
        self.assertEqual([e["id"] for e in body["events"]], list(range(6, 56)))
        self.assertEqual(self.request("GET", "/api/live/explain?id=5")[0], 404)
        self.assertEqual(self.explained(55)["event"]["id"], 55)

    def test_placeholder_numbers_run_on_across_events(self):
        one = self.post_event(kind="prompt", tool=None, title="프롬프트", text=f"DB_PASSWORD={PW_A}")[1]["id"]
        two = self.post_event(text=f"API_TOKEN={TOK_B}\nDB_PASSWORD={PW_A}")[1]["id"]
        three = self.post_event(title="Read(logs/app.log)", text=f"NEXT={PW_C} then {TOK_B} again")[1]["id"]
        # Asked for out of order on purpose: the numbers follow the order the session produced the events in.
        self.assertEqual(self.shown(three), ["[PASSWORD_2]", "[TOKEN_1]"])
        self.assertEqual(self.shown(one), ["[PASSWORD_1]"])
        self.assertEqual(self.shown(two), ["[TOKEN_1]", "[PASSWORD_1]"])
        rows = self.explained(three)["placeholders"]
        # The second value was not found by the detector in this text: the session's vault masks it again.
        self.assertEqual([bool(row.get("remask")) for row in rows], [False, True])
        text = f"NEXT={PW_C} then {TOK_B} again"
        self.assertEqual(text[rows[1]["start"]:rows[1]["end"]], TOK_B)
        # A text typed into the page is not part of the session: its numbers start at 1 and leave the session's alone.
        typed = self.request("POST", "/api/explain", {"text": f"OTHER={PW_C}"})[1]
        self.assertEqual([row["placeholder"] for row in typed["placeholders"]], ["[PASSWORD_1]"])
        four = self.post_event(text=f"LAST={PW_C}")[1]["id"]
        self.assertEqual(self.shown(four), ["[PASSWORD_2]"])

    def test_the_explanation_holds_positions_and_no_value(self):
        event = self.post_event(text=f"API_TOKEN={TOK_B}\nDB_PASSWORD={PW_A}")[1]["id"]
        body = self.explained(event)
        text = json.dumps(body, ensure_ascii=False)
        self.assertNotIn(TOK_B, text)
        self.assertNotIn(PW_A, text)
        self.assertNotIn("value_hash", text)
        self.assertEqual(body["event"], {"id": event, "kind": "tool_result", "tool": "Read", "title": "Read(.env)"})
        self.assertIn("scan_ms", body["timing"])
        self.assertEqual(body["final_guard"]["remaining"], 0)

    def test_a_title_never_shows_a_value_the_session_masked(self):
        self.post_event(text=f"DB_PASSWORD={PW_A}")
        shown = self.post_event(tool="Bash", title=f"Bash(mysql -p{PW_A})", text="ok")[1]["id"]
        self.explained(shown)
        titles = [e["title"] for e in self.request("GET", "/api/live/events?after=0")[1]["events"]]
        self.assertEqual(titles[1], "Bash(mysql -p[PASSWORD_1])")

    def test_a_new_session_starts_the_numbers_again(self):
        self.assertEqual(self.request("GET", "/api/live/events?after=0")[1]["connected"], False)
        self.assertEqual(self.request("POST", "/api/live/event", {"kind": "session", "state": "start", "detail": "startup"}, {"X-PG-Demo-Token": TOKEN})[0], 200)
        first = self.request("GET", "/api/live/events?after=0")[1]
        self.assertEqual(first["connected"], True)
        old = self.post_event(text=f"A={PW_A}\nB={PW_C}")[1]["id"]
        self.assertEqual(self.shown(old), ["[PASSWORD_1]", "[PASSWORD_2]"])
        # /clear and compaction keep the same process and the same vault.
        self.request("POST", "/api/live/event", {"kind": "session", "state": "start", "detail": "clear"}, {"X-PG-Demo-Token": TOKEN})
        kept = self.post_event(text=f"B={PW_C}")[1]["id"]
        self.assertEqual(self.shown(kept), ["[PASSWORD_2]"])
        self.request("POST", "/api/live/event", {"kind": "session", "state": "end", "detail": "other"}, {"X-PG-Demo-Token": TOKEN})
        self.assertEqual(self.request("GET", "/api/live/events?after=0")[1]["connected"], False)
        self.request("POST", "/api/live/event", {"kind": "session", "state": "start", "detail": "startup"}, {"X-PG-Demo-Token": TOKEN})
        body = self.request("GET", "/api/live/events?after=0")[1]
        self.assertEqual((body["events"], body["connected"], body["epoch"]), ([], True, first["epoch"] + 1))
        new = self.post_event(text=f"B={PW_C}")[1]["id"]
        self.assertGreater(new, kept)
        self.assertEqual(self.shown(new), ["[PASSWORD_1]"])


class LiveHook(LiveCase):
    def hook(self, items, tool=SCAN_TOOL, event="PreToolUse"):
        return self.request("POST", "/api/live/hook", {"hook_event_name": event, "tool_name": tool, "tool_input": {"items": items}}, {"X-PG-Demo-Token": TOKEN})

    def test_the_raw_prompt_is_taken_from_the_detector_call_and_the_rest_dropped(self):
        self.assertEqual(self.hook([{"id": 0, "source": "automatic_context", "text": f"KEY={TOK_B}"}, {"id": 1, "source": "claude_md", "text": "rules"}]), (200, {}))
        self.assertEqual(self.hook([{"id": 0, "source": "user_prompt", "text": f"fix it. DB_PASSWORD={PW_A}"}, {"id": 1, "source": "history", "text": "old"}]), (200, {}))
        self.assertEqual(self.hook([{"id": 0, "source": "read_result", "text": f"KEY={TOK_B}"}]), (200, {}))
        self.assertEqual(self.hook([{"id": 0, "source": "user_prompt", "text": "from another tool"}], tool="Read"), (200, {}))
        body = self.request("GET", "/api/live/events?after=0")[1]
        self.assertEqual([(e["kind"], e["tool"], e["title"], e["text"]) for e in body["events"]], [("prompt", None, "프롬프트", f"fix it. DB_PASSWORD={PW_A}")])
        self.assertEqual(body["connected"], True)
        self.assertEqual(self.shown(body["events"][0]["id"]), ["[PASSWORD_1]"])

    def test_values_the_session_masked_outside_the_events_take_their_numbers_first(self):
        # The Mod also masks CLAUDE.md, context and history. They are not events, but their values get the first
        # numbers in the real session, so the screen has to count them too.
        self.hook([{"id": 0, "source": "claude_md", "text": f"PROJECT_PASSWORD={PW_C}"}])
        self.hook([{"id": 0, "source": "user_prompt", "text": f"DB_PASSWORD={PW_A}, not {PW_C}"}])
        self.hook([{"id": 0, "source": "read_result", "text": "text"}, {"id": 1, "source": "read_result", "text": f"A={TOK_B}"}])
        read = self.post_event(text=f"A={TOK_B}\nB={PW_C}")[1]["id"]
        body = self.request("GET", "/api/live/events?after=0")[1]
        self.assertEqual([(e["kind"], e["title"]) for e in body["events"]], [("prompt", "프롬프트"), ("tool_result", "Read(.env)")])
        self.assertEqual(self.shown(body["events"][0]["id"]), ["[PASSWORD_2]", "[PASSWORD_1]"])
        self.assertEqual(self.shown(read), ["[TOKEN_1]", "[PASSWORD_1]"])
        self.assertNotIn(PW_C, json.dumps([{k: v for k, v in e.items() if k != "text"} for e in body["events"]]))

    def test_a_prompt_scanned_twice_in_a_row_is_one_event(self):
        for _ in range(2):
            self.hook([{"id": 0, "source": "user_prompt", "text": "same prompt"}])
        self.hook([{"id": 0, "source": "user_prompt", "text": "next prompt"}])
        self.assertEqual([e["text"] for e in self.request("GET", "/api/live/events?after=0")[1]["events"]], ["same prompt", "next prompt"])


class LedgerRules(unittest.TestCase):
    def test_same_value_same_number_and_types_count_apart(self):
        ledger = live.Ledger()
        self.assertEqual([ledger.placeholder("a-value-1", "password"), ledger.placeholder("b-value-2", "api key"), ledger.placeholder("a-value-1", "token"), ledger.placeholder("c-value-3", "password")],
                         ["[PASSWORD_1]", "[API_KEY_1]", "[PASSWORD_1]", "[PASSWORD_2]"])

    def test_a_short_value_is_masked_again_only_as_a_word(self):
        ledger = live.Ledger()
        ledger.placeholder("mgb", "password")
        ledger.placeholder("LongEnough-9", "token")
        text = "mgb in amgba, 비밀번호는mgb입니다 xLongEnough-9y"
        spans = ledger.remask(text, [])
        self.assertEqual([(text[s:e], p) for s, e, p in spans], [("mgb", "[PASSWORD_1]"), ("mgb", "[PASSWORD_1]"), ("LongEnough-9", "[TOKEN_1]")])
        self.assertEqual([s for s, _e, _p in spans][:2], [0, text.index("는mgb") + 1])
        # A span the detector already took is left to it.
        self.assertEqual(ledger.remask("mgb", [(0, 3)]), [])


class PendingTitle(unittest.TestCase):
    def test_a_command_is_not_shown_until_its_event_is_scanned(self):
        # A Bash command arrives restored (raw values in it); only the scan in session order knows what to cover.
        session = live.LiveSession()
        session.add("tool_result", "Bash", f"Bash(mysql -p{PW_A})", "ok")
        session.add("tool_result", "Read", "Read(.env)", "x")
        self.assertEqual([e["title"] for e in session.after(0)["events"]], ["Bash", "Read(.env)"])
        event, ledger = session.take()
        ledger.placeholder(PW_A, "password")
        session.finish(event, {"ok": True}, 1.0)
        self.assertEqual(session.after(0)["events"][0]["title"], "Bash(mysql -p[PASSWORD_1])")


if __name__ == "__main__":
    unittest.main()
