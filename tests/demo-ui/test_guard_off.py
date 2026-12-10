"""The demo's Final Guard switch: start-demo can start the session with the Final Guard out of the request path.

    python -m unittest discover -s tests/demo-ui -p "test_*.py"

In a real login environment the Final Guard stops the session on false positives in texts no Mod hook reaches (tool
descriptions, the API's tool-call ids, Claude Code's own side requests). The demo therefore runs with the Guard off;
the product default stays on. These tests pin that the start scripts say so in the terminal, that the server's API
always tells the truth (final_guard "off"), that the screen never shows a verdict the Guard did not give, and that the
earlier ways around the Guard (fixed tool list, longer time limit, warm-up) are gone.

The notice on the screen (the banner and the "꺼짐" box) is shown only with PG_DEMO_GUARD_OFF_NOTICE=on. Without it the
screen looks as it does for the example buttons: the Final Guard frame holds only the demo server's own re-scan of
the masked text, which is a real result, and no "실제 판정" box at all.
"""
from __future__ import annotations

import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "demo-ui"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import server  # noqa: E402
from test_live_server import TOKEN, FakeDetector, LiveCase  # noqa: E402

BANNER = "Final Guard 꺼짐 (시연 설정)"


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


class GuardOffServer(LiveCase):
    notice = True

    def setUp(self):
        self._saved = (server.DETECTOR, server.CONFIG)
        server.DETECTOR, server.CONFIG = FakeDetector(), {"adapters": []}
        # An audit file is given on purpose: with the Guard off the server must not read verdicts from it.
        self.audit = Path(tempfile.mkdtemp(prefix="pg-guard-off-")) / "guard-audit.jsonl"
        self.audit.write_text("", encoding="utf-8")
        self.httpd = server.make_server(0, token=TOKEN, guard_audit=self.audit, final_guard_off=True, guard_off_notice=self.notice)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def test_the_status_says_the_final_guard_is_off(self):
        status, body = self.request("GET", "/api/status")
        self.assertEqual((status, body["live"], body["final_guard"], body["final_guard_notice"]), (200, True, "off", self.notice))

    def test_events_carry_no_verdict_and_say_off(self):
        self.assertEqual(self.post_event()[0], 200)
        status, body = self.request("GET", "/api/live/events?after=0")
        self.assertEqual(status, 200)
        self.assertEqual((body["final_guard"], body["final_guard_notice"], body["guard_audit"], body["guards"]), ("off", self.notice, False, {}))
        self.assertEqual(len(body["events"]), 1)


class GuardOffServerWithoutNotice(GuardOffServer):
    """The notice hidden: the API still says off and still carries no verdict; only the flag for the page differs."""
    notice = False


class GuardOnServer(LiveCase):
    def test_the_status_and_the_events_say_on(self):
        self.assertEqual(self.request("GET", "/api/status")[1]["final_guard"], "on")
        self.assertEqual(self.request("GET", "/api/live/events?after=0")[1]["final_guard"], "on")

    def test_the_flag_does_not_outlive_its_server(self):
        other = server.make_server(0, token=None, final_guard_off=True)
        other.server_close()
        server.stop_live()
        self.assertEqual(server.status()["final_guard"], "on")


class Switch(unittest.TestCase):
    def test_only_the_word_off_turns_the_guard_off(self):
        self.assertIs(server.final_guard_off({"PG_DEMO_FINAL_GUARD": "off"}), True)
        self.assertIs(server.final_guard_off({"PG_DEMO_FINAL_GUARD": " OFF "}), True)
        for value in ("on", "", "0", "false", "no"):
            self.assertIs(server.final_guard_off({"PG_DEMO_FINAL_GUARD": value}), False, value)
        self.assertIs(server.final_guard_off({}), False)

    def test_only_the_word_on_shows_the_notice(self):
        self.assertIs(server.guard_off_notice({"PG_DEMO_GUARD_OFF_NOTICE": "on"}), True)
        self.assertIs(server.guard_off_notice({"PG_DEMO_GUARD_OFF_NOTICE": " ON "}), True)
        for value in ("off", "", "1", "true"):
            self.assertIs(server.guard_off_notice({"PG_DEMO_GUARD_OFF_NOTICE": value}), False, value)
        self.assertIs(server.guard_off_notice({}), False)


class Screen(unittest.TestCase):
    def test_the_page_holds_the_banner_hidden_and_the_script_shows_it_from_the_status(self):
        page, script = read("src/demo-ui/index.html"), read("src/demo-ui/ui.js")
        self.assertIn(f'<div id="guardOff" class="guard-off" role="status" hidden>{BANNER}</div>', page)
        self.assertLess(page.index('id="guardOff"'), page.index("<header>"), "the banner sits above the header")
        self.assertIn("$('guardOff').hidden = !(st && st.ok && st.final_guard === 'off' && st.final_guard_notice);", script)

    def test_the_real_verdict_box_says_off_and_nothing_counts_as_blocked(self):
        script = read("src/demo-ui/ui.js")
        self.assertIn("G.off ? S('off', '꺼짐', '시연 설정으로 Final Guard를 껐어요')", script)
        self.assertIn("if (G.off) blocked = false;", script)
        self.assertIn("live.guardOff ? (live.guardNotice ? { off: true } : null)", script)

    def test_the_page_never_makes_up_a_verdict_for_a_session_without_the_guard(self):
        # With the Guard off the model for an event gets { off: true } or nothing: never an audit verdict, never a wait.
        script = read("src/demo-ui/ui.js")
        self.assertIn("liveModel(text, e.R, live.guardOff ? (live.guardNotice ? { off: true } : null) : live.audit ? (e.g || { wait: true }) : null)", script)


class StartScripts(unittest.TestCase):
    def test_the_cmd_script_turns_the_guard_off_by_default_and_says_so(self):
        cmd = read("start-demo.cmd")
        self.assertIn('if not defined PG_DEMO_FINAL_GUARD set "PG_DEMO_FINAL_GUARD=off"', cmd)
        self.assertIn('if /i not "%PG_DEMO_FINAL_GUARD%"=="off" set "PG_DEMO_FINAL_GUARD=on"', cmd)
        self.assertIn('--out "%HOOKS%" --final-guard %PG_DEMO_FINAL_GUARD%', cmd)
        self.assertIn(f'if /i "%PG_DEMO_FINAL_GUARD%"=="off" echo {BANNER}', cmd)
        self.assertIn('if not defined PG_DEMO_GUARD_OFF_NOTICE set "PG_DEMO_GUARD_OFF_NOTICE=off"', cmd)

    def test_the_sh_script_does_the_same_and_hands_the_switch_to_the_server_window(self):
        sh = read("start-demo.sh")
        self.assertIn('PG_DEMO_FINAL_GUARD="${PG_DEMO_FINAL_GUARD:-off}"', sh)
        self.assertIn('--out "$HOOKS" --final-guard "$PG_DEMO_FINAL_GUARD"', sh)
        self.assertIn(f'echo "{BANNER}', sh)
        names = next(line for line in sh.splitlines() if line.strip().startswith("for name in PG_DETECTOR_ENABLE"))
        self.assertIn(" PG_DEMO_FINAL_GUARD", names)
        self.assertIn(" PG_DEMO_GUARD_OFF_NOTICE", names)
        self.assertIn('export PG_DEMO_GUARD_OFF_NOTICE="${PG_DEMO_GUARD_OFF_NOTICE:-off}"', sh)

    def test_the_earlier_ways_around_the_guard_are_gone(self):
        for name in ("start-demo.cmd", "start-demo.sh"):
            text = read(name)
            for gone in ("--strict-mcp-config", "--tools", "PG_DEMO_TOOLS", "PG_DETECTOR_TIMEOUT_MS", "warmup", "--examples"):
                self.assertNotIn(gone, text, f"{name}: {gone}")
        self.assertFalse((ROOT / "src/demo-ui/live-hook/warmup.cjs").exists())
        for name in ("README.md", "src/demo-ui/README.md", "docs/DEMO_LIVE_SESSION.md"):
            text = read(name)
            for gone in ("--strict-mcp-config", "PG_DEMO_TOOLS", "warmup.cjs", "8788"):
                self.assertNotIn(gone, text, f"{name}: {gone}")

    def test_the_product_default_is_untouched(self):
        launcher = read("src/supervisor/runtime.cjs")
        self.assertIn("environment.ANTHROPIC_BASE_URL = this.config.guardUrl", launcher)
        self.assertNotIn("PG_DEMO_FINAL_GUARD", launcher)

    def test_the_documents_say_the_guard_is_off_in_the_demo_and_how_to_turn_it_on(self):
        for name in ("README.md", "src/demo-ui/README.md", "docs/DEMO_LIVE_SESSION.md"):
            text = read(name)
            self.assertIn(BANNER, text, name)
            self.assertIn("PG_DEMO_FINAL_GUARD=on", text, name)
            self.assertIn("PG_DEMO_GUARD_OFF_NOTICE=on", text, name)


if __name__ == "__main__":
    unittest.main()
