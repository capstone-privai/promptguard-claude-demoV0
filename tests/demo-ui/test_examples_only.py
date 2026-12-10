"""The examples-only demo server: a second screen (ML+Verifier) next to a rules-only demo session.

    python -m unittest discover -s tests/demo-ui -p "test_*.py"

The demo session runs rules only (with the real API, ML flags the API's own tool-call ids), so ML and the Verifier
are shown on a second server that takes no session: --examples-only. These tests pin that it can never be connected
to a session, that the screen says so, and that the start scripts offer it.
"""
from __future__ import annotations

import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "demo-ui"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import server  # noqa: E402
from test_live_server import TOKEN, FakeDetector, LiveCase  # noqa: E402

BANNER = "예시 전용 · 세션과 연결 안 됨"


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


class ExamplesOnlyServer(LiveCase):
    def setUp(self):
        self._saved = (server.DETECTOR, server.CONFIG)
        server.DETECTOR, server.CONFIG = FakeDetector(), {"adapters": []}
        # A token is given on purpose: the start script's environment holds the session's token.
        self.httpd = server.make_server(0, token=TOKEN, examples_only=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def test_the_status_says_examples_only_and_not_live(self):
        status, body = self.request("GET", "/api/status")
        self.assertEqual(status, 200)
        self.assertIs(body["examples_only"], True)
        self.assertIs(body["live"], False)

    def test_no_session_can_reach_it_even_with_the_token(self):
        self.assertEqual(self.post_event()[0], 404)
        self.assertEqual(self.request("POST", "/api/live/hook", {"tool_name": "x"}, {"X-PG-Demo-Token": TOKEN})[0], 404)
        self.assertEqual(self.request("GET", "/api/live/events?after=0")[0], 404)

    def test_examples_are_still_scanned(self):
        status, body = self.request("POST", "/api/explain", {"text": "hello"})
        self.assertEqual(status, 200)
        self.assertIs(body["ok"], True)


class OrdinaryServer(LiveCase):
    def test_the_status_says_it_is_not_examples_only(self):
        self.assertIs(self.request("GET", "/api/status")[1]["examples_only"], False)

    def test_the_flag_does_not_outlive_its_server(self):
        other = server.make_server(0, token=None, examples_only=True)
        other.server_close()
        server.stop_live()
        self.assertIs(server.status()["examples_only"], False)


class Screen(unittest.TestCase):
    def test_the_page_holds_the_banner_hidden_and_the_script_shows_it_from_the_status(self):
        page, script = read("src/demo-ui/index.html"), read("src/demo-ui/ui.js")
        self.assertIn(f'<div id="examplesOnly" class="examples-only" role="status" hidden>{BANNER}</div>', page)
        self.assertLess(page.index('id="examplesOnly"'), page.index("<header>"), "the banner sits above the header")
        self.assertIn("$('examplesOnly').hidden = !(st && st.ok && st.examples_only);", script)


class StartScripts(unittest.TestCase):
    def test_the_cmd_script_offers_the_examples_screen_with_rules_only(self):
        cmd = read("start-demo.cmd")
        self.assertIn('if /i "%~1"=="--examples" (', cmd)
        self.assertIn('if not defined PG_DEMO_EXAMPLES_PORT set "PG_DEMO_EXAMPLES_PORT=8788"', cmd)
        line = next(l for l in cmd.splitlines() if "--examples-only" in l)
        self.assertIn("--port %PG_DEMO_EXAMPLES_PORT% --examples-only", line)
        self.assertNotIn("--rules-only", line)
        self.assertNotIn("%SERVER_ARGS%", line)

    def test_the_sh_script_offers_it_too(self):
        sh = read("start-demo.sh")
        self.assertIn('if [ "${1:-}" = "--examples" ]; then', sh)
        self.assertIn('PG_DEMO_EXAMPLES_PORT="${PG_DEMO_EXAMPLES_PORT:-8788}"', sh)
        line = next(l for l in sh.splitlines() if "--examples-only" in l)
        self.assertIn('--port "$PG_DEMO_EXAMPLES_PORT" --examples-only', line)
        self.assertNotIn("$SERVER_ARGS", line)

    def test_the_documents_say_how_the_demo_is_split(self):
        for name in ("src/demo-ui/README.md", "docs/DEMO_LIVE_SESSION.md"):
            text = read(name)
            self.assertIn("--rules-only --examples", text, name)
            self.assertIn("8788", text, name)
            self.assertIn(BANNER, text, name)
        self.assertIn("도구 호출 ID", read("docs/DEMO_LIVE_SESSION.md"))


if __name__ == "__main__":
    unittest.main()
