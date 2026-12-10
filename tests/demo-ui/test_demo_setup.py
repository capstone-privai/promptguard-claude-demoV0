"""The demo's defaults and its guidance when a model cannot be loaded, and the 8 MB limit of /api/live/hook.

    .venv/Scripts/python.exe -m unittest discover -s tests/demo-ui -p "test_*.py"
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "demo-ui"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import server  # noqa: E402
from test_live_server import SCAN_TOOL, TOKEN, LiveCase  # noqa: E402

SPAN = "models/span-traj-combined-v6-mmbert-base"
VERIFIER = "models/verifier-traj-combined-v6-mmbert-small"
OPTION = "PG_DETECTOR_PLACEHOLDER_KEY_FILTER"


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


class Defaults(unittest.TestCase):
    def test_the_server_and_both_start_scripts_name_the_v6_bundles(self):
        self.assertEqual(server.DEMO_DEFAULTS["PG_ML_CHECKPOINT"], SPAN)
        self.assertEqual(server.DEMO_DEFAULTS["PG_VERIFIER_BUNDLE"], VERIFIER)
        for name in ("start-demo.cmd", "start-demo.sh"):
            text = read(name)
            self.assertIn(f"PG_ML_CHECKPOINT={SPAN}" if name.endswith(".cmd") else f"PG_ML_CHECKPOINT:-{SPAN}", text, name)
            self.assertIn(f"PG_VERIFIER_BUNDLE={VERIFIER}" if name.endswith(".cmd") else f"PG_VERIFIER_BUNDLE:-{VERIFIER}", text, name)
            self.assertNotIn("creddata", text, name)

    def test_no_document_or_script_points_at_the_old_bundles_or_a_download(self):
        for name in ("README.md", "src/demo-ui/README.md", "docs/DEMO_LIVE_SESSION.md", "src/demo-ui/server.py", "start-demo-ui.cmd", "start-demo-ui.sh"):
            text = read(name)
            start = text.index("## 마스킹 과정 데모 UI") if name == "README.md" else 0
            section = text[start:]
            self.assertNotIn("span-creddata-np-mmbert-base", section, name)
            self.assertNotIn("verifier-creddata-np-mmbert-small", section, name)
            self.assertNotIn("media.githubusercontent.com", section, name)
            self.assertNotIn("curl -L", section, name)

    def test_every_start_script_turns_the_placeholder_key_filter_on(self):
        for name in ("start-demo.cmd", "start-demo.sh", "start-demo-ui.cmd", "start-demo-ui.sh"):
            text = read(name)
            self.assertIn(f"{OPTION}=on" if name.endswith(".cmd") else f"{OPTION}:-on", text, name)
        # The product default stays off: the demo server alone does not turn it on.
        self.assertNotIn(OPTION, server.DEMO_DEFAULTS)

    def test_the_session_scripts_turn_the_claude_code_updater_off(self):
        # The updater renamed the pinned engine's claude.exe away and left nothing in its place (2026-12-11).
        # Only the scripts that start Claude Code need it; a value the user already set is kept.
        self.assertIn('if not defined DISABLE_AUTOUPDATER set "DISABLE_AUTOUPDATER=1"', read("start-demo.cmd"))
        self.assertIn('export DISABLE_AUTOUPDATER="${DISABLE_AUTOUPDATER:-1}"', read("start-demo.sh"))
        self.assertIn("DISABLE_AUTOUPDATER", read("src/demo-ui/README.md"))

    def test_the_session_scripts_start_claude_code_with_a_fixed_tool_list(self):
        # With the real login, Claude Code's own tool descriptions (PowerShell, Artifact) and a connector's made the
        # Final Guard stop the first request: false positives in text no Mod hook reaches. The demo sends only the
        # tools it uses and only the launcher's MCP server. The options sit before --settings, so a prompt given
        # on the command line is not read as one more tool name.
        tools = "Read,Bash,Grep,Glob,Edit,Write"
        cmd, sh = read("start-demo.cmd"), read("start-demo.sh")
        self.assertIn(f'if not defined PG_DEMO_TOOLS set "PG_DEMO_TOOLS={tools}"', cmd)
        self.assertIn('run -- --strict-mcp-config --tools "%PG_DEMO_TOOLS%" --settings "%HOOKS%"%REST%', cmd)
        self.assertIn(f'PG_DEMO_TOOLS="${{PG_DEMO_TOOLS:-{tools}}}"', sh)
        self.assertIn('run -- --strict-mcp-config --tools "$PG_DEMO_TOOLS" --settings "$HOOKS" "$@"', sh)
        for name in ("src/demo-ui/README.md", "docs/DEMO_LIVE_SESSION.md", "README.md"):
            text = read(name)
            self.assertIn("--strict-mcp-config", text, name)
            self.assertIn(f'--tools "{tools}"', text, name)

    def test_cmd_files_keep_crlf(self):
        for name in ("start-demo.cmd", "start-demo-ui.cmd"):
            data = (ROOT / name).read_bytes()
            self.assertEqual(data.count(b"\n"), data.count(b"\r\n"), name)


class Guidance(unittest.TestCase):
    """What the server prints when the detector cannot start (explain_load_failure)."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.home = Path(self.folder.name) / "promptguard-claude-demoV0"
        (self.home / "src" / "detector").mkdir(parents=True)
        self.models = Path(self.folder.name) / "promptguard-model"

    def tearDown(self):
        self.folder.cleanup()

    def said(self, exc: Exception, windows: bool, env: dict | None = None) -> str:
        out = io.StringIO()
        with contextlib.redirect_stderr(out):
            server.explain_load_failure(self.home, exc, windows=windows, env=env if env is not None else {"PG_ML_CHECKPOINT": SPAN, "PG_VERIFIER_BUNDLE": VERIFIER})
        return out.getvalue()

    def test_missing_bundles_point_at_the_team_drive_not_at_a_download(self):
        (self.models / "src").mkdir(parents=True)
        for windows in (True, False):
            text = self.said(RuntimeError("weights missing"), windows)
            self.assertIn("publish-v6", text)
            self.assertIn("span-traj-combined-v6-mmbert-base", text)
            self.assertIn("verifier-traj-combined-v6-mmbert-small", text)
            self.assertIn(str(self.models / "models"), text)
            self.assertIn("GitHub", text)  # says the bundles are not on GitHub
            for word in ("curl", "http://", "https://", "git lfs", "git-lfs"):
                self.assertNotIn(word, text, word)

    def test_a_bundle_that_is_there_is_not_named(self):
        (self.models / "src").mkdir(parents=True)
        folder = self.models / SPAN
        folder.mkdir(parents=True)
        (folder / "model.safetensors").write_bytes(b"\0" * (1024 * 1024 + 1))
        text = self.said(RuntimeError("weights missing"), True)
        self.assertNotIn("span-traj-combined-v6-mmbert-base", text)
        self.assertIn("verifier-traj-combined-v6-mmbert-small", text)

    def test_windows_gets_windows_commands(self):
        (self.models / "src").mkdir(parents=True)
        missing = ImportError("No module named 'sklearn'", name="sklearn")
        error = RuntimeError("span model dependencies are not installed (torch, transformers)")
        error.__cause__ = missing
        windows, posix = self.said(error, True), self.said(error, False)
        self.assertIn(".venv\\Scripts\\pip install", windows)
        self.assertIn("start-demo-ui.cmd --rules-only", windows)
        self.assertNotIn(".venv/bin/pip", windows)
        self.assertNotIn("start-demo-ui.sh", windows)
        self.assertIn(".venv/bin/pip install", posix)
        self.assertIn("./start-demo-ui.sh --rules-only", posix)
        self.assertNotIn("start-demo-ui.cmd", posix)
        for text in (windows, posix):
            self.assertIn("sklearn", text)

    def test_another_bundle_the_user_chose_is_only_named(self):
        (self.models / "src").mkdir(parents=True)
        text = self.said(RuntimeError("weights missing"), True, {"PG_ML_CHECKPOINT": "models/my-own-span", "PG_VERIFIER_BUNDLE": ""})
        self.assertIn("my-own-span", text)
        self.assertNotIn("publish-v6", text)
        self.assertNotIn("curl", text)


class HookBodyLimit(LiveCase):
    """/api/live/hook takes the Mod's detector call as it is, up to the launcher's 8 MB; every other POST stays at 1 MB."""

    def hook(self, text_bytes: int):
        payload = {"hook_event_name": "PreToolUse", "tool_name": SCAN_TOOL, "tool_input": {"items": [{"id": 0, "source": "history", "text": "x" * text_bytes}]}}
        raw = json.dumps(payload).encode("utf-8")
        return len(raw), self.request("POST", "/api/live/hook", raw=raw, headers={"X-PG-Demo-Token": TOKEN})

    def test_a_hook_body_over_eight_megabytes_is_refused(self):
        self.assertEqual(server.MAX_HOOK_BODY, 8 * 1024 * 1024)
        size, answer = self.hook(8 * 1024 * 1024)
        self.assertGreater(size, server.MAX_HOOK_BODY)
        self.assertEqual(answer, (413, {"ok": False, "error": "BODY_SIZE"}))
        # The server still answers afterwards, and nothing of the refused body became an event.
        self.assertEqual(self.request("GET", "/api/live/events?after=0")[1]["events"], [])

    def test_a_hook_body_between_one_and_eight_megabytes_is_taken(self):
        size, answer = self.hook(3 * 1024 * 1024)
        self.assertTrue(server.MAX_BODY < size < server.MAX_HOOK_BODY)
        self.assertEqual(answer, (200, {}))

    def test_the_limit_is_exact(self):
        overhead, _ = self.hook(0)
        size, answer = self.hook(server.MAX_HOOK_BODY - overhead)
        self.assertEqual((size, answer), (server.MAX_HOOK_BODY, (200, {})))
        size, answer = self.hook(server.MAX_HOOK_BODY - overhead + 1)
        self.assertEqual((size, answer), (server.MAX_HOOK_BODY + 1, (413, {"ok": False, "error": "BODY_SIZE"})))

    def test_the_event_endpoint_keeps_the_one_megabyte_limit(self):
        big = json.dumps({"kind": "tool_result", "tool": "Read", "title": "Read(big.log)", "text": "x" * (2 * 1024 * 1024)}).encode("utf-8")
        self.assertEqual(self.request("POST", "/api/live/event", raw=big, headers={"X-PG-Demo-Token": TOKEN})[0], 413)


if __name__ == "__main__":
    unittest.main()
