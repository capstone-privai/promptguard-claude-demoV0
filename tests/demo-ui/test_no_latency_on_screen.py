"""The demo screen shows no latency.

The page used to print how long things took: the detector's time at the end of the status line, and for every session
event the time until the text was on the screen and until the scan was done. The user asked for all of it to go
(2026-12-11). The clock time of an event stays: it says when, not how long.

The numbers are still measured. The server's answers keep elapsed_ms and timing, and the page keeps the hidden
window.pgLiveTimings, because the checks under tests/e2e and the measurements in docs/DEMO_LIVE_SESSION.md read them.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


class Screen(unittest.TestCase):
    def test_the_status_line_ends_without_the_detector_time(self):
        script = read("src/demo-ui/ui.js")
        self.assertNotIn("R.elapsed_ms", script)
        self.assertIn("' · Verifier ' + (ver ? 'on' : 'off')\n", script.replace("\r\n", "\n"))

    def test_an_event_row_shows_no_time_taken(self):
        script = read("src/demo-ui/ui.js")
        for gone in ("fmtMs", "' · 화면 '", "검사 끝"):
            self.assertNotIn(gone, script, gone)
        self.assertIn("'자 · ' + res + '</span></button>'", script)

    def test_nothing_the_page_writes_is_a_duration(self):
        # No text the script builds ends a number with ms or s. Field names such as received_ms are not text on the page.
        script = read("src/demo-ui/ui.js")
        self.assertEqual(re.findall(r"\+ '(?:ms|s|초)\b", script), [])
        self.assertEqual(re.findall(r"\d(?:ms|초)<", read("src/demo-ui/index.html")), [])

    def test_the_event_row_keeps_its_clock_time(self):
        self.assertIn("clock(e.received_ms)", read("src/demo-ui/ui.js"))

    def test_the_numbers_are_still_measured_for_the_checks(self):
        self.assertIn("window.pgLiveTimings[e.id] = {", read("src/demo-ui/ui.js"))
        self.assertIn('"elapsed_ms"', read("src/demo-ui/server.py"))

    def test_the_readme_no_longer_says_the_list_shows_times(self):
        text = read("src/demo-ui/README.md")
        self.assertNotIn("화면에 뜨기까지와 검사가 끝나기까지 걸린 시간이 나와요", text)
        self.assertIn("걸린 시간은 화면에 나오지 않아요", text)


if __name__ == "__main__":
    unittest.main()
