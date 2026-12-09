"""The example buttons of the demo screen (src/demo-ui/core.js). Synthetic values only.

    .venv/Scripts/python.exe -m unittest discover -s tests/demo-ui -p "test_*.py"

"문장 속 비밀번호" is the example no rule module finds: with the rules-only setup it must give 0 candidates, so that
whatever the screen masks there in ML mode was found by the ML model alone. The ML side needs the v6 bundles and
is measured by hand (docs/DEMO_LIVE_SESSION.md), not here.
"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DUMP = (
    "const fs=require('fs'),vm=require('vm');const c={};vm.createContext(c);"
    "vm.runInContext(fs.readFileSync(process.argv[1],'utf8')+';this.S=SAMPLES',c);"
    "process.stdout.write(JSON.stringify(c.S))"
)
PROSE = "문장 속 비밀번호"


def samples() -> list[dict]:
    done = subprocess.run(["node", "-e", DUMP, str(ROOT / "src" / "demo-ui" / "core.js")], capture_output=True, check=True, timeout=60)
    return json.loads(done.stdout.decode("utf-8"))


def rules_only(texts: list[str]) -> dict:
    done = subprocess.run(
        [sys.executable, str(Path(__file__).with_name("rules_only_scan.py"))],
        input=json.dumps(texts).encode("utf-8"), capture_output=True, check=True, timeout=300,
    )
    return json.loads(done.stdout.decode("utf-8"))


class Buttons(unittest.TestCase):
    def test_the_prose_example_is_a_button_of_its_own_and_the_others_stay(self):
        labels = [sample["label"] for sample in samples()]
        self.assertEqual(labels, ["DB 오류 디버깅", "키가 섞인 설정", "거르기 · Verifier", "셸 명령", PROSE, "긴 로그 (2,000자+)"])

    def test_the_prose_example_has_three_lines_with_a_value(self):
        text = next(sample["text"] for sample in samples() if sample["label"] == PROSE)
        lines = [line for line in text.split("\n") if line.strip()]
        self.assertEqual(len(lines), 3)
        # No line has the KEY=value or "key: value" shape a rule reads; the value sits inside a sentence or a command.
        for line in lines:
            self.assertNotRegex(line, r"[A-Za-z_]+\s*[=:]\s*\S")
        self.assertTrue(lines[0].startswith("운영 DB 비밀번호는 "))
        self.assertIn("암호 ", lines[1])
        self.assertTrue(lines[2].startswith("sshpass "))


class RulesOnly(unittest.TestCase):
    def test_no_rule_module_finds_anything_in_the_prose_example(self):
        text = next((sample["text"] for sample in samples() if sample["label"] == PROSE), None)
        self.assertIsNotNone(text, "the example is missing")
        # A control with the same setup: a plain assignment is found, so 0 below is not a detector that never finds.
        control = "REDIS_PASSWORD=SYNTHpw_Zq7mTx42pLw9"
        report = rules_only([text, control])
        self.assertIn("credsweeper", report["active"])
        self.assertIn("promptguard-rules", report["active"])
        self.assertNotIn("ml-span", report["active"])
        prose, plain = report["counts"]
        self.assertTrue(prose["ok"])
        self.assertEqual((prose["candidates"], prose["masked"]), (0, 0))
        self.assertGreaterEqual(plain["masked"], 1)


class Documents(unittest.TestCase):
    def test_the_readme_says_rules_only_finds_nothing_in_the_prose_example(self):
        readme = (ROOT / "src" / "demo-ui" / "README.md").read_text(encoding="utf-8")
        self.assertIn(PROSE, readme)
        paragraph = next(part for part in readme.split("\n\n") if PROSE in part)
        self.assertIn("규칙만 모드에서는 이 예시에서 0개", paragraph)


if __name__ == "__main__":
    unittest.main()
