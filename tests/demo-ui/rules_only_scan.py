"""Helper for test_examples.py: scans texts with the demo server's rules-only setup (detector.json defaults).

Reads a JSON list of texts on stdin and prints one JSON list of {"candidates", "masked"} counts. Counts only: the
texts and their values are never printed. A script of its own because the real detector starts worker processes.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main() -> None:
    # Rules only: nothing in the environment may switch a model on.
    for name in ("PG_DETECTOR_ENABLE", "PG_ML_CHECKPOINT", "PG_DETECTOR_CANDIDATE_POLICY", "PG_VERIFIER_BUNDLE"):
        os.environ.pop(name, None)
    sys.path.insert(0, str(ROOT / "src" / "demo-ui"))
    logging.disable(logging.CRITICAL)
    import server

    texts = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    server.load(ROOT)
    active = sorted(module["name"] for module in server.status()["modules"] if module["status"] == "active")
    counts = []
    for text in texts:
        result = server.explain(text)
        counts.append({"candidates": len(result["scan"].get("candidates", [])), "masked": len(result["placeholders"]), "ok": result["scan"].get("ok")})
    sys.stdout.write(json.dumps({"active": active, "counts": counts}))


if __name__ == "__main__":
    main()
