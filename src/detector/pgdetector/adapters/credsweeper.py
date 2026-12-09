"""CredSweeper (open source, Samsung) as one ensemble voter."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Mapping

from credsweeper import CredSweeper, StringContentProvider, __version__ as CREDSWEEPER_VERSION

from ..adapter import DetectorAdapter, RawFinding
from ..core import BENIGN_VARIABLES, assigned_variable, line_table, type_for


def confidence_value(candidate: Any) -> str:
    value = getattr(getattr(candidate, "confidence", None), "value", None)
    return str(value or "moderate")


# Rules whose value is base64 that CredSweeper reports without its trailing = padding.
PADDED_RULES = {"BASE64 encoded PEM Private Key", "BASE64 Private Key"}


def key_spans(line_data: Any, line: str, line_start: int) -> tuple[tuple[int, int], ...]:
    """Where the key word of a keyword rule stands (code point spans in the text), for the placeholder_key filter.

    CredSweeper gives the word (``key``: PASS, token) and the span of the text before the separator it took as the
    variable, not the word's own position, so every place the word stands in inside that span is returned. Empty for
    a rule without a key (URL Credentials, a pattern rule) or when the word is not found.
    """
    key = getattr(line_data, "key", None)
    start, end = getattr(line_data, "variable_start", -1), getattr(line_data, "variable_end", -1)
    if not isinstance(key, str) or not key or not isinstance(start, int) or not isinstance(end, int) or not (0 <= start < end <= len(line)):
        return ()
    spans, at = [], line.find(key, start, end)
    while at >= 0:
        spans.append((line_start + at, line_start + at + len(key)))
        at = line.find(key, at + 1, end)
    return tuple(spans)


class CredSweeperAdapter(DetectorAdapter):
    version = CREDSWEEPER_VERSION

    def __init__(self, name: str, options: Mapping[str, Any], config_dir: Path) -> None:
        super().__init__(name, options, config_dir)
        # scan() is used directly and post_processing()/MlValidator are never invoked.
        common = dict(
            pool_count=1,
            severity=options.get("severity", "medium"),
            confidence=options.get("confidence", "moderate"),
            use_filters=True,
            ml_threshold=0,
            log_level="ERROR",
        )
        self.scanners = [CredSweeper(**common)] + [
            CredSweeper(rule_path=config_dir / rule_path, **common)
            for rule_path in options.get("extra_rules", [])
        ]
        # CredSweeper keeps candidates on the instance, so scans must not interleave.
        self.lock = threading.Lock()

    def scan(self, text: str) -> list[RawFinding]:
        lines, starts = line_table(text)
        candidates = []
        with self.lock:
            for scanner in self.scanners:
                scanner.credential_manager.clear_credentials()
                provider = StringContentProvider(lines, file_path="memory.txt", file_type=".txt")
                scanner.scan([provider], None)
                candidates.extend(list(scanner.credential_manager.candidates))

        findings: list[RawFinding] = []
        for candidate in candidates:
            for line_data in candidate.line_data_list:
                variable = str(getattr(line_data, "variable", "") or "").strip().lower()
                line_index = max(0, int(line_data.line_num) - 1)
                if line_index >= len(starts):
                    # Out-of-range line: the ensemble rejects the span and fails closed.
                    findings.append(RawFinding(-1, -1, "CREDENTIAL", str(candidate.rule_name), confidence_value(candidate)))
                    continue
                value_start, value_end = int(line_data.value_start), int(line_data.value_end)
                # The PEM rule reports the blank line of a PGP armor as an empty value: nothing to mask. Any other
                # empty or negative span goes on to the ensemble, which rejects it and fails closed.
                if value_start == value_end >= 0 and not lines[line_index].strip():
                    continue
                cp_start = starts[line_index] + value_start
                cp_end = starts[line_index] + value_end
                # CredSweeper ends a base64 PEM / private key span before its = padding; the padding belongs to it.
                if str(candidate.rule_name) in PADDED_RULES:
                    for _ in range(2):
                        if cp_end < len(text) and text[cp_end] == "=":
                            cp_end += 1
                inferred_variable = assigned_variable(text, starts[line_index], cp_start)
                if variable in BENIGN_VARIABLES or inferred_variable in BENIGN_VARIABLES:
                    continue
                finding_type = type_for(candidate.rule_name, variable or inferred_variable)
                # CredSweeper's broad fallback "Credential" rules are useful for
                # discovery but too noisy for an enforcement boundary. Demo V0
                # only enforces value-oriented, classifiable candidate families.
                if finding_type == "CREDENTIAL":
                    continue
                findings.append(RawFinding(cp_start, cp_end, finding_type, str(candidate.rule_name), confidence_value(candidate),
                                           key_spans=key_spans(line_data, lines[line_index], starts[line_index])))
        return findings
