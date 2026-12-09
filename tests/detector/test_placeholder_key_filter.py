"""PG_DETECTOR_PLACEHOLDER_KEY_FILTER (default off): a CredSweeper finding whose key is PromptGuard's own placeholder.

CredSweeper's keyword rules read the word PASSWORD inside [PASSWORD_1] as a key, the next ':' as the separator and
what follows as the value, so an already masked connection string (user:[PASSWORD_1]@host:5440/orders) is found again
at its port and path. With the option on, a CredSweeper finding is dropped when every place its key word stands in
lies inside a placeholder of our own format: [TYPE_N] or the part marker [TYPE_N_PART].

Fixed here: every shape of the stage-0 report (docs/DETECTOR_FILTERS.md), the texts that are not our format and so
must not change, a real secret next to a masked address, texts without a placeholder (on and off give the same
result), the loss that was accepted, and the order filter -> union -> verifier.
All values are synthetic and assertion messages never print them.
"""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "detector"))

from pgdetector import ConsensusPolicy, Detector, DetectorAdapter, RawFinding, load_detector, settings  # noqa: E402
from pgdetector.filters import filter_settings  # noqa: E402
from pgdetector.verifier import VerifierStage  # noqa: E402

OPTION = "PG_DETECTOR_PLACEHOLDER_KEY_FILTER"
NAME = "placeholder_key"
PH = "[PASSWORD_1]"
SECRET = "UriDemoOnly!53zSynthetic"
HOST = "demo-db.internal"
URI = f"postgresql://demo_reader:{PH}@{HOST}:5440/orders"
SAMPLE_JSON = (
    '{\n  "database": {\n    "password": "[PASSWORD_3]"\n  },\n'
    '  "connectionUri": "postgresql://demo_reader:[PASSWORD_4]@demo-db.internal:5440/orders"\n}'
)


def numbered(text: str, separator: str) -> str:
    """The Read tool's line numbers in front of every line."""
    return "".join(f"{index:>6}{separator}{line}" for index, line in enumerate(text.splitlines(True), 1))


# Stage 0: every shape the masked address was found again in (rules only). (label, text)
FOUND_AGAIN = [
    ("port + path", URI),
    ("port only", f"postgresql://demo_reader:{PH}@{HOST}:5440"),
    ("port + path + query", f"postgresql://demo_reader:{PH}@{HOST}:5440/orders?sslmode=require"),
    ("port + one-letter path", f"postgresql://demo_reader:{PH}@{HOST}:5440/o"),
    ("port + trailing slash", f"postgresql://demo_reader:{PH}@{HOST}:5440/"),
    *[(f"scheme {scheme}", f"{scheme}://demo_reader:{PH}@{HOST}:{port}/{path}") for scheme, port, path in [
        ("postgres", 5440, "orders"), ("mysql", 3306, "orders"), ("redis", 6379, "0"), ("rediss", 6379, "0"),
        ("mongodb", 27017, "orders"), ("amqp", 5672, "vhost"), ("https", 8443, "api/v1"), ("http", 8080, "status"),
        ("ftp", 21, "files"),
    ]],
    ("redis without a user", f"redis://:{PH}@demo-cache.internal:6379/0"),
    (".env line", f"DATABASE_URL={URI}"),
    (".env line, quoted", f'DATABASE_URL="{URI}"'),
    ("JSON value", '{\n  "connectionUri": "' + URI + '"\n}'),
    ("JSON, sample file shape", SAMPLE_JSON),
    ("sample file with line numbers and a tab", numbered(SAMPLE_JSON, "\t")),
    ("sample file with line numbers and an arrow", numbered(SAMPLE_JSON, "→")),
    ("YAML value", f"database:\n  url: {URI}"),
    ("in a sentence", f"Connect with {URI} and retry."),
    ("log line", f"2026-12-09 12:00:01 ERROR connect failed dsn={URI}"),
    ("two-digit number", URI.replace(PH, "[PASSWORD_12]")),
    ("longer type name", URI.replace(PH, "[DB_PASSWORD_1]")),
    ("part marker", URI.replace(PH, "[PASSWORD_1_PART]")),
    ("IPv6 host", f"postgresql://demo_reader:{PH}@[2001:db8::1]:5440/orders"),
    # not an address at all
    ("placeholder, colon, words", f"{PH}: rotated on 2026-12-01 by the admin"),
    ("log line with a colon after the placeholder", f"login failed for demo_reader with {PH}: attempt=3 code=28P01"),
    ("user@host form", f"demo_reader:{PH}@{HOST}:5440"),
    ("host:port without a uri", f"{PH} {HOST}:5440/orders"),
]

# Not PromptGuard's format: the option must not change these. (label, text, findings today, on or off: the port and
# path where the word reads as a key, and the stand-in itself where it reads as a URL password)
NOT_OURS = [
    ("no brackets", URI.replace(PH, "PASSWORD_1"), 2),
    ("shell template", URI.replace(PH, "${DB_PASSWORD}"), 1),
    ("braces", URI.replace(PH, "{PASSWORD_1}"), 1),
    ("parentheses", URI.replace(PH, "(PASSWORD_1)"), 2),
    ("angle brackets", URI.replace(PH, "<PASSWORD_1>"), 0),
    ("lower case in brackets", URI.replace(PH, "[password_1]"), 2),
    ("brackets without a number", URI.replace(PH, "[PASSWORD]"), 2),
    ("percent-encoded brackets", URI.replace(PH, "%5BPASSWORD_1%5D"), 1),
    ("stars", URI.replace(PH, "****"), 0),
]

# A masked address that was never found again, and placeholders of other types: nothing to find, on or off.
NEVER_FOUND = [
    ("path only", f"postgresql://demo_reader:{PH}@{HOST}/orders"),
    ("neither port nor path", f"postgresql://demo_reader:{PH}@{HOST}"),
    ("port + long path", f"postgresql://demo_reader:{PH}@{HOST}:5440/orders/archive/2026"),
    ("https without a port", f"https://demo_reader:{PH}@demo-api.internal/api/v1"),
    *[(f"[{kind}_1] in the uri", URI.replace(PH, f"[{kind}_1]"))
      for kind in ("TOKEN", "API_KEY", "SECRET", "CREDENTIAL", "PRIVATE_KEY", "AUTH", "KEY", "ACCESS_KEY")],
    ("key=value pairs", f"user=demo_reader password={PH} host={HOST} port=5440"),
    ("JSON on one line", '{"password": "[PASSWORD_1]", "port": 5440, "name": "orders"}'),
    ("env line then a port line", f"DB_PASSWORD={PH}\nDB_PORT=5440"),
    ("header", "Authorization: Bearer [TOKEN_1]"),
]

# No placeholder anywhere: on and off must give the same result, finding for finding.
NO_PLACEHOLDER = [
    f"DATABASE_URL=postgresql://demo_reader:{SECRET}@{HOST}:5440/orders",
    f"DB_PASSWORD={SECRET}\nDB_PORT=5440\nDB_HOST={HOST}",
    f'{{"database": {{"password": "{SECRET}", "port": 5440}}}}',
    f"password: {SECRET}\nport: 5440",
    f"login failed for demo_reader with password: {SECRET}",
    f"mysql -u demo_reader -p{SECRET} -h {HOST} -P 3306 orders",
    f"export API_TOKEN={SECRET}\ncurl -H 'Authorization: Bearer {SECRET}' https://demo-api.internal/v1",
    "postgresql://demo_reader@demo-db.internal:5440/orders",
    "The PASSWORD: rotated on 2026-12-01 by the admin",
    "PASSWORD_HINT: 5440/orders",
    "items[0]: 5440/orders and array[PASSWORD]: none",
    "def connect(password: str, port: int = 5440) -> None:\n    return open_db(password=password, port=port)",
    "No secret here. Port 5440, path /orders, host demo-db.internal.",
]
FIXTURES = sorted((ROOT / "fixtures" / "positive").iterdir()) + sorted((ROOT / "fixtures" / "negative").iterdir())

RULES_ONLY = ("PG_DETECTOR_ENABLE", "PG_DETECTOR_DISABLE", "PG_DETECTOR_CANDIDATE_POLICY", "PG_ML_CHECKPOINT",
              "PG_VERIFIER_BUNDLE", "PG_GITLEAKS_BIN", "PG_DETECTOR_CONFIG", "PG_DETECTOR_CONSENSUS")


def real_detector(option: str | None, **extra: str) -> Detector:
    """The shipped rule adapters (CredSweeper, promptguard-rules, shell-aware), without gitleaks or a model."""
    with mock.patch.dict(os.environ, {"PG_DETECTOR_FILTERS": "on", "PG_DETECTOR_FILTER_DUMMY": "off", **extra}):
        for name in RULES_ONLY + ((OPTION,) if option is None else ()):
            os.environ.pop(name, None)
        os.environ["PG_DETECTOR_DISABLE"] = "gitleaks"
        if option is not None:
            os.environ[OPTION] = option
        detector = load_detector()
        # What the worker answers at startup (/ready); the settings are read from the environment it runs in.
        detector.described = detector.describe()
        return detector


def found(detector: Detector, text: str) -> list[tuple[str, str]]:
    """(type, found text) per finding. The texts are ASCII except the arrow, which stands before every finding."""
    units = text.encode("utf-16-le")
    return [(finding["type"], units[finding["start"] * 2:finding["end"] * 2].decode("utf-16-le"))
            for finding in detector.scan(text, "tool_result")["findings"]]


def comparable(result: dict) -> dict:
    return {key: value for key, value in result.items() if key != "latency_ms"}


class RealDetector(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.off = real_detector("off")
        cls.on = real_detector("on")

    def test_the_default_is_off(self) -> None:
        self.assertEqual(settings.DEFAULTS[OPTION], "off")
        unset = real_detector(None)
        self.assertNotIn(NAME, unset.described.get("filters", []))
        # Off is not reported at all: the worker answers as it did before the option existed.
        self.assertEqual(unset.described["filter_settings"], {"PG_DETECTOR_FILTERS": "on", "PG_DETECTOR_FILTER_DUMMY": "off"})
        self.assertEqual(found(unset, URI), found(self.off, URI))

    def test_both_workers_report_the_setting(self) -> None:
        self.assertEqual(self.on.described["filter_settings"][OPTION], "on")
        self.assertNotIn(OPTION, self.off.described["filter_settings"])
        self.assertIn(NAME, self.on.described["filters"])
        self.assertNotIn(NAME, self.off.described["filters"])

    def test_off_every_stage_0_shape_is_found_again(self) -> None:
        for label, text in FOUND_AGAIN:
            with self.subTest(shape=label):
                findings = found(self.off, text)
                self.assertEqual(len(findings), 1, f"{label}: {len(findings)} finding(s) with the option off")
                self.assertEqual(findings[0][0], "PASSWORD", label)
                self.assertNotIn("PASSWORD", findings[0][1], f"{label}: the finding is not the placeholder itself")

    def test_on_no_stage_0_shape_is_found_again(self) -> None:
        for label, text in FOUND_AGAIN:
            with self.subTest(shape=label):
                result = self.on.scan(text, "tool_result")
                self.assertEqual(result["finding_count"], 0, f"{label}: {result['finding_count']} finding(s) with the option on")
                self.assertEqual(result["candidate_count"], 0, f"{label}: a candidate was left")
                self.assertEqual(result["filtered"].get(NAME), 1, f"{label}: filtered counts {result['filtered']}")
                self.assertTrue(result["ok"], label)

    def test_text_that_is_not_our_format_does_not_change(self) -> None:
        for label, text, today in NOT_OURS:
            with self.subTest(shape=label):
                off, on = self.off.scan(text, "tool_result"), self.on.scan(text, "tool_result")
                self.assertEqual(off["finding_count"], today, f"{label}: {off['finding_count']} finding(s) with the option off")
                self.assertEqual(comparable(on), comparable(off), f"{label}: the option changed the result")
                self.assertNotIn(NAME, on["filtered"], label)

    def test_what_was_never_found_stays_unfound(self) -> None:
        for label, text in NEVER_FOUND:
            with self.subTest(shape=label):
                off, on = self.off.scan(text, "tool_result"), self.on.scan(text, "tool_result")
                self.assertEqual(off["finding_count"], 0, label)
                self.assertEqual(comparable(on), comparable(off), f"{label}: the option changed the result")

    def test_a_real_secret_next_to_a_masked_address_is_still_found(self) -> None:
        beside = [
            ("on its own line", f"DATABASE_URL={URI}\nADMIN_PASSWORD={SECRET}"),
            ("in a second address", f"PRIMARY={URI}\nREPLICA=postgresql://demo_reader:{SECRET}@demo-db2.internal:5441/orders"),
            ("in a second address on the same line", f"{URI} postgresql://demo_reader:{SECRET}@demo-db2.internal:5441/orders"),
            ("after its own key on the same line", f"old {PH}, new password: {SECRET}"),
            ("a key word before the placeholder", f"password {PH}: {SECRET}"),
        ]
        for label, text in beside:
            with self.subTest(shape=label):
                off, on = found(self.off, text), found(self.on, text)
                self.assertTrue(any(value == SECRET for _, value in off), f"{label}: not found with the option off")
                self.assertEqual([value == SECRET for _, value in on], [True], f"{label}: {len(on)} finding(s) with the option on")

    def test_text_without_a_placeholder_is_the_same_on_and_off(self) -> None:
        texts = [(f"synthetic text {index}", text) for index, text in enumerate(NO_PLACEHOLDER)]
        texts += [(path.name, path.read_text(encoding="utf-8")) for path in FIXTURES if path.is_file()]
        self.assertGreater(len(texts), len(NO_PLACEHOLDER), "the fixture files were not read")
        total = 0
        for label, text in texts:
            with self.subTest(text=label):
                off, on = self.off.scan(text, "tool_result"), self.on.scan(text, "tool_result")
                self.assertEqual(comparable(on), comparable(off), f"{label}: the option changed the result")
                off_ballots, _ = self.off.collect([text])
                on_ballots, _ = self.on.collect([text])
                self.assertEqual(on_ballots, off_ballots, f"{label}: the option changed an adapter's findings")
                total += off["finding_count"]
        self.assertGreater(total, 20, "the comparison saw too few findings to mean anything")

    def test_the_accepted_loss_a_secret_whose_only_key_is_a_placeholder(self) -> None:
        # Decided on 2026-12-09: "[PASSWORD_1]: <secret>" uses the placeholder as the key, so CredSweeper's vote goes.
        # With the rule adapters alone nothing else finds that value, so it is not found at all.
        for label, text in [("colon", f"{PH}: {SECRET}"), ("equals", f"{PH}={SECRET}"), ("token", f"[TOKEN_1]: {SECRET}")]:
            with self.subTest(shape=label):
                self.assertEqual([value == SECRET for _, value in found(self.off, text)], [True], f"{label}: option off")
                off_ballots, _ = self.off.collect([text])
                on_ballots, _ = self.on.collect([text])
                self.assertEqual(len(off_ballots[0]["credsweeper"]), 1, label)
                self.assertEqual(on_ballots[0]["credsweeper"], [], f"{label}: CredSweeper's vote stayed")
                self.assertEqual({name: len(votes) for name, votes in on_ballots[0].items() if name != "credsweeper"},
                                 {name: len(votes) for name, votes in off_ballots[0].items() if name != "credsweeper"}, label)
                self.assertEqual(len(found(self.on, text)), 0, f"{label}: option on")

    def test_the_option_works_with_the_structure_filters_off(self) -> None:
        detector = real_detector("on", PG_DETECTOR_FILTERS="off")
        result = detector.scan(URI, "tool_result")
        self.assertEqual((result["finding_count"], result["filtered"]), (0, {NAME: 1}))
        self.assertEqual(detector.described["filters"], [NAME])

    def test_the_adapter_reports_where_the_key_word_stands(self) -> None:
        credsweeper = next(adapter for adapter in self.off.adapters if adapter.name == "credsweeper")
        masked = credsweeper.scan(URI)
        self.assertEqual(len(masked), 1)
        self.assertEqual([URI[start:end] for start, end in masked[0].key_spans], ["PASS"])
        self.assertTrue(all(URI.index(PH) < start and end < URI.index(PH) + len(PH) for start, end in masked[0].key_spans))
        text = f"DB_PORT=5440\nADMIN_PASSWORD={SECRET}"
        plain = credsweeper.scan(text)
        self.assertEqual([[text[start:end] for start, end in finding.key_spans] for finding in plain], [["PASS"]])
        url = f"postgresql://demo_reader:{SECRET}@{HOST}:5440/orders"
        self.assertEqual({finding.key_spans for finding in credsweeper.scan(url) if finding.rule_id == "URL Credentials"}, {()})


class Stub(DetectorAdapter):
    version = "test"

    def __init__(self, name: str, claims) -> None:
        super().__init__(name, {}, ROOT)
        self.claims = list(claims)  # (value, key word or None)

    def scan(self, text: str) -> list[RawFinding]:
        findings = []
        for value, key in self.claims:
            start = text.index(value)
            spans = () if key is None else tuple((at, at + len(key)) for at in range(len(text)) if text.startswith(key, at) and at < start)
            findings.append(RawFinding(start, start + len(value), "PASSWORD", "Password", "moderate", key_spans=spans))
        return findings


class FakeModel:
    threshold = 0.5
    model_version = "fake"

    def __init__(self, bundle, **_kw) -> None:
        self.calls = []

    def score(self, text, source, candidates):
        self.calls.append([text[c["start"]:c["end"]] for c in candidates])  # ASCII text: utf-16 offsets = indexes
        return [0.0 for _ in candidates]


def stub_scan(text: str, claims, option: str, adapter: str = "credsweeper", policy: str = "union"):
    with mock.patch.dict(os.environ, {OPTION: option, "PG_DETECTOR_FILTERS": "on", "PG_DETECTOR_FILTER_DUMMY": "off"}):
        verifier = VerifierStage({"bundle": "unused"}, ROOT, factory=lambda bundle, **kw: FakeModel(bundle, **kw)) if policy == "verifier" else None
        # With the verifier, a value one adapter of three found is ambiguous and goes to the verifier.
        adapters = [Stub(adapter, claims), Stub("gitleaks", []), Stub("promptguard-rules", [])]
        consensus = ConsensusPolicy.parse("majority" if policy == "verifier" else "any")
        detector = Detector(adapters, consensus, candidate_policy=policy, verifier=verifier)
        return detector.scan(text, "tool_result"), verifier


class KeyInsideAPlaceholder(unittest.TestCase):
    def kept(self, text: str, key: str | None, adapter: str = "credsweeper") -> bool:
        result, _ = stub_scan(text, [("5440/orders", key)], "on", adapter)
        return result["finding_count"] == 1

    def test_only_a_key_inside_our_own_placeholder_is_dropped(self) -> None:
        tail = "@demo-db.internal:5440/orders"
        for label, text, key, kept in [
            ("our placeholder", f"u:[PASSWORD_1]{tail}", "PASS", False),
            ("our part marker", f"u:[PASSWORD_1_PART]{tail}", "PASS", False),
            ("longer type name", f"u:[DB_PASSWORD_12]{tail}", "PASS", False),
            ("another type", f"u:[TOKEN_3]{tail}", "TOKEN", False),
            ("no brackets", f"u:PASSWORD_1{tail}", "PASS", True),
            ("shell template", f"u:${{DB_PASSWORD}}{tail}", "PASS", True),
            ("braces", f"u:{{PASSWORD_1}}{tail}", "PASS", True),
            ("lower case", f"u:[password_1]{tail}", "pass", True),
            ("no number", f"u:[PASSWORD]{tail}", "PASS", True),
            ("number first", f"u:[1_PASSWORD]{tail}", "PASS", True),
            ("open bracket only", f"u:[PASSWORD_1{tail}", "PASS", True),
            ("a space inside", f"u:[PASSWORD _1]{tail}", "PASS", True),
            ("the same key word also outside", f"PASS [PASSWORD_1]{tail}", "PASS", True),
            ("the key word only outside", f"PASSCODE [TOKEN_1]{tail}", "PASS", True),
            ("no key reported", f"u:[PASSWORD_1]{tail}", None, True),
        ]:
            with self.subTest(shape=label):
                self.assertEqual(self.kept(text, key), kept, label)

    def test_off_nothing_is_dropped(self) -> None:
        result, _ = stub_scan("u:[PASSWORD_1]@demo-db.internal:5440/orders", [("5440/orders", "PASS")], "off")
        self.assertEqual(result["finding_count"], 1)
        self.assertNotIn(NAME, result["filtered"])

    def test_a_dropped_finding_is_counted_by_name_only(self) -> None:
        result, _ = stub_scan("u:[PASSWORD_1]@demo-db.internal:5440/orders", [("5440/orders", "PASS")], "on")
        self.assertEqual(result["filtered"], {NAME: 1})
        self.assertEqual((result["findings"], result["candidates"]), ([], []))

    def test_a_dropped_finding_never_reaches_the_verifier(self) -> None:
        text = f"u:[PASSWORD_1]@demo-db.internal:5440/orders\npassword={SECRET}\n"
        claims = [("5440/orders", "PASS"), (SECRET, None)]
        off, off_verifier = stub_scan(text, claims, "off", policy="verifier")
        on, on_verifier = stub_scan(text, claims, "on", policy="verifier")
        scored = lambda verifier: sorted(value == SECRET for call in verifier.model.calls for value in call)
        self.assertEqual(scored(off_verifier), [False, True], "option off: both go to the verifier")
        self.assertEqual(scored(on_verifier), [True], "option on: only the value that was kept is scored")
        self.assertEqual(on["candidate_count"], 1)
        self.assertEqual(on["filtered"], {NAME: 1})

    def test_settings_report(self) -> None:
        with mock.patch.dict(os.environ, {OPTION: "on"}):
            self.assertEqual(filter_settings()[OPTION], "on")
        with mock.patch.dict(os.environ, {OPTION: ""}):
            self.assertNotIn(OPTION, filter_settings())
        with mock.patch.dict(os.environ, {OPTION: "off"}):
            self.assertNotIn(OPTION, filter_settings())


if __name__ == "__main__":
    unittest.main()
