#!/usr/bin/env python3
"""Unit tests for ioc_to_sigma.py and the STIX pattern parser.

Stdlib unittest, no pytest needed:
    python3 -m unittest discover -s tests -v   (from the repo root)
    python3 tests/test_converter.py            (or directly)
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import ioc_to_sigma as conv  # noqa: E402
import opencti_export as exp  # noqa: E402

SAMPLES = [
    {"type": "ipv4", "value": "203.0.113.10", "source": "AlienVault OTX",
     "confidence": 75, "valid_until": "2027-01-15T00:00:00.000Z"},
    {"type": "ipv4", "value": "203.0.113.11", "source": "AbuseIPDB",
     "confidence": 90, "valid_until": "2027-02-01T00:00:00.000Z"},
    {"type": "domain", "value": "malware-c2.example.com", "source": "AlienVault OTX",
     "confidence": 60, "valid_until": "2027-01-20T00:00:00.000Z"},
    {"type": "url", "value": "http://malware-c2.example.com/gate.php",
     "source": "URLhaus", "confidence": 85, "valid_until": "2026-12-31T00:00:00.000Z"},
    {"type": "sha256", "value": "a" * 64, "source": "MalwareBazaar",
     "confidence": 95, "valid_until": "2027-06-01T00:00:00.000Z"},
    {"type": "email", "value": "phish@example.com", "source": "some-feed"},  # unsupported
    {"type": "", "value": ""},  # invalid
]


class GroupingTests(unittest.TestCase):
    def test_groups_supported_and_skips_rest(self):
        grouped, skipped = conv.group_by_type(SAMPLES)
        self.assertEqual(skipped, 2)
        self.assertEqual(sorted(grouped.keys()), ["domain", "ipv4", "sha256", "url"])
        self.assertEqual(len(grouped["ipv4"]), 2)

    def test_normalise_rejects_unknown_type(self):
        self.assertIsNone(conv.normalise_indicator({"type": "email", "value": "x@y.z"}))
        self.assertIsNone(conv.normalise_indicator({"type": "ipv4", "value": "  "}))


class SigmaTests(unittest.TestCase):
    def test_sigma_contains_all_values_and_condition(self):
        grouped, _ = conv.group_by_type(SAMPLES)
        rule = conv.sigma_rule("ipv4", grouped["ipv4"], "tester", "2026-11-28")
        self.assertIn('"203.0.113.10"', rule)
        self.assertIn('"203.0.113.11"', rule)
        self.assertIn("condition: selection", rule)
        self.assertIn("logsource:", rule)
        self.assertIn("network_connection", rule)
        self.assertIn("status: experimental", rule)

    def test_sigma_escapes_quotes_and_backslashes(self):
        inds = [{"type": "domain", "value": 'evil"do\\main.example.com',
                 "source": "s", "confidence": 50, "valid_until": None}]
        rule = conv.sigma_rule("domain", inds, "tester", "2026-11-28")
        self.assertIn('"evil\\"do\\\\main.example.com"', rule)

    def test_high_confidence_marks_medium_level(self):
        grouped, _ = conv.group_by_type(SAMPLES)
        rule = conv.sigma_rule("sha256", grouped["sha256"], "tester", "2026-11-28")
        self.assertIn("level: medium", rule)


class SplTests(unittest.TestCase):
    def test_spl_lists_fields_and_values(self):
        grouped, _ = conv.group_by_type(SAMPLES)
        spl = conv.spl_search("ipv4", grouped["ipv4"])
        self.assertIn("src_ip", spl)
        self.assertIn("dest_ip", spl)
        self.assertIn('"203.0.113.10"', spl)
        self.assertIn("ioc_feed=\"opencti\"", spl)


class EndToEndTests(unittest.TestCase):
    def test_cli_writes_sigma_and_spl_per_type(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "in.json")
            with open(src, "w", encoding="utf-8") as fh:
                json.dump(SAMPLES, fh)
            outdir = os.path.join(tmp, "out")
            rc = conv.main(["--input", src, "--outdir", outdir, "--author", "tester"])
            self.assertEqual(rc, 0)
            files = sorted(os.listdir(outdir))
            # 4 supported types x (sigma yml + spl) = 8 files
            self.assertEqual(len(files), 8)
            self.assertIn("opencti_ipv4_watchlist.yml", files)
            self.assertIn("opencti_ipv4_watchlist.spl", files)
            with open(os.path.join(outdir, "opencti_domain_watchlist.yml"),
                      encoding="utf-8") as fh:
                body = fh.read()
            self.assertIn('"malware-c2.example.com"', body)


class PatternParserTests(unittest.TestCase):
    def test_simple_patterns(self):
        self.assertEqual(exp.parse_pattern("[ipv4-addr:value = '203.0.113.10']"),
                         ("ipv4", "203.0.113.10"))
        self.assertEqual(exp.parse_pattern("[domain-name:value = 'bad.example.com']"),
                         ("domain", "bad.example.com"))
        self.assertEqual(exp.parse_pattern("[url:value = 'http://bad.example.com/x']"),
                         ("url", "http://bad.example.com/x"))
        self.assertEqual(
            exp.parse_pattern("[file:hashes.'SHA-256' = '" + "b" * 64 + "']"),
            ("sha256", "b" * 64))
        self.assertEqual(
            exp.parse_pattern("[file:hashes.MD5 = '" + "c" * 32 + "']"),
            ("md5", "c" * 32))

    def test_composite_patterns_rejected(self):
        composite = ("[ipv4-addr:value = '203.0.113.10' AND "
                     "domain-name:value = 'bad.example.com']")
        self.assertIsNone(exp.parse_pattern(composite))
        self.assertIsNone(exp.parse_pattern(""))
        self.assertIsNone(exp.parse_pattern(None))


if __name__ == "__main__":
    unittest.main(verbosity=2)
