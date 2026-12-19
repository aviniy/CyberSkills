"""Regression tests for offline ZAP report aggregation."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SKILL = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
SCRIPT = SKILL / "scripts" / "analyze_zap.py"
sys.path.insert(0, str(SCRIPT.parent))

import analyze_zap as zap


class ZapAnalysisTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.path = self.directory / "표본 [1].json"

    def run_cli(self, *arguments):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *map(str, arguments)],
            capture_output=True, cwd=self.directory, check=False,
        )

    def with_groups(self, alerts):
        report = {"@version": "2.16.1", "site": [{"alerts": alerts}]}
        self.path.write_text(json.dumps(report), encoding="utf-8-sig")
        return zap.analyze(self.path)

    def test_source_hash_and_read_only_input(self):
        path = FIXTURES / "basic.json"
        original = path.read_bytes()
        report = zap.analyze(path)
        self.assertEqual(report["schema_version"], "1.0")
        self.assertEqual(report["source"], {
            "filename": "basic.json", "format": "json", "tool_version": "Dev Build",
            "size_bytes": len(original), "sha256": sha256(original).hexdigest(),
        })
        self.assertEqual(original, path.read_bytes())
        self.assertEqual(report["warnings"], [])

    def test_groups_are_distinct_from_instances_and_references(self):
        summary = zap.analyze(FIXTURES / "basic.json")["summary"]
        self.assertEqual(summary["site_count"], 2)
        self.assertEqual(summary["alert_group_count"], 3)
        self.assertEqual(summary["groups_with_alert_ref"], 3)
        self.assertEqual(summary["distinct_alert_ref_count"], 2)
        self.assertEqual(summary["distinct_rule_count"], 2)
        self.assertEqual(summary["groups_with_solution"], 2)
        self.assertEqual(summary["listed_instance_count"], 4)
        self.assertEqual(summary["declared_instance_count"], 4)
        self.assertEqual(summary["comparable_groups"], 3)
        self.assertEqual(summary["count_mismatch_groups"], 0)

    def test_risk_and_confidence_are_independent(self):
        summary = zap.analyze(FIXTURES / "basic.json")["summary"]
        self.assertEqual(summary["risk_counts"]["High"], 2)
        self.assertEqual(summary["confidence_counts"]["False Positive"], 1)
        self.assertEqual(summary["risk_by_confidence"]["Low"]["False Positive"], 1)
        self.assertEqual(summary["risk_by_confidence"]["High"]["Confirmed"], 1)
        self.assertEqual(summary["risk_by_confidence"]["High"]["Medium"], 1)
        self.assertEqual(sum(summary["risk_counts"].values()), 3)
        self.assertEqual(sum(summary["confidence_counts"].values()), 3)

    def test_all_codes_and_string_representations(self):
        groups = [{"riskcode": str(risk), "confidence": confidence}
                  for risk in range(4) for confidence in range(5)]
        summary = self.with_groups(groups)["summary"]
        for risk in ("Informational", "Low", "Medium", "High"):
            self.assertEqual(summary["risk_counts"][risk], 5)
            for confidence in ("False Positive", "Low", "Medium", "High", "Confirmed"):
                self.assertEqual(summary["risk_by_confidence"][risk][confidence], 1)

    def test_rule_and_reference_have_different_granularity(self):
        report = self.with_groups([
            {"pluginid": 10001, "alertRef": "10001-1", "solution": "  "},
            {"pluginid": "10001", "alertRef": "10001-2", "solution": "Sample"},
            {"pluginid": True, "alertRef": None, "solution": []},
        ])
        self.assertEqual(report["source"]["tool_version"], "2.16.1")
        summary = report["summary"]
        self.assertEqual(summary["groups_with_rule"], 2)
        self.assertEqual(summary["distinct_rule_count"], 1)
        self.assertEqual(summary["groups_with_alert_ref"], 2)
        self.assertEqual(summary["distinct_alert_ref_count"], 2)
        self.assertEqual(summary["groups_with_solution"], 1)

    def test_partial_coverage_and_unrecognized_codes(self):
        report = zap.analyze(FIXTURES / "partial.json")
        summary = report["summary"]
        self.assertIsNone(report["source"]["tool_version"])
        self.assertEqual(summary["risk_counts"]["Unknown"], 1)
        self.assertEqual(summary["confidence_counts"]["Unknown"], 1)
        self.assertEqual(summary["groups_with_instances"], 1)
        self.assertEqual(summary["groups_with_count"], 2)
        self.assertEqual(summary["listed_instance_count"], 1)
        self.assertEqual(summary["declared_instance_count"], 5)
        self.assertEqual(summary["comparable_groups"], 1)
        self.assertEqual(summary["comparable_listed_instances"], 1)
        self.assertEqual(summary["comparable_declared_instances"], 3)
        self.assertEqual(summary["count_mismatch_groups"], 1)
        self.assertTrue(report["warnings"])

    def test_equal_coverage_can_include_different_groups(self):
        report = self.with_groups([
            {"riskcode": 2, "instances": [{}, {}]},
            {"riskcode": 2, "count": 7},
            {"riskcode": 2, "instances": [{}, {}, {}], "count": 3},
        ])
        summary = report["summary"]
        self.assertEqual(summary["groups_with_instances"], summary["groups_with_count"])
        self.assertEqual(summary["comparable_groups"], 1)
        self.assertEqual(summary["comparable_listed_instances"], 3)
        self.assertEqual(summary["comparable_declared_instances"], 3)
        self.assertEqual(summary["count_mismatch_groups"], 0)
        self.assertIn("3 listed, 3 declared", zap.render_markdown(report))

    def test_equal_global_counts_can_hide_two_discrepancies(self):
        summary = self.with_groups([
            {"riskcode": 2, "instances": [], "count": 1},
            {"riskcode": 2, "instances": [{}], "count": 0},
        ])["summary"]
        self.assertEqual(summary["listed_instance_count"], summary["declared_instance_count"])
        self.assertEqual(summary["count_mismatch_groups"], 2)

    def test_unknown_values_are_not_zero_and_text_labels_are_ignored(self):
        values = [None, True, False, 0.0, "0.0", [], {}, "", -1, "42949672960"]
        groups = [{"riskcode": value, "confidence": value, "count": value,
                   "riskdesc": "High (Confirmed)"} for value in values]
        summary = self.with_groups(groups)["summary"]
        self.assertEqual(summary["risk_by_confidence"]["Unknown"]["Unknown"], len(values))
        self.assertIsNone(summary["listed_instance_count"])
        self.assertIsNone(summary["declared_instance_count"])
        self.assertEqual(summary["comparable_groups"], 0)
        self.assertIsNone(summary["comparable_listed_instances"])
        self.assertIsNone(summary["comparable_declared_instances"])

    def test_zero_instances_are_measured(self):
        summary = self.with_groups([{"alertRef": 10001, "instances": [], "count": "0"}])["summary"]
        self.assertEqual(summary["comparable_groups"], 1)
        self.assertEqual(summary["listed_instance_count"], 0)
        self.assertEqual(summary["declared_instance_count"], 0)

    def test_empty_report_and_empty_site(self):
        report = zap.analyze(FIXTURES / "empty.json")
        self.assertEqual(report["summary"]["site_count"], 0)
        self.assertEqual(report["summary"]["alert_group_count"], 0)
        self.assertEqual(report["summary"]["listed_instance_count"], 0)
        self.assertTrue(report["warnings"])
        self.assertEqual(self.with_groups([])["summary"]["site_count"], 1)

    def test_untrusted_text_and_http_fields_are_omitted(self):
        basic = zap.analyze(FIXTURES / "basic.json")
        private = self.with_groups([{
            "alert": "PRIVATE_LABEL",
            "desc": "PRIVATE_DESCRIPTION",
            "solution": "<p>PRIVATE_SOLUTION</p>",
            "instances": [{"uri": "https://sample.invalid/", "evidence": "PRIVATE_EVIDENCE",
                           "requestBody": "PRIVATE_CONTENT", "responseBody": "PRIVATE_RESPONSE"}],
        }])
        for report in (basic, private):
            for text in (zap.render_markdown(report), json.dumps(report)):
                for marker in ("PRIVATE_", "Sample review", ".invalid", "Review the approved", "99991001"):
                    self.assertNotIn(marker, text)

    def test_invalid_shapes(self):
        for item in ([], {}, {"alerts": []}, {"site": {}}, {"site": [None]}, {"site": [{}]},
                     {"site": [{"alerts": {}}]}, {"site": [{"alerts": [None]}]},
                     {"site": [{"alerts": [{"unrelated": 1}]}]},
                     {"site": [{"alerts": [{"alertRef": 1, "instances": [1]}]}]}):
            self.path.write_text(json.dumps(item), encoding="utf-8")
            with self.subTest(item=item), self.assertRaises(zap.InputError):
                zap.analyze(self.path)

    def test_duplicate_keys_invalid_encoding_and_invalid_numbers(self):
        for content in (b'{"site":[],"site":[]}', b'{"site":[],"x":NaN}', b"\xff",
                        b"[" * 1500 + b"]" * 1500):
            self.path.write_bytes(content)
            with self.subTest(size=len(content)), self.assertRaises(zap.InputError):
                zap.analyze(self.path)

    def test_limits(self):
        for limit in ("MAX_INPUT_BYTES", "MAX_ALERTS"):
            with patch.object(zap, limit, 2), self.assertRaises(zap.InputError):
                zap.analyze(FIXTURES / "basic.json")

    def test_cli_json_and_markdown_outside_skill_directory(self):
        self.path.write_bytes((FIXTURES / "basic.json").read_bytes())
        result = self.run_cli(self.path)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report, zap.analyze(self.path))
        output = self.directory / "요약.md"
        result = self.run_cli(self.path, "--format", "markdown", "--output", output)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")
        markdown = output.read_text(encoding="utf-8")
        self.assertEqual(markdown, zap.render_markdown(report))
        self.assertIn(r"표본 \[1\].json", markdown)
        self.assertIn(report["source"]["sha256"], markdown)
        self.assertIn("| Listed instances | 4 | 3 |", markdown)
        self.assertIn("| High | 0 | 0 | 1 | 0 | 1 | 0 | 2 |", markdown)

    def test_error_leaves_no_report_or_raw_content(self):
        output = self.directory / "report.json"
        self.path.write_text('{"PRIVATE_FIELD":', encoding="utf-8")
        for path in (self.path, FIXTURES / "malformed.json", self.directory / "missing.json"):
            result = self.run_cli(path, "--output", output)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(b"PRIVATE_FIELD", result.stderr)
            self.assertNotIn(b"Traceback", result.stderr)
            self.assertFalse(output.exists())

    def test_preserves_existing_files(self):
        self.path.write_bytes((FIXTURES / "basic.json").read_bytes())
        output = self.directory / "previous.md"
        output.write_bytes(b"EXISTING")
        for target in (self.path, output):
            original = target.read_bytes()
            result = self.run_cli(self.path, "--output", target)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(target.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
