"""Tests for the offline Burp Suite issues XML summary."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SKILL = Path(__file__).resolve().parents[1]
FIXTURES = SKILL / "tests" / "fixtures"
SCRIPT = SKILL / "scripts" / "analyze_burp.py"
sys.path.insert(0, str(SCRIPT.parent))

import analyze_burp as burp


class BurpReportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)

    def xml(self, text):
        path = self.directory / "sample.xml"
        path.write_text(text, encoding="utf-8")
        return path

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *map(str, args)],
            cwd=self.directory, capture_output=True, check=False,
        )

    def test_issue_types_serials_and_source_bytes(self):
        path = FIXTURES / "basic.xml"
        original = path.read_bytes()
        report = burp.analyze(path)
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(report["schema_version"], "1.0")
        self.assertEqual(report["source"], {
            "filename": "basic.xml",
            "format": "xml",
            "size_bytes": len(original),
            "sha256": sha256(original).hexdigest(),
            "tool_version": "2025.1",
        })
        self.assertFalse(report["warnings"])
        summary = report["summary"]
        self.assertEqual(summary["issue_count"], 3)
        self.assertEqual(summary["issues_with_type"], 3)
        self.assertEqual(summary["distinct_type_count"], 2)
        self.assertEqual(summary["issues_with_serial"], 3)
        self.assertEqual(summary["distinct_serial_count"], 3)
        self.assertEqual(summary["duplicate_serial_count"], 0)
        self.assertEqual(summary["issues_with_remediation"], 2)

    def test_matrix_and_margins(self):
        summary = burp.analyze(FIXTURES / "basic.xml")["summary"]
        matrix = summary["severity_by_confidence"]
        self.assertEqual(matrix["Medium"]["Firm"], 1)
        self.assertEqual(matrix["Low"]["Certain"], 1)
        self.assertEqual(matrix["Information"]["Tentative"], 1)
        for level, count in summary["severity_counts"].items():
            self.assertEqual(count, sum(matrix[level].values()))
        for label, count in summary["confidence_counts"].items():
            self.assertEqual(count, sum(row[label] for row in matrix.values()))
        self.assertEqual(sum(summary["confidence_counts"].values()), summary["issue_count"])

    def test_partial_records_and_duplicate_serials(self):
        report = burp.analyze(FIXTURES / "partial.xml")
        summary = report["summary"]
        self.assertIsNone(report["source"]["tool_version"])
        self.assertEqual(summary["issue_count"], 3)
        self.assertEqual(summary["issues_with_type"], 2)
        self.assertEqual(summary["distinct_type_count"], 1)
        self.assertEqual(summary["issues_with_serial"], 2)
        self.assertEqual(summary["distinct_serial_count"], 1)
        self.assertEqual(summary["duplicate_serial_count"], 1)
        self.assertEqual(summary["severity_counts"]["Information"], 1)
        self.assertEqual(summary["severity_counts"]["False Positive"], 1)
        self.assertEqual(summary["severity_counts"]["Unknown"], 1)
        self.assertEqual(summary["confidence_counts"]["Unknown"], 2)
        self.assertEqual(summary["issues_with_remediation"], 0)
        self.assertTrue(any("repeat" in warning for warning in report["warnings"]))

    def test_empty_export(self):
        report = burp.analyze(FIXTURES / "empty.xml")
        self.assertEqual(report["summary"]["issue_count"], 0)
        self.assertEqual(sum(report["summary"]["severity_counts"].values()), 0)
        self.assertTrue(report["warnings"])

    def test_scalars_repeated_nested_long_or_invalid(self):
        path = self.xml(
            "<issues><issue><serialNumber>-7</serialNumber><type>NaN</type>"
            "<severity>Medium</severity><severity>Low</severity>"
            "<confidence>Fi<b>r</b>m</confidence></issue>"
            "<issue><serialNumber>9223372036854775808</serialNumber><type>1</type>"
            "<severity>" + " " * 70 + "High</severity><confidence>fIrM</confidence></issue></issues>"
        )
        summary = burp.analyze(path)["summary"]
        self.assertEqual(summary["issues_with_serial"], 1)
        self.assertEqual(summary["issues_with_type"], 1)
        self.assertEqual(summary["severity_counts"]["Unknown"], 2)
        self.assertEqual(summary["confidence_counts"]["Unknown"], 1)
        self.assertEqual(summary["confidence_counts"]["Firm"], 1)

    def test_ignored_evidence_and_cdata(self):
        marker = "IGNORED_PRIVATE_MARKER"
        path = self.xml(
            f'<issues burpVersion="{marker}" exportTime="{marker}"><issue>'
            f"<serialNumber>9876543210</serialNumber><type>134217728</type><name>{marker}</name>"
            f"<host>https://example.invalid</host><path>/{marker}</path>"
            "<severity>Hi<![CDATA[gh]]></severity><confidence>Certain</confidence>"
            f"<remediationDetail><![CDATA[{marker}]]></remediationDetail>"
            f'<requestresponse><request base64="true">QUJDRA==</request>'
            f'<response base64="false">{marker}</response></requestresponse>'
            "<extra><severity>Low</severity><issue/></extra></issue></issues>"
        )
        result = burp.analyze(path)
        self.assertEqual(result["summary"]["severity_counts"]["High"], 1)
        self.assertEqual(result["summary"]["issue_count"], 1)
        self.assertEqual(result["summary"]["issues_with_remediation"], 1)
        for report in (json.dumps(result), burp.render_markdown(result)):
            for private in (marker, "example.invalid", "QUJDRA==", "9876543210", "134217728"):
                self.assertNotIn(private, report)

    def test_streaming_large_ignored_element(self):
        path = self.xml(
            "<issues><issue><issueDetail>" + "a" * 150000 + "</issueDetail>"
            "<severity>Medium</severity></issue></issues>"
        )
        report = burp.analyze(path)
        self.assertEqual(report["source"]["sha256"], sha256(path.read_bytes()).hexdigest())
        self.assertEqual(report["summary"]["severity_counts"]["Medium"], 1)
        self.assertLess(len(json.dumps(report)), 4000)

    def test_embedded_dtd_defaults_are_ignored(self):
        path = self.xml(
            '<!DOCTYPE issues [<!ELEMENT issues EMPTY><!ATTLIST issues burpVersion CDATA "2025.1">]>'
            '<issues/>'
        )
        self.assertIsNone(burp.analyze(path)["source"]["tool_version"])

    def test_external_and_internal_declarations_rejected(self):
        with self.assertRaises(burp.InputError):
            burp.analyze(FIXTURES / "unsafe-entity.xml")
        for declaration in (
            '<!DOCTYPE issues SYSTEM "example.dtd">',
            '<!DOCTYPE issues [<!ENTITY sample SYSTEM "example.txt">]>',
            '<!DOCTYPE issues [<!ENTITY % sample "test">]>',
            '<!DOCTYPE issues [<!NOTATION sample SYSTEM "example.txt">]>',
            '<!DOCTYPE other>',
        ):
            with self.subTest(declaration=declaration), self.assertRaises(burp.InputError):
                burp.analyze(self.xml(declaration + "<issues/>"))

    def test_malformed_and_unsupported_documents(self):
        with self.assertRaises(burp.InputError):
            burp.analyze(FIXTURES / "malformed.xml")
        for source in ("", "<items/>", "<issues><item/></issues>", '<issues xmlns="urn:other"/>',
                       '<?xml version="1.0" encoding="NoSuchCharset"?><issues/>'):
            with self.subTest(source=source), self.assertRaises(burp.InputError):
                burp.analyze(self.xml(source))

    def test_input_limits(self):
        for setting in ("MAX_INPUT_BYTES", "MAX_ELEMENTS", "MAX_DEPTH"):
            with self.subTest(setting=setting), patch.object(burp, setting, 2):
                with self.assertRaises(burp.InputError):
                    burp.analyze(FIXTURES / "basic.xml")

    def test_unsupported_multibyte_encoding_fails_cleanly(self):
        path = self.xml('<?xml version="1.0" encoding="cp949"?><issues/>')
        result = self.cli(path)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(b"Traceback", result.stderr)

    def test_json_stdout_and_utf8_markdown_file(self):
        path = self.directory / "이슈 [표본].xml"
        path.write_bytes((FIXTURES / "basic.xml").read_bytes())
        result = self.cli(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report, burp.analyze(path))
        output = self.directory / "report.md"
        result = self.cli(path, "--format", "markdown", "--output", output)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")
        markdown = output.read_text(encoding="utf-8")
        self.assertEqual(markdown, burp.render_markdown(report))
        self.assertIn(r"이슈 \[표본\]", markdown)
        self.assertIn("| Total | 1 | 1 | 1 | 0 | 3 |", markdown)

    def test_existing_report_and_source_preserved(self):
        path = self.xml("<issues/>")
        report = self.directory / "analysis.json"
        report.write_bytes(b"existing")
        for destination in (report, path):
            with self.subTest(destination=destination):
                original = destination.read_bytes()
                result = self.cli(path, "--output", destination)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(destination.read_bytes(), original)

    def test_failure_does_not_emit_partial_reports(self):
        output = self.directory / "out.json"
        for name in ("malformed.xml", "unsafe-entity.xml", "missing.xml"):
            with self.subTest(name=name):
                result = self.cli(FIXTURES / name, "--output", output)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertNotIn(b"Traceback", result.stderr)
                self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
