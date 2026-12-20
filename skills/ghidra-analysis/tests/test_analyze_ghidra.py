"""Offline tests for Ghidra export summaries."""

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
SCRIPT = SKILL / "scripts" / "analyze_ghidra.py"
sys.path.insert(0, str(SCRIPT.parent))

import analyze_ghidra as ghidra


class GhidraTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name)

    def export(self, content, name="sample.xml"):
        path = self.directory / name
        path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
        return path

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *map(str, args)],
            cwd=self.directory, capture_output=True, check=False, timeout=15,
        )

    def test_source_metadata_and_read_only(self):
        for sample, fmt in (("basic.xml", "xml"), ("basic.sarif", "sarif"), ("basic.txt", "text")):
            path = FIXTURES / sample
            data = path.read_bytes()
            result = ghidra.analyze(path)
            self.assertEqual(result["schema_version"], "1.0")
            self.assertEqual(result["source"], {
                "filename": sample, "format": fmt, "size_bytes": len(data),
                "sha256": sha256(data).hexdigest(), "tool_version": None if fmt == "text" else "11.4.2",
            })
            self.assertEqual(data, path.read_bytes())

    def test_xml_internal_program_dtd_and_direct_records(self):
        report = ghidra.analyze(FIXTURES / "basic.xml")
        self.assertEqual(report["summary"], {
            "headers": ["INFO_SOURCE", "PROCESSOR"],
            "sections": {"MEMORY_MAP": 1, "CODE": 1, "COMMENTS": 1,
                         "BOOKMARKS": 0, "SYMBOL_TABLE": 1, "FUNCTIONS": 2},
            "record_count": 6, "unknown_sections": 0, "unknown_records": 0,
        })
        self.assertFalse(report["warnings"])
        self.assertIn("| FUNCTIONS | 2 |", ghidra.render_markdown(report))

    def test_xml_missing_section_is_distinct_from_zero(self):
        result = ghidra.analyze(FIXTURES / "partial.xml")
        self.assertIsNone(result["source"]["tool_version"])
        self.assertEqual(result["summary"]["sections"], {"FUNCTIONS": 0})
        self.assertTrue(result["warnings"])

    def test_xml_defaults_are_not_source_fields(self):
        text = ('<!DOCTYPE PROGRAM [<!ATTLIST INFO_SOURCE TOOL CDATA "Ghidra 99.99">]>'
                '<PROGRAM NAME="Example"><INFO_SOURCE/><DATA><DEFINED_DATA/></DATA></PROGRAM>')
        result = ghidra.analyze(self.export(text))
        self.assertIsNone(result["source"]["tool_version"])
        self.assertEqual(result["summary"]["sections"], {"DATA": 1})

    def test_xml_unknown_sections_and_wrongly_nested_records(self):
        text = ('<PROGRAM NAME="Example"><CUSTOM_PRIVATE><FUNCTIONS/></CUSTOM_PRIVATE>'
                '<FUNCTIONS><PRIVATE_ITEM/><FUNCTION><FUNCTION/></FUNCTION></FUNCTIONS></PROGRAM>')
        result = ghidra.analyze(self.export(text))
        self.assertEqual(result["summary"]["unknown_sections"], 1)
        self.assertEqual(result["summary"]["unknown_records"], 1)
        self.assertEqual(result["summary"]["sections"], {"FUNCTIONS": 1})
        self.assertNotIn("PRIVATE", json.dumps(result))

    def test_xml_rejects_entities_external_dtd_and_notations(self):
        for declaration in (
            '<!DOCTYPE PROGRAM SYSTEM "missing.dtd">',
            '<!DOCTYPE PROGRAM PUBLIC "sample" "missing.dtd">',
            '<!DOCTYPE PROGRAM [<!ENTITY note "ignored">]>',
            '<!DOCTYPE PROGRAM [<!ENTITY note SYSTEM "missing.txt">]>',
            '<!DOCTYPE PROGRAM [<!ENTITY % note "ignored">]>',
            '<!DOCTYPE PROGRAM [<!NOTATION demo SYSTEM "missing.txt">]>',
            '<!DOCTYPE OTHER [<!ELEMENT OTHER EMPTY>]>',
        ):
            with self.subTest(declaration=declaration):
                with self.assertRaises(ghidra.InputError):
                    ghidra.analyze(self.export(declaration + '<PROGRAM NAME="Example"><DATA/></PROGRAM>'))

    def test_xml_malformed_unsupported_and_duplicate_sections(self):
        for content in (
            "", "<PROJECT/>", '<PROGRAM NAME="Sample">', "<PROGRAM><DATA/></PROGRAM>",
            '<PROGRAM NAME="Sample"><UNRELATED/></PROGRAM>',
            '<PROGRAM NAME="Sample"><DATA/><DATA/></PROGRAM>',
            '<PROGRAM NAME="Sample"><INFO_SOURCE TOOL="Other"/></PROGRAM>',
            '<?xml version="1.0" encoding="unknown"?><PROGRAM NAME="Sample"><DATA/></PROGRAM>',
        ):
            with self.subTest(content=content):
                with self.assertRaises(ghidra.InputError):
                    ghidra.analyze(self.export(content))

    def test_sarif_categories_results_and_locations(self):
        report = ghidra.analyze(FIXTURES / "basic.sarif")
        self.assertFalse(report["warnings"])
        self.assertEqual(report["summary"], {
            "run_count": 1, "artifact_count": 1, "result_count": 3,
            "results_with_locations": 2, "location_count": 3,
            "categories": {"FUNCTIONS": 2, "COMMENTS": 1}, "other_results": 0,
        })
        markdown = ghidra.render_markdown(report)
        self.assertIn("| COMMENTS | 1 |", markdown)
        self.assertIn("Location count: 3", markdown)

    def test_sarif_multiple_runs_and_unknown_category(self):
        document = json.loads((FIXTURES / "basic.sarif").read_bytes())
        document["runs"].append({
            "tool": {"driver": {"name": "Ghidra", "version": "12.0"}},
            "results": [{"ruleId": "PRIVATE_LABEL", "message": {"text": "PRIVATE_MESSAGE"}}],
        })
        path = self.export(json.dumps(document).encode("utf-8-sig"), "sample.sarif.json")
        report = ghidra.analyze(path)
        self.assertEqual(report["summary"]["run_count"], 2)
        self.assertEqual(report["summary"]["result_count"], 4)
        self.assertEqual(report["summary"]["other_results"], 1)
        self.assertIsNone(report["source"]["tool_version"])
        self.assertTrue(report["warnings"])
        self.assertNotIn("PRIVATE", json.dumps(report))
        self.assertNotIn("PRIVATE", ghidra.render_markdown(report))

    def test_sarif_empty_run_with_non_numeric_version(self):
        run = {"tool": {"driver": {"name": "Ghidra", "version": "PRIVATE_VERSION"}}, "results": []}
        path = self.export(json.dumps({"version": "2.1.0", "runs": [run]}), "input.sarif")
        report = ghidra.analyze(path)
        self.assertIsNone(report["source"]["tool_version"])
        self.assertEqual(report["summary"]["result_count"], 0)
        self.assertTrue(report["warnings"])
        self.assertNotIn("PRIVATE", json.dumps(report))

    def test_sarif_wrong_driver_or_result_shape(self):
        tool = {"driver": {"name": "Ghidra"}}
        for run in (
            {"tool": {"driver": {"name": "Other"}}, "results": []},
            {"tool": tool}, {"tool": "Ghidra", "results": []},
            {"tool": tool, "results": [None]}, {"tool": tool, "results": [{}]},
            {"tool": tool, "artifacts": [1], "results": []},
            {"tool": tool, "results": [{"ruleId": "FUNCTIONS", "message": 5}]},
            {"tool": tool, "results": [{"ruleId": "COMMENTS", "message": {"text": "Comment"}, "locations": [0]}]},
        ):
            with self.subTest(run=run):
                path = self.export(json.dumps({"version": "2.1.0", "runs": [run]}), "sample.json")
                with self.assertRaises(ghidra.InputError):
                    ghidra.analyze(path)

    def test_sarif_malformed_json_wrong_schema_and_duplicate_keys(self):
        for content in (
            b"\xff", "[1]", "{}", '{"version":"2.1.0","runs":[]}', '{"version":"other","runs":[{}]}',
            '{"runs": [', '{"runs":[],"runs":[]}', '{"x": Infinity}', '{"x": 1e999}',
        ):
            with self.subTest(content=content):
                with self.assertRaises(ghidra.InputError):
                    ghidra.analyze(self.export(content, "sample.sarif"))

    def test_text_measures_physical_lines(self):
        report = ghidra.analyze(FIXTURES / "basic.txt")
        self.assertEqual(report["summary"], {
            "line_count": 5, "blank_lines": 1, "nonblank_lines": 4,
            "indented_nonblank_lines": 4, "longest_line_characters": 40,
        })
        self.assertTrue(report["warnings"])
        self.assertIn("Nonblank lines: 4", ghidra.render_markdown(report))

    def test_text_bom_mixed_endings_and_unicode(self):
        data = "한글\r\n  \r\tSample\nEnd".encode("utf-8-sig")
        report = ghidra.analyze(self.export(data, "sample.TXT"))
        self.assertEqual(report["summary"], {
            "line_count": 4, "blank_lines": 1, "nonblank_lines": 3,
            "indented_nonblank_lines": 1, "longest_line_characters": 7,
        })

    def test_reject_blank_binary_and_unsupported_files(self):
        for content in ("", "\r\n\t", b"\xff", b"input\0x", b"input\x1b"):
            with self.assertRaises(ghidra.InputError):
                ghidra.analyze(self.export(content, "sample.txt"))
        with self.assertRaises(ghidra.InputError):
            ghidra.analyze(self.export("sample", "sample.bin"))
        with self.assertRaises(ghidra.InputError):
            ghidra.analyze(self.directory)

    def test_size_and_depth_limits(self):
        with patch.object(ghidra, "MAX_INPUT_BYTES", 4):
            ghidra.analyze(self.export("1234", "data.txt"))
            with self.assertRaises(ghidra.InputError):
                ghidra.analyze(self.export("12345", "data.txt"))
        with patch.object(ghidra, "MAX_DEPTH", 2):
            ghidra.analyze(self.export('<PROGRAM NAME="Sample"><CODE/></PROGRAM>'))
            with self.assertRaises(ghidra.InputError):
                ghidra.analyze(FIXTURES / "basic.xml")

    def test_aggregate_output_excludes_individual_evidence(self):
        for name in ("basic.xml", "basic.sarif", "basic.txt", "partial.xml"):
            report = ghidra.analyze(FIXTURES / name)
            for text in (json.dumps(report), ghidra.render_markdown(report)):
                for marker in ("SYNTHETIC_PRIVATE", "SyntheticProgram", "/sample/example", "00000100", "Sample annotation"):
                    self.assertNotIn(marker, text)
                self.assertIn(report["source"]["sha256"], text)
                for note in report["warnings"] + report["limitations"]:
                    self.assertIn(note, text)

    def test_cli_json_and_new_utf8_markdown(self):
        path = self.export((FIXTURES / "basic.xml").read_bytes(), "[목록]_1.xml")
        result = self.cli(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = ghidra.analyze(path)
        self.assertEqual(json.loads(result.stdout), report)
        target = self.directory / "report.md"
        result = self.cli(path, "--format", "markdown", "--output", target)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(target.read_bytes(), ghidra.render_markdown(report).encode("utf-8"))
        self.assertIn(r"\[목록\]\_1.xml", target.read_text(encoding="utf-8"))

    def test_cli_does_not_overwrite(self):
        original = (FIXTURES / "basic.xml").read_bytes()
        path = self.export(original)
        target = self.export("keep", "existing.md")
        for output in (target, path):
            self.assertEqual(self.cli(path, "--output", output).returncode, 2)
        self.assertEqual(target.read_bytes(), b"keep")
        self.assertEqual(path.read_bytes(), original)

    def test_cli_error_is_sanitized_and_creates_no_output(self):
        target = self.directory / "report.json"
        for source in (FIXTURES / "malformed.sarif", self.export("<SYNTHETIC_PRIVATE>"), self.directory / "absent"):
            result = self.cli(source, "--output", target)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(target.exists())
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(b"SYNTHETIC_PRIVATE", result.stderr)
            self.assertNotIn(b"Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
