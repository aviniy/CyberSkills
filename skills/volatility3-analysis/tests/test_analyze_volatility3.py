"""Offline tests for the Volatility 3 renderer summary."""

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
SCRIPT = SKILL / "scripts" / "analyze_volatility3.py"
sys.path.insert(0, str(SCRIPT.parent))

import analyze_volatility3 as vol


class VolatilityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.input = self.directory / "export.txt"

    def rows(self, *records):
        self.input.write_text(json.dumps([{"__children": [], **row} for row in records]), encoding="utf-8")
        return vol.analyze(self.input)

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *map(str, args)],
            cwd=self.directory, capture_output=True, check=False, timeout=15,
        )

    def test_equivalent_trees_keep_independent_source_hashes(self):
        results = []
        for fmt in ("json", "jsonl"):
            path = FIXTURES / ("basic." + fmt)
            original = path.read_bytes()
            result = vol.analyze(path)
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(result["schema_version"], "1.0")
            self.assertEqual(result["source"], {
                "format": fmt, "filename": path.name, "size_bytes": len(original),
                "sha256": sha256(original).hexdigest(), "tool_version": None,
            })
            results.append(result)
        self.assertNotEqual(results[0]["source"]["sha256"], results[1]["source"]["sha256"])
        for field in ("summary", "warnings", "limitations"):
            self.assertEqual(results[0][field], results[1][field])

    def test_nested_rows_and_cell_coverage(self):
        summary = vol.analyze(FIXTURES / "basic.jsonl")["summary"]
        self.assertEqual(summary["root_count"], 2)
        self.assertEqual(summary["row_count"], 4)
        self.assertEqual(summary["nested_count"], 2)
        self.assertEqual(summary["leaf_count"], 2)
        self.assertEqual(summary["max_depth"], 3)
        self.assertEqual(summary["rows_by_depth"], {"1": 2, "2": 1, "3": 1})
        self.assertEqual(summary["column_count"], 13)
        self.assertEqual(summary["cells"], {"populated": 48, "empty": 0, "marker": 0, "null": 4, "omitted": 0})

    def test_repeated_ids_and_row_sums(self):
        counts = vol.analyze(FIXTURES / "basic.json")["summary"]["numeric_fields"]
        self.assertEqual(counts["PID"], {
            "valid": 4, "distinct": 3, "repeated": 1, "null": 0, "omitted": 0, "invalid": 0,
        })
        self.assertEqual(counts["PPID"]["distinct"], 4)
        self.assertEqual(counts["Threads"]["sum"], 9)
        self.assertEqual(counts["Threads"]["valid"], 4)
        self.assertEqual(counts["Handles"]["sum"], 120)
        self.assertEqual(counts["Handles"]["null"], 1)
        self.assertNotIn("TID", counts)

    def test_process_time_coverage_and_offsets(self):
        summary = vol.analyze(FIXTURES / "basic.json")["summary"]
        times = summary["timestamps"]
        self.assertEqual(times["CreateTime"], {
            "comparable": 3, "unresolved_zone": 1, "null": 0, "invalid": 0, "omitted": 0,
            "earliest_utc": "2025-01-15T10:00:00Z", "latest_utc": "2025-01-15T10:02:00.250000Z",
        })
        self.assertEqual(times["ExitTime"]["comparable"], 1)
        self.assertEqual(times["ExitTime"]["null"], 3)
        self.assertEqual(summary["creation_exit_pairs"], {"comparable": 1, "exit_before_creation": 0})

    def test_timeliner_date_fields_are_independent(self):
        report = vol.analyze(FIXTURES / "timeline.json")
        summary = report["summary"]
        self.assertFalse(report["warnings"])
        self.assertEqual(summary["row_count"], 2)
        self.assertEqual(summary["numeric_fields"], {})
        self.assertIsNone(summary["creation_exit_pairs"])
        dates = summary["timestamps"]
        self.assertEqual(dates["Created Date"]["earliest_utc"], "2025-01-15T10:00:00Z")
        self.assertEqual(dates["Created Date"]["latest_utc"], "2025-01-15T10:01:00Z")
        self.assertEqual(dates["Accessed Date"]["latest_utc"], "2025-01-15T10:05:00.500000Z")
        self.assertEqual(dates["Changed Date"]["latest_utc"], "2025-01-15T10:04:00Z")
        self.assertEqual(dates["Modified Date"]["latest_utc"], "2025-01-15T10:03:00Z")

    def test_linux_and_mac_field_names(self):
        summary = self.rows(
            {"PID": 0, "TID": 1, "CREATION TIME": "2025-01-01T01:00:00+09:00"},
            {"PID": 0, "TID": 2, "CREATION TIME": "2024-12-31T16:00:00Z"},
        )["summary"]
        self.assertEqual(summary["numeric_fields"]["PID"]["repeated"], 1)
        self.assertEqual(summary["numeric_fields"]["TID"]["distinct"], 2)
        created = summary["timestamps"]["CREATION TIME"]
        self.assertEqual(created["earliest_utc"], created["latest_utc"])
        mac = self.rows({"Start Time": "2025-01-02T23:30:00-02:00"})["summary"]
        self.assertEqual(mac["timestamps"]["Start Time"]["earliest_utc"], "2025-01-03T01:30:00Z")

    def test_same_second_fractions_and_reversed_pair(self):
        report = self.rows(
            {"CreateTime": "2025-01-01T00:00:00.1Z", "ExitTime": "2025-01-01T00:00:00Z"},
            {"CreateTime": "2025-01-01T00:00:00Z", "ExitTime": "2025-01-01T01:00:00+01:00"},
        )
        created = report["summary"]["timestamps"]["CreateTime"]
        self.assertEqual(created["earliest_utc"], "2025-01-01T00:00:00Z")
        self.assertEqual(created["latest_utc"], "2025-01-01T00:00:00.100000Z")
        self.assertEqual(report["summary"]["creation_exit_pairs"], {"comparable": 2, "exit_before_creation": 1})
        self.assertTrue(report["warnings"])

    def test_bad_date_zone_and_utc_overflow(self):
        values = ("2024-02-31T12:00:00Z", "2024-01-01T10:01:00+01:60", False,
                  "2024-01-01T10:01:00+24:00", "0001-01-01T00:00:00+01:00")
        times = self.rows(*({"ExitTime": value} for value in values))["summary"]["timestamps"]["ExitTime"]
        self.assertEqual(times["invalid"], len(values))
        self.assertIsNone(times["earliest_utc"])
        self.assertIsNone(times["latest_utc"])

    def test_time_warnings_distinguish_missing_offsets_from_invalid_times(self):
        naive = vol.analyze(FIXTURES / "basic.json")
        self.assertEqual(len(naive["warnings"]), 1)
        self.assertIn("without an offset", naive["warnings"][0])
        self.assertNotIn("invalid", naive["warnings"][0].lower())
        invalid = self.rows({"CreateTime": "bad", "ExitTime": "bad"})
        self.assertEqual(len(invalid["warnings"]), 1)
        self.assertIn("Invalid timestamps", invalid["warnings"][0])
        self.assertIn("2", invalid["warnings"][0])
        self.assertNotIn("without an offset", invalid["warnings"][0])

    def test_partial_omitted_null_invalid_and_zero(self):
        result = vol.analyze(FIXTURES / "partial.jsonl")
        summary = result["summary"]
        self.assertTrue(result["warnings"])
        self.assertEqual(summary["cells"]["null"], 7)
        self.assertEqual(summary["cells"]["omitted"], 10)
        for key in ("PID", "PPID"):
            self.assertEqual(summary["numeric_fields"][key], {
                "valid": 1, "invalid": 1, "null": 1, "omitted": 1, "distinct": 1, "repeated": 0,
            })
        self.assertEqual(summary["numeric_fields"]["Threads"]["sum"], 0)
        times = summary["timestamps"]
        self.assertEqual(times["CreateTime"]["earliest_utc"], "2025-01-15T10:00:00Z")
        for key in ("null", "invalid", "omitted", "unresolved_zone"):
            self.assertEqual(times["ExitTime"][key], 1)
        self.assertEqual(summary["creation_exit_pairs"]["comparable"], 0)

    def test_numeric_type_and_range(self):
        values = [True, False, 1.0, "1", 2**64, -1, None]
        summary = self.rows(*({"Handles": value} for value in values))["summary"]
        self.assertEqual(summary["numeric_fields"]["Handles"], {
            "valid": 0, "invalid": 6, "omitted": 0, "null": 1, "sum": None,
        })

    def test_generic_marker_counts_keep_zero_and_false(self):
        summary = vol.analyze(FIXTURES / "generic.json")["summary"]
        self.assertEqual(summary["cells"], {"populated": 2, "empty": 1, "null": 1, "omitted": 0, "marker": 2})
        self.assertEqual(summary["numeric_fields"], {})
        self.assertEqual(summary["timestamps"], {})

    def test_empty_outputs_are_distinct_from_structure_only(self):
        blank = self.directory / "blank.jsonl"
        blank.write_bytes(b"\r\n")
        for path in (FIXTURES / "empty.json", blank):
            report = vol.analyze(path)
            self.assertTrue(report["warnings"])
            self.assertEqual(report["summary"]["max_depth"], 0)
            self.assertEqual(report["summary"]["row_count"], 0)
        structure = self.rows({})
        self.assertEqual(structure["summary"]["row_count"], 1)
        self.assertEqual(structure["summary"]["column_count"], 0)
        self.assertTrue(structure["warnings"])
        blank.write_bytes(b"")
        with self.assertRaises(vol.InputError):
            vol.analyze(blank)

    def test_bom_crlf_and_unicode_line_separator_in_string(self):
        content = '\r\n{"Description":"left\u2028right","__children":[]}\r\n\r\n'.encode("utf-8-sig")
        self.input.write_bytes(content)
        result = vol.analyze(self.input)
        self.assertEqual(result["source"]["sha256"], sha256(content).hexdigest())
        self.assertEqual(result["source"]["format"], "jsonl")
        self.assertEqual(result["summary"]["row_count"], 1)

    def test_wrong_container_child_and_field_shapes(self):
        for content in (
            b"", b"\n", b"\xff", b"{}\n", b"null", b"1", b"[]\n[]", b"{}[]", b"banner\n[]", b"[]\nprogress",
            b'[{"PID": 1}]', b'[{"__children": {}}]', b'[{"__children":[null]}]',
            b'[{"__children":[{"PID":1}]}]', b'[{"__children": []," ":1}]',
            b'[{"__children":[],"nested":{}}]', b'[{"__children":[],"items":[1]}]',
            b'{"__children":[]}\n[]', b'{"__children":\n[]}',
        ):
            with self.subTest(content=content):
                self.input.write_bytes(content)
                with self.assertRaises(vol.InputError):
                    vol.analyze(self.input)

    def test_duplicate_keys_and_nonfinite_values(self):
        for content in (
            '{"__children":[],"__children":[]}', '{"__children":[],"PID":1,"PID":2}',
            '{"__children":[{"__children":[],"key":null,"key":false}]}',
            *('{"__children":[],"value":' + value + '}' for value in ("Infinity", "-Infinity", "NaN", "1e999")),
        ):
            with self.subTest(content=content):
                self.input.write_text(content, encoding="utf-8")
                with self.assertRaises(vol.InputError):
                    vol.analyze(self.input)

    def test_row_depth_and_column_boundaries(self):
        for limit, maximum in (("MAX_ROWS", 4), ("MAX_DEPTH", 3), ("MAX_COLUMNS", 13)):
            for name in ("basic.json", "basic.jsonl"):
                with self.subTest(limit=limit, sample=name):
                    with patch.object(vol, limit, maximum):
                        vol.analyze(FIXTURES / name)
                    with patch.object(vol, limit, maximum - 1):
                        with self.assertRaises(vol.InputError):
                            vol.analyze(FIXTURES / name)

    def test_file_limits_and_directory(self):
        self.input.write_bytes(b"[]")
        with patch.object(vol, "MAX_INPUT_BYTES", 2):
            vol.analyze(self.input)
            self.input.write_bytes(b"[]\n")
            with self.assertRaises(vol.InputError):
                vol.analyze(self.input)
        with self.assertRaises(vol.InputError):
            vol.analyze(self.directory)

    def test_both_formats_omit_unknown_keys_and_evidence_values(self):
        for report in (
            vol.analyze(FIXTURES / "basic.jsonl"), vol.analyze(FIXTURES / "timeline.json"),
            self.rows({"UNTRUSTED_KEY": "UNTRUSTED_TEXT", "PID": 99987321}),
        ):
            for output in (json.dumps(report), vol.render_markdown(report)):
                for marker in ("SYNTHETIC_PRIVATE", "LabOne.exe", "ImageFileName", "UNTRUSTED", "99987321"):
                    self.assertNotIn(marker, output)
                self.assertIn(report["source"]["sha256"], output)
                for note in report["warnings"] + report["limitations"]:
                    self.assertIn(note, output)

    def test_markdown_measurements_and_escaped_basename(self):
        result = vol.analyze(FIXTURES / "basic.json")
        result["source"]["filename"] = "[sample](bad)\n<tag>"
        text = vol.render_markdown(result)
        self.assertIn(r"\[sample\]\(bad\)&lt;tag&gt;", text)
        self.assertIn("Rows: 4 (2 roots, 2 nested)", text)
        self.assertIn("| PID | 4 | 0 | 0 | 0 | 3 | 1 |", text)
        self.assertIn("2025-01-15T10:02:00.250000Z", text)
        self.assertIn("Comparable creation and exit pairs: 1", text)

    def test_cli_json_and_utf8_file(self):
        path = self.directory / "기록.jsonl"
        path.write_bytes((FIXTURES / "basic.jsonl").read_bytes())
        result = self.cli(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), vol.analyze(path))
        target = self.directory / "report.md"
        saved = self.cli(path, "--format", "markdown", "--output", target)
        self.assertEqual(saved.returncode, 0, saved.stderr)
        self.assertEqual(saved.stdout, b"")
        self.assertEqual(target.read_bytes(), vol.render_markdown(vol.analyze(path)).encode("utf-8"))

    def test_cli_preserves_existing_source_and_report(self):
        original = (FIXTURES / "basic.json").read_bytes()
        self.input.write_bytes(original)
        target = self.directory / "existing"
        target.write_bytes(b"keep")
        for output in (self.input, target):
            result = self.cli(self.input, "--output", output)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")
        self.assertEqual(self.input.read_bytes(), original)
        self.assertEqual(target.read_bytes(), b"keep")

    def test_cli_no_partial_output_or_evidence_in_errors(self):
        self.input.write_bytes(b'{"__children":[]}\n{"PRIVATE_MARKER":')
        target = self.directory / "report.json"
        for path in (FIXTURES / "malformed.jsonl", self.input, self.directory / "missing"):
            result = self.cli(path, "--output", target)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(target.exists())
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(b"PRIVATE_MARKER", result.stderr)
            self.assertNotIn(b"Traceback", result.stderr)
        self.assertIn(b"line 2", self.cli(self.input).stderr)


if __name__ == "__main__":
    unittest.main()
