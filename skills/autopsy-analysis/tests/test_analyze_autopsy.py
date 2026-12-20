import json
import subprocess
import sys
import unittest
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory


SKILL = Path(__file__).resolve().parents[1]
SCRIPT = SKILL / "scripts" / "analyze_autopsy.py"
FIXTURES = SKILL / "tests" / "fixtures"
sys.path.insert(0, str(SCRIPT.parent))
import analyze_autopsy as autopsy


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPT), *map(str, args)],
        capture_output=True, text=True, encoding="utf-8", timeout=15,
    )


class AutopsyAnalysisTests(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.input = Path(work.name) / "file-report.txt"

    def test_bom_csv_and_report_identity(self):
        path = FIXTURES / "basic.csv"
        data = path.read_bytes()
        self.assertTrue(data.startswith(b"\xef\xbb\xbf"))
        report = autopsy.analyze(path)
        self.assertEqual(report["schema_version"], "1.0")
        self.assertEqual(report["source"], {
            "filename": "basic.csv", "format": "csv", "size_bytes": len(data),
            "sha256": sha256(data).hexdigest(), "tool_version": None,
        })
        summary = report["summary"]
        self.assertEqual(summary["row_count"], 3)
        self.assertEqual(len(summary["columns"]), 13)
        self.assertEqual(summary["size"], {"measured": 3, "missing": 0, "invalid": 0, "total_bytes": 192})
        self.assertEqual(summary["deletion"], {"marked": 1, "unmarked": 2, "unrecognized": 0})
        self.assertEqual(summary["md5"], {"valid_format": 2, "missing": 1, "invalid": 0})
        self.assertEqual(summary["known_status"], {"known": 1, "notable": 1, "unknown": 1, "other": 0})

    def test_timestamps_are_compared_per_field_in_utc(self):
        times = autopsy.analyze(FIXTURES / "basic.csv")["summary"]["timestamps"]
        self.assertEqual(times["Last Accessed"]["missing"], 1)
        self.assertEqual(times["Last Accessed"]["earliest_utc"], "2024-06-03T01:00:00Z")
        self.assertEqual(times["Last Accessed"]["latest_utc"], "2024-06-03T02:00:00Z")
        self.assertEqual(times["File Created"]["unresolved_zone"], 1)
        self.assertEqual(times["File Created"]["comparable"], 2)
        self.assertEqual(times["Last Modified"]["earliest_utc"], "2024-06-02T07:00:00Z")
        self.assertEqual(times["Last Modified"]["latest_utc"], "2024-06-02T13:00:00Z")

    def test_tsv_and_txt_use_delimiter_in_header(self):
        self.input.write_bytes((FIXTURES / "basic.tsv").read_bytes())
        for path in (FIXTURES / "basic.tsv", self.input):
            report = autopsy.analyze(path)
            self.assertEqual(report["source"]["format"], "tsv")
            summary = report["summary"]
            self.assertEqual(summary["size"]["total_bytes"], 49)
            self.assertIsNone(summary["known_status"])
            self.assertNotIn("File Created", summary["timestamps"])
            modified = summary["timestamps"]["Last Modified"]
            self.assertEqual(modified["earliest_utc"], modified["latest_utc"])
            self.assertEqual(modified["comparable"], 2)

    def test_partial_values_and_unknown_columns(self):
        report = autopsy.analyze(FIXTURES / "partial.txt")
        self.assertEqual(report["source"]["format"], "csv")
        summary = report["summary"]
        self.assertEqual(summary["ignored_column_count"], 1)
        self.assertEqual(summary["size"], {"measured": 0, "missing": 1, "invalid": 1, "total_bytes": None})
        self.assertEqual(summary["md5"], {"valid_format": 0, "missing": 1, "invalid": 1})
        self.assertEqual(summary["deletion"]["unrecognized"], 1)
        self.assertEqual(summary["known_status"]["other"], 1)
        created = summary["timestamps"]["File Created"]
        self.assertEqual(created["invalid"], 1)
        self.assertEqual(created["unresolved_zone"], 1)
        self.assertIsNone(created["earliest_utc"])
        self.assertIsNone(created["latest_utc"])
        self.assertTrue(report["warnings"])

    def test_empty_export_preserves_unavailable_size(self):
        report = autopsy.analyze(FIXTURES / "empty.csv")
        summary = report["summary"]
        self.assertEqual(summary["row_count"], 0)
        self.assertIsNone(summary["size"]["total_bytes"])
        self.assertEqual(summary["deletion"]["marked"], 0)
        self.assertTrue(report["warnings"])

    def test_single_field_is_distinct_from_measured_zero(self):
        self.input.write_bytes(b'"Name"\r\n"left,right\tfile"\r\n\r\n')
        report = autopsy.analyze(self.input)
        self.assertEqual(report["source"]["format"], "text")
        summary = report["summary"]
        self.assertEqual(summary["row_count"], 1)
        for key in ("size", "md5", "deletion", "known_status"):
            self.assertIsNone(summary[key])
        self.input.write_bytes(b'"Size"\n"0"\n"9223372036854775808"\n')
        sizes = autopsy.analyze(self.input)["summary"]["size"]
        self.assertEqual(sizes["measured"], 1)
        self.assertEqual(sizes["invalid"], 1)
        self.assertEqual(sizes["total_bytes"], 0)

    def test_quoted_multiline_and_blank_rows(self):
        self.input.write_bytes(b'Name,Size\r\n"multi""line,\r\nname",42\r\n\r\n')
        result = autopsy.analyze(self.input)["summary"]
        self.assertEqual(result["row_count"], 1)
        self.assertEqual(result["size"]["total_bytes"], 42)

    def test_invalid_zone_missing_zone_and_date_boundaries(self):
        self.input.write_bytes(
            b'Last Accessed\n"2024-06-01 14:00:00"\n"2024-06-01 14:00:00 +2500"\n'
            b'"0001-01-01 00:00:00 GMT+09:00"\n"2024-06-01 01:00:00 +0900"\n""\n'
        )
        counts = autopsy.analyze(self.input)["summary"]["timestamps"]["Last Accessed"]
        self.assertEqual(counts["missing"], 1)
        self.assertEqual(counts["unresolved_zone"], 1)
        self.assertEqual(counts["invalid"], 2)
        self.assertEqual(counts["comparable"], 1)
        self.assertEqual(counts["earliest_utc"], "2024-05-31T16:00:00Z")

    def test_neither_format_discloses_evidence_values(self):
        for name in ("basic.csv", "partial.txt"):
            report = autopsy.analyze(FIXTURES / name)
            for output in (json.dumps(report, ensure_ascii=False), autopsy.render_markdown(report)):
                for value in ("예시", "two.dat", "/lab/", "0123456789abcdef", "Extra Field",
                              "other-label", "unclear", "bad-digest", "ignored text", "partial.dat"):
                    self.assertNotIn(value, output)

    def test_markdown_escapes_report_basename(self):
        report = autopsy.analyze(FIXTURES / "basic.tsv")
        report["source"]["filename"] = "[report](unsafe)\n<em>"
        markdown = autopsy.render_markdown(report)
        self.assertNotIn("[report](unsafe)", markdown)
        self.assertIn(r"\[report\]\(unsafe\)&lt;em&gt;", markdown)

    def test_reject_unsupported_or_malformed_input(self):
        for data in (
            b"", b"\xff\xfe", b"Name\n\x00", b"unrelated,header\n1,2", b"Name,Name\n1,2",
            b"Name,,Size", b"Name,Size\tHash Value", b'Name,Size\n"unterminated,1',
            b"Name,Size\nfile,1,extra", b'Name,Size\n"a"broken",1',
        ):
            with self.subTest(size=len(data)):
                self.input.write_bytes(data)
                with self.assertRaises(autopsy.InputError):
                    autopsy.analyze(self.input)

    def test_oversize_and_directory(self):
        with self.input.open("wb") as stream:
            stream.truncate(16 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(autopsy.InputError, "exceeds"):
            autopsy.analyze(self.input)
        with self.assertRaises(autopsy.InputError):
            autopsy.analyze(self.input.parent)

    def test_cli_json_stdout(self):
        path = FIXTURES / "basic.csv"
        result = run_cli(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), autopsy.analyze(path))
        self.assertEqual(result.stderr, "")

    def test_cli_new_file_and_no_overwrite(self):
        path = FIXTURES / "basic.tsv"
        args = (path, "--format", "markdown", "--output", self.input)
        result = run_cli(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(self.input.read_bytes(), autopsy.render_markdown(autopsy.analyze(path)).encode())
        self.input.write_bytes(b"preserve")
        self.assertEqual(run_cli(*args).returncode, 2)
        self.assertEqual(self.input.read_bytes(), b"preserve")

    def test_cli_error_preserves_source_and_has_no_raw_data(self):
        result = run_cli(FIXTURES / "malformed.csv", "--output", self.input)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("column count", result.stderr)
        self.assertNotIn("missing-column", result.stderr)
        self.assertFalse(self.input.exists())
        self.input.write_bytes(b"Name\nexample.txt\n")
        self.assertEqual(run_cli(self.input, "--output", self.input).returncode, 2)
        self.assertEqual(self.input.read_bytes(), b"Name\nexample.txt\n")


if __name__ == "__main__":
    unittest.main()
