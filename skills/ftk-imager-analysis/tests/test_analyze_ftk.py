"""Offline tests for FTK Imager export summaries."""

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
SCRIPT = SKILL / "scripts" / "analyze_ftk.py"
sys.path.insert(0, str(SCRIPT.parent))

import analyze_ftk as ftk


BASIC = (FIXTURES / "basic.txt").read_text(encoding="utf-8")
MD5 = "0123456789abcdef0123456789abcdef"
SHA1 = "0123456789abcdefabcd0123456789abcdefabcd"


class FtkTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)

    def export(self, text, encoding="utf-8"):
        path = self.directory / "sample.txt"
        path.write_bytes(text.encode(encoding))
        return path

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *map(str, args)],
            cwd=self.directory, capture_output=True, check=False,
        )

    def test_source_and_recorded_intervals(self):
        path = FIXTURES / "basic.txt"
        original = path.read_bytes()
        report = ftk.analyze(path)
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(report["source"], {
            "filename": path.name, "sha256": sha256(original).hexdigest(),
            "size_bytes": len(original), "tool_version": "8.2.0.17", "format": "txt",
        })
        self.assertEqual(report["schema_version"], "1.0")
        self.assertFalse(report["warnings"])
        summary = report["summary"]
        self.assertEqual(summary["kind"], "image-summary")
        self.assertEqual(summary["segment_count"], 2)
        self.assertEqual(summary["acquisition"], {
            "started": "2025-01-15T10:00:00", "finished": "2025-01-15T10:02:00",
            "wall_seconds": 120,
        })
        self.assertEqual(summary["verification"]["wall_seconds"], 90)
        for algorithm in ("MD5", "SHA1"):
            self.assertEqual(summary["checksums"][algorithm], {
                "computed": "valid", "verification": "valid",
                "reported_status": "verified", "comparison": "match",
            })

    def test_mismatch_is_algorithm_specific(self):
        report = ftk.analyze(FIXTURES / "mismatch.txt")
        hashes = report["summary"]["checksums"]
        self.assertEqual(hashes["MD5"]["comparison"], "match")
        self.assertEqual(hashes["SHA1"]["comparison"], "mismatch")
        self.assertEqual(hashes["SHA1"]["reported_status"], "missing")
        self.assertTrue(any("SHA1" in note for note in report["warnings"]))
        self.assertIn("| SHA1 | valid | valid | missing | mismatch |", ftk.render_markdown(report))

    def test_marker_does_not_override_mismatch(self):
        text = BASIC.replace(MD5, "0" * 32, 1)
        report = ftk.analyze(self.export(text))
        row = report["summary"]["checksums"]["MD5"]
        self.assertEqual(row["reported_status"], "verified")
        self.assertEqual(row["comparison"], "mismatch")
        self.assertTrue(any("verified label" in note for note in report["warnings"]))

    def test_unknown_marker_is_never_echoed(self):
        report = ftk.analyze(self.export(BASIC.replace("verified", "PRIVATE_MARKER")))
        row = report["summary"]["checksums"]["SHA1"]
        self.assertEqual(row["reported_status"], "unrecognized")
        self.assertEqual(row["comparison"], "match")
        self.assertNotIn("PRIVATE_MARKER", json.dumps(report))

    def test_missing_verification_is_not_a_mismatch(self):
        report = ftk.analyze(FIXTURES / "partial.txt")
        self.assertIsNone(report["summary"]["verification"])
        self.assertTrue(report["warnings"])
        for row in report["summary"]["checksums"].values():
            self.assertEqual(row["verification"], "missing")
            self.assertEqual(row["comparison"], "unavailable")
        self.assertIn("Verification: No section", ftk.render_markdown(report))

    def test_invalid_and_missing_hashes(self):
        report = ftk.analyze(self.export(BASIC.replace(MD5, "z" * 32).replace(SHA1, "")))
        hashes = report["summary"]["checksums"]
        self.assertEqual(hashes["MD5"]["computed"], "invalid")
        self.assertEqual(hashes["SHA1"]["verification"], "missing")
        self.assertTrue(all(row["comparison"] == "unavailable" for row in hashes.values()))

    def test_english_dates_and_out_of_order_times(self):
        text = BASIC.replace("10:02:00", "09:59:59").replace("10:03:40", "26:01:02")
        report = ftk.analyze(self.export(text))
        self.assertIsNone(report["summary"]["acquisition"]["wall_seconds"])
        self.assertIsNone(report["summary"]["verification"]["finished"])
        self.assertEqual(len(report["warnings"]), 2)

    def test_inconsistent_weekday_is_unavailable(self):
        report = ftk.analyze(self.export(BASIC.replace("Wed Jan 15", "Thu Jan 15", 1)))
        self.assertIsNone(report["summary"]["acquisition"]["started"])
        self.assertIsNone(report["summary"]["acquisition"]["wall_seconds"])
        self.assertTrue(report["warnings"])

    def test_leading_blank_line_before_segment_entries(self):
        text = BASIC.replace("Segment list:", "Segment list:\n  \n")
        summary = ftk.analyze(self.export(text))["summary"]
        self.assertEqual(summary["segment_count"], 2)
        self.assertEqual(summary["verification"]["wall_seconds"], 90)

    def test_encodings_and_case_insensitive_comparison(self):
        text = BASIC.replace("Exterro", "AccessData").replace(MD5, MD5.upper(), 1)
        text = text.replace("Jan 15", "Jan  1").replace("\n", "\r\n")
        for encoding in ("utf-8-sig", "utf-16", "cp1252"):
            with self.subTest(encoding=encoding):
                report = ftk.analyze(self.export(text, encoding))
                self.assertFalse(report["warnings"])
                self.assertEqual(report["summary"]["checksums"]["MD5"]["comparison"], "match")

    def test_ambiguous_summaries_are_rejected(self):
        for text in (
            BASIC + "\n" + BASIC,
            BASIC + "\n[Computed Hashes]",
            BASIC + "\nMD5 checksum: " + MD5,
            BASIC + "\nVerification started: Wed Jan 15 10:00:00 2025",
            BASIC.split("[Computed Hashes]")[0],
        ):
            with self.assertRaises(ftk.InputError):
                ftk.analyze(self.export(text))

    def test_hash_list_preserves_repeated_rows_and_quoted_commas(self):
        report = ftk.analyze(FIXTURES / "hashes.csv")
        summary = report["summary"]
        self.assertFalse(report["warnings"])
        self.assertEqual(report["source"]["format"], "csv")
        self.assertIsNone(report["source"]["tool_version"])
        self.assertEqual(summary["kind"], "file-hash-list")
        self.assertEqual(summary["row_count"], 3)
        self.assertEqual(summary["complete_pairs"], 3)
        self.assertEqual(summary["distinct_pairs"], 2)
        self.assertEqual(summary["repeated_pairs"], 1)
        self.assertIn("Repeated pairs: 1", ftk.render_markdown(report))

    def test_hash_coverage_excludes_incomplete_pairs(self):
        text = (f"File Name,SHA-1,MD5\none,{SHA1},{MD5}\ntwo,{SHA1.upper()},{MD5}\n"
                f"three,,{MD5}\nfour,{SHA1},short\n")
        report = ftk.analyze(self.export(text, "utf-8-sig"))
        summary = report["summary"]
        self.assertEqual(summary["hash_coverage"]["SHA1"]["missing"], 1)
        self.assertEqual(summary["hash_coverage"]["MD5"]["invalid"], 1)
        self.assertEqual(summary["complete_pairs"], 2)
        self.assertEqual(summary["repeated_pairs"], 1)
        self.assertTrue(report["warnings"])

    def test_directory_listing(self):
        report = ftk.analyze(FIXTURES / "listing.tsv")
        summary = report["summary"]
        self.assertEqual(report["source"]["format"], "tsv")
        self.assertEqual(summary["kind"], "directory-listing")
        self.assertEqual(summary["row_count"], 3)
        self.assertEqual(summary["deletion_counts"], {"yes": 1, "no": 2, "unknown": 0})
        self.assertEqual(summary["sizes"], {"measured": 3, "missing": 0, "invalid": 0, "total_bytes": 512})
        self.assertEqual(summary["timestamp_fields_present"], {"created": 3, "modified": 3, "accessed": 3})
        self.assertIn("Reported bytes: 512", ftk.render_markdown(report))

    def test_unrecognized_sizes_and_missing_flags(self):
        text = ('Full Path,Filename,Is Deleted,Size,Date Created\n"one, A",one,,0,\n'
                'two,two,NO,-1,unknown\nthree,three,?,,\n')
        result = ftk.analyze(self.export(text))
        summary = result["summary"]
        self.assertEqual(summary["sizes"], {"measured": 1, "missing": 1, "invalid": 1, "total_bytes": 0})
        self.assertEqual(summary["deletion_counts"], {"yes": 0, "no": 1, "unknown": 2})
        self.assertEqual(summary["timestamp_fields_present"], {"created": 1})
        self.assertTrue(result["warnings"])

    def test_header_only_and_missing_size_total(self):
        report = ftk.analyze(self.export("Filename,Full Path,Is Deleted,Size\n"))
        self.assertEqual(report["summary"]["row_count"], 0)
        self.assertIsNone(report["summary"]["sizes"]["total_bytes"])
        self.assertTrue(report["warnings"])

    def test_bad_headers_rows_and_binary(self):
        for text in (
            "", "unrelated", "\x00image", "FileNames,SHA1,MD5,sha-1\n",
            "MD5,SHA1\tFileNames", "MD5,SHA1,Filename,Full Path,Size,Is Deleted",
            'MD5,SHA1,FileNames\n,,\"unfinished\n', "MD5,SHA1,FileNames\n,,A,extra",
        ):
            with self.assertRaises(ftk.InputError):
                ftk.analyze(self.export(text))

    def test_input_size_and_directory(self):
        with patch.object(ftk, "MAX_INPUT_BYTES", 8):
            with self.assertRaises(ftk.InputError):
                ftk.analyze(FIXTURES / "basic.txt")
        with self.assertRaises(ftk.InputError):
            ftk.analyze(FIXTURES)

    def test_both_formats_omit_case_identifiers_and_individual_values(self):
        for name in ("basic.txt", "hashes.csv", "listing.tsv"):
            result = ftk.analyze(FIXTURES / name)
            for output in (json.dumps(result), ftk.render_markdown(result)):
                for marker in ("SYNTHETIC_PRIVATE_NOTE", "SAMPLE-001", "Sample Reviewer", "LAB-01",
                               "sample.E01", "Training", "alpha.txt", MD5, SHA1):
                    self.assertNotIn(marker, output)
                self.assertIn(result["source"]["sha256"], output)

    def test_cli_json_and_new_utf8_markdown(self):
        source = self.directory / "[lab]_테스트.txt"
        source.write_bytes(BASIC.encode("utf-8"))
        result = self.cli(source)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), ftk.analyze(source))
        target = self.directory / "summary.md"
        saved = self.cli(source, "--format", "markdown", "--output", target)
        self.assertEqual(saved.returncode, 0, saved.stderr)
        self.assertEqual(saved.stdout, b"")
        content = target.read_text(encoding="utf-8")
        self.assertEqual(content, ftk.render_markdown(ftk.analyze(source)))
        self.assertIn(r"\[lab\]\_테스트.txt", content)
        self.assertEqual(self.cli(source, "--output", target).returncode, 2)
        self.assertEqual(content, target.read_text(encoding="utf-8"))
        self.assertEqual(self.cli(source, "--output", source).returncode, 2)
        self.assertEqual(source.read_bytes(), BASIC.encode("utf-8"))

    def test_cli_invalid_input_has_no_output_or_data_leak(self):
        target = self.directory / "summary.json"
        for path in (FIXTURES / "malformed.csv", self.export("PRIVATE_CONTENT"), self.directory / "absent"):
            result = self.cli(path, "--output", target)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")
            self.assertFalse(target.exists())
            self.assertNotIn(b"PRIVATE_CONTENT", result.stderr)
            self.assertNotIn(b"Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
