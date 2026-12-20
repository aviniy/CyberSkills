"""Offline tests for synthetic x64dbg logs and trace framing."""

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
SCRIPT = SKILL / "scripts" / "analyze_x64dbg.py"
sys.path.insert(0, str(SCRIPT.parent))

import analyze_x64dbg as dbg


def sample(arch):
    return bytes.fromhex((FIXTURES / (arch + ".hex")).read_text(encoding="ascii"))


def envelope(header):
    return b"TRAC" + len(header).to_bytes(4, "little") + header


def trace(**values):
    fields = {"ver": 1, "arch": "x64", "compression": "", **values}
    return envelope(json.dumps(fields).encode())


class X64dbgTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def write(self, data, name="input.trace64"):
        path = self.directory / name
        path.write_bytes(data)
        return path

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *map(str, args)],
            cwd=self.directory, capture_output=True, check=False, timeout=15,
        )

    def test_log_source_and_line_coverage(self):
        path = FIXTURES / "basic.txt"
        data = path.read_bytes()
        result = dbg.analyze(path)
        self.assertEqual(path.read_bytes(), data)
        self.assertEqual(result["schema_version"], "1.0")
        self.assertEqual(result["source"], {
            "filename": "basic.txt", "format": "log", "tool_version": None,
            "sha256": sha256(data).hexdigest(), "size_bytes": len(data),
        })
        summary = result["summary"]
        self.assertEqual(summary["line_count"], 8)
        self.assertEqual(summary["recognized_lines"], 6)
        self.assertEqual(summary["unclassified_lines"], 1)
        self.assertEqual(summary["blank_lines"], 1)
        self.assertEqual(summary["markers"], {
            "process_start": 1, "process_stop": 1, "dll_load": 1,
            "dll_unload": 1, "thread_create": 1, "thread_exit": 1,
        })
        self.assertFalse(result["warnings"])

    def test_partial_log_keeps_repeats_and_unclassified_lines(self):
        report = dbg.analyze(FIXTURES / "partial.txt")
        summary = report["summary"]
        self.assertEqual(summary["markers"]["dll_load"], 2)
        self.assertEqual(summary["markers"]["process_stop"], 0)
        self.assertEqual(summary["unclassified_lines"], 1)
        self.assertTrue(report["warnings"])

    def test_encodings_and_line_endings(self):
        text = "DLL Loaded: EXAMPLE\r\nThread 12 exit\r\t\nother"
        for encoding, label in (("utf-8-sig", "UTF-8"), ("utf-16", "UTF-16")):
            with self.subTest(encoding=encoding):
                report = dbg.analyze(self.write(text.encode(encoding), "redirect.LOG"))
                summary = report["summary"]
                self.assertEqual(summary["encoding"], label)
                self.assertEqual(summary["line_count"], 4)
                self.assertEqual(summary["recognized_lines"], 2)
                self.assertEqual(summary["blank_lines"], 1)
                self.assertEqual(summary["unclassified_lines"], 1)

    def test_unknown_log_text_warns_without_echo(self):
        data = b"TRACE MESSAGE\ncustom DLL Loaded: X\nThread example exit\nThread 23 exit unknown"
        report = dbg.analyze(self.write(data, "custom.txt"))
        self.assertEqual(report["summary"]["recognized_lines"], 0)
        self.assertEqual(report["summary"]["unclassified_lines"], 4)
        self.assertTrue(report["warnings"])
        self.assertNotIn("TRACE MESSAGE", json.dumps(report))

    def test_malformed_and_binary_text_is_rejected(self):
        for data in (b"", b"\xef\xbb\xbf", b"\xff", b"\xff\xfe\x01", b"x\0y", b"bad\x07", b"\x7f"):
            with self.subTest(data=data):
                with self.assertRaises(dbg.InputError):
                    dbg.analyze(self.write(data, "invalid.log"))
        with self.assertRaises(dbg.InputError):
            dbg.analyze(self.write(b"other input", "notes.bin"))

    def test_trace_framing_for_both_architectures(self):
        for arch, name in (("x86", "lab.trace32"), ("x64", "lab.trace64")):
            with self.subTest(arch=arch):
                data = sample(arch)
                path = self.write(data, name)
                result = dbg.analyze(path)
                self.assertEqual(path.read_bytes(), data)
                self.assertEqual(result["source"], {
                    "filename": name, "format": "trace", "tool_version": None,
                    "sha256": sha256(data).hexdigest(), "size_bytes": len(data),
                })
                self.assertFalse(result["warnings"])
                self.assertEqual(result["summary"], {
                    "trace_format_version": 1, "architecture": arch,
                    "header_size_bytes": int.from_bytes(data[4:8], "little"),
                    "block_count": 3, "instruction_blocks": 2,
                    "user_blocks": 1, "user_payload_bytes": 3,
                    "explicit_thread_id_blocks": 1, "zero_opcode_size_blocks": 0,
                    "register_entries": 2, "memory_access_entries": 3,
                    "memory_new_data_entries": 1,
                })

    def test_architecture_comes_from_header(self):
        result = dbg.analyze(self.write(sample("x86"), "mismatch.trace64"))
        self.assertEqual(result["summary"]["architecture"], "x86")
        self.assertEqual(result["summary"]["instruction_blocks"], 2)
        self.assertTrue(result["warnings"])
        no_suffix = dbg.analyze(self.write(sample("x86"), "recording"))
        self.assertEqual(result["summary"], no_suffix["summary"])
        self.assertFalse(no_suffix["warnings"])

    def test_header_only_and_user_blocks(self):
        report = dbg.analyze(self.write(trace()))
        self.assertEqual(report["summary"]["block_count"], 0)
        self.assertTrue(report["warnings"])
        payload = b"\xff\x00\x00\x00\x00\x80\x02\x00\x00\x00\x00\x00"
        result = dbg.analyze(self.write(trace() + payload))
        self.assertEqual(result["summary"]["user_blocks"], 2)
        self.assertEqual(result["summary"]["user_payload_bytes"], 2)
        self.assertEqual(result["summary"]["instruction_blocks"], 0)
        self.assertTrue(result["warnings"])

    def test_zero_size_record_is_flagged(self):
        result = dbg.analyze(self.write(trace() + bytes(4)))
        self.assertEqual(result["summary"]["zero_opcode_size_blocks"], 1)
        self.assertTrue(result["warnings"])

    def test_missing_signature_size_or_header_bytes(self):
        for data in (b"", b"TRAC", b"TEST" + bytes(4), b"TRAC" + bytes(4),
                     b"TRAC" + b"\xff" * 4, trace()[:-1], envelope(b" " * (100 * 1024 + 1))):
            with self.assertRaises(dbg.InputError):
                dbg.analyze(self.write(data))

    def test_invalid_header_json(self):
        for header in (
            b"\xff", b"[", b"[]", b"{}", b'{"arch":"x64","ver":1}',
            b'{"ver":1,"ver":1,"arch":"x64","compression":""}',
            b'{"ver":1,"arch":"x64","compression":"","other":NaN}',
            b'{"ver":1,"arch":"x64","compression":"","other":1e999}',
        ):
            with self.subTest(header=header):
                with self.assertRaises(dbg.InputError):
                    dbg.analyze(self.write(envelope(header)))

    def test_unsupported_header_values(self):
        for change in ({"ver": True}, {"ver": 1.0}, {"ver": 2}, {"arch": "unknown"},
                       {"arch": []}, {"compression": "other"}, {"compression": None}):
            with self.subTest(change=change):
                with self.assertRaises(dbg.InputError):
                    dbg.analyze(self.write(trace(**change)))

    def test_truncated_instruction_at_each_internal_boundary(self):
        for arch in ("x86", "x64"):
            data = sample(arch)
            start = 8 + int.from_bytes(data[4:8], "little")
            # Stop just before the first complete synthetic record.
            first_size = 4 + 4 + 2 + 2 + 2 + 7 * (8 if arch == "x64" else 4)
            for end in range(start + 1, start + first_size):
                with self.subTest(arch=arch, end=end):
                    with self.assertRaises(dbg.InputError):
                        dbg.analyze(self.write(data[:end]))
            full = dbg.analyze(self.write(data[:start + first_size]))
            self.assertEqual(full["summary"]["instruction_blocks"], 1)

    def test_truncated_user_blocks(self):
        for payload in (b"\x80", b"\xff\x02\x00\x00", b"\x80\x03\x00\x00\x00\x00",
                        b"\x80\xff\xff\xff\xff"):
            with self.assertRaises(dbg.InputError):
                dbg.analyze(self.write(trace() + payload))

    def test_unknown_types_and_reserved_flags(self):
        for block in (b"\x01", b"\x7f", b"\0\0\0\x10", b"\0\0\x01\0\x02" + bytes(24)):
            with self.assertRaises(dbg.InputError):
                dbg.analyze(self.write(trace() + block))

    def test_file_size_and_directory_limits(self):
        with patch.object(dbg, "MAX_INPUT_BYTES", 3):
            dbg.analyze(self.write(b"abc", "sample.txt"))
            with self.assertRaises(dbg.InputError):
                dbg.analyze(self.write(b"abcd", "sample.txt"))
        with self.assertRaises(dbg.InputError):
            dbg.analyze(self.directory)

    def test_neither_format_reproduces_recorded_content(self):
        for path in (FIXTURES / "basic.txt", self.write(sample("x64")),
                     self.write(trace(path="PRIVATE_MODULE", hash="PRIVATE_DIGEST"), "header.trace64")):
            report = dbg.analyze(path)
            for output in (json.dumps(report), dbg.render_markdown(report)):
                self.assertIn(report["source"]["sha256"], output)
                for value in ("SYNTHETIC_PRIVATE", "Thread 123", "PRIVATE_MODULE", "PRIVATE_DIGEST"):
                    self.assertNotIn(value, output)
                for note in report["warnings"] + report["limitations"]:
                    self.assertIn(note, output)

    def test_markdown_counts_and_escaped_source_name(self):
        result = dbg.analyze(self.write(sample("x64")))
        result["source"]["filename"] = "[report](test)\n<tag>"
        markdown = dbg.render_markdown(result)
        self.assertIn(r"\[report\]\(test\)&lt;tag&gt;", markdown)
        self.assertIn("Instruction blocks: 2", markdown)
        self.assertIn("Memory access entries: 3", markdown)
        log = dbg.render_markdown(dbg.analyze(FIXTURES / "basic.txt"))
        self.assertIn("| DLL load | 1 |", log)

    def test_cli_json_and_new_utf8_markdown_file(self):
        path = self.write(sample("x86"), "테스트.trace32")
        result = self.cli(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), dbg.analyze(path))
        target = self.directory / "summary.md"
        saved = self.cli(path, "--format", "markdown", "--output", target)
        self.assertEqual(saved.returncode, 0, saved.stderr)
        self.assertEqual(saved.stdout, b"")
        self.assertEqual(target.read_bytes(), dbg.render_markdown(dbg.analyze(path)).encode())

    def test_no_overwrite(self):
        source = self.write(sample("x64"))
        target = self.write(b"keep", "report.md")
        for path in (source, target):
            result = self.cli(source, "--output", path)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(result.stdout)
        self.assertEqual(source.read_bytes(), sample("x64"))
        self.assertEqual(target.read_bytes(), b"keep")

    def test_rejected_input_creates_no_report_and_no_raw_errors(self):
        target = self.directory / "summary.json"
        for path in (self.write(sample("x64")[:-1]),
                     self.write(envelope(b'{"PRIVATE_MARKER":'), "bad.trace32"), self.directory / "absent"):
            result = self.cli(path, "--output", target)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(result.stdout)
            self.assertFalse(target.exists())
            self.assertNotIn(b"PRIVATE_MARKER", result.stderr)
            self.assertNotIn(b"Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
