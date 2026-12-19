"""Regression tests for offline Wireshark traffic summaries."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SKILL = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
SCRIPT = SKILL / "scripts" / "analyze_wireshark.py"
sys.path.insert(0, str(SCRIPT.parent))

import analyze_wireshark as wireshark


class WiresharkAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def run_cli(self, *arguments):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *map(str, arguments)],
            capture_output=True,
            check=False,
        )

    def check_basic_traffic(self, filename):
        path = FIXTURES / filename
        original = path.read_bytes()
        report = wireshark.analyze(path)
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(report["schema_version"], "1.0")
        source = report["source"]
        self.assertEqual(source["filename"], filename)
        self.assertEqual(source["format"], path.suffix[1:])
        self.assertEqual(source["sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(source["size_bytes"], len(original))

        summary = report["summary"]
        self.assertEqual(summary["packet_count"], 3)
        self.assertEqual(summary["wire_bytes"], 182)
        self.assertEqual(summary["protocol_counts"], {"TCP": 2, "UDP": 1})
        self.assertEqual(summary["packets_with_ip_pair"], 3)
        self.assertEqual(summary["endpoint_count"], 4)
        self.assertEqual(summary["conversation_count"], 2)
        timing = report["timing"]
        self.assertEqual(timing["observations"], 3)
        if filename == "basic.csv":
            self.assertIsNone(summary["captured_bytes"])
            self.assertIsNone(summary["truncated_packets"])
            self.assertEqual(timing["basis"], "display")
            self.assertIsNone(timing["span_seconds"])
        else:
            self.assertEqual(summary["captured_bytes"], 182)
            self.assertEqual(summary["truncated_packets"], 0)
            self.assertEqual(timing["basis"], "epoch")
            self.assertEqual(timing["span_seconds"], "1")

        directions = {
            row["address"]: (row["sent_packets"], row["received_packets"])
            for row in report["endpoints"]
        }
        self.assertEqual(directions, {
            "192.0.2.1": (1, 1),
            "192.0.2.2": (1, 1),
            "2001:db8::1": (1, 0),
            "2001:db8::2": (0, 1),
        })
        conversations = {
            frozenset((row["address_a"], row["address_b"])): row["packets"]
            for row in report["conversations"]
        }
        self.assertEqual(conversations, {
            frozenset(("192.0.2.1", "192.0.2.2")): 2,
            frozenset(("2001:db8::1", "2001:db8::2")): 1,
        })
        self.assertNotIn("SYNTHETIC_INFO_ONLY", json.dumps(report))

    def test_packet_list_csv(self):
        self.check_basic_traffic("basic.csv")

    def test_tshark_fields_csv(self):
        self.check_basic_traffic("fields.csv")

    def test_nested_json_with_repeated_address_fields(self):
        self.check_basic_traffic("basic.json")

    def test_synthetic_capture_files(self):
        if not wireshark.find_tshark():
            self.skipTest("TShark is required for the capture file integration test.")
        for filename in ("basic.pcap", "basic.pcapng"):
            with self.subTest(filename=filename):
                self.check_basic_traffic(filename)

    def test_missing_tshark_only_affects_binary_captures(self):
        with patch.object(wireshark, "find_tshark", return_value=None):
            for filename in ("basic.pcap", "basic.pcapng"):
                with self.subTest(filename=filename), self.assertRaises(wireshark.InputError):
                    wireshark.analyze(FIXTURES / filename)
            self.check_basic_traffic("basic.csv")
            self.check_basic_traffic("basic.json")

    def test_truncation_missing_time_and_non_ip_traffic(self):
        report = wireshark.analyze(FIXTURES / "partial.json")
        summary = report["summary"]
        self.assertEqual(summary["packet_count"], 2)
        self.assertEqual(summary["wire_bytes"], 116)
        self.assertEqual(summary["captured_bytes"], 96)
        self.assertEqual(summary["truncated_packets"], 1)
        self.assertEqual(summary["packets_with_ip_pair"], 1)
        self.assertEqual(summary["endpoint_count"], 2)
        self.assertEqual(summary["conversation_count"], 1)
        self.assertEqual(summary["protocol_counts"], {"TCP": 1, "ARP": 1})
        self.assertEqual(report["timing"]["observations"], 1)
        self.assertTrue(report["warnings"])

    def test_header_only_csv(self):
        report = wireshark.analyze(FIXTURES / "empty.csv")
        self.assertEqual(report["summary"]["packet_count"], 0)
        self.assertEqual(report["summary"]["protocol_counts"], {})
        self.assertEqual(report["endpoints"], [])
        self.assertEqual(report["conversations"], [])
        self.assertEqual(report["timing"]["observations"], 0)
        self.assertIsNone(report["timing"]["span_seconds"])

    def test_invalid_row_width_and_malformed_json(self):
        for filename in ("malformed.csv", "malformed.json"):
            with self.subTest(filename=filename), self.assertRaises(wireshark.InputError):
                wireshark.analyze(FIXTURES / filename)

    def test_cli_default_json_and_utf8_markdown(self):
        path = self.directory / "합성 표본.csv"
        path.write_bytes((FIXTURES / "basic.csv").read_bytes())
        result = self.run_cli(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout.decode("utf-8"))
        self.assertEqual(report["source"]["filename"], path.name)
        self.assertEqual(report["summary"]["wire_bytes"], 182)

        result = self.run_cli(path, "--format", "markdown")
        self.assertEqual(result.returncode, 0, result.stderr)
        markdown = result.stdout.decode("utf-8")
        for expected in ("# Wireshark traffic summary", "합성 표본", "192.0.2.1", "2001:db8::2", "TCP", "UDP"):
            self.assertIn(expected, markdown)
        self.assertNotIn("SYNTHETIC_INFO_ONLY", markdown)

        output = self.directory / "report.md"
        result = self.run_cli(path, "--format", "markdown", "--output", output)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(output.read_text(encoding="utf-8"), markdown.replace("\r\n", "\n"))

    def test_cli_preserves_existing_report_and_input(self):
        path = self.directory / "sample.csv"
        path.write_bytes((FIXTURES / "basic.csv").read_bytes())
        report = self.directory / "report.json"
        report.write_bytes(b"EXISTING_REPORT")
        for output in (path, report):
            with self.subTest(output=output):
                original = output.read_bytes()
                result = self.run_cli(path, "--output", output)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(output.read_bytes(), original)
                self.assertEqual(result.stdout, b"")

    def test_cli_malformed_input_produces_no_report(self):
        output = self.directory / "report.json"
        result = self.run_cli(FIXTURES / "malformed.json", "--output", output)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(result.stderr)
        self.assertFalse(output.exists())

    def test_full_and_selected_tshark_json_round_trip(self):
        decoder = wireshark.find_tshark()
        if not decoder:
            self.skipTest("Local TShark is needed for JSON export comparison.")
        path = self.directory / "export.json"
        command = [decoder, "-n", "-r", str(FIXTURES / "basic.pcapng"), "-T", "json"]
        selected = []
        for field in wireshark.CAPTURE_FIELDS:
            selected.extend(["-e", field])
        for options in ([], selected):
            with self.subTest(selected_fields=bool(options)):
                export = subprocess.run(command + options, capture_output=True, check=True, timeout=30)
                path.write_bytes(export.stdout)
                report = wireshark.analyze(path)
                self.assertEqual(report["timing"]["basis"], "epoch")
                self.assertEqual(report["timing"]["minimum"], "1700000000")
                self.assertEqual(report["timing"]["span_seconds"], "1")
                self.assertEqual(report["summary"]["wire_bytes"], 182)
                self.assertEqual(report["summary"]["protocol_counts"], {"TCP": 2, "UDP": 1})
                self.assertEqual(report["summary"]["conversation_count"], 2)

    def test_nanoseconds_and_out_of_order_epoch(self):
        path = self.directory / "times.json"
        frames = [
            {"frame.time_epoch": ["2023-11-14T22:13:20.000000002Z"], "frame.time_relative": ["0"]},
            {"frame.time_epoch": ["1700000000.000000001"], "frame.time_relative": ["1"]},
            {"frame.time_relative": ["2"]},
        ]
        path.write_text(json.dumps([{"_source": {"layers": layer}} for layer in frames]), encoding="utf-8")
        report = wireshark.analyze(path)
        timing = report["timing"]
        self.assertEqual(timing["basis"], "epoch")
        self.assertEqual(timing["observations"], 2)
        self.assertEqual(timing["span_seconds"], "0.000000001")
        self.assertTrue(any("decrease" in note for note in report["warnings"]))

    def test_bom_tab_fields_relative_time_and_missing_lengths(self):
        path = self.directory / "fields.tsv"
        path.write_text(
            "frame.time_relative\tframe.len\tframe.cap_len\tframe.protocols\n"
            "-0.5\t0\t0\teth:ip:tcp\n0.5\t\t\teth:ip:udp\n",
            encoding="utf-8-sig",
        )
        result = wireshark.analyze(path)
        self.assertEqual(result["timing"]["basis"], "relative")
        self.assertEqual(result["timing"]["span_seconds"], "1")
        self.assertEqual(result["summary"]["wire_bytes"], 0)
        self.assertEqual(result["summary"]["packets_with_both_lengths"], 1)

    def test_repeated_selected_fields_and_tunnels_never_become_ip_pairs(self):
        path = self.directory / "layers.json"
        path.write_text(
            '[{"_source":{"layers":{"frame.len":"68","ip.src":"192.0.2.1",'
            '"ip.src":"192.0.2.3","ip.dst":"192.0.2.2"}}},'
            '{"_source":{"layers":{"frame.len":["68"],"ip.src":["192.0.2.1","192.0.2.3"],'
            '"ip.dst":["192.0.2.2"]}}},'
            '{"_source":{"layers":{"frame.len":98,"ip.src":"192.0.2.1","ip.dst":"192.0.2.2",'
            '"ipv6.src":"2001:db8::1","ipv6.dst":"2001:db8::2"}}}]',
            encoding="utf-8",
        )
        report = wireshark.analyze(path)
        self.assertEqual(report["summary"]["packet_count"], 3)
        self.assertEqual(report["summary"]["packets_with_ip_pair"], 0)
        self.assertEqual(report["endpoints"], [])

    def test_unsupported_and_malformed_exports(self):
        cases = [
            ("other.csv", "a,b\n1,2"),
            ("repeat.csv", "Length,Protocol,Protocol\n54,TCP,TCP"),
            ("badlength.csv", "frame.len,frame.cap_len\n20,21"),
            ("badquote.csv", 'Protocol,Length\n"TCP,60'),
            ("wrong.json", "{}"),
            ("other.json", '[{"_source":{"layers":{"data":"unrelated"}}}]'),
            ("bad.json", '[{"_source":{"layers":{"frame.len":NaN}}}]'),
            ("broken.json", "[null]"),
            ("sample.pcap", "unrecognized file format"),
        ]
        for name, data in cases:
            with self.subTest(name=name), self.assertRaises(wireshark.InputError):
                path = self.directory / name
                path.write_text(data, encoding="utf-8")
                wireshark.analyze(path)

    def test_capture_errors_discard_partial_output(self):
        decoder = wireshark.find_tshark()
        if not decoder:
            self.skipTest("Local TShark is needed to validate truncated files.")
        for name in ("basic.pcap", "basic.pcapng"):
            with self.subTest(name=name):
                path = self.directory / name
                path.write_bytes((FIXTURES / name).read_bytes()[:-3])
                result = self.run_cli(path)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertNotIn(b"Traceback", result.stderr)

    def test_size_and_packet_limits(self):
        for limit in ("MAX_INPUT_BYTES", "MAX_PACKETS"):
            with patch.object(wireshark, limit, 2):
                for name in ("basic.json", "basic.csv"):
                    with self.subTest(limit=limit, name=name), self.assertRaises(wireshark.InputError):
                        wireshark.analyze(FIXTURES / name)

    def test_group_limits_preserve_distinct_counts(self):
        with patch.object(wireshark, "MAX_GROUPS", 1):
            report = wireshark.analyze(FIXTURES / "basic.json")
        self.assertEqual(report["summary"]["endpoint_count"], 4)
        self.assertEqual(report["summary"]["conversation_count"], 2)
        self.assertEqual(len(report["endpoints"]), 1)
        self.assertEqual([row["packets"] for row in report["conversations"]], [2])

    def test_untrusted_text_and_application_fields_are_omitted(self):
        path = self.directory / "[report](ref).json"
        layers = {
            "frame": {"frame.len": "76", "frame.protocols": "eth:ip:udp:<b>example</b>"},
            "data": {"data.data": "UNUSED_APPLICATION_FIELD"},
            "_ws.col": {"_ws.col.info": "IGNORED_LABEL"},
        }
        path.write_text(json.dumps([{"_source": {"layers": layers}}]), encoding="utf-8")
        report = wireshark.analyze(path)
        self.assertEqual(report["summary"]["protocol_counts"], {"UNKNOWN": 1})
        markdown = wireshark.render_markdown(report)
        self.assertNotIn("[report](ref)", markdown)
        for text in (markdown, json.dumps(report)):
            for marker in ("<b>", "UNUSED_APPLICATION_FIELD", "IGNORED_LABEL"):
                self.assertNotIn(marker, text)


if __name__ == "__main__":
    unittest.main()
