"""Regression tests for local Nmap XML inventory and reporting."""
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
SCRIPT = SKILL / "scripts" / "analyze_nmap.py"
sys.path.insert(0, str(SCRIPT.parent))

import analyze_nmap as nmap


class NmapAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def local_xml(self, text, filename="sample.xml"):
        path = self.directory / filename
        path.write_text(text, encoding="utf-8")
        return path

    def fixture(self, name, allowed=None):
        return nmap.analyze(FIXTURES / name, allowed)

    def run_cli(self, *arguments):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *map(str, arguments)],
            capture_output=True,
            check=False,
        )

    def test_basic_inventory_and_source_hash(self):
        path = FIXTURES / "basic.xml"
        original = path.read_bytes()
        result = nmap.analyze(path)
        self.assertEqual(result["schema_version"], "1.0")
        self.assertEqual(result["source"]["filename"], "basic.xml")
        self.assertEqual(result["source"]["sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(result["source"]["size_bytes"], len(original))
        self.assertEqual(result["scanner"], {"version": "7.95", "xml_output_version": "1.05"})
        self.assertEqual(result["completion"]["status"], "complete")
        self.assertEqual(result["completion"]["declared_hosts"], {"up": 1, "down": 0, "total": 1})
        self.assertIsInstance(result["scan_timing"]["started_unix_seconds"], int)
        self.assertGreaterEqual(result["scan_timing"]["finished_unix_seconds"],
                                result["scan_timing"]["started_unix_seconds"])
        self.assertEqual(result["summary"]["host_count"], 1)
        self.assertEqual(result["summary"]["host_states"], {"up": 1})
        self.assertEqual(result["summary"]["explicit_port_count"], 2)
        self.assertEqual(result["summary"]["port_states"], {"closed": 1, "open": 1})
        host = result["hosts"][0]
        self.assertEqual(host["addresses"], [{"type": "ipv4", "value": "192.0.2.10"}])
        self.assertEqual(host["hostnames"], ["asset-basic.example.invalid"])
        self.assertEqual(host["ports"][0]["port"], 80)
        self.assertIsNone(host["ports"][0]["service"])
        service = host["ports"][1]["service"]
        self.assertEqual(service["method"], "probed")
        self.assertEqual(service["confidence"], 10)
        self.assertEqual(path.read_bytes(), original)
        self.assertIsNone(result["policy"])

    def test_six_states_and_aggregates_are_separate(self):
        result = self.fixture("multiple-hosts.xml")
        summary = result["summary"]
        self.assertEqual(summary["host_count"], 2)
        self.assertEqual(summary["explicit_port_count"], 7)
        self.assertEqual(
            summary["port_states"],
            {"open": 2, "closed": 1, "filtered": 1, "unfiltered": 1,
             "open|filtered": 1, "closed|filtered": 1},
        )
        self.assertEqual(summary["summarized_port_states"], {"closed": 2})
        self.assertEqual(result["hosts"][0]["extraports"], [{"state": "closed", "count": 2}])
        self.assertEqual(sum(len(host["ports"]) for host in result["hosts"]), 7)
        udp = result["hosts"][1]["ports"][-1]
        self.assertEqual((udp["protocol"], udp["port"], udp["state"]), ("udp", 53, "open|filtered"))
        self.assertIsNone(udp["service"])

    def test_ipv6_and_mac_addresses(self):
        host = self.fixture("ipv6.xml")["hosts"][0]
        self.assertEqual(
            host["addresses"],
            [{"type": "ipv6", "value": "2001:db8::10"}, {"type": "mac", "value": "02:00:00:00:00:10"}],
        )
        self.assertEqual(host["hostnames"], ["asset-v6.example.invalid"])
        self.assertEqual(host["ports"][0]["service"]["method"], "table")
        self.assertEqual(host["ports"][0]["service"]["confidence"], 3)

    def test_partial_result_preserves_observations(self):
        result = self.fixture("incomplete.xml")
        self.assertEqual(result["completion"]["status"], "unconfirmed")
        self.assertIsNone(result["completion"]["declared_hosts"])
        self.assertEqual(result["summary"]["port_states"], {"open": 1})
        self.assertTrue(result["warnings"])

    def test_error_completion_is_not_success(self):
        result = self.fixture("error.xml")
        self.assertEqual(result["completion"]["status"], "error")
        self.assertNotEqual(result["completion"]["status"], "complete")
        self.assertTrue(result["warnings"])

    def test_missing_and_inconsistent_source_host_totals(self):
        for totals, warning in (
            ("", "The runstats host totals are missing."),
            ('<hosts up="1" down="1" total="1"/>', "The runstats host totals are inconsistent."),
        ):
            with self.subTest(totals=totals):
                path = self.local_xml(f'<nmaprun scanner="nmap"><runstats><finished exit="success"/>{totals}</runstats></nmaprun>')
                result = nmap.analyze(path)
                self.assertEqual(result["completion"]["status"], "complete")
                self.assertIn(warning, result["warnings"])

    def test_complete_empty_result(self):
        result = self.fixture("empty.xml")
        self.assertEqual(result["completion"]["status"], "complete")
        self.assertEqual(result["summary"]["host_count"], 0)
        self.assertEqual(result["summary"]["explicit_port_count"], 0)
        self.assertEqual(result["summary"]["port_states"], {})
        self.assertEqual(result["hosts"], [])

    def test_bare_doctype_and_inert_stylesheet(self):
        result = self.fixture("doctype.xml")
        self.assertEqual(result["summary"]["host_count"], 1)
        self.assertEqual(result["completion"]["status"], "complete")
        self.assertNotIn("local-example.xsl", json.dumps(result))

    def test_entity_declarations_are_rejected(self):
        with self.assertRaises(nmap.InputError):
            self.fixture("unsafe-entity.xml")

    def test_external_doctype_is_rejected(self):
        path = self.local_xml(
            '<?xml version="1.0"?>\n<!DOCTYPE nmaprun SYSTEM "example.dtd">\n'
            '<nmaprun scanner="nmap" version="7.95" xmloutputversion="1.05"/>'
        )
        with self.assertRaises(nmap.InputError):
            nmap.analyze(path)

    def test_malformed_xml_and_wrong_root_are_rejected(self):
        with self.assertRaises(nmap.InputError):
            self.fixture("malformed.xml")
        path = self.local_xml('<other scanner="nmap"/>')
        with self.assertRaises(nmap.InputError):
            nmap.analyze(path)

    def test_bounded_input(self):
        with patch.object(nmap, "MAX_XML_BYTES", 32):
            with self.assertRaises(nmap.InputError):
                self.fixture("basic.xml")

    def test_excessive_xml_depth_is_rejected(self):
        path = self.local_xml('<nmaprun scanner="nmap">' + "<extra>" * 64 + "</extra>" * 64 + "</nmaprun>")
        with self.assertRaises(nmap.InputError):
            nmap.analyze(path)

    def test_policy_only_evaluates_explicit_open_transport_ports(self):
        allowed = nmap.load_policy(FIXTURES / "policy.json")
        result = self.fixture("multiple-hosts.xml", allowed)
        self.assertEqual(
            result["policy"],
            {"allowed_open_ports": [{"protocol": "tcp", "port": 443}],
             "evaluated_open_ports": 2, "outside_baseline_count": 1},
        )
        ports = [port for host in result["hosts"] for port in host["ports"]]
        policy_statuses = {port["port"]: port["policy_status"] for port in ports}
        self.assertEqual(
            policy_statuses,
            {80: None, 443: "allowed", 8080: None, 22: None, 25: None,
             8443: "outside_baseline", 53: None},
        )

    def test_empty_policy_is_a_deliberate_baseline(self):
        path = self.directory / "empty-policy.json"
        path.write_text('{"allowed_open_ports":[]}', encoding="utf-8")
        allowed = nmap.load_policy(path)
        result = self.fixture("basic.xml", allowed)
        self.assertEqual(result["policy"]["allowed_open_ports"], [])
        self.assertEqual(result["policy"]["evaluated_open_ports"], 1)
        self.assertEqual(result["policy"]["outside_baseline_count"], 1)
        self.assertIn("Allowed open baseline: Empty list", nmap.render_markdown(result))

    def test_policy_rejects_invalid_entries(self):
        path = self.directory / "invalid-policy.json"
        for value in [
            '{"allowed_open_ports":[{"protocol":"other","port":443}]}',
            '{"allowed_open_ports":[{"protocol":"tcp","port":65536}]}',
            '{"allowed_open_ports":[{"protocol":"tcp","port":true}]}',
            '{"allowed_open_ports":{}}',
            '{"allowed_open_ports":[],"allowed_open_ports":[]}',
            '{"allowed_open_ports":[{"protocol":"tcp","port":80,"port":443}]}',
            '[]',
            '{',
            '[' * 1_100 + ']' * 1_100,
        ]:
            with self.subTest(value=value):
                path.write_text(value, encoding="utf-8")
                with self.assertRaises(nmap.InputError):
                    nmap.load_policy(path)

    def test_ip_protocol_record_is_excluded_from_port_policy(self):
        path = self.local_xml(
            """<nmaprun scanner="nmap" version="7.95" xmloutputversion="1.05">
              <host>
                <status state="up"/>
                <address addr="192.0.2.6" addrtype="ipv4"/>
                <ports>
                  <port protocol="ip" portid="1"><state state="open"/></port>
                  <port protocol="ip" portid="256"><state state="open"/></port>
                </ports>
              </host>
            </nmaprun>"""
        )
        result = nmap.analyze(path, set())
        self.assertEqual(result["summary"]["explicit_port_count"], 1)
        self.assertEqual(result["policy"]["evaluated_open_ports"], 0)
        self.assertEqual(result["policy"]["outside_baseline_count"], 0)
        self.assertIsNone(result["hosts"][0]["ports"][0]["policy_status"])

    def test_unknown_fields_are_ignored_or_recorded_as_unknown(self):
        path = self.local_xml(
            """<nmaprun scanner="nmap" version="7.95" xmloutputversion="1.05">
              <host timedout="true">
                <status state="future-state"/>
                <address addr="192.0.2.5" addrtype="ipv4"/>
                <unknown marker="UNSUPPORTED_FIXTURE_FIELD"/>
                <ports>
                  <port protocol="tcp" portid="443">
                    <state state="future-state"/>
                    <service name="example" method="future-method" conf="11"/>
                  </port>
                  <port protocol="future-protocol" portid="80"/>
                </ports>
              </host>
            </nmaprun>"""
        )
        result = nmap.analyze(path)
        self.assertEqual(result["summary"]["host_states"], {"unknown": 1})
        self.assertEqual(result["summary"]["port_states"], {"unknown": 1})
        self.assertEqual(result["summary"]["explicit_port_count"], 1)
        self.assertTrue(result["hosts"][0]["timed_out"])
        service = result["hosts"][0]["ports"][0]["service"]
        self.assertIsNone(service["method"])
        self.assertIsNone(service["confidence"])
        self.assertNotIn("UNSUPPORTED_FIXTURE_FIELD", json.dumps(result))
        self.assertTrue(result["warnings"])

    def test_markdown_escaping_and_raw_content_exclusion(self):
        path = self.local_xml(
            """<nmaprun scanner="nmap" version="7.95" xmloutputversion="1.05"
                        args="SYNTHETIC_RAW_ARGUMENTS">
              <host>
                <status state="up"/>
                <address addr="192.0.2.5" addrtype="ipv4"/>
                <hostnames><hostname name="&lt;b&gt;name|table&lt;/b&gt;" type="user"/></hostnames>
                <ports>
                  <port protocol="tcp" portid="443">
                    <state state="open"/>
                    <service name="value|cell" product="&lt;i&gt;local&lt;/i&gt;" method="table" conf="3"/>
                    <script id="sample" output="SYNTHETIC_RAW_SCRIPT_OUTPUT"/>
                  </port>
                </ports>
              </host>
            </nmaprun>"""
        )
        result = nmap.analyze(path)
        markdown = nmap.render_markdown(result)
        self.assertIn(r"&lt;b&gt;name\|table&lt;/b&gt;", markdown)
        self.assertIn(r"value\|cell &lt;i&gt;local&lt;/i&gt;", markdown)
        self.assertNotIn("<b>name", markdown)
        self.assertNotIn("<i>local", markdown)
        for report in (json.dumps(result), markdown):
            self.assertNotIn("SYNTHETIC_RAW_ARGUMENTS", report)
            self.assertNotIn("SYNTHETIC_RAW_SCRIPT_OUTPUT", report)

    def test_cli_json_to_stdout_and_markdown_to_file(self):
        result = self.run_cli(FIXTURES / "basic.xml")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["summary"]["explicit_port_count"], 2)
        output = self.directory / "report.md"
        result = self.run_cli(
            FIXTURES / "multiple-hosts.xml",
            "--format", "markdown", "--policy", FIXTURES / "policy.json", "--output", output,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")
        report = output.read_text(encoding="utf-8")
        self.assertIn("# Nmap artifact analysis", report)
        self.assertIn("Allowed open baseline: tcp/443", report)
        self.assertIn("Outside supplied baseline: 1", report)
        self.assertIn("An open port or reported service version alone does not establish a vulnerability", report)

    def test_cli_markdown_stdout(self):
        result = self.run_cli(FIXTURES / "basic.xml", "--format", "markdown")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"# Nmap artifact analysis", result.stdout)
        report = result.stdout.decode("utf-8")
        self.assertIn("—", report)
        self.assertIn("192\\.0\\.2\\.10", report)

    def test_cli_never_overwrites_existing_file(self):
        output = self.directory / "report.json"
        original = b"ORIGINAL_REPORT"
        output.write_bytes(original)
        result = self.run_cli(FIXTURES / "basic.xml", "--output", output)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(output.read_bytes(), original)
        self.assertEqual(result.stdout, b"")
        original = (FIXTURES / "basic.xml").read_bytes()
        input_copy = self.directory / "evidence.xml"
        input_copy.write_bytes(original)
        result = self.run_cli(input_copy, "--output", input_copy)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(input_copy.read_bytes(), original)

    def test_cli_invalid_input_produces_no_report(self):
        output = self.directory / "report.json"
        result = self.run_cli(FIXTURES / "malformed.xml", "--output", output)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(result.stderr)
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
