# CyberSkills

CyberSkills is a project for independently installable Agent Skills that interpret cybersecurity tool output and produce evidence-based defensive analysis reports.

The workflows use artifacts supplied by the user from authorized environments, including lab results and digital forensic evidence.

## Available skills

| Skill | Version | Status |
| --- | --- | --- |
| [nmap-analysis](skills/nmap-analysis/SKILL.md) | 0.1.0 | Implemented |
| [wireshark-analysis](skills/wireshark-analysis/SKILL.md) | 0.2.0 | Implemented |
| [burp-suite-analysis](skills/burp-suite-analysis/SKILL.md) | 0.3.0 | Implemented |
| [owasp-zap-analysis](skills/owasp-zap-analysis/SKILL.md) | 0.3.0 | Implemented |

The Nmap skill reads existing XML results locally. It inventories reported hosts and ports, preserves observed port states and service identification confidence, compares confirmed open ports with an optional local policy, and generates JSON or Markdown.

The Wireshark skill summarizes protocols, IP endpoints, bidirectional IP pairs, frame lengths and timing from saved exports or captures. It records the source SHA-256 and flags limitations such as truncated frames and missing timestamps.

The Burp Suite and OWASP ZAP skills summarize saved reports by severity or risk, confidence and availability of remediation guidance. Both produce aggregate reports that omit targets, issue names, HTTP messages and free-text evidence.

## Getting started

Requirements

- Python 3.10 or later (verified locally with Python 3.14)
- An authorized local artifact or one of the synthetic samples below
- TShark for PCAP and PCAPNG files. The analyzer checks `PATH` and the standard Windows installation at `C:\Program Files\Wireshark`.
- Codex with Agent Skills support when using the skill through Codex

Run the examples from the repository root. All analyzers write JSON to standard output by default. Use `--format markdown` for a readable report and `--output FILE` to write a new file. Existing files are preserved.

### Nmap XML

The XML analyzer uses the Python standard library.

```powershell
python skills/nmap-analysis/scripts/analyze_nmap.py skills/nmap-analysis/tests/fixtures/basic.xml
```

To display a Markdown report, request the Markdown output format explicitly.

```powershell
python skills/nmap-analysis/scripts/analyze_nmap.py skills/nmap-analysis/tests/fixtures/basic.xml --format markdown
```

The command accepts the following arguments.

```text
python skills/nmap-analysis/scripts/analyze_nmap.py INPUT.xml [--format json|markdown] [--policy POLICY.json] [--output FILE]
```

For an optional policy comparison, supply a JSON file with an explicit allowed-open-port list. An example local baseline is below.

```json
{
  "allowed_open_ports": [
    { "protocol": "tcp", "port": 443 }
  ]
}
```

The baseline applies to the authorized lab artifacts being analyzed. A confirmed open port outside this list is a policy deviation requiring review.

See the [skill instructions](skills/nmap-analysis/SKILL.md) for the analysis workflow, interpretation constraints, and supporting resources.

### Wireshark packet exports and captures

The Python standard library handles Wireshark packet-list CSV, TShark fields with headers (CSV or TSV), and Wireshark or TShark JSON exports.

```powershell
python skills/wireshark-analysis/scripts/analyze_wireshark.py skills/wireshark-analysis/tests/fixtures/basic.csv --format markdown
python skills/wireshark-analysis/scripts/analyze_wireshark.py skills/wireshark-analysis/tests/fixtures/basic.json
```

For uncompressed PCAP and PCAPNG files, the analyzer reads packet metadata through local TShark with name resolution disabled. All Wireshark inputs have a 16 MiB size limit and a 100,000-packet limit.

```powershell
python skills/wireshark-analysis/scripts/analyze_wireshark.py skills/wireshark-analysis/tests/fixtures/basic.pcap
python skills/wireshark-analysis/scripts/analyze_wireshark.py skills/wireshark-analysis/tests/fixtures/basic.pcapng --format markdown
```

Each basic sample contains three packets totaling 182 wire bytes. The two TCP packets form one bidirectional IPv4 conversation, and one UDP packet forms an IPv6 conversation.

```text
python skills/wireshark-analysis/scripts/analyze_wireshark.py INPUT [--format json|markdown] [--output FILE]
```

See the [Wireshark skill instructions](skills/wireshark-analysis/SKILL.md) for supported fields and interpretation guidance.

### Burp Suite and OWASP ZAP reports

Each analyzer uses the Python standard library and accepts a saved export up to 16 MiB. Run the examples on the bundled synthetic reports.

```powershell
python skills/burp-suite-analysis/scripts/analyze_burp.py skills/burp-suite-analysis/tests/fixtures/basic.xml --format markdown
python skills/owasp-zap-analysis/scripts/analyze_zap.py skills/owasp-zap-analysis/tests/fixtures/basic.json --format markdown
```

To analyze your own report, provide the local export path and choose the output format.

```text
python skills/burp-suite-analysis/scripts/analyze_burp.py INPUT.xml [--format json|markdown] [--output FILE]
python skills/owasp-zap-analysis/scripts/analyze_zap.py INPUT.json [--format json|markdown] [--output FILE]
```

- **Burp Suite Professional** exports issues as XML. The report counts individual issues and distinct issue types. [Burp Suite skill instructions](skills/burp-suite-analysis/SKILL.md)
- **OWASP ZAP** exports Traditional JSON reports. The summary counts alert groups and distinct alert references, then compares listed instances with declared counts. [OWASP ZAP skill instructions](skills/owasp-zap-analysis/SKILL.md)

## Install a skill independently

Copy the complete directory for the skill you want into a local project's `.agents/skills/` directory. Keep its original folder name. For example, copy `skills/burp-suite-analysis` to `.agents/skills/burp-suite-analysis` and select it with `$burp-suite-analysis`.

See [OpenAI's documentation for standalone skills](https://learn.chatgpt.com/docs/build-skills) for discovery locations and invocation.

## Run tests

Run the suites from the repository root.

```powershell
python -m unittest discover -s skills/nmap-analysis/tests -p "test_*.py"
python -m unittest discover -s skills/wireshark-analysis/tests -p "test_*.py"
python -m unittest discover -s skills/burp-suite-analysis/tests -p "test_*.py"
python -m unittest discover -s skills/owasp-zap-analysis/tests -p "test_*.py"
```

The bundled samples are synthetic and use reserved documentation addresses. Tests process local files offline. Wireshark capture integration tests use TShark when available.

## Roadmap

| Release | Skills and milestones |
| --- | --- |
| 0.1.0 | Nmap |
| 0.2.0 | Wireshark |
| 0.3.0 | Burp Suite, OWASP ZAP |
| 0.4.0 | FTK Imager, Autopsy |
| 0.5.0 | Volatility 3 |
| 0.6.0 | IDA, Ghidra, x64dbg |
| 1.0.0 | Integrated validation and plugin packaging |

## Project documentation

- [Architecture](docs/architecture.md)
- [Development guide](docs/development-guide.md)
- [Reporting standard](docs/reporting-standard.md)
- [Contribution guide](CONTRIBUTING.md)

The project's skill format follows the [Agent Skills specification](https://agentskills.io/specification). A future bundled release will follow the [OpenAI plugin packaging guide](https://developers.openai.com/plugins/build/plugins).

## License

CyberSkills is licensed under the [Apache License 2.0](LICENSE).
