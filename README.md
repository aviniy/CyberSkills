# CyberSkills

CyberSkills 1.0.4 bundles ten independently installable Agent Skills in one [portable plugin](plugin.json). Each skill reads saved cybersecurity tool output and produces a defensive analysis report in JSON or Markdown.

Use synthetic samples or sanitized copies of exports you are authorized to analyze. Read the [privacy policy](PRIVACY.md) before selecting a file. It covers restricted inputs, report contents, data retention and support.

## Choose an installation

| Goal | How to start |
| --- | --- |
| Use one skill | Copy its complete directory from `skills/` into the target project's `.agents/skills/`. |
| Use all ten in Codex | Run `python scripts/build_plugin.py` and follow the [local marketplace instructions](docs/packaging.md#install-all-ten-skills). |
| Distribute the package | The same build produces `dist/cyberskills-1.0.4.zip`, individual ZIPs under `dist/standalone/` and a SHA-256 checksum list. |

Choose one installation mode per project. The [two-report example](docs/packaging.md#compare-two-reports) uses the bundled Autopsy and Volatility 3 skills in a single review. Plugin and individual skill versions are tracked separately.

## Available skills

| Skill | Version | Status |
| --- | --- | --- |
| [nmap-analysis](skills/nmap-analysis/SKILL.md) | 0.1.4 | Implemented |
| [wireshark-analysis](skills/wireshark-analysis/SKILL.md) | 0.2.4 | Implemented |
| [burp-suite-analysis](skills/burp-suite-analysis/SKILL.md) | 0.3.4 | Implemented |
| [owasp-zap-analysis](skills/owasp-zap-analysis/SKILL.md) | 0.3.4 | Implemented |
| [ftk-imager-analysis](skills/ftk-imager-analysis/SKILL.md) | 0.4.4 | Implemented |
| [autopsy-analysis](skills/autopsy-analysis/SKILL.md) | 0.4.4 | Implemented |
| [volatility3-analysis](skills/volatility3-analysis/SKILL.md) | 0.5.4 | Implemented |
| [ida-analysis](skills/ida-analysis/SKILL.md) | 0.6.4 | Implemented |
| [ghidra-analysis](skills/ghidra-analysis/SKILL.md) | 0.6.4 | Implemented |
| [x64dbg-analysis](skills/x64dbg-analysis/SKILL.md) | 0.6.4 | Implemented |

The Nmap skill reads existing XML results locally. It inventories reported hosts and ports, preserves observed port states and service identification confidence, compares confirmed open ports with an optional local policy, and generates JSON or Markdown.

The Wireshark skill summarizes protocols, IP endpoints, bidirectional IP pairs, frame lengths and timing from saved exports or captures. It records the source SHA-256 and flags limitations such as truncated frames and missing timestamps.

The Burp Suite and OWASP ZAP skills summarize saved reports by severity or risk, confidence and availability of remediation guidance. Both produce aggregate reports that omit targets, issue names, HTTP messages and free-text evidence.

The FTK Imager skill compares acquisition and verification checksums recorded in an image summary. It also summarizes file hash lists and directory listings. The Autopsy skill summarizes file metadata, deletion markers and timestamp coverage in exported reports.

The Volatility 3 skill summarizes nested rows in JSON and JSONL exports. It reports field coverage, distinct and repeated process IDs, and time ranges for recognized process and timeline fields.

The IDA, Ghidra and x64dbg skills summarize saved listings, program metadata, logs and trace records. They process the exports offline without loading or running the original program.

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

### FTK Imager and Autopsy reports

Both analyzers use the Python standard library to read a local export of up to 16 MiB. They run without the forensic applications, disk images or case databases.

```powershell
python skills/ftk-imager-analysis/scripts/analyze_ftk.py skills/ftk-imager-analysis/tests/fixtures/basic.txt --format markdown
python skills/ftk-imager-analysis/scripts/analyze_ftk.py skills/ftk-imager-analysis/tests/fixtures/hashes.csv
python skills/ftk-imager-analysis/scripts/analyze_ftk.py skills/ftk-imager-analysis/tests/fixtures/listing.tsv
python skills/autopsy-analysis/scripts/analyze_autopsy.py skills/autopsy-analysis/tests/fixtures/basic.csv --format markdown
```

- **[FTK Imager](skills/ftk-imager-analysis/SKILL.md)** accepts Image Summary text, file hash CSV and directory listing CSV or TSV. Compare `basic.txt` with `mismatch.txt` and `partial.txt` to see how the analyzer distinguishes a differing SHA-1 from missing verification results.
- **[Autopsy](skills/autopsy-analysis/SKILL.md)** accepts `Files - Text` reports with English column names and comma or tab separators. The selected columns determine which counts and time ranges are available.

The SHA-256 in each report identifies the supplied export. Verifying the underlying evidence requires a separate check.

### Volatility 3 reports

The [Volatility 3 analyzer](skills/volatility3-analysis/SKILL.md) reads a local JSON or JSONL export of up to 16 MiB using the Python standard library. It runs without Volatility 3 or access to the memory image.

```powershell
python skills/volatility3-analysis/scripts/analyze_volatility3.py skills/volatility3-analysis/tests/fixtures/basic.json --format markdown
python skills/volatility3-analysis/scripts/analyze_volatility3.py skills/volatility3-analysis/tests/fixtures/basic.jsonl
python skills/volatility3-analysis/scripts/analyze_volatility3.py skills/volatility3-analysis/tests/fixtures/timeline.json --format markdown
```

Both basic samples contain two roots and four rows across three levels. Each JSONL record contains a root and its descendants, so two records account for all four rows. The timeline sample shows how the analyzer reports a separate UTC range for each available date field.

### IDA, Ghidra and x64dbg exports

Each skill reads one local export up to 16 MiB using the Python standard library. Run these examples from the repository root.

```powershell
python skills/ida-analysis/scripts/analyze_ida.py skills/ida-analysis/tests/fixtures/basic.lst --format markdown
python skills/ida-analysis/scripts/analyze_ida.py skills/ida-analysis/tests/fixtures/basic.map
python skills/ida-analysis/scripts/analyze_ida.py skills/ida-analysis/tests/fixtures/basic.c
python skills/ghidra-analysis/scripts/analyze_ghidra.py skills/ghidra-analysis/tests/fixtures/basic.xml --format markdown
python skills/ghidra-analysis/scripts/analyze_ghidra.py skills/ghidra-analysis/tests/fixtures/basic.sarif
python skills/ghidra-analysis/scripts/analyze_ghidra.py skills/ghidra-analysis/tests/fixtures/basic.txt
python skills/x64dbg-analysis/scripts/analyze_x64dbg.py skills/x64dbg-analysis/tests/fixtures/basic.txt --format markdown
```

| Skill | Supported inputs | What to check |
| --- | --- | --- |
| [IDA](skills/ida-analysis/SKILL.md) | Segment-prefixed LST, English MAP tables and C exports with a Hex-Rays banner | Listing coverage, map records and reported decompilation errors |
| [Ghidra](skills/ghidra-analysis/SKILL.md) | Program XML, Ghidra SARIF 2.1.0 and UTF-8 text listings | Exported sections, result records and text coverage |
| [x64dbg](skills/x64dbg-analysis/SKILL.md) | Text logs and uncompressed x86 or x64 TRAC v1 files | English log markers and trace record counts |

The x64dbg tests decode [synthetic trace samples](skills/x64dbg-analysis/tests/fixtures/) from hexadecimal text in a temporary directory. For a saved trace, pass the original `.trace32` or `.trace64` file to the analyzer.

The reports identify the supplied export by SHA-256. A selected range, omitted columns or a short recording can limit the results. The skill guides document the tested formats and their limits.

## Run tests

Run the ten skill suites, build checks and integration tests from the repository root.

```powershell
python -B -m unittest discover -s tests -p "test_*.py"
```

The bundled samples are synthetic and use reserved documentation addresses where applicable. Tests process local files offline. Wireshark capture integration tests use TShark when available.

With a compatible local Codex CLI, run `python -B scripts/verify_codex.py` to check discovery in temporary profiles. For individual test commands see the [development guide](docs/development-guide.md#validation).

Use the [Korean prompt regression guide](docs/korean-invocation.md) to check short requests without naming a skill. Verify which skill was selected, whether its bundled analyzer ran and whether the answer matches the synthetic sample. The [v1.0.2 evaluation](docs/korean-results-1.0.2.md) compares 60 requests per version and explains the limits of the results.

For short Korean requests, use the optional [project guidance](docs/korean-project-guide.md) in the project that contains your exports. See [installation scope](docs/packaging.md#optional-korean-project-guidance) before applying it. The [v1.0.4 study](docs/korean-results-1.0.4.md) compares full instruction reads, analyzer runs and end-to-end correctness with the [v1.0.3 results](docs/korean-results-1.0.3.md).

## Roadmap

| Release | Skills and milestones |
| --- | --- |
| 0.1.0 | Nmap |
| 0.2.0 | Wireshark |
| 0.3.0 | Burp Suite, OWASP ZAP |
| 0.4.0 | FTK Imager, Autopsy |
| 0.5.0 | Volatility 3 |
| 0.6.0 | IDA, Ghidra, x64dbg |
| 1.0.0 | Integrated validation, standalone archives and portable Codex plugin |
| 1.0.1 | Bundled analyzers take priority for all ten skills, with Korean prompt regression checks |
| 1.0.2 | Short Korean requests, separate skill selection and analyzer metrics, and a reproducible 60-request evaluation |
| 1.0.3 | Korean project guidance, description visibility checks, and a 290-case study with separate controls |
| 1.0.4 | Full instruction verification, Korean answer checks and a paired 290-case study of project guidance |

## Project documentation

- [Architecture](docs/architecture.md)
- [Build, install and use the plugin](docs/packaging.md)
- [Development guide](docs/development-guide.md)
- [Reporting standard](docs/reporting-standard.md)
- [Contribution guide](CONTRIBUTING.md)

The project's skill format follows the [Agent Skills specification](https://agentskills.io/specification). Packaging follows the [OpenAI plugin packaging guide](https://developers.openai.com/plugins/build/plugins).

## License

CyberSkills is licensed under the [Apache License 2.0](LICENSE).
