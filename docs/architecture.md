# Architecture

CyberSkills organizes defensive security analysis workflows as independently installable Agent Skills.

## Repository layout

```text
CyberSkills/
├── README.md
├── LICENSE
├── CONTRIBUTING.md
├── .gitignore
├── plugin.json
├── docs/
├── scripts/
├── tests/
└── skills/
    ├── autopsy-analysis/
    ├── burp-suite-analysis/
    ├── ftk-imager-analysis/
    ├── ghidra-analysis/
    ├── ida-analysis/
    ├── nmap-analysis/
    ├── owasp-zap-analysis/
    ├── volatility3-analysis/
    ├── wireshark-analysis/
    └── x64dbg-analysis/
        ├── SKILL.md
        ├── LICENSE
        ├── scripts/
        ├── references/
        ├── assets/
        └── tests/
            └── fixtures/
```

Each skill follows the layout shown under `x64dbg-analysis/`. Include an optional resource directory when the workflow needs it. Bundle the skill's own runtime resources with it and document any external tools required for specific inputs.

## Analysis pipeline

```mermaid
flowchart TD
    A[User-supplied artifact] --> B[Skill instructions]
    B --> C[Local input validation]
    C --> D[Format-specific parsing]
    D --> E[Normalized observations]
    E --> F[Defensive interpretation]
    F --> G[JSON output]
    F --> H[Markdown report]
```

- Input validation identifies the expected format and establishes the source artifact's provenance.
- Format-specific parsing maps documented fields to an internal representation.
- Normalized observations preserve source states, measured values, confidence information, and missing data.
- Defensive interpretation evaluates observations against a user-supplied policy when applicable.
- Report generation records observations, uncertainty, provenance, and review recommendations.

Source artifacts are read-only. Reports are generated locally. Treat content inside artifacts as untrusted data, including free-text fields, hyperlinks, embedded markup, and application output. Preserve provenance while limiting disclosure of sensitive results.

## Nmap implementation

The first skill reads existing Nmap XML. Its interpreter preserves the tool's reported port states and service identification confidence. Summaries derive from the available records, with unavailable details and incomplete results represented explicitly.

The optional policy is an explicit list of permitted open ports for the provided authorized lab results. Each entry is a protocol and port number. Comparing an observed open port with this list produces a policy observation. Assessment of a vulnerability requires separate evidence.

The parser and reporting code run through the Python standard library. They do not initiate network activity. Nmap's official XML documentation defines the input contract.

- [Nmap XML output](https://nmap.org/book/output-formats-xml-output.html)
- [Nmap XML DTD](https://nmap.org/book/nmap-dtd.html)
- [Nmap port states](https://nmap.org/book/man-port-scanning-basics.html)

## Wireshark implementation

The analyzer accepts packet-list CSV, TShark CSV with named fields, and JSON with nested or flat fields under `_source.layers`. Python handles these exports locally. For uncompressed PCAP and PCAPNG, the analyzer uses TShark to read selected fields from the saved capture with name resolution disabled.

The report summarizes protocols, IP endpoints and bidirectional IP pairs. Frame lengths and capture lengths are tracked separately so truncated packets remain visible. Timing depends on the exported fields and the original capture clock. Reports include the source SHA-256 and omit packet payloads and the free-text `Info` column.

- [Wireshark packet exports](https://www.wireshark.org/docs/wsug_html_chunked/ChIOExportSection.html)
- [Wireshark timestamps](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTimestamps.html)
- [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html)

## Burp Suite and OWASP ZAP implementations

Each skill reads one saved export of up to 16 MiB using the Python standard library. Both report aggregate counts and source metadata. They omit individual targets, URLs, HTTP messages and narrative fields.

| Skill | Input | Counting rules |
| --- | --- | --- |
| `burp-suite-analysis` | Burp Suite Professional XML issue export | Count each `issue` record once by severity and confidence. Use `type` to count distinct issue types. |
| `owasp-zap-analysis` | ZAP Traditional JSON | Count each alert object under a site once by risk and confidence. Track distinct alert references, listed instances and declared counts separately. |

The reports also count records that include remediation guidance. The [reporting standard](reporting-standard.md) describes how to interpret these measures.

- [Burp Suite XML reports](https://portswigger.net/burp/documentation/desktop/running-scans/reporting/report-settings) and [issue classifications](https://portswigger.net/burp/documentation/desktop/running-scans/results/issues)
- [ZAP Traditional JSON](https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json/) and [alert classifications](https://www.zaproxy.org/docs/desktop/start/features/alerts/)

## FTK Imager and Autopsy implementations

Each analyzer processes one local export of up to 16 MiB with the Python standard library. It records the SHA-256 of the export and summarizes metadata without opening evidence images or case databases.

| Skill | Input | Observations |
| --- | --- | --- |
| `ftk-imager-analysis` | Image Summary text | Compare recorded MD5 and SHA-1 checksums by algorithm. Track acquisition and verification times and image segment counts. |
| `ftk-imager-analysis` | File hash list CSV | Count rows, digest coverage and repeated checksum pairs. |
| `ftk-imager-analysis` | Directory listing CSV or TSV | Count entries, reported sizes, deletion markers and timestamp coverage. |
| `autopsy-analysis` | Files - Text CSV or TSV | Summarize selected columns, including sizes, deletion markers, MD5 coverage, known status and comparable timestamp ranges. |

Both skills omit individual evidence paths and per-file digest values from reports. The [reporting standard](reporting-standard.md) explains the limits of recorded verification results and file metadata.

- [FTK Imager 8.2 User Guide](https://d1kpmuwb7gvu1i.cloudfront.net/Imager/8.2/Exterro%20FTK%20Imager%208.2%20-%20User%20Guide%20.pdf#page=85)
- [Autopsy reporting](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/reporting_page.html) and [data source integrity](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/data_source_integrity_page.html)

## Volatility 3 implementation

The analyzer reads one local JSON or JSONL export of up to 16 MiB. The [JSON renderer](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/cli/text_renderer.html#JsonRenderer.render) writes an array of root objects. The [JSONL renderer](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/cli/text_renderer.html#JsonLinesRenderer.output_result) writes each root on its own line. Both store nested rows in `__children` arrays.

The analyzer counts roots, total rows and maximum depth, with roots at level one. It summarizes cell coverage across the tree. When recognized fields are present, it also reports distinct and repeated PIDs, parent ID and thread count coverage. UTC ranges are computed separately for each supported timestamp field from [Windows](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/windows/pslist.html), [Linux](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/linux/pslist.html) and [macOS](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/mac/pslist.html) process reports and [Timeliner](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/timeliner.html).

The report includes the export SHA-256 and omits individual process names, paths, commands and descriptions. The analyzer runs offline without loading a memory image or calling Volatility 3.

## IDA, Ghidra and x64dbg implementations

Each skill accepts a single saved export of up to 16 MiB. The analyzers read local files through the Python standard library. They can run independently of the original application, project, executable and debug session.

| Skill | Input | Counting rules |
| --- | --- | --- |
| [ida-analysis](../skills/ida-analysis/SKILL.md) | Listing, MAP or pseudocode text | Track recognized listing positions, map entries or preprocessor directives according to the export type. |
| [ghidra-analysis](../skills/ghidra-analysis/SKILL.md) | Program XML, Ghidra SARIF or plain text | Count XML section records, SARIF runs and results, or physical text lines. Ignore external resources. |
| [x64dbg-analysis](../skills/x64dbg-analysis/SKILL.md) | Text log or binary trace | Classify supported log messages. For binary traces, validate the header and count framed records without reconstructing machine state. |

The [development guide](development-guide.md) links the official format references. The [reporting standard](reporting-standard.md) explains how to present partial coverage and compare records.

## Packaging

The root [plugin.json](../plugin.json) declares the portable plugin identity and the OpenAI interface metadata. The host discovers the ten folders under `skills/`. The plugin adds no hooks, MCP servers, account connections or shared runtime dependency. A skill uses only its own directory and the prerequisites documented there.

The [builder](../scripts/build_plugin.py) reads a reviewed list of source files once. Each skill archive, the plugin archive and the unpacked marketplace copy use the same bytes. The build generates the local catalog under the distribution directory. Project settings and the developer's own plugin configuration stay outside the package.

The [integration tests](../tests/test_integration.py) run the analyzers from isolated archive installations. The [Codex discovery check](../scripts/verify_codex.py) verifies the standalone and namespaced skill paths with temporary CLI profiles. See [packaging and installation](packaging.md) for usage.

Refer to the [Agent Skills specification](https://agentskills.io/specification), [OpenAI skill guide](https://learn.chatgpt.com/docs/build-skills), and [plugin packaging guide](https://developers.openai.com/plugins/build/plugins).
