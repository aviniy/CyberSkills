# Architecture

CyberSkills organizes defensive security analysis workflows as independently installable Agent Skills.

## Repository layout

```text
CyberSkills/
├── README.md
├── LICENSE
├── CONTRIBUTING.md
├── .gitignore
├── docs/
└── skills/
    ├── burp-suite-analysis/
    ├── nmap-analysis/
    ├── owasp-zap-analysis/
    └── wireshark-analysis/
        ├── SKILL.md
        ├── LICENSE
        ├── scripts/
        ├── references/
        ├── assets/
        └── tests/
            └── fixtures/
```

Each skill follows the layout shown under `wireshark-analysis/`. Include an optional resource directory when the workflow needs it. Bundle the skill's own runtime resources with it and document any external tools required for specific inputs.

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

## Future skills

| Skill | Initial input contract |
| --- | --- |
| `ftk-imager-analysis` | Image verification records and exported file listings |
| `ida-analysis` | User-exported listings, MAP files, and available pseudocode |
| `ghidra-analysis` | Exported XML, SARIF, or text |
| `x64dbg-analysis` | Exported logs and trace records |
| `volatility3-analysis` | JSON and JSONL renderer output |
| `autopsy-analysis` | Exported forensic reports and structured case data |

The table defines planned initial formats. Each implementation must validate its format and version assumptions against the vendor's documentation and representative supported data.

## Packaging

The development layout serves both individual skill installation and future plugin packaging. Each directory under `skills/` can be distributed as a standalone skill. After multiple skills are implemented and independently validated, a root `plugin.json` can describe the portable package and its included skills.

Refer to the [Agent Skills specification](https://agentskills.io/specification), [OpenAI skill guide](https://learn.chatgpt.com/docs/build-skills), and [plugin packaging guide](https://developers.openai.com/plugins/build/plugins).
