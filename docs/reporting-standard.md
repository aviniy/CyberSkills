# Reporting standard

Reports present observations from user-provided security analysis artifacts with enough context to support review and reproducibility.

## Report content

| Section | Information |
| --- | --- |
| Source and provenance | Artifact identifier, format, available tool version, and source hash where applicable |
| Scope | Available records, covered assets or evidence, and relevant processing bounds |
| Observations | Reported data with the original documented meaning |
| Summary | Counts or other aggregates derived from available records |
| Policy observations | Deviations from a user-supplied baseline when one is supplied |
| Limitations | Unknown, unavailable, partial, ambiguous, or otherwise uncertain evidence |
| Review recommendations | Defensive follow-up tied to a specific supported observation |

Use JSON for structured downstream consumption and Markdown for human-readable reporting. The formats should convey equivalent material observations and limitations.

## Evidence interpretation

A report should distinguish observed data, inferred interpretation, and unresolved questions. Preserve documented tool states and confidence metadata. Clearly indicate where a record is absent or where the input contains incomplete results.

In Nmap analysis, report open, closed, and uncertain port states as observed by the original measurement. Service identification is an estimate with its own confidence where available. The XML result provides observations of network exposure, while a separate evidence-based assessment is needed to establish a vulnerability.

When the user supplies a permitted-open-port baseline, compare confirmed open ports with it within the scope of the supplied lab artifacts. Report deviations and their evidence without inferring an unsupported severity score.

## Web application reports

Keep Burp issue records, ZAP alert groups and individual ZAP instances as separate counting units. Preserve the tool's classification of false positives. Burp records them under severity, while ZAP uses confidence for both False Positive and Confirmed. Report any differences between listed and declared ZAP instance counts.

Export filters can omit records. Limit conclusions to the supplied report. Remediation guidance coverage measures how many records include advice. Verifying completed fixes requires separate evidence.

## Forensic evidence

Preserve source images and exports without modification. Where available, record the tool version, relevant offsets or record locations, timestamps and time zones. Identify the object and algorithm for each checksum. The SHA-256 computed by each forensic analyzer identifies the supplied export. Independent verification of the evidence requires access to the evidence itself.

For FTK Imager, compare the acquisition and verification values separately for MD5 and SHA-1. Distinguish missing or malformed values from a mismatch. Treat any verification label as a statement recorded by the tool. Repeated file checksum pairs alone cannot establish that two records refer to the same file.

For Autopsy, distinguish columns omitted from the export from fields left blank in a row. Limit UTC ranges to comparable timestamps and report unresolved time zones separately. File timestamps alone cannot establish who performed an action.

For Volatility 3, report exported roots, total rows and distinct PIDs separately. Filters can change the tree, and several rows can share a PID. Tree depth alone cannot establish process ancestry. Keep UTC ranges separate for each timestamp field and report gaps in coverage. Record the plugin and tool version only when independently supplied.

For tabular exports, report the row count and the coverage of size measurements where available. A deletion marker alone cannot establish recoverability. Record any known limits on acquisition, ingest or export scope before drawing conclusions about missing evidence.

## Program exports and debugger records

Record the export format, byte size and SHA-256. Include a tool version only when supported by the evidence. A trace format version and a SARIF version describe file formats. They cannot establish the application build.

For IDA, separate physical listing lines, distinct positions, MAP entries and pseudocode directives. Selections and output options can change all of these counts. Report a decompilation error as an observation about the export.

For Ghidra, keep XML records, SARIF results and text lines in separate units. Ghidra uses SARIF to exchange program information. A result count alone carries no security severity. Record missing sections or incomplete export context before comparing reports.

For x64dbg, distinguish the log's physical lines from recognized events. Language settings and custom messages can affect classification. Limit trace observations to the recorded interval. A stored thread identifier field alone cannot establish the total number of threads.

## Data minimization

Include information that is necessary to establish observations and provenance. Omit unnecessary raw request and response content, credentials, secrets, free-text banners, and tool command arguments from shared reports. Use synthetic examples for development and testing.

For program exports, omit source text, symbol names, individual addresses, register contents, memory values and raw log messages. Review the export basename before sharing reports.
