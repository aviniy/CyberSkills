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

Where supported by a future forensic skill, record the hashed object and algorithm, tool version, relevant offsets or record locations, available timestamps and their time zones, and any incomplete acquisition or analysis steps. Preserve the source image and exported artifacts without modification.

A case or scan summary is based on the evidence actually available. Incomplete processing limits any conclusion about the presence or absence of a finding.

## Data minimization

Include information that is necessary to establish observations and provenance. Omit unnecessary raw request and response content, credentials, secrets, free-text banners, and tool command arguments from shared reports. Use synthetic examples for development and testing.
