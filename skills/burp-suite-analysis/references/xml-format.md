# Burp Suite XML input

Use the XML issue export from Burp Suite Professional's reporting wizard. The reader expects an `issues` root with direct `issue` children. It accepts an empty collection. HTML reports, proxy history exports and project databases are outside this input format.

| XML field | Handling |
| --- | --- |
| `issues/@burpVersion` | Optional numeric dotted version, otherwise unavailable |
| `issue/type` | Numeric issue type used for distinct type counts |
| `issue/serialNumber` | Numeric instance identifier used for coverage and repeat counts within this export |
| `issue/severity`, `issue/confidence` | Separate ratings and a combined distribution |
| `issue/remediationBackground`, `issue/remediationDetail` | Presence of non-whitespace text, counted once per issue |

Only these direct issue fields contribute to the report. IDs are parsed as decimal integers within the signed 64-bit range. Missing, repeated, nested or oversized scalar fields are treated as unavailable. The parser ignores URLs, issue names, descriptive text and HTTP messages, including encoded content.

## Input boundaries

The streaming XML reader accepts an embedded document type definition with element and attribute declarations. It ignores DTD-supplied defaults and processing instructions, and rejects entity declarations, notations and external DTDs. It checks the container structure without validating against a specific Burp release's DTD.

The maximum input size is 16 MiB, with at most 200,000 elements and 64 levels of nesting. The limit for a rating or identifier is 64 characters. Invalid input, limit violations, file access errors and existing output paths return exit status 2. A successful report returns 0.

## Official references

- [PortSwigger XML export settings and field descriptions](https://portswigger.net/burp/documentation/desktop/running-scans/reporting/report-settings)
- [PortSwigger's original XML structure example](https://portswigger.net/burp/releases/professional-1-2-17)
- The synthetic sample uses the documented type indices for [manually generated issues](https://portswigger.net/kb/issues/08008000_manually-generated-issue) and [extension generated issues](https://portswigger.net/kb/issues/08000000_extension-generated-issue).
