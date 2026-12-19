# Traditional JSON input

The analyzer reads a single UTF-8 ZAP Traditional JSON report, optionally with a BOM. The root object contains a `site` array. Each site object contains an `alerts` array. The official template can include other sections such as insights. Only the site entries contribute to the summary.

| Field | How it is used |
| --- | --- |
| `@version` | Optional source version. Recognized numeric releases, dated development versions and `Dev Build` are retained. Other values appear as unavailable. |
| `site[].alerts[]` | One alert group per object per site. Each needs at least one of `alertRef`, `pluginid`, `alert`, `riskcode` or `confidence`. |
| `pluginid` | Numeric rule identifier. Count distinct values across the report. |
| `alertRef` | Numeric rule reference with an optional hyphen and subtype number. Count distinct references across the report. |
| `riskcode`, `confidence` | Nonnegative integers or decimal digit strings. Unrecognized or absent values map to Unknown. |
| `instances` | Optional list of objects. Count entries only. Missing or null lists contribute no measurement. |
| `count` | Optional declared instance total for this group. Missing or invalid counts contribute no measurement. |
| `solution` | Presence of a nonblank string. The content is discarded. |

Numeric identifiers and counts accept up to ten decimal digits per number. Booleans and floating-point numbers are excluded. Report metadata includes the input basename, byte size and SHA-256. A basename can identify the source, so review it before sharing.

## Limits and errors

The input limit is 16 MiB and the group limit is 100,000. Malformed JSON, duplicate keys, invalid container types and unsupported top-level formats cause an error. A header with an empty site array is a valid empty report. The CLI exits with status 2 on input or output errors and preserves existing files.

The supported contract is the [Traditional JSON template](https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json/). Other [report templates](https://www.zaproxy.org/docs/desktop/addons/report-generation/templates/) can use different structures. The analyzer ignores any embedded HTTP content.
