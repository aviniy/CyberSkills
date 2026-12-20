# Reading the FTK Imager summary

The source SHA-256 identifies the exact bytes of the supplied export, including any BOM and line endings. The source also includes the export basename, which may need redaction before sharing. A missing tool version is normal for tabular exports.

## Image Summary

Use the two recorded numbers for each algorithm separately. MD5 requires 32 hexadecimal characters and SHA-1 requires 40. The `computed` and `verification` fields describe syntax and presence. The analyzer never recomputes these digests from evidence.

| Comparison | Interpretation |
| --- | --- |
| `match` | Two syntactically valid reported values agree after case normalization. |
| `mismatch` | The recorded values differ. Preserve the report and review the original acquisition and verification records for the same evidence item. |
| `unavailable` | A value is absent or malformed. Request the complete record before drawing conclusions. |

The `reported_status` reflects the verification label independently. Only `verified` is recognized. If it conflicts with the values, report both observations. A missing verification section leaves `verification` null. The export alone cannot prove image integrity or a chain of custody. See the [FTK Imager verification workflow](https://d1kpmuwb7gvu1i.cloudfront.net/Imager/8.2/Exterro%20FTK%20Imager%208.2%20-%20User%20Guide%20.pdf#page=105).

Use wall-clock readings without assigning a time zone. Missing, invalid or reversed times leave the interval unavailable. Clock changes can affect even a positive interval. A segment count measures recorded entries only. Presence and completeness of the underlying segments require separate checks.

## File hash list

Report total rows and the number of complete MD5 and SHA-1 pairs. Count each occurrence after the first of a valid pair as a repeat. A repeated pair can reflect repeated records. It does not establish file identity. Check missing and invalid counts per algorithm before describing coverage.

## Directory listing

Each exported row contributes once. Only `Yes` and `No` are recognized deletion flags. Keep all other values in the unknown count. A deletion flag alone cannot establish recoverability, intent or timing.

The byte total sums nonnegative integer fields of up to 20 digits. No usable measurements gives a null total. Directories and repeated entries may appear in this export, so the sum cannot establish disk usage. Timestamp counts describe populated fields only. Avoid inferring a file activity timeline from their presence.
