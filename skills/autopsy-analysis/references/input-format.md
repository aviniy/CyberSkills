# Files - Text input

Use a saved [Autopsy 4.23.0 Files - Text report](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/reporting_page.html#report_files). Its delimiter and fields are selectable. The analyzer reads UTF-8 with an optional BOM and detects comma or tab separation from the header, including for a `.txt` file. A single column has no delimiter and appears as `text` in the source metadata.

The [text writer](https://github.com/sleuthkit/autopsy/blob/autopsy-4.23.0/Core/src/org/sleuthkit/autopsy/report/modules/file/FileReportText.java) quotes cells. Quoted delimiters, doubled quotes and multiline cells follow the Python CSV reader's rules. An unescaped quote inside a value can make the export ambiguous. Check rejected rows against the original case before requesting a fresh export.

## English columns

At least one [recognized English header](https://github.com/sleuthkit/autopsy/blob/autopsy-4.23.0/Core/src/org/sleuthkit/autopsy/report/infrastructure/Bundle.properties) must be present. Columns may appear in any order. Header matching is case-sensitive after trimming outer spaces. Unknown columns are counted and ignored. Review the [field definitions](https://github.com/sleuthkit/autopsy/blob/autopsy-4.23.0/Core/src/org/sleuthkit/autopsy/report/infrastructure/FileReportDataTypes.java) for the source of each value.

| Selected columns | Contribution |
| --- | --- |
| `Size` | Nonnegative decimal byte counts up to the signed 64-bit maximum. Blank and invalid values have separate counts. |
| `Is Deleted` | Count `yes`, blank and unrecognized values separately. |
| `Hash Value` | Count 32 hexadecimal characters as valid MD5 syntax. Blank and `null` are missing. |
| `Known Status` | Count the [English labels](https://github.com/sleuthkit/sleuthkit/blob/sleuthkit-4.14.0/bindings/java/src/org/sleuthkit/datamodel/Bundle.properties) `known`, `notable` and `unknown`. Other entries share a single bucket. |
| `Last Accessed`, `File Created`, `Last Modified` | Count coverage and UTC bounds independently. |
| `Name`, `File Extension`, `File Type`, `Address`, `Permissions`, `Full Path` | Recognize the header and discard the contents. |

The source records the report basename, byte size, format and SHA-256. The export has no dedicated Autopsy version field. The analyzer leaves `tool_version` null. The basename may be identifying, so review it before sharing.

## Limits and errors

The file size limit is 16 MiB. The standard library CSV field limit also applies. Missing, empty or repeated header names, inconsistent column counts, malformed quoting, NUL bytes and invalid UTF-8 cause an error. Blank lines are skipped. A header without records produces a warning. Input and output errors exit with status 2. Existing files are preserved.

This format excludes case databases, disk images, HTML or Excel reports, TSK body files and localized column names. A matching header alone cannot establish the producer or authenticity of a report.
