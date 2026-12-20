# Interpreting Ghidra reports

## Scope

The SHA-256 identifies the supplied export bytes, including any BOM and line endings. Record the selected range, active export options and tool version when known. Missing categories can reflect a partial export. A matching format cannot establish authenticity or completeness.

## XML records

Header names describe available metadata. Each recognized section counts only its expected direct children. For example, two `FUNCTION` elements contribute two records even when one contains additional comments or ranges. A `CODE_BLOCK` contributes one record regardless of its length. The XML total combines several record types.

A zero means the section was present with no recognized records. An absent key means the section was omitted. Unknown top-level sections and unrecognized direct record types in supported sections are counted separately. The [partial sample](../tests/fixtures/partial.xml) includes an empty function section and no symbol section.

## SARIF records

Count each result once under its recognized Ghidra [manager category](https://github.com/NationalSecurityAgency/ghidra/tree/master/Ghidra/Features/Sarif/src/main/java/sarif/managers), such as `FUNCTIONS`, `SYMBOLS` or `COMMENTS`. Other categories contribute to the total and to a separate count without disclosing their names. A result may list several locations. Distinguish the number of results with locations from the number of location objects.

Treat these categories as program metadata. They carry no automatic risk or severity interpretation. Do not combine XML and SARIF totals or infer unique program elements from repeated records.

## Text listings

Counts refer to physical lines. Blank lines include whitespace-only lines. An indented nonblank line begins with a space or tab. Lengths exclude line endings and count each Unicode character and tab once. Labels, annotations, spacing and wrapping can change these measurements. Avoid interpreting line counts as code size, instruction counts or function counts.
