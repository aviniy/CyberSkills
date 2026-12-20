# IDA export review

## Provenance

- Redacted export identifier, format, size and SHA-256
- Known IDA or decompiler version and selection limits
- Physical and blank line counts

## Observations

Retain only the section for the supplied export.

### Listing

- Addressed and unprefixed lines
- Distinct segments and positions, repeated position occurrences
- Comment-only, prefix-only and remaining addressed lines

### MAP

- Segment table availability, row count and length sum in reported units
- Public table availability, row count and distinct or repeated positions

### Pseudocode

- Comment-only, directive and remaining nonblank lines
- Error directives and any unclosed block comment

## Limitations and follow-up

Describe warnings, missing context and the effect of export settings on coverage. Identify any source records needed to resolve uncertainty. Keep individual code, addresses and names out of the report.
