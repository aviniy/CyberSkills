# Ghidra export review

## Source and scope

- Redacted export identifier, format, byte size and SHA-256
- Available Ghidra version, selection scope and export options

## Observations

Retain the section corresponding to the supplied export.

### Program XML

- Recognized headers and records by section
- Empty sections, omitted sections relevant to the review and unknown record counts

### SARIF

- Runs, artifacts, results by category and other results
- Results with locations and total location objects

### ASCII listing

- Physical, blank, nonblank and indented nonblank lines
- Longest physical line in characters

## Limitations and follow-up

Summarize warnings, relevant selection limits and missing context. State that measurements apply only to the supplied export. Omit identifying names, paths, addresses and free text.
