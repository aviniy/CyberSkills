# Reading the IDA summary

## Scope and provenance

The SHA-256 covers the exact export bytes, including encoding markers and line endings. The basename can identify a project. Redact it before sharing. Record the original selection, IDA version and export settings separately when known. A text export alone cannot establish the identity of the original program.

## Listing coverage

Each prefixed line contributes one occurrence. Distinct positions use the exact segment name and the numeric value of the hexadecimal offset. Hexadecimal letter case and zero padding have no effect on this number. A position can repeat across labels, annotations and other lines. Repeated positions count occurrences after the first. Avoid equating positions or lines with functions, instructions or bytes.

Only lines whose first nonspace character after the prefix is a semicolon count as comment-only lines. Inline annotations and other comment styles can contribute to other addressed lines. Range selections and display options affect coverage.

## MAP coverage

Track segment and public rows separately. A missing table has a null row count. A header with no rows gives zero. Segment lengths are summed in reported address units without accounting for overlaps or alignment. The sum is null when no segment rows are present.

Repeated public positions count occurrences after the first for each numeric segment and offset pair. Different names can share a position. Public rows alone do not establish function count, visibility at runtime or completeness of the symbol set.

## Pseudocode coverage

Blank lines, comment-only lines, directive lines and remaining lines partition the physical lines. Error directives are a subset of directive lines. The count describes visible markers and cannot establish a precise number of failed functions. An open block comment at the end may indicate a truncated export.

A selection can restrict the C export, and library functions may be excluded. Absence of visible error directives cannot prove that every function was decompiled. Consult the export settings and original review notes to resolve gaps.
