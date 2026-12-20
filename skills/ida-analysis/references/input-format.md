# Supported IDA exports

[Hex-Rays documents the IDA 9.0 output files](https://docs.hex-rays.com/9.0/user-guide/user-interface/menu-bar/file/produce-output-files) and the [available export flags](https://python.docs.hex-rays.com/ida_loader/index.html). Text formatting depends on the selected options. The following profiles describe the layouts tested by this skill. They cannot establish the producer or authenticity of a file.

## Listing

Use a plain-text `.lst` file with at least one line beginning with a segment name, a colon and a 4–16 digit hexadecimal offset. The prefix must be followed by whitespace or the end of the line. Leading indentation is allowed. Segment names use up to 128 characters excluding whitespace, colons and semicolons. See the [synthetic listing](../tests/fixtures/basic.lst).

The analyzer counts lines whose body begins with a semicolon separately from prefix-only lines and other addressed lines. Nonblank lines with unsupported prefixes contribute to the unprefixed count and trigger a warning.

## MAP

Use a plain-text `.map` with at least one of these English headings. Heading recognition ignores case and spacing. When both tables are present the segment table comes first.

| Heading | Row layout |
| --- | --- |
| `Start Length Name Class` | Hexadecimal segment and offset separated by a colon, hexadecimal length ending in H, name and optional class. |
| `Address Publics by Value` | Hexadecimal segment and offset separated by a colon, followed by a nonempty name that may contain spaces. |

The [synthetic MAP example](../tests/fixtures/basic.map) includes both tables. Blank lines are ignored. If only one table is present, the missing table has a null count and a warning. A table with a heading and no rows has a zero count and a warning. An export with no recognized heading, repeated tables, unsupported rows or an unexpected table order causes a format error. Export flags can omit segmentation information or change which names appear.

## Hex-Rays pseudocode

Use a `.c` text file with a supported Hex-Rays decompiler comment banner on the first nonblank line. The [synthetic example](../tests/fixtures/basic.c) has a version. The [partial example](../tests/fixtures/partial.c) shows a versionless banner and an error directive. The source version describes the decompiler only.

The [Hex-Rays interactive operation guide](https://docs.hex-rays.com/9.0/user-guide/decompiler/interactive) describes the C export and failure directives. The analyzer recognizes line and block comments, ordinary quoted literals and directive prefixes on physical lines. It does not preprocess includes, evaluate conditional branches, splice continued lines or parse C syntax.

## Limits and errors

Use one regular file up to 16 MiB with up to 500,000 physical lines and 131,072 characters per line. File extensions are case-insensitive. Supported encodings are UTF-8 with or without a BOM and UTF-16 with a BOM. Binary data, HTML, IDA databases and executables are outside these profiles.

The CLI exits with status 2 for input or output errors. Invalid reports produce no summary. Existing files are preserved.
