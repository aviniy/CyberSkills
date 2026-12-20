# FTK Imager text exports

Exterro documents [Image Summary](https://d1kpmuwb7gvu1i.cloudfront.net/Imager/8.2/Exterro%20FTK%20Imager%208.2%20-%20User%20Guide%20.pdf#page=85), [file hash lists](https://d1kpmuwb7gvu1i.cloudfront.net/Imager/8.2/Exterro%20FTK%20Imager%208.2%20-%20User%20Guide%20.pdf#page=99) and [directory listings](https://d1kpmuwb7gvu1i.cloudfront.net/Imager/8.2/Exterro%20FTK%20Imager%208.2%20-%20User%20Guide%20.pdf#page=104) in its FTK Imager 8.2 User Guide. The following English formats are the subset covered by synthetic tests. The guide does not guarantee a stable column layout across releases.

## Image Summary TXT

- The first line identifies Exterro or AccessData FTK Imager with a `Created By` prefix. Trademark symbols and a numeric version are optional.
- At least one of `[Computed Hashes]` or `Image Verification Results:` must be present. The analyzer reads `MD5 checksum` and `SHA1 checksum` fields in their respective sections. A colon can separate a recorded verification label from its digest. Repeated sections, timestamps or checksums within a section cause an error.
- Under `Image information:`, the analyzer reads `Acquisition started` and `Acquisition finished`. The verification section uses `Verification started` and `Verification finished`. A supported time looks like `Wed Jan 15 10:00:00 2025`. The day of the week must agree with the date.
- `Segment list:` introduces one entry per nonempty line. After the first entry a blank line or another recognized section ends the list. Paths are never resolved.

Use [basic.txt](../tests/fixtures/basic.txt), [mismatch.txt](../tests/fixtures/mismatch.txt) and [partial.txt](../tests/fixtures/partial.txt) to compare the three outcomes.

## Delimited reports

The first row defines the fields. The parser detects comma or tab separators by header content, independent of the filename extension. Standard CSV quoting is supported. Column order, capitalization and surrounding spaces are ignored. Extra columns are discarded.

| Report | Required fields | Additional fields |
| --- | --- | --- |
| [File hash list](../tests/fixtures/hashes.csv) | `MD5`, `SHA1`, `FileNames` | `SHA-1` is an alias for `SHA1`. |
| [Directory listing](../tests/fixtures/listing.tsv) | `Filename`, `Full Path`, `Size`, `Is Deleted` | `Created`, `Modified`, `Accessed`, optionally prefixed with `Date `. |

The analyzer accepts `File Name`, `Filename` and `FileNames` for the name column. These profiles also draw on a [published file hash list example](https://oeconomica.vse.cz/wp-content/uploads/publication/22990/Holoska_2023_EBOOK_Uvod-DFA.pdf#page=85) and a [directory listing example](https://windowsir.blogspot.com/2009/04/obtaining-file-system-timeline-data.html). Confirm the export selection and producer separately.

## Limits and errors

Use one regular file of up to 16 MiB. UTF-8 with or without a BOM and UTF-16 with a BOM are supported. Legacy text falls back to Windows-1252. NUL characters, empty or duplicate header names, ambiguous formats and inconsistent row widths are rejected. The CSV reader's field size limit applies. Blank lines are skipped. A header without data rows produces a warning.

Input and output errors exit with status 2. The analyzer never overwrites an existing file. It does not read disk images, individual segments or case databases.
