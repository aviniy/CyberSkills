# Volatility 3 renderer output

The [official CLI manual](https://volatility3.readthedocs.io/en/stable/vol-cli.html) lists JSON and JSONL as structured renderers. This analyzer accepts the row structure documented in the [JSON renderer](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/cli/text_renderer.html#JsonRenderer.render) and [JSONL renderer](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/cli/text_renderer.html#JsonLinesRenderer.output_result). The reference renderer was checked against the 2.28.2 documentation.

## File structure

- JSON contains an array of root objects. JSONL has one root object per nonblank physical line. Leading blank lines are normal. The first non-whitespace character determines the format. Use UTF-8 with an optional BOM.
- Each row contains a `__children` array of further rows. Leaves have an empty array. Other fields have nonblank names and scalar JSON values. The analyzer counts nested rows even when a line contains a whole subtree.
- An empty array produces a warning. A whitespace-only `.jsonl` file with at least one line feed also represents zero roots. Zero-byte files and ambiguous whitespace-only input are rejected.
- Use clean renderer output. Logs, configuration files, raw memory images and concatenated arrays are outside this format. Standard renderer output does not supply a reliable plugin or framework version. The tool version stays null.

Compare the equivalent [JSON](../tests/fixtures/basic.json) and [JSONL](../tests/fixtures/basic.jsonl) examples. Both have four rows across three levels. Their byte hashes differ.

## Recognized columns

All supported rows contribute to structure and cell coverage. Specialized metrics depend on exact, case-sensitive keys. These examples describe field conventions. Column names alone cannot identify a plugin or operating system.

| Source | Numeric fields | Time fields |
| --- | --- | --- |
| Windows [PsList](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/windows/pslist.html#PsList.run) and [PsTree](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/windows/pstree.html#PsTree.run) | `PID`, `PPID`, `Threads`, `Handles` | `CreateTime`, `ExitTime` |
| Linux [PsList](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/linux/pslist.html#PsList.run) | `PID`, `PPID`, `TID` | `CREATION TIME` |
| macOS [PsList](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/mac/pslist.html#PsList.run) | `PID`, `PPID` | `Start Time` |
| [Timeliner](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/plugins/timeliner.html#Timeliner.run) | — | `Created Date`, `Modified Date`, `Accessed Date`, `Changed Date` |

The analyzer accepts unsigned integers below 2⁶⁴ for these numeric fields. Booleans and numeric strings count as invalid. Supported timestamps use `YYYY-MM-DDTHH:MM:SS` with optional fractions of up to six digits. A trailing `Z` or `±HH:MM` enables UTC comparison.

## Limits and errors

Use one local regular file up to 16 MiB, with at most 100,000 rows including descendants, 64 levels and 256 distinct column names excluding `__children`. The Python JSON parser's own limits also apply. Duplicate keys, non-finite numbers, invalid row shapes and broken input cause a format error. An invalid later record prevents output for the whole report. Input or output errors return status 2. Existing files are preserved.
