# x64dbg input formats

Use one regular local file up to 16 MiB. No external dependencies are required. The analyzer never opens the program named by an export.

## Text logs

The [Log view](https://help.x64dbg.com/en/latest/gui/views/Log.html) supports saving text and redirecting log output. The [LogView implementation](https://github.com/x64dbg/x64dbg/blob/development/src/gui/Src/Gui/LogView.cpp) writes saved text as UTF-8 and supports UTF-16 redirection.

- Use `.txt` or `.log`. The analyzer accepts UTF-8 with or without a BOM and UTF-16 with a BOM. It rejects empty files, invalid encoding and unexpected control characters.
- CRLF, LF and CR delimit physical lines. A final line without a terminator still counts. Matching is case-sensitive after trimming surrounding whitespace.
- Supported English markers follow the [debugger event messages](https://github.com/x64dbg/x64dbg/blob/development/src/dbg/debugger.cpp). They cover process starts and stops, DLL loads and unloads, and thread creation and exit. The thread forms have a decimal identifier. Marker matching does not parse any recorded addresses or exit codes.
- Text with no recognized markers produces a warning. Localized output, custom messages and other lines remain in the coverage totals. See the [basic](../tests/fixtures/basic.txt) and [partial](../tests/fixtures/partial.txt) synthetic logs.

## Binary traces

The [trace format specification](https://help.x64dbg.com/en/latest/developers/tracefile.html) defines the TRAC signature, little-endian lengths and block framing. The [writer](https://github.com/x64dbg/x64dbg/blob/development/src/dbg/TraceRecord.cpp) and [reader](https://github.com/x64dbg/x64dbg/blob/development/src/gui/Src/Tracer/TraceFileReader.cpp) document header fields in the implementation.

- For `.trace32` and `.trace64`, the TRAC signature is mandatory. Files with other extensions except `.txt` and `.log` can also be identified by that signature.
- A four-byte header length precedes a UTF-8 JSON object of up to 100 KiB. This analyzer accepts integer `ver` 1, `arch` of `x86` or `x64`, and an empty `compression` string. An extension mismatch raises a warning. The header determines the field widths.
- The analyzer counts type-zero records, skips opaque fields and checks declared lengths. It skips user-defined blocks at or above type 128 using their declared payload length. An empty trace or a record declaring zero opcode bytes produces a warning.
- Duplicate keys, invalid JSON, non-finite numbers, unsupported types, reserved flags and incomplete blocks cause an error. Wait for a complete, stable export before analysis.

The [x86](../tests/fixtures/x86.hex) and [x64](../tests/fixtures/x64.hex) samples contain synthetic framing and inert filler in hexadecimal text. The tests decode them to temporary trace files. The CLI expects the binary format directly.

The analyzer returns status 2 on input or output errors. A malformed input produces no partial report. Existing files are preserved.
