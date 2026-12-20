# Reading the x64dbg summary

## Provenance

The source SHA-256 identifies the exact export bytes. It gives no assurance about the identity or integrity of any program mentioned in the export. The output includes the export basename, which may need redaction before sharing. The trace format version and the debugger build are separate properties.

## Log coverage

Each physical line contributes once as a recognized English marker, blank line or unclassified line. The [Log view](https://help.x64dbg.com/en/latest/gui/views/Log.html) can be cleared or disabled, and redirection can continue independently. A message can span multiple lines, and custom text can resemble a built-in marker.

A difference between process starts and stops warrants checking the export boundaries. Equal counts alone cannot establish that the entire session was captured. Unclassified lines may reflect another language, filtering, output changes or custom messages.

## Trace coverage

The [Trace view](https://help.x64dbg.com/en/latest/gui/views/Trace.html) records steps during enabled tracing. A recording may omit periods when the program ran freely. Counts describe stored records only.

- Instruction blocks and user-defined blocks together make up the block count. The analyzer treats user payloads as opaque.
- An explicit thread field describes a record containing that field. Repeated thread IDs are possible. Other records can omit the field.
- Register and memory counts measure stored entries. A memory entry with no new-data field can describe an unchanged value. Avoid inferring the number of reads or writes from these totals.
- An instruction count of zero can reflect a header-only export or a file containing only user-defined blocks. Review the capture scope before drawing conclusions.

Framing checks do not establish that the debugger can replay every record. The analyzer neither reconstructs execution state nor assesses program behavior.
