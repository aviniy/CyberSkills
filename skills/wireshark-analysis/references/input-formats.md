# Supported Wireshark data

## Text exports

Supply UTF-8 text, optionally with a BOM. Packet lists and field exports require one unique header per column, with one packet per record. Quoted fields can contain commas or newlines. The parser accepts comma or tab separators in `.csv` and `.tsv` files.

| Export | Recognized fields |
| --- | --- |
| Wireshark packet list | English column names `Protocol` and `Length` are required. `Source`, `Destination` and `Time` are optional. Column order and extra columns may vary. |
| TShark fields | `frame.len` plus at least one other recognized field from the table below. Include headers in the export. |
| JSON | A `.json` array of objects containing `_source.layers`. Each packet needs a recognized frame field. Accept nested layer objects and flat selected fields containing single values or singleton arrays. |

The JSON parser ignores repeated unused keys common in full Wireshark exports. Repeated selected values are ambiguous. The analyzer omits ambiguous measurements from the relevant statistics. A structurally malformed file fails as a whole.

| Field | Use |
| --- | --- |
| `frame.number` | Recognizes a frame record. Each input row contributes one observation, even when the sequence has gaps. |
| `frame.len`, `frame.cap_len` | Reported length and captured length in bytes |
| `frame.time_epoch` | Unix seconds or a UTC timestamp such as `2023-11-14T22:13:20.250000000Z` |
| `frame.time_relative` | Seconds relative to the first or reference frame |
| `frame.protocols`, `_ws.col.protocol` | Dissection stack or specific display label |
| `ip.src`, `ip.dst`, `ipv6.src`, `ipv6.dst` | Numeric IP pairs |

## Saved captures

A standard PCAP or PCAPNG signature selects the binary reader. The analyzer sends the same bytes used for the SHA-256 digest to local TShark through standard input. It uses `-n` for disabled name resolution, `-r -` for offline input and `-T fields` with fixed field names. The requested columns cover the frame number, epoch, frame and capture lengths, protocol stack and IP address pairs. The analyzer discards decoder diagnostics and uses only successful output.

The synthetic fixtures use uncompressed Ethernet captures with three packets. The CSV, JSON, PCAP and PCAPNG examples represent the same traffic.

## Limits and errors

- Maximum input size is 16 MiB. Maximum packet count is 100,000. A count above the limit fails instead of producing a partial report.
- The CSV reader uses Python's field size limit. Capture decoding has a 60-second timeout.
- For malformed inputs, unavailable TShark, limit violations, decoder errors or an existing output path, the CLI returns status 2. Successful reports return 0.
- An export can cover a filtered subset. Include the original filter and observation scope when known.

## Official references

- [Wireshark packet exports and examples](https://www.wireshark.org/docs/wsug_html_chunked/ChIOExportSection.html)
- [TShark offline reading and field output options](https://www.wireshark.org/docs/man-pages/tshark.html)
- [Frame fields](https://www.wireshark.org/docs/dfref/f/frame.html), [IPv4 fields](https://www.wireshark.org/docs/dfref/i/ip.html), [IPv6 fields](https://www.wireshark.org/docs/dfref/i/ipv6.html)
