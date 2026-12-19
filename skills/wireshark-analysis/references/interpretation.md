# Interpreting the traffic summary

## Counts and scope

The report counts the supplied packet rows. A packet list may be filtered or otherwise incomplete. The report cannot infer missing traffic or capture loss from frame numbering.

- A protocol count uses the displayed label when present, otherwise the last entry in the dissection stack. Labels are uppercased. Missing, repeated or unsupported labels count as `UNKNOWN`. Display labels and stack names can differ, especially when higher layers appear as data or reassembled content.
- Reported wire bytes and captured bytes each have their own coverage count. Compare the two lengths within each packet. A shorter capture is consistent with a capture length limit. A file that the decoder cannot finish reading is an input error.
- A missing total or truncation count is `null` in JSON. Use the number of comparable packets before interpreting a zero.

## IP statistics

An endpoint is a numeric IPv4 or IPv6 address. A conversation combines both directions of an IP pair across protocols and ports. Address A and B are sorted labels. Use sent and received counts for direction. Resolved names, non-IP traffic and ambiguous or incomplete pairs are excluded from IP statistics. The lists show at most 50 endpoints and 50 conversations by packet activity. Distinct counts cover the full input.

## Time

The analyzer selects a single basis in priority order. It reports the observed minimum and maximum as decimal strings. An observed span requires at least two comparable numeric timestamps.

| Basis | Interpretation |
| --- | --- |
| `epoch` | Unix seconds, including UTC dates converted to Unix seconds. Up to nine fractional digits are retained. |
| `relative` | Seconds since the first frame or a time reference. Check for resets. |
| `display` | Numeric values in the GUI Time column. Settings may select epoch, relative, delta or another display mode. The analyzer leaves the span unavailable. |
| `null` | No usable measurements on a supported basis. |

A timestamp reversal can reflect clock differences, reordered records or reference changes. The time span covers observed timestamps and may understate the capture window. Record the clock basis and coverage when comparing artifacts.

## Defensive review

Use a supplied asset or traffic baseline to interpret unusual volume or unexpected communication. Packet counts alone provide insufficient evidence to assign intent or severity. For incomplete observations, check the original export selection, interface clocks and capture length settings.

## Official references

- [Time display formats and references](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkTimeFormatsSection.html)
- [Capture timestamps and precision](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTimestamps.html)
- [Endpoints](https://www.wireshark.org/docs/wsug_html_chunked/ChStatEndpoints.html) and [conversations](https://www.wireshark.org/docs/wsug_html_chunked/ChStatConversations.html)
