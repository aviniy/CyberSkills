# Interpretation guidance

Use the tool's observations and status values as evidence. Interpret findings in the context of the provided artifact, its recorded time, its scope and any explicit local policy.

## Reported port states

| State | Interpretation |
| --- | --- |
| `open` | The scanner observed a service accepting connections or datagrams at that vantage point. |
| `closed` | The port was reachable but a listening service was not observed. |
| `filtered` | Filtering prevented the scanner from determining whether the port was open. |
| `unfiltered` | The port was accessible but its open or closed status was undetermined. |
| `open\|filtered` | The scanner could not distinguish the open and filtered states. |
| `closed\|filtered` | The scanner could not distinguish the closed and filtered states. |

These states describe the scanner's view. A different time or network vantage point can produce different observations.

Count explicitly listed port records by host, protocol and state. Interpret `extraports` as a source-reported aggregate without assigning specific port numbers or services to its members. Do not treat a missing port or host record as evidence that the port is closed or the host is absent.

## Completion and confidence

- Preserve the distinction between complete, incomplete, failed and unavailable completion metadata. A well-formed XML document can still describe an incomplete collection.
- If a report is truncated and its structure cannot be parsed, explain that the input needs correction. Avoid presenting partial parsing as a complete result.
- Report service identification method and confidence when present. Changing these values into a severity score would misrepresent the source.
- Use a confidence qualification when making an interpretation. Keep the observation, inference and uncertainty visible.

## Explicit exposure policy

The optional baseline is a user-approved list of allowed open port and protocol pairs applied across the supplied assessment scope:

```json
{
  "allowed_open_ports": [
    {"protocol": "tcp", "port": 443}
  ]
}
```

Compare only explicitly reported `open` TCP, UDP and SCTP records against these pairs. Treat a record outside the list as a policy discrepancy and document the observed record and baseline. Do not infer policy compliance from aggregated, absent or ambiguous states. If a policy is unavailable, summarize the observed exposure and leave compliance unevaluated.

A port observation, service label or policy discrepancy alone is insufficient evidence for a vulnerability finding. Review authorized asset documentation and local configuration evidence when assessing the significance of an observation.

## Official references

- [Nmap port states](https://nmap.org/book/man-port-scanning-basics.html)
- [Nmap XML output format](https://nmap.org/book/output-formats-xml-output.html)
