#!/usr/bin/env python3
"""Summarize traffic metadata in an existing Wireshark export or saved capture."""

import argparse
from calendar import timegm
from collections import Counter
import csv
from datetime import datetime
from decimal import Decimal
from hashlib import sha256
from html import escape
from io import StringIO
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import subprocess
import sys


MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_PACKETS = 100_000
MAX_GROUPS = 50
CAPTURE_TIMEOUT = 60
PCAP_MAGIC = {
    bytes.fromhex(value) for value in ("a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1")
}
PCAPNG_MAGIC = bytes.fromhex("0a0d0d0a")
CAPTURE_FIELDS = (
    "frame.number", "frame.time_epoch", "frame.len", "frame.cap_len", "frame.protocols",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
)
EXPORT_FIELDS = CAPTURE_FIELDS + ("frame.time_relative", "_ws.col.protocol")
TIME_FIELDS = {"epoch": "frame.time_epoch", "relative": "frame.time_relative", "display": "Time"}
AMBIGUOUS = object()


class InputError(ValueError):
    """Input or decoder failure suitable for a short local diagnostic."""


def find_tshark():
    """Prefer the standard Windows installation, then search absolute PATH entries."""
    if os.name == "nt":
        install = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        executable = install / "Wireshark" / "tshark.exe"
        if executable.is_file():
            return str(executable)
    name = "tshark.exe" if os.name == "nt" else "tshark"
    for entry in os.get_exec_path():
        candidate = Path(entry) / name
        if candidate.is_absolute() and candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def decode_capture(data):
    executable = find_tshark()
    if not executable:
        raise InputError("PCAP and PCAPNG require local TShark. A CSV or JSON export also works.")
    # Feed the exact bytes hashed for the report. The extra row detects a packet limit overrun.
    command = [
        executable, "-n", "-r", "-", "-c", str(MAX_PACKETS + 1), "-T", "fields",
        "-E", "header=y", "-E", "separator=,", "-E", "quote=d", "-E", "occurrence=a",
    ]
    for field in CAPTURE_FIELDS:
        command.extend(["-e", field])
    try:
        result = subprocess.run(
            command, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=CAPTURE_TIMEOUT, check=False,
        )
    except subprocess.TimeoutExpired:
        raise InputError("TShark exceeded the offline decoding time limit.") from None
    except OSError:
        raise InputError("Could not start the local TShark decoder.") from None
    if result.returncode:
        raise InputError("TShark could not read the complete capture. Check the file and decoder.")
    return result.stdout


def csv_packets(data):
    try:
        text = data.decode("utf-8-sig")
        header_line = text.partition("\n")[0]
        separator = "\t" if "\t" in header_line and "," not in header_line else ","
        reader = csv.reader(StringIO(text, newline=""), delimiter=separator, strict=True)
        header = [name.strip() for name in next(reader, [])]
        if not header or len(header) != len(set(header)) or "" in header:
            raise InputError("CSV needs a single header row with unique column names.")
        gui = {"Protocol", "Length"}.issubset(header)
        fields = "frame.len" in header and len(set(header).intersection(EXPORT_FIELDS)) >= 2
        if not gui and not fields:
            raise InputError("Expected Wireshark packet columns or a named TShark fields export.")
        for row in reader:
            if not row:
                continue
            if len(row) != len(header):
                raise InputError(f"Unexpected CSV column count at line {reader.line_num}.")
            yield dict(zip(header, row))
    except UnicodeDecodeError:
        raise InputError("Expected a UTF-8 CSV or TSV file.") from None
    except csv.Error:
        raise InputError("Invalid CSV quoting or a field above the CSV parser size limit.") from None


def collect_fields(pairs):
    # Wireshark can repeat keys even in an ordinary JSON export (e.g. ip.addr).
    fields = {}
    for name, value in pairs:
        fields[name] = AMBIGUOUS if name in fields else value
    return fields


def single(value):
    if isinstance(value, list):
        return value[0] if len(value) == 1 else AMBIGUOUS
    return value


def json_packets(data):
    def reject_constant(_value):
        raise InputError("Expected finite JSON numbers.")

    try:
        packets = json.loads(
            data.decode("utf-8-sig"), object_pairs_hook=collect_fields,
            parse_float=str, parse_constant=reject_constant,
        )
    except (ValueError, RecursionError):
        raise InputError("Expected well-formed UTF-8 Wireshark JSON.") from None
    if not isinstance(packets, list):
        raise InputError("Wireshark JSON must be an array of packet objects.")
    if len(packets) > MAX_PACKETS:
        raise InputError(f"Input exceeds {MAX_PACKETS} packets.")
    for index, packet in enumerate(packets, 1):
        source = packet.get("_source") if isinstance(packet, dict) else None
        layers = source.get("layers") if isinstance(source, dict) else None
        if not isinstance(layers, dict):
            raise InputError(f"Missing or ambiguous _source.layers at packet {index}.")
        row = {}
        for field in EXPORT_FIELDS:
            group = single(layers.get(field.rsplit(".", 1)[0]))
            if group is AMBIGUOUS:
                row[field] = AMBIGUOUS
            elif isinstance(group, dict) and field in group:
                row[field] = AMBIGUOUS if field in layers else single(group[field])
            elif field in layers:
                row[field] = single(layers[field])
        if not any(name.startswith("frame.") for name in row):
            raise InputError(f"No supported frame fields at packet {index}.")
        yield row


def text_field(value):
    if isinstance(value, str):
        return value.strip()
    if type(value) is int:
        return str(value)
    return ""


def frame_length(value):
    text = text_field(value)
    if re.fullmatch(r"[0-9]{1,10}", text) and int(text) <= 0xFFFFFFFF:
        return int(text)
    return None


def packet_protocol(row):
    label = text_field(row.get("Protocol") or row.get("_ws.col.protocol"))
    if not label:
        stack = text_field(row.get("frame.protocols"))
        label = stack.rsplit(":", 1)[-1]
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+/ -]{0,47}", label):
        return label.upper()
    return "UNKNOWN"


def packet_addresses(row):
    # Require one complete IP pair. Nested tunnels and repeated fields can otherwise
    # combine one layer's source with a different layer's destination.
    candidates = []
    for version, src, dst in ((4, "ip.src", "ip.dst"), (6, "ipv6.src", "ipv6.dst")):
        if row.get(src) or row.get(dst):
            candidates.append((version, row.get(src), row.get(dst)))
    if not candidates:
        candidates.append((None, row.get("Source"), row.get("Destination")))
    if len(candidates) != 1:
        return None
    version, src, dst = candidates[0]
    source, destination = text_field(src), text_field(dst)
    if "%" in source or "%" in destination:
        return None
    try:
        first, second = ip_address(source), ip_address(destination)
    except ValueError:
        return None
    if first.version != second.version or version not in (None, first.version):
        return None
    return str(first), str(second)


def seconds(value, basis):
    text = text_field(value)
    if re.fullmatch(r"-?[0-9]{1,15}(?:\.[0-9]{1,9})?", text):
        return Decimal(text)
    # Recent full TShark JSON exports represent epoch fields in UTC with nanoseconds.
    if basis == "epoch":
        timestamp = re.fullmatch(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]{1,9})?Z", text)
        if timestamp:
            try:
                whole = datetime.fromisoformat(timestamp[1])
            except ValueError:
                return None
            return Decimal(timegm(whole.timetuple())) + Decimal(timestamp[2] or "0")
    return None


def decimal_text(value):
    text = format(value, "f")
    return text.rstrip("0").rstrip(".") if "." in text else text


def time_summary(times, packet_count, warnings):
    # Keep separate clocks. Prefer absolute timestamps over relative or display values.
    basis = next((name for name in TIME_FIELDS if times[name]), None)
    values = times.get(basis, [])
    if len(values) < packet_count:
        warnings.append("Some packets have no usable timestamp on the selected time basis.")
    if basis == "display":
        warnings.append("The CSV Time column depends on display settings. Its values have no assumed clock or duration.")
    if basis == "relative":
        warnings.append("Relative times depend on the selected reference frames.")
    if basis in ("epoch", "relative") and any(a > b for a, b in zip(values, values[1:])):
        warnings.append("Timestamps decrease in file order. Review clock and reference settings.")
    result = {
        "basis": basis,
        "observations": len(values),
        "minimum": decimal_text(min(values)) if values else None,
        "maximum": decimal_text(max(values)) if values else None,
        "span_seconds": None,
    }
    if basis in ("epoch", "relative") and len(values) >= 2:
        result["span_seconds"] = decimal_text(max(values) - min(values))
    return result


def summarize(packets):
    protocols = Counter()
    sent = Counter()
    received = Counter()
    pairs = Counter()
    times = {basis: [] for basis in TIME_FIELDS}
    count = wire_bytes = captured_bytes = 0
    known_wire = known_captured = comparable = truncated = 0
    warnings = []

    for count, row in enumerate(packets, 1):
        if count > MAX_PACKETS:
            raise InputError(f"Input exceeds {MAX_PACKETS} packets.")
        protocols[packet_protocol(row)] += 1
        wire = frame_length(row.get("frame.len", row.get("Length")))
        captured = frame_length(row.get("frame.cap_len"))
        if wire is not None:
            wire_bytes += wire
            known_wire += 1
        if captured is not None:
            captured_bytes += captured
            known_captured += 1
        if wire is not None and captured is not None:
            if captured > wire:
                raise InputError(f"Captured length exceeds frame length at packet {count}.")
            comparable += 1
            if captured < wire:
                truncated += 1

        addresses = packet_addresses(row)
        if addresses:
            src, dst = addresses
            sent[src] += 1
            received[dst] += 1
            pairs[tuple(sorted(addresses))] += 1
        for basis, field in TIME_FIELDS.items():
            timestamp = seconds(row.get(field), basis)
            if timestamp is not None:
                times[basis].append(timestamp)

    totals = sent + received
    known_pairs = sum(pairs.values())
    if not count:
        warnings.append("The supplied artifact contains no packet records.")
    if known_wire < count:
        warnings.append("Some frame lengths are unavailable. Wire bytes include known lengths only.")
    if known_captured < count:
        warnings.append("Captured lengths are unavailable for some or all packets.")
    if truncated:
        warnings.append("Some captured lengths are smaller than the reported frame lengths. Review the capture length setting.")
    if protocols["UNKNOWN"]:
        warnings.append("Some protocol labels were missing, ambiguous or unsupported.")
    if known_pairs < count:
        warnings.append("IP statistics omit packets without one unambiguous numeric IP pair.")
    if len(pairs) > MAX_GROUPS or len(totals) > MAX_GROUPS:
        warnings.append(f"Endpoint and conversation lists show up to {MAX_GROUPS} entries each. Counts cover all records.")

    summary = {
        "packet_count": count,
        "protocol_counts": dict(sorted(protocols.items())),
        "wire_bytes": wire_bytes if known_wire else None,
        "packets_with_wire_length": known_wire,
        "captured_bytes": captured_bytes if known_captured else None,
        "packets_with_captured_length": known_captured,
        "packets_with_both_lengths": comparable,
        "truncated_packets": truncated if comparable else None,
        "packets_with_ip_pair": known_pairs,
        "endpoint_count": len(totals),
        "conversation_count": len(pairs),
    }
    endpoints = [
        {"address": address, "sent_packets": sent[address], "received_packets": received[address]}
        for address, _ in totals.most_common(MAX_GROUPS)
    ]
    conversations = [
        {"address_a": a, "address_b": b, "packets": packets}
        for (a, b), packets in pairs.most_common(MAX_GROUPS)
    ]
    return {
        "summary": summary,
        "timing": time_summary(times, count, warnings),
        "endpoints": endpoints,
        "conversations": conversations,
        "warnings": warnings,
    }


def analyze(path):
    path = Path(path)
    if not path.is_file():
        raise InputError("Supply an existing local packet export or capture file.")
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise InputError(f"Input exceeds the {MAX_INPUT_BYTES}-byte limit.")
    magic = data[:4]
    if magic in PCAP_MAGIC or magic == PCAPNG_MAGIC:
        kind = "pcapng" if magic == PCAPNG_MAGIC else "pcap"
        packets = csv_packets(decode_capture(data))
    elif path.suffix.lower() == ".json":
        kind = "json"
        packets = json_packets(data)
    elif path.suffix.lower() in (".csv", ".tsv"):
        kind = "csv"
        packets = csv_packets(data)
    else:
        raise InputError("Expected CSV, TSV, JSON, or an uncompressed PCAP or PCAPNG capture.")

    return {
        "schema_version": "1.0",
        "source": {
            "filename": path.name,
            "format": kind,
            "sha256": sha256(data).hexdigest(),
            "size_bytes": len(data),
        },
        **summarize(packets),
        "limitations": [
            "Statistics describe the supplied records. Export filters and the observation point can limit coverage.",
            "Each packet contributes one display label or the final protocol in its dissection stack.",
            "IP conversations group both directions by address pair across all protocols and ports.",
            "Counts alone cannot establish malicious activity or a policy violation.",
        ],
    }


def markdown_text(value):
    if value is None:
        return "Unavailable"
    text = "".join(c for c in str(value) if c.isprintable())
    return re.sub(r"([\\*_~|\[\]()!#\x60])", r"\\\1", escape(text, quote=False))


def render_markdown(result):
    source = result["source"]
    summary = result["summary"]
    timing = result["timing"]
    lines = [
        "# Wireshark traffic summary", "", "## Source and coverage", "",
        f"- File: {markdown_text(source['filename'])} ({source['format'].upper()})",
        f"- Size: {source['size_bytes']} bytes",
        f"- SHA-256: {source['sha256']}",
        f"- Packets: {summary['packet_count']}",
        f"- Wire bytes: {markdown_text(summary['wire_bytes'])} ({summary['packets_with_wire_length']} lengths)",
        f"- Captured bytes: {markdown_text(summary['captured_bytes'])} ({summary['packets_with_captured_length']} lengths)",
        f"- Truncated packets: {markdown_text(summary['truncated_packets'])} ({summary['packets_with_both_lengths']} comparable)",
        "", "## Observed timing", "",
        f"- Time basis: {markdown_text(timing['basis'])}",
        f"- Usable observations: {timing['observations']}",
        f"- Minimum: {markdown_text(timing['minimum'])}",
        f"- Maximum: {markdown_text(timing['maximum'])}",
        f"- Span in seconds: {markdown_text(timing['span_seconds'])}",
        "", "## Protocols", "",
    ]
    if summary["protocol_counts"]:
        lines.extend(["| Label | Packets |", "| --- | ---: |"])
        for name, count in summary["protocol_counts"].items():
            lines.append(f"| {markdown_text(name)} | {count} |")
    else:
        lines.append("No protocol observations.")

    lines.extend([
        "", "## IP endpoints", "",
        f"{summary['endpoint_count']} endpoints from {summary['packets_with_ip_pair']} packets with usable IP pairs.",
    ])
    if result["endpoints"]:
        lines.extend(["", "| IP address | Sent | Received |", "| --- | ---: | ---: |"])
        for endpoint in result["endpoints"]:
            lines.append(f"| {endpoint['address']} | {endpoint['sent_packets']} | {endpoint['received_packets']} |")

    lines.extend(["", "## IP conversations", "", f"Distinct address pairs: {summary['conversation_count']}"])
    if result["conversations"]:
        lines.extend(["", "| Address A | Address B | Packets |", "| --- | --- | ---: |"])
        for pair in result["conversations"]:
            lines.append(f"| {pair['address_a']} | {pair['address_b']} | {pair['packets']} |")

    lines.extend(["", "## Warnings and limitations", ""])
    lines.extend(f"- {note}" for note in result["warnings"] + result["limitations"])
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Wireshark CSV, TSV, JSON, PCAP or PCAPNG file")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--output", type=Path, help="New UTF-8 report file (defaults to stdout)")
    args = parser.parse_args(argv)
    try:
        report = analyze(args.input)
        if args.format == "markdown":
            output = render_markdown(report)
        else:
            output = json.dumps(report, indent=2) + "\n"
        if args.output is None:
            sys.stdout.write(output)
        else:
            with args.output.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(output)
    except InputError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    except FileExistsError:
        print("Error: Choose a new output file. The specified path exists.", file=sys.stderr)
        return 2
    except OSError:
        print("Error: Could not read the input or write the report.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
