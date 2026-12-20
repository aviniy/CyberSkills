#!/usr/bin/env python3
"""Summarize an existing x64dbg log or trace without exposing recorded content."""

import argparse
from hashlib import sha256
from html import escape
import io
import json
import math
from pathlib import Path
import re
import sys


MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_HEADER_BYTES = 100 * 1024
TRACE_SUFFIXES = {".trace32": "x86", ".trace64": "x64"}
LOG_MARKERS = {
    "process_start": re.compile(r"Process Started: \S"),
    "process_stop": re.compile(r"Process stopped with exit code \S"),
    "dll_load": re.compile(r"DLL Loaded: \S"),
    "dll_unload": re.compile(r"DLL Unloaded: \S"),
    "thread_create": re.compile(r"Thread [0-9]+ created, Entry: \S"),
    "thread_exit": re.compile(r"Thread [0-9]+ exit$"),
}


class InputError(ValueError):
    """An input problem safe to describe without revealing recorded data."""


def summarize_log(data, warnings):
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError:
        raise InputError("Expected UTF-8 or BOM-marked UTF-16 log text.") from None
    if not text or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", text):
        raise InputError("Empty log or unexpected control characters.")
    markers = dict.fromkeys(LOG_MARKERS, 0)
    total = blank = other = 0
    for raw in io.StringIO(text, newline=None):
        total += 1
        line = raw.strip()
        if not line:
            blank += 1
            continue
        for name, pattern in LOG_MARKERS.items():
            if pattern.match(line):
                markers[name] += 1
                break
        else:
            other += 1
    recognized = sum(markers.values())
    if not recognized:
        warnings.append("No supported English event markers were found. Confirm the source and language.")
    if markers["process_start"] != markers["process_stop"]:
        warnings.append("Process start and stop counts differ. Review the saved log's coverage.")
    return {
        "encoding": "UTF-16" if encoding == "utf-16" else "UTF-8",
        "line_count": total,
        "blank_lines": blank,
        "unclassified_lines": other,
        "recognized_lines": recognized,
        "markers": markers,
    }


def unique_object(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise InputError("Duplicate JSON key in trace header.")
        fields[key] = value
    return fields


def finite_number(text):
    value = float(text)
    if not math.isfinite(value):
        raise InputError("Non-finite number in trace header.")
    return value


def trace_header(data):
    if len(data) < 8 or data[:4] != b"TRAC":
        raise InputError("Missing or incomplete x64dbg trace signature.")
    size = int.from_bytes(data[4:8], "little")
    if not 0 < size <= MAX_HEADER_BYTES or 8 + size > len(data):
        raise InputError("Invalid or truncated trace header length.")
    try:
        header = json.loads(
            data[8:8 + size].decode("utf-8"), object_pairs_hook=unique_object,
            parse_constant=finite_number, parse_float=finite_number,
        )
    except InputError:
        raise
    except (ValueError, RecursionError):
        raise InputError("Malformed UTF-8 JSON trace header.") from None
    if not isinstance(header, dict) or type(header.get("ver")) is not int or header["ver"] != 1:
        raise InputError("Only trace format version 1 is supported.")
    if header.get("arch") not in ("x86", "x64") or header.get("compression") != "":
        raise InputError("Expected an uncompressed x86 or x64 trace.")
    return size, header["arch"]


def summarize_trace(data, suffix, warnings):
    size, arch = trace_header(data)
    if suffix in TRACE_SUFFIXES and TRACE_SUFFIXES[suffix] != arch:
        warnings.append("The extension and header architecture differ. Counts use the header.")
    width = 8 if arch == "x64" else 4
    pos = 8 + size
    records = extensions = extension_bytes = explicit_threads = empty_sizes = 0
    registers = accesses = new_data = 0
    while pos < len(data):
        kind = data[pos]
        if kind >= 0x80:
            if pos + 5 > len(data):
                raise InputError("Truncated user block length.")
            length = int.from_bytes(data[pos + 1:pos + 5], "little")
            pos += 5 + length
            if pos > len(data):
                raise InputError("Truncated user block payload.")
            extensions += 1
            extension_bytes += length
            continue
        if kind != 0:
            raise InputError("Unsupported trace block type.")
        if pos + 4 > len(data):
            raise InputError("Truncated trace block header.")
        changes, memory, flags = data[pos + 1:pos + 4]
        if flags & 0x70:
            raise InputError("Unsupported reserved trace block flags.")
        has_thread = bool(flags & 0x80)
        opcode_size = flags & 0x0F
        # Skip the optional thread field, opaque bytes and the two register arrays.
        pos += 4 + 4 * has_thread + opcode_size + changes * (1 + width)
        if pos + memory > len(data):
            raise InputError("Truncated trace block before memory data.")
        memory_flags = data[pos:pos + memory]
        changed = memory_flags.count(0)
        if changed + memory_flags.count(1) != memory:
            raise InputError("Unsupported reserved memory flags.")
        # Each access has two pointer-sized fields and sometimes a third.
        pos += memory + width * (2 * memory + changed)
        if pos > len(data):
            raise InputError("Truncated trace block memory data.")
        records += 1
        explicit_threads += has_thread
        empty_sizes += opcode_size == 0
        registers += changes
        accesses += memory
        new_data += changed
    if not records:
        warnings.append("No instruction records were present.")
    if empty_sizes:
        warnings.append("Some records declare zero opcode bytes. Check the source export.")
    return {
        "trace_format_version": 1, "architecture": arch, "header_size_bytes": size,
        "block_count": records + extensions, "instruction_blocks": records,
        "user_blocks": extensions, "user_payload_bytes": extension_bytes,
        "explicit_thread_id_blocks": explicit_threads, "zero_opcode_size_blocks": empty_sizes,
        "register_entries": registers, "memory_access_entries": accesses,
        "memory_new_data_entries": new_data,
    }


def analyze(path):
    if not path.is_file():
        raise InputError("Expected a regular file.")
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise InputError(f"Input exceeds the {MAX_INPUT_BYTES}-byte limit.")
    suffix = path.suffix.lower()
    warnings = []
    limitations = ["SHA-256 identifies the supplied export. The debugger build is unavailable."]
    if suffix in TRACE_SUFFIXES or (data.startswith(b"TRAC") and suffix not in (".txt", ".log")):
        fmt = "trace"
        summary = summarize_trace(data, suffix, warnings)
        limitations.extend([
            "Framing counts describe recorded blocks only. Trace recording may cover part of a session.",
            "Explicit thread fields count records. A thread can appear more than once.",
            "Stored memory fields cannot establish the number of reads or writes.",
            "Record contents and the original program were not examined.",
        ])
    elif suffix in (".txt", ".log"):
        fmt = "log"
        summary = summarize_log(data, warnings)
        limitations.extend([
            "Physical lines can include custom messages, localized text and partial records.",
            "English marker counts cannot establish event authenticity or session completeness.",
        ])
    else:
        raise InputError("Expected a .txt or .log text export or an x64dbg trace.")
    return {
        "schema_version": "1.0",
        "source": {
            "filename": path.name, "format": fmt, "size_bytes": len(data),
            "sha256": sha256(data).hexdigest(), "tool_version": None,
        },
        "summary": summary, "warnings": warnings, "limitations": limitations,
    }


def render_markdown(report):
    source = report["source"]
    summary = report["summary"]
    filename = "".join(c for c in source["filename"] if c.isprintable())
    filename = re.sub(r"([\\*_~|\[\]()!#\x60])", r"\\\1", escape(filename, quote=False))
    lines = [
        "# x64dbg export summary", "", "## Source and coverage", "",
        f"- Export: {filename} ({source['format']})",
        f"- SHA-256: {source['sha256']}",
        f"- Size: {source['size_bytes']} bytes",
        "- Debugger version: Unavailable",
        "", "## Measurements", "",
    ]
    for key, value in summary.items():
        if key == "markers":
            lines.extend(["", "## English log markers", "", "| Marker | Lines |", "| --- | ---: |"])
            for name, count in value.items():
                label = name.replace("_", " ").capitalize().replace("Dll ", "DLL ")
                lines.append(f"| {label} | {count} |")
        else:
            label = key.replace("_", " ").capitalize().replace("thread id", "thread ID")
            lines.append(f"- {label}: {value}")
    lines.extend(["", "## Warnings and limitations", ""])
    lines.extend(f"- {note}" for note in report["warnings"] + report["limitations"])
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Local x64dbg text log or trace file")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--output", type=Path, help="New UTF-8 report file (defaults to stdout)")
    args = parser.parse_args(argv)
    try:
        report = analyze(args.input)
        output = render_markdown(report) if args.format == "markdown" else json.dumps(report, indent=2) + "\n"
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
