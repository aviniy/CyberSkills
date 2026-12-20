#!/usr/bin/env python3
"""Summarize a saved Autopsy Files - Text report locally."""

import argparse
import csv
import io
import json
import re
import sys
from datetime import datetime, timezone
from hashlib import sha256
from html import escape
from pathlib import Path


MAX_INPUT_BYTES = 16 * 1024 * 1024
TIME_FIELDS = ("Last Accessed", "File Created", "Last Modified")
FIELDS = (
    "Name", "File Extension", "File Type", "Is Deleted", *TIME_FIELDS,
    "Size", "Address", "Hash Value", "Known Status", "Permissions", "Full Path",
)
TIMESTAMP = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?: (UTC|GMT|Z|(?:GMT|UTC)?[+-][0-9]{2}:?[0-9]{2}|[A-Za-z]{2,8}))?"
)


class InputError(ValueError):
    """An input problem that can be described without including evidence."""


def read_table(data):
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise InputError("Expected a UTF-8 Files - Text report.") from error
    if "\0" in text:
        raise InputError("Unexpected binary data in the report.")
    stream = io.StringIO(text, newline="")
    first_line = stream.readline()
    if "," in first_line and "\t" in first_line:
        raise InputError("Mixed header delimiters.")
    if "\t" in first_line:
        fmt, delimiter = "tsv", "\t"
    elif "," in first_line:
        fmt, delimiter = "csv", ","
    else:
        # A single selected field has no separator. Preserve commas and tabs in values.
        fmt, delimiter = "text", "\0"
    stream.seek(0)
    reader = csv.reader(stream, delimiter=delimiter, strict=True)
    headings = [cell.strip() for cell in next(reader, [])]
    if not headings or "" in headings or len(set(headings)) != len(headings):
        raise InputError("Expected a nonempty header with distinct column names.")
    if not set(headings).intersection(FIELDS):
        raise InputError("No supported English Autopsy Files - Text columns found.")
    return fmt, headings, reader


def time_counts():
    return {
        "comparable": 0, "unresolved_zone": 0, "missing": 0, "invalid": 0,
        "earliest_utc": None, "latest_utc": None,
    }


def count_time(counts, value):
    if value in ("", "0000-00-00 00:00:00"):
        counts["missing"] += 1
        return
    match = TIMESTAMP.fullmatch(value)
    if not match:
        counts["invalid"] += 1
        return
    wall_clock, zone = match.groups()
    try:
        parsed = datetime.fromisoformat(wall_clock)
        if zone in ("UTC", "GMT", "Z"):
            instant = parsed
        elif zone is None or zone.isalpha():
            counts["unresolved_zone"] += 1
            return
        else:
            offset = zone.removeprefix("GMT").removeprefix("UTC")
            instant = datetime.strptime(wall_clock + offset, "%Y-%m-%d %H:%M:%S%z")
            instant = instant.astimezone(timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError):
        counts["invalid"] += 1
        return
    utc = instant.isoformat() + "Z"
    counts["comparable"] += 1
    counts["earliest_utc"] = min(counts["earliest_utc"] or utc, utc)
    counts["latest_utc"] = max(counts["latest_utc"] or utc, utc)


def summarize(headings, reader, warnings):
    columns = [name for name in headings if name in FIELDS]
    unknown = len(headings) - len(columns)
    if unknown:
        warnings.append("Unrecognized columns were ignored.")
    sizes = {"measured": 0, "missing": 0, "invalid": 0, "total_bytes": None}
    deleted = {"marked": 0, "unmarked": 0, "unrecognized": 0}
    hashes = {"valid_format": 0, "missing": 0, "invalid": 0}
    statuses = {"known": 0, "notable": 0, "unknown": 0, "other": 0}
    times = {field: time_counts() for field in TIME_FIELDS if field in columns}
    rows = 0
    for cells in reader:
        if not cells:
            continue
        if len(cells) != len(headings):
            raise InputError(f"Unexpected column count near line {reader.line_num}.")
        rows += 1
        record = dict(zip(headings, cells))
        if "Size" in record:
            size = record["Size"].strip()
            if not size:
                sizes["missing"] += 1
            elif re.fullmatch(r"[0-9]{1,19}", size) and int(size) < 2**63:
                sizes["measured"] += 1
                sizes["total_bytes"] = (sizes["total_bytes"] or 0) + int(size)
            else:
                sizes["invalid"] += 1
        if "Is Deleted" in record:
            marker = record["Is Deleted"].strip().lower()
            deleted[{"yes": "marked", "": "unmarked"}.get(marker, "unrecognized")] += 1
        if "Hash Value" in record:
            digest = record["Hash Value"].strip()
            if digest.lower() in ("", "null"):
                hashes["missing"] += 1
            elif re.fullmatch(r"[0-9a-fA-F]{32}", digest):
                hashes["valid_format"] += 1
            else:
                hashes["invalid"] += 1
        if "Known Status" in record:
            status = record["Known Status"].strip().lower()
            statuses[status if status in statuses else "other"] += 1
        for field, counts in times.items():
            count_time(counts, record[field].strip())

    if not rows:
        warnings.append("The export has a header but no data rows.")
    if sizes["invalid"] or hashes["invalid"] or deleted["unrecognized"] or statuses["other"]:
        warnings.append("Some metadata values could not be classified. Check the coverage counts.")
    if any(t["invalid"] or t["unresolved_zone"] for t in times.values()):
        warnings.append("Invalid timestamps and unresolved time zones were excluded from UTC bounds.")
    return {
        "row_count": rows,
        "columns": columns,
        "ignored_column_count": unknown,
        "size": sizes if "Size" in columns else None,
        "deletion": deleted if "Is Deleted" in columns else None,
        "md5": hashes if "Hash Value" in columns else None,
        "known_status": statuses if "Known Status" in columns else None,
        "timestamps": times,
    }


def analyze(path):
    if not path.is_file():
        raise InputError("Expected a local report file.")
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise InputError(f"Report exceeds {MAX_INPUT_BYTES} bytes.")
    warnings = []
    try:
        fmt, headings, reader = read_table(data)
        summary = summarize(headings, reader, warnings)
    except csv.Error as error:
        raise InputError("Malformed delimited text or a field exceeds the CSV reader limit.") from error
    return {
        "schema_version": "1.0",
        "source": {
            "filename": path.name,
            "format": fmt,
            "sha256": sha256(data).hexdigest(),
            "size_bytes": len(data),
            "tool_version": None,
        },
        "summary": summary,
        "warnings": warnings,
        "limitations": [
            "Rows may include directories and repeated entries. The size sum covers measured rows only.",
            "A blank deletion marker gives no assurance of allocation or recoverability.",
            "MD5 coverage checks syntax only. The SHA-256 identifies the supplied report.",
            "UTC bounds cover explicit UTC or numeric offsets only. They cannot establish user activity.",
            "The export does not establish Autopsy version, ingest completion or case coverage.",
        ],
    }


def display(value):
    if value is None:
        return "Unavailable"
    text = "".join(character for character in str(value) if character.isprintable())
    return re.sub(r"([\\*_~|\[\]()!#\x60])", r"\\\1", escape(text, quote=False))


def render_markdown(report):
    source = report["source"]
    summary = report["summary"]
    lines = [
        "# Autopsy file report summary", "", "## Source and coverage", "",
        f"- File: {display(source['filename'])} ({source['format']})",
        f"- SHA-256: {source['sha256']}",
        f"- Size: {source['size_bytes']} bytes",
        f"- Autopsy version: {display(source['tool_version'])}",
        f"- Rows: {summary['row_count']}",
        f"- Recognized columns: {', '.join(summary['columns'])}",
        f"- Ignored columns: {summary['ignored_column_count']}",
        "", "## File metadata", "",
    ]
    for label, key in (
        ("Size", "size"), ("Deletion markers", "deletion"),
        ("MD5", "md5"), ("Known status", "known_status"),
    ):
        counts = summary[key]
        details = "Unavailable" if counts is None else ", ".join(
            f"{name.replace('_', ' ')} {display(value)}" for name, value in counts.items()
        )
        lines.append(f"- {label}: {details}")
    lines.extend([
        "", "## Timestamp coverage", "",
        "| Field | Comparable | Zone unresolved | Missing | Invalid | Earliest UTC | Latest UTC |",
        "| --- | ---: | ---: | ---: | ---: | --- | --- |",
    ])
    for field in TIME_FIELDS:
        t = summary["timestamps"].get(field)
        if t is None:
            lines.append(f"| {field} | Unavailable | — | — | — | — | — |")
        else:
            lines.append(
                f"| {field} | {t['comparable']} | {t['unresolved_zone']} | {t['missing']} | "
                f"{t['invalid']} | {display(t['earliest_utc'])} | {display(t['latest_utc'])} |"
            )
    lines.extend(["", "## Warnings and limitations", ""])
    lines.extend(f"- {note}" for note in report["warnings"] + report["limitations"])
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Local Autopsy Files - Text report")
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
