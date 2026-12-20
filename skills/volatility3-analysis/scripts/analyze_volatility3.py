#!/usr/bin/env python3
"""Summarize a local Volatility 3 JSON or JSONL renderer export."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
from html import escape
import io
import json
import math
from pathlib import Path
import re
import sys


MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_ROWS = 100_000
MAX_DEPTH = 64
MAX_COLUMNS = 256
ID_FIELDS = ("PID", "PPID", "TID")
NUMBER_FIELDS = (*ID_FIELDS, "Threads", "Handles")
TIME_FIELDS = (
    "CreateTime", "ExitTime", "CREATION TIME", "Start Time",
    "Created Date", "Modified Date", "Accessed Date", "Changed Date",
)
ISO_TIME = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:\.([0-9]{1,6}))?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?"
)


class InputError(ValueError):
    """A format error safe to report without exposing evidence values."""


def unique_object(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise InputError("Duplicate key in a JSON object.")
        fields[key] = value
    return fields


def finite_number(text):
    value = float(text)
    if not math.isfinite(value):
        raise InputError("Non-finite JSON number.")
    return value


def decode(text, line=None):
    try:
        return json.loads(
            text, object_pairs_hook=unique_object,
            parse_constant=finite_number, parse_float=finite_number,
        )
    except InputError:
        raise
    except json.JSONDecodeError as error:
        raise InputError(f"Malformed JSON at line {line or error.lineno}, column {error.colno}.") from None
    except (ValueError, RecursionError):
        raise InputError("JSON exceeds parser limits.") from None


def roots(data, suffix):
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError("Expected UTF-8 renderer output.") from None
    first = text.lstrip(" \t\r\n")[:1]
    if first == "[":
        return "json", decode(text)
    if first == "{" or (not first and suffix.lower() == ".jsonl" and "\n" in text):
        stream = io.StringIO(text, newline="")
        return "jsonl", (decode(row, i) for i, row in enumerate(stream, 1) if row.strip(" \t\r\n"))
    raise InputError("Expected a JSON array or one JSONL root object per line.")


def walk(nodes, depth=1):
    for row in nodes:
        if depth > MAX_DEPTH:
            raise InputError(f"Tree exceeds {MAX_DEPTH} levels.")
        if not isinstance(row, dict) or not isinstance(row.get("__children"), list):
            raise InputError("Each renderer row needs a __children array.")
        children = row.pop("__children")
        yield row, depth, not children
        yield from walk(children, depth + 1)


def timestamp(value):
    match = ISO_TIME.fullmatch(value) if isinstance(value, str) else None
    if not match:
        return "invalid", None
    clock, fraction, offset = match.groups()
    if fraction:
        clock += "." + fraction.ljust(6, "0")
    if offset == "Z":
        offset = "+00:00"
    try:
        parsed = datetime.fromisoformat(clock + (offset or ""))
        if offset is None:
            return "unresolved_zone", None
        return "comparable", parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return "invalid", None


def count_time(counts, value):
    if value is None:
        counts["null"] += 1
        return None
    state, instant = timestamp(value)
    counts[state] += 1
    if instant is not None:
        counts["earliest_utc"] = min(counts["earliest_utc"] or instant, instant)
        counts["latest_utc"] = max(counts["latest_utc"] or instant, instant)
    return instant


def count_number(counts, value, distinct):
    if value is None:
        counts["null"] += 1
    elif type(value) is not int or not 0 <= value < 2**64:
        counts["invalid"] += 1
    else:
        counts["valid"] += 1
        if distinct is not None:
            distinct.add(value)
        else:
            counts["sum"] = (counts.get("sum") or 0) + value


def summarize(nodes, warnings):
    levels = {}
    columns = set()
    cells = dict(populated=0, null=0, empty=0, marker=0)
    numbers = {name: dict(valid=0, null=0, invalid=0) for name in NUMBER_FIELDS}
    distinct = {name: set() for name in ID_FIELDS}
    times = {
        field: dict(comparable=0, unresolved_zone=0, invalid=0, null=0,
                    earliest_utc=None, latest_utc=None)
        for field in TIME_FIELDS
    }
    rows = leaves = paired = reversed_times = 0
    for row, depth, leaf in walk(nodes):
        rows += 1
        if rows > MAX_ROWS:
            raise InputError(f"Report exceeds {MAX_ROWS} rows.")
        levels[depth] = levels.get(depth, 0) + 1
        leaves += leaf
        instants = {}
        for name, value in row.items():
            if not name.strip() or isinstance(value, (list, dict)):
                raise InputError("Expected named scalar renderer columns.")
            columns.add(name)
            if len(columns) > MAX_COLUMNS:
                raise InputError(f"Report exceeds {MAX_COLUMNS} distinct columns.")
            if value is None:
                cells["null"] += 1
            elif value == "":
                cells["empty"] += 1
            elif value in ("N/A", "-"):
                cells["marker"] += 1
            else:
                cells["populated"] += 1
            if name in numbers:
                count_number(numbers[name], value, distinct.get(name))
            elif name in times:
                instants[name] = count_time(times[name], value)
        if instants.get("CreateTime") and instants.get("ExitTime"):
            paired += 1
            reversed_times += instants["ExitTime"] < instants["CreateTime"]

    cells["omitted"] = rows * len(columns) - sum(cells.values())
    numbers = {key: counts for key, counts in numbers.items() if key in columns}
    for key, counts in numbers.items():
        counts["omitted"] = rows - counts["valid"] - counts["null"] - counts["invalid"]
        if key in ID_FIELDS:
            counts["distinct"] = len(distinct[key])
            counts["repeated"] = counts["valid"] - counts["distinct"]
        else:
            counts.setdefault("sum", None)

    times = {key: counts for key, counts in times.items() if key in columns}
    for counts in times.values():
        counts["omitted"] = rows - sum(counts[key] for key in ("comparable", "unresolved_zone", "invalid", "null"))
        for bound in ("earliest_utc", "latest_utc"):
            if counts[bound] is not None:
                counts[bound] = counts[bound].isoformat().replace("+00:00", "Z")

    if not rows:
        warnings.append("No rows in the supplied export.")
    elif not columns:
        warnings.append("The export contains only tree structure.")
    if cells["omitted"]:
        warnings.append("Column sets differ across rows. Omitted keys are counted separately from nulls.")
    if any(item["invalid"] for item in numbers.values()):
        warnings.append("Some numeric fields were invalid and excluded from measurements.")
    invalid_times = sum(t["invalid"] for t in times.values())
    missing_offsets = sum(t["unresolved_zone"] for t in times.values())
    if invalid_times:
        warnings.append(f"Invalid timestamps excluded from UTC bounds: {invalid_times}.")
    if missing_offsets:
        warnings.append(f"Timestamps without an offset excluded from UTC bounds: {missing_offsets}.")
    if reversed_times:
        warnings.append("Some recorded exit times precede creation. Review the original time fields.")

    return {
        "row_count": rows, "root_count": levels.get(1, 0), "nested_count": rows - levels.get(1, 0),
        "leaf_count": leaves, "max_depth": max(levels, default=0),
        "rows_by_depth": {str(key): value for key, value in levels.items()},
        "column_count": len(columns), "cells": cells,
        "numeric_fields": numbers, "timestamps": times,
        "creation_exit_pairs": {"comparable": paired, "exit_before_creation": reversed_times}
        if "CreateTime" in times and "ExitTime" in times else None,
    }


def analyze(path):
    if not path.is_file():
        raise InputError("Expected a regular file.")
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise InputError(f"Input exceeds the {MAX_INPUT_BYTES}-byte limit.")
    fmt, nodes = roots(data, path.suffix)
    warnings = []
    summary = summarize(nodes, warnings)
    return {
        "schema_version": "1.0",
        "source": {
            "filename": path.name, "format": fmt, "size_bytes": len(data),
            "sha256": sha256(data).hexdigest(), "tool_version": None,
        },
        "summary": summary, "warnings": warnings,
        "limitations": [
            "SHA-256 covers the supplied export only. Confirm the plugin, version and filters separately.",
            "Depth starts at 1. Export nesting can reflect filtering and cannot establish process lineage.",
            "Marker counts include literal N/A and dash strings. Their meaning depends on the column.",
            "Repeated IDs and sums count exported observations. They cannot establish unique processes or live totals.",
            "UTC bounds use explicit offsets only. Recorded times alone cannot establish user actions.",
        ],
    }


def display(value):
    return "Unavailable" if value is None else str(value)


def render_markdown(report):
    source = report["source"]
    summary = report["summary"]
    filename = "".join(c for c in source["filename"] if c.isprintable())
    filename = re.sub(r"([\\*_~|\[\]()!#\x60])", r"\\\1", escape(filename, quote=False))
    cells = summary["cells"]
    depths = ", ".join(f"{key} → {count}" for key, count in summary["rows_by_depth"].items())
    lines = [
        "# Volatility 3 export summary", "", "## Source and coverage", "",
        f"- Export: {filename} ({source['format'].upper()})",
        f"- SHA-256: {source['sha256']}",
        f"- Size: {source['size_bytes']} bytes",
        f"- Volatility version: {display(source['tool_version'])}",
        f"- Rows: {summary['row_count']} ({summary['root_count']} roots, {summary['nested_count']} nested)",
        f"- Leaves: {summary['leaf_count']}",
        f"- Maximum depth: {summary['max_depth']}",
        f"- Depth → rows: {depths or 'None'}",
        f"- Distinct columns: {summary['column_count']}",
        f"- Populated cells: {cells['populated']}, null: {cells['null']}, empty: {cells['empty']}, "
        f"markers: {cells['marker']}, omitted: {cells['omitted']}",
    ]
    if summary["numeric_fields"]:
        lines.extend([
            "", "## Numeric fields", "",
            "| Field | Valid | Null | Omitted | Invalid | Distinct | Repeated | Sum |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for key, n in summary["numeric_fields"].items():
            lines.append(
                f"| {key} | {n['valid']} | {n['null']} | {n['omitted']} | {n['invalid']} | "
                f"{n.get('distinct', '—')} | {n.get('repeated', '—')} | {display(n.get('sum', '—'))} |"
            )
    if summary["timestamps"]:
        lines.extend([
            "", "## Time coverage", "",
            "| Field | Comparable | No offset | Null | Omitted | Invalid | Earliest UTC | Latest UTC |",
            "| --- | ---: | ---: | ---: | ---: | ---: | --- | --- |",
        ])
        for key, t in summary["timestamps"].items():
            lines.append(
                f"| {key} | {t['comparable']} | {t['unresolved_zone']} | {t['null']} | {t['omitted']} | "
                f"{t['invalid']} | {display(t['earliest_utc'])} | {display(t['latest_utc'])} |"
            )
        pairs = summary["creation_exit_pairs"]
        if pairs is not None:
            lines.extend(["", f"- Comparable creation and exit pairs: {pairs['comparable']}",
                          f"- Exit before creation: {pairs['exit_before_creation']}"])
    lines.extend(["", "## Warnings and limitations", ""])
    lines.extend(f"- {note}" for note in report["warnings"] + report["limitations"])
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Local Volatility 3 JSON or JSONL renderer output")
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
