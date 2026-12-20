#!/usr/bin/env python3
"""Summarize a saved FTK Imager image summary, file hash list or directory listing."""

import argparse
import csv
import io
import json
import re
import sys
from datetime import datetime
from hashlib import sha256
from html import escape
from pathlib import Path


MAX_INPUT_BYTES = 16 * 1024 * 1024
DIGEST_LENGTHS = {"MD5": 32, "SHA1": 40}
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
WEEKDAYS = "Mon Tue Wed Thu Fri Sat Sun".split()
HEADER = re.compile(
    r"Created by (?:Exterro|AccessData)[®™]? FTK[®™]? Imager"
    r"(?: ([0-9]{1,5}(?:\.[0-9]{1,5}){1,4}))?", re.I
)
SECTIONS = {
    "[computed hashes]": "computed",
    "image information:": "image",
    "segment list:": "segments",
    "image verification results:": "verification",
}


class InputError(ValueError):
    """A report format error safe to show without including evidence."""


def digest_state(algorithm, value):
    if not value:
        return "missing"
    if len(value) == DIGEST_LENGTHS[algorithm] and re.fullmatch("[0-9a-fA-F]+", value):
        return "valid"
    return "invalid"


def wall_time(value):
    # Parse English ctime without using the workstation's locale or time zone.
    match = re.fullmatch(
        r"([A-Z][a-z]{2}) ([A-Z][a-z]{2}) +([0-9]{1,2}) "
        r"([0-9]{2}):([0-9]{2}):([0-9]{2}) ([0-9]{4})", value
    )
    if not match:
        return None
    weekday, month, day, hour, minute, second, year = match.groups()
    try:
        date = datetime(int(year), MONTHS.index(month) + 1, int(day),
                        int(hour), int(minute), int(second))
        return date if WEEKDAYS[date.weekday()] == weekday else None
    except ValueError:
        return None


def interval(label, times, warnings):
    start = times.get(label + " started")
    end = times.get(label + " finished")
    seconds = None
    if start is None or end is None:
        warnings.append(f"{label.title()} times are incomplete or unrecognized.")
    elif end < start:
        warnings.append(f"{label.title()} finish precedes the start.")
    else:
        seconds = int((end - start).total_seconds())
    return {
        "started": start.isoformat() if start else None,
        "finished": end.isoformat() if end else None,
        "wall_seconds": seconds,
    }


def comparisons(digests, warnings):
    results = {}
    for algorithm in DIGEST_LENGTHS:
        first, _ = digests.get(("computed", algorithm), ("", ""))
        second, marker = digests.get(("verification", algorithm), ("", ""))
        computed = digest_state(algorithm, first)
        verification = digest_state(algorithm, second)
        if computed == verification == "valid":
            result = "match" if first.lower() == second.lower() else "mismatch"
            if result == "mismatch":
                warnings.append(f"{algorithm} values differ between acquisition and verification.")
        else:
            result = "unavailable"
            warnings.append(f"{algorithm} comparison lacks two valid values.")
        if marker.lower() == "verified":
            status = "verified"
            if result != "match":
                warnings.append(f"The {algorithm} verified label lacks a matching pair.")
        elif marker:
            status = "unrecognized"
            warnings.append(f"The {algorithm} verification label was not recognized.")
        else:
            status = "missing"
        results[algorithm] = {
            "computed": computed, "verification": verification,
            "reported_status": status, "comparison": result,
        }
    return results


def image_summary(stream, warnings):
    section = None
    seen = set()
    times = {}
    digests = {}
    segments = None
    for record in stream:
        line = record.strip()
        if HEADER.fullmatch(line):
            raise InputError("Expected only one image summary.")
        if line.lower() in SECTIONS:
            section = SECTIONS[line.lower()]
            if section in seen:
                raise InputError("Repeated image summary section.")
            seen.add(section)
            if section == "segments":
                segments = 0
            continue
        if section == "segments":
            if line:
                segments += 1
            elif segments:
                section = None
            continue
        field, _, value = line.partition(":")
        field, value = field.strip().lower(), value.strip()
        if section in ("computed", "verification"):
            match = re.fullmatch(r"(md5|sha-?1) checksum", field)
            if match:
                key = (section, match[1].upper().replace("-", ""))
                if key in digests:
                    raise InputError("Repeated checksum in one image summary section.")
                checksum, sep, marker = value.partition(":")
                if sep and section == "computed":
                    raise InputError("Unexpected acquisition checksum format.")
                digests[key] = (checksum.strip(), marker.strip())
        if section in ("image", "verification"):
            phase = "acquisition" if section == "image" else "verification"
            if field in (phase + " started", phase + " finished"):
                if field in times:
                    raise InputError("Repeated timestamp in an image summary.")
                times[field] = wall_time(value)

    if not seen.intersection({"computed", "verification"}):
        raise InputError("Missing FTK image summary hash sections.")
    verified_section = "verification" in seen
    if not verified_section:
        warnings.append("No image verification section was supplied.")
    if not segments:
        warnings.append("No segment entries were recorded.")
    return {
        "kind": "image-summary",
        "acquisition": interval("acquisition", times, warnings),
        "verification": interval("verification", times, warnings) if verified_section else None,
        "segment_count": segments,
        "checksums": comparisons(digests, warnings),
    }


def hash_list(rows, warnings):
    counts = {key: dict(valid=0, missing=0, invalid=0) for key in DIGEST_LENGTHS}
    pairs = set()
    complete = total = 0
    for row in rows:
        total += 1
        valid_pair = True
        for algorithm in counts:
            state = digest_state(algorithm, row[algorithm.lower()])
            counts[algorithm][state] += 1
            if state != "valid":
                valid_pair = False
        if valid_pair:
            complete += 1
            pairs.add((row["md5"].lower(), row["sha1"].lower()))
    if complete < total:
        warnings.append("Some rows have missing or invalid file hashes.")
    return {
        "kind": "file-hash-list", "row_count": total, "hash_coverage": counts,
        "complete_pairs": complete, "distinct_pairs": len(pairs),
        "repeated_pairs": complete - len(pairs),
    }


def directory_listing(rows, fields, warnings):
    times = {key: 0 for key in ("created", "modified", "accessed") if key in fields}
    deleted = dict(yes=0, no=0, unknown=0)
    sizes = dict(measured=0, missing=0, invalid=0)
    total = size_sum = 0
    for row in rows:
        total += 1
        flag = row["is deleted"].lower()
        deleted[flag if flag in ("yes", "no") else "unknown"] += 1
        size = row["size"]
        if not size:
            sizes["missing"] += 1
        elif re.fullmatch("[0-9]{1,20}", size):
            sizes["measured"] += 1
            size_sum += int(size)
        else:
            sizes["invalid"] += 1
        for key in times:
            times[key] += bool(row[key])
    if deleted["unknown"]:
        warnings.append("Some rows lack a recognized deletion flag.")
    if sizes["measured"] < total:
        warnings.append("Rows with missing or invalid sizes were excluded from the byte total.")
    sizes["total_bytes"] = size_sum if sizes["measured"] else None
    return {
        "kind": "directory-listing", "row_count": total, "deletion_counts": deleted,
        "sizes": sizes, "timestamp_fields_present": times,
    }


def table(stream, delimiter, warnings):
    reader = csv.reader(stream, delimiter=delimiter, strict=True)
    aliases = {"file name": "filename", "filenames": "filename", "sha-1": "sha1",
               "date created": "created", "date modified": "modified", "date accessed": "accessed"}
    fields = [cell.strip().lower() for cell in next(reader, [])]
    fields = [aliases.get(key, key) for key in fields]
    if "" in fields or len(set(fields)) != len(fields):
        raise InputError("Empty or duplicate column names.")
    hashes = {"md5", "sha1", "filename"}.issubset(fields)
    listing = {"filename", "full path", "size", "is deleted"}.issubset(fields)
    if hashes == listing:
        raise InputError("Expected one supported FTK file hash list or directory listing.")

    def records():
        for cells in reader:
            if not cells:
                continue
            if len(cells) != len(fields):
                raise InputError(f"Unexpected column count at line {reader.line_num}.")
            yield {key: value.strip() for key, value in zip(fields, cells)}

    summary = hash_list(records(), warnings) if hashes else directory_listing(records(), fields, warnings)
    if not summary["row_count"]:
        warnings.append("The export contains only a header.")
    return summary


def analyze(path):
    if not path.is_file():
        raise InputError("Expected a regular file.")
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise InputError(f"Input exceeds the {MAX_INPUT_BYTES}-byte limit.")
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    try:
        text = data.decode(encoding)
    except UnicodeError:
        if encoding != "utf-8-sig":
            raise InputError("Invalid UTF-16 export.") from None
        try:
            text = data.decode("cp1252")
        except UnicodeError:
            raise InputError("Unsupported text encoding.") from None
    if "\0" in text:
        raise InputError("Unexpected binary data.")
    stream = io.StringIO(text, newline="")
    first = stream.readline().strip()
    header = HEADER.fullmatch(first)
    warnings = []
    limitations = ["SHA-256 covers only the supplied export. No evidence image or file was read."]
    if header:
        fmt = "txt"
        summary = image_summary(stream, warnings)
        limitations.append("Times are wall-clock readings with no inferred time zone.")
        limitations.append("Comparisons use recorded strings. Image integrity requires independent evidence.")
    else:
        if ("," in first) == ("\t" in first):
            raise InputError("Unrecognized FTK export or ambiguous header delimiter.")
        fmt, delimiter = ("tsv", "\t") if "\t" in first else ("csv", ",")
        stream.seek(0)
        try:
            summary = table(stream, delimiter, warnings)
        except csv.Error:
            raise InputError("Malformed or oversized delimited field.") from None
        if summary["kind"] == "file-hash-list":
            limitations.append("Repeated pairs count occurrences beyond the first. File contents were not compared.")
        else:
            limitations.append("Byte totals sum reported sizes. Deletion flags do not establish recoverability.")
            limitations.append("Timestamp coverage counts nonempty fields without interpreting dates.")
    return {
        "schema_version": "1.0",
        "source": {
            "filename": path.name, "format": fmt, "sha256": sha256(data).hexdigest(),
            "size_bytes": len(data), "tool_version": header[1] if header else None,
        },
        "summary": summary, "warnings": warnings, "limitations": limitations,
    }


def render_markdown(result):
    source = result["source"]
    summary = result["summary"]
    filename = "".join(c for c in source["filename"] if c.isprintable())
    filename = re.sub(r"([\\*_~|\[\]()!#\x60])", r"\\\1", escape(filename, quote=False))
    lines = [
        "# FTK Imager report", "", "## Source and coverage", "",
        f"- Export: {filename} ({source['format'].upper()})",
        f"- SHA-256: {source['sha256']}",
        f"- Size: {source['size_bytes']} bytes",
        f"- FTK Imager version: {source['tool_version'] or 'Unavailable'}",
        f"- Report kind: {summary['kind']}",
    ]
    if summary["kind"] == "image-summary":
        segments = summary["segment_count"]
        lines.append(f"- Segment entries: {segments if segments is not None else 'Unavailable'}")
        for phase in ("acquisition", "verification"):
            timing = summary[phase]
            if timing is None:
                lines.append(f"- {phase.title()}: No section")
                continue
            seconds = timing["wall_seconds"]
            lines.append(
                f"- {phase.title()}: {timing['started'] or 'Unknown'} to {timing['finished'] or 'Unknown'}"
                f" (wall seconds: {seconds if seconds is not None else 'Unknown'})"
            )
        lines.extend([
            "", "## Recorded checksums", "",
            "| Algorithm | Computed | Verification | Reported label | Comparison |",
            "| --- | --- | --- | --- | --- |",
        ])
        for key, row in summary["checksums"].items():
            lines.append(f"| {key} | {row['computed']} | {row['verification']} | "
                         f"{row['reported_status']} | {row['comparison']} |")
    elif summary["kind"] == "file-hash-list":
        lines.extend([
            "", "## File hashes", "", f"- Rows: {summary['row_count']}",
            f"- Complete pairs: {summary['complete_pairs']}",
            f"- Distinct pairs: {summary['distinct_pairs']}",
            f"- Repeated pairs: {summary['repeated_pairs']}", "",
            "| Algorithm | Valid format | Missing | Invalid |", "| --- | ---: | ---: | ---: |",
        ])
        for key, row in summary["hash_coverage"].items():
            lines.append(f"| {key} | {row['valid']} | {row['missing']} | {row['invalid']} |")
    else:
        sizes, deleted = summary["sizes"], summary["deletion_counts"]
        total = sizes["total_bytes"]
        lines.extend([
            "", "## Directory listing", "", f"- Rows: {summary['row_count']}",
            f"- Marked deleted: {deleted['yes']}, marked no: {deleted['no']}, unknown: {deleted['unknown']}",
            f"- Reported bytes: {total if total is not None else 'Unavailable'}",
            f"- Sizes measured: {sizes['measured']}, missing: {sizes['missing']}, invalid: {sizes['invalid']}",
        ])
        for key, count in summary["timestamp_fields_present"].items():
            lines.append(f"- {key.title()} fields populated: {count}")
    lines.extend(["", "## Warnings and limitations", ""])
    lines.extend(f"- {note}" for note in result["warnings"] + result["limitations"])
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Local FTK Imager text export")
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
