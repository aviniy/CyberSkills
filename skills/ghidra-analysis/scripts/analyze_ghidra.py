#!/usr/bin/env python3
"""Summarize a local Ghidra Program XML, SARIF or ASCII listing export."""

import argparse
from hashlib import sha256
from html import escape
import io
import json
import math
from pathlib import Path
import re
import sys
from xml.parsers import expat


MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_DEPTH = 64
XML_RECORDS = {
    "DATATYPES": {"STRUCTURE", "UNION", "FUNCTION_DEF", "ENUM", "TYPE_DEF"},
    "MEMORY_MAP": {"MEMORY_SECTION"},
    "REGISTER_VALUES": {"REGISTER_VALUE_RANGE"},
    "CODE": {"CODE_BLOCK"},
    "DATA": {"DEFINED_DATA"},
    "EQUATES": {"EQUATE_GROUP"},
    "COMMENTS": {"COMMENT"},
    "PROPERTIES": {"PROPERTY"},
    "BOOKMARKS": {"BOOKMARK"},
    "PROGRAM_TREES": {"TREE"},
    "PROGRAM_ENTRY_POINTS": {"PROGRAM_ENTRY_POINT"},
    "RELOCATION_TABLE": {"RELOCATION"},
    "SYMBOL_TABLE": {"SYMBOL"},
    "FUNCTIONS": {"FUNCTION"},
    "MARKUP": {"MEMORY_REFERENCE", "STACK_REFERENCE", "EXT_LIBRARY_REFERENCE",
               "EQUATE_REFERENCE", "MANUAL_OPERAND", "MANUAL_INSTRUCTION"},
    "EXT_LIBRARY_TABLE": {"EXT_LIBRARY"},
}
XML_HEADERS = {"DESCRIPTION", "INFO_SOURCE", "PROCESSOR", "COMPILER"}
SARIF_CATEGORIES = {
    "BOOKMARKS", "CODE", "COMMENTS", "DEFINED_DATA", "ENTRY_POINTS", "EQUATES",
    "EXT_LIBRARY", "FUNCTIONS", "MEMORY_MAP", "PROGRAM_TREES", "PROPERTIES",
    "REFERENCES", "REGISTER_VALUES", "RELOCATIONS", "SYMBOLS",
}


class InputError(ValueError):
    """A diagnostic that can be shown without exposing evidence values."""


def version(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,5}(?:\.[0-9]{1,5}){1,3}", value):
        return value
    return None


def reject_declaration(*_args):
    raise InputError("External DTDs, entities and notations are unsupported.")


def check_doctype(name, system_id, public_id, internal):
    # The standard exporter embeds PROGRAM.DTD as an internal subset.
    if name != "PROGRAM" or system_id is not None or public_id is not None or not internal:
        reject_declaration()


def program_xml(data, warnings):
    stack = []
    seen = set()
    sections = {}
    unknown_sections = unknown_records = 0
    tool_version = None

    def start(name, attrs):
        nonlocal tool_version, unknown_sections, unknown_records
        if len(stack) >= MAX_DEPTH:
            raise InputError(f"XML exceeds {MAX_DEPTH} levels.")
        if not stack:
            if name != "PROGRAM" or not attrs.get("NAME", "").strip():
                raise InputError("Expected a Ghidra PROGRAM root with a NAME attribute.")
        elif len(stack) == 1:
            if name in XML_RECORDS or name in XML_HEADERS:
                if name in seen:
                    raise InputError("Repeated Program XML section.")
                seen.add(name)
            else:
                unknown_sections += 1
            if name in XML_RECORDS:
                sections[name] = 0
            elif name == "INFO_SOURCE":
                tool = attrs.get("TOOL", "").strip()
                if tool and tool.split()[0].lower() != "ghidra":
                    raise InputError("Program XML identifies a different exporter.")
                tool_version = version(tool.partition(" ")[2].strip())
        elif len(stack) == 2 and stack[1] in XML_RECORDS:
            section = stack[1]
            if name in XML_RECORDS[section]:
                sections[section] += 1
            else:
                unknown_records += 1
        stack.append(name)

    parser = expat.ParserCreate()
    parser.specified_attributes = True
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.StartDoctypeDeclHandler = check_doctype
    parser.EntityDeclHandler = reject_declaration
    parser.ExternalEntityRefHandler = reject_declaration
    parser.SkippedEntityHandler = reject_declaration
    parser.NotationDeclHandler = reject_declaration
    parser.StartElementHandler = start
    parser.EndElementHandler = lambda _name: stack.pop()
    try:
        parser.Parse(data, True)
    except InputError:
        raise
    except (expat.ExpatError, ValueError, LookupError):
        raise InputError("Malformed XML or unsupported encoding.") from None
    if not seen:
        raise InputError("No recognized Ghidra Program XML sections.")
    if not tool_version:
        warnings.append("No recognized Ghidra version in INFO_SOURCE.")
    if not sum(sections.values()):
        warnings.append("No recognized records in the supplied XML sections.")
    if unknown_sections or unknown_records:
        warnings.append("Unrecognized sections or record types were excluded from category totals.")
    return tool_version, {
        "headers": sorted(seen & XML_HEADERS),
        "sections": sections,
        "record_count": sum(sections.values()),
        "unknown_sections": unknown_sections,
        "unknown_records": unknown_records,
    }


def unique_object(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise InputError("Duplicate JSON key.")
        fields[key] = value
    return fields


def finite_number(value):
    number = float(value)
    if not math.isfinite(number):
        raise InputError("Non-finite JSON number.")
    return number


def objects(value):
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise InputError("Expected an array of SARIF objects.")
    return value


def sarif(text, warnings):
    try:
        report = json.loads(text, object_pairs_hook=unique_object,
                            parse_float=finite_number, parse_constant=finite_number)
    except InputError:
        raise
    except (ValueError, RecursionError):
        raise InputError("Malformed SARIF JSON or parser limit exceeded.") from None
    if not isinstance(report, dict) or report.get("version") != "2.1.0":
        raise InputError("Expected SARIF 2.1.0.")
    runs = objects(report.get("runs"))
    if not runs:
        raise InputError("At least one Ghidra run is required.")

    versions = set()
    categories = {}
    artifacts = results = located = locations = others = 0
    for run in runs:
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        if not isinstance(driver, dict) or driver.get("name") != "Ghidra":
            raise InputError("Each run must identify Ghidra as the driver.")
        versions.add(version(driver.get("version")))
        artifacts += len(objects(run.get("artifacts", [])))
        for result in objects(run.get("results")):
            category = result.get("ruleId")
            message = result.get("message")
            if not isinstance(category, str) or not category.strip():
                raise InputError("Expected a Ghidra result with a ruleId.")
            if not isinstance(message, dict) or not isinstance(message.get("text"), str):
                raise InputError("Expected a Ghidra result with message text.")
            results += 1
            count = len(objects(result.get("locations", [])))
            locations += count
            located += bool(count)
            if category in SARIF_CATEGORIES:
                categories[category] = categories.get(category, 0) + 1
            else:
                others += 1
    tool_version = next(iter(versions)) if len(versions) == 1 else None
    if tool_version is None:
        warnings.append("A single numeric Ghidra version could not be established across all runs.")
    if not results:
        warnings.append("No results in the supplied runs.")
    if others:
        warnings.append("Unrecognized result categories are grouped under other results.")
    return tool_version, {
        "run_count": len(runs), "artifact_count": artifacts, "result_count": results,
        "results_with_locations": located, "location_count": locations,
        "categories": categories, "other_results": others,
    }


def listing(text, warnings):
    if re.search(r"[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f-\x9f]", text):
        raise InputError("Unexpected control characters in the listing.")
    lines = blank = longest = indented = 0
    for line in io.StringIO(text, newline=None):
        line = line.rstrip("\n")
        lines += 1
        longest = max(longest, len(line))
        if not line.strip():
            blank += 1
        elif line.startswith((" ", "\t")):
            indented += 1
    if lines == blank:
        raise InputError("Expected a nonempty text listing.")
    warnings.append("A text listing has no reliable producer or version marker. Confirm its origin.")
    return None, {
        "line_count": lines, "blank_lines": blank, "nonblank_lines": lines - blank,
        "indented_nonblank_lines": indented, "longest_line_characters": longest,
    }


def analyze(path):
    if not path.is_file():
        raise InputError("Expected a regular file.")
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise InputError(f"Input exceeds the {MAX_INPUT_BYTES}-byte limit.")
    warnings = []
    suffix = path.suffix.lower()
    if suffix == ".xml":
        fmt = "xml"
        tool_version, summary = program_xml(data, warnings)
        limitation = "XML counts cover recognized direct section records. Sidecar files were not opened."
    elif suffix in (".sarif", ".json", ".txt"):
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise InputError("Expected UTF-8 text.") from None
        if suffix == ".txt":
            fmt = "text"
            tool_version, summary = listing(text, warnings)
            limitation = "Line measurements depend on listing options. They do not count instructions or functions."
        else:
            fmt = "sarif"
            tool_version, summary = sarif(text, warnings)
            limitation = "SARIF results describe exported program metadata. Locations may repeat."
    else:
        raise InputError("Use a .xml, .sarif, .json or .txt export.")
    return {
        "schema_version": "1.0",
        "source": {
            "filename": path.name, "format": fmt, "size_bytes": len(data),
            "sha256": sha256(data).hexdigest(), "tool_version": tool_version,
        },
        "summary": summary, "warnings": warnings,
        "limitations": [
            "SHA-256 covers the supplied export only. The original program was not examined.",
            "Selection and export options may limit coverage. Missing records cannot establish absence.",
            limitation,
        ],
    }


def render_markdown(report):
    source = report["source"]
    summary = report["summary"]
    filename = "".join(c for c in source["filename"] if c.isprintable())
    filename = re.sub(r"([\\*_~|\[\]()!#\x60])", r"\\\1", escape(filename, quote=False))
    lines = [
        "# Ghidra export summary", "", "## Source and coverage", "",
        f"- Export: {filename} ({source['format'].upper()})",
        f"- SHA-256: {source['sha256']}",
        f"- Size: {source['size_bytes']} bytes",
        f"- Ghidra version: {source['tool_version'] or 'Unavailable'}",
        "", "## Measurements", "",
    ]
    for key, value in summary.items():
        if isinstance(value, dict):
            continue
        if key == "headers":
            value = ", ".join(value) or "None"
        lines.append(f"- {key.replace('_', ' ').capitalize()}: {value}")
    for field, title in (("sections", "XML section"), ("categories", "SARIF category")):
        if summary.get(field):
            lines.extend(["", f"| {title} | Count |", "| --- | ---: |"])
            for label, count in summary[field].items():
                lines.append(f"| {label} | {count} |")
    lines.extend(["", "## Warnings and limitations", ""])
    lines.extend(f"- {note}" for note in report["warnings"] + report["limitations"])
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Local Ghidra export")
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
