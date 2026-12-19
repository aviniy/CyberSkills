#!/usr/bin/env python3
"""Summarize the ratings and documentation coverage of a saved Burp Suite issues XML export."""

import argparse
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import re
import sys
from xml.parsers import expat


MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_DEPTH = 64
MAX_ELEMENTS = 200_000
MAX_FIELD_LENGTH = 64

SEVERITIES = ("High", "Medium", "Low", "Information", "False Positive", "Unknown")
CONFIDENCES = ("Certain", "Firm", "Tentative", "Unknown")
VALUE_FIELDS = {"type", "serialNumber", "severity", "confidence"}
GUIDANCE_FIELDS = {"remediationBackground", "remediationDetail"}


class InputError(ValueError):
    """The supplied artifact cannot be interpreted as a Burp issue report."""


def rating(value, choices):
    label = " ".join(value.split()).title()
    if label == "Informational":
        label = "Information"
    return label if label in choices else "Unknown"


def identifier(value):
    if re.fullmatch(r"-?[0-9]{1,19}", value):
        number = int(value)
        if -(2**63) <= number < 2**63:
            return number
    return None


class IssueSummary:
    """Collect one issue at a time without retaining evidence or individual results."""

    def __init__(self):
        self.version = None
        self.depth = 0
        self.elements = 0
        self.types = set()
        self.serials = set()
        self.type_rows = 0
        self.serial_rows = 0
        self.guidance_rows = 0
        self.fields = {}
        self.current = None
        self.guidance = False
        self.ratings = {level: dict.fromkeys(CONFIDENCES, 0) for level in SEVERITIES}

    def start(self, name, attrs):
        self.depth += 1
        self.elements += 1
        if self.depth > MAX_DEPTH or self.elements > MAX_ELEMENTS:
            raise InputError("XML exceeds the supported depth or element count.")
        if self.depth == 1:
            if name != "issues":
                raise InputError("Expected a Burp XML issue report with an issues root.")
            version = attrs.get("burpVersion", "").strip()
            if re.fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,6}){1,5}", version):
                self.version = version
        elif self.depth == 2:
            if name != "issue":
                raise InputError("Expected issue records immediately below the issues root.")
            self.fields.clear()
            self.guidance = False
        elif self.depth == 3:
            self.current = name
            if name in VALUE_FIELDS:
                # A repeated field is ambiguous even if its last value looks valid.
                self.fields[name] = None if name in self.fields else ""
        elif self.depth == 4 and self.current in VALUE_FIELDS:
            self.fields[self.current] = None

    def characters(self, text):
        if self.current in GUIDANCE_FIELDS:
            if not self.guidance and not text.isspace():
                self.guidance = True
        elif self.current in VALUE_FIELDS:
            value = self.fields[self.current]
            if value is not None:
                if len(value) + len(text) > MAX_FIELD_LENGTH:
                    self.fields[self.current] = None
                else:
                    self.fields[self.current] = value + text

    def end(self, name):
        if self.depth == 3:
            self.current = None
        elif self.depth == 2:
            self.add_issue()
        self.depth -= 1

    def add_issue(self):
        issue_type = identifier((self.fields.get("type") or "").strip())
        serial = identifier((self.fields.get("serialNumber") or "").strip())
        if issue_type is not None:
            self.type_rows += 1
            self.types.add(issue_type)
        if serial is not None:
            self.serial_rows += 1
            self.serials.add(serial)
        severity = rating(self.fields.get("severity") or "", SEVERITIES)
        confidence = rating(self.fields.get("confidence") or "", CONFIDENCES)
        self.ratings[severity][confidence] += 1
        if self.guidance:
            self.guidance_rows += 1

    def report(self):
        severity_counts = {level: sum(row.values()) for level, row in self.ratings.items()}
        confidence_counts = {
            label: sum(row[label] for row in self.ratings.values()) for label in CONFIDENCES
        }
        count = sum(severity_counts.values())
        duplicates = self.serial_rows - len(self.serials)
        warnings = []
        if not self.version:
            warnings.append("The export lacks a recognized numeric Burp version.")
        if not count:
            warnings.append("The supplied report contains no issue records.")
        if count > self.type_rows:
            warnings.append("The distinct type count covers only records with a usable type ID.")
        if count > self.serial_rows:
            warnings.append("Some records lack a usable serial number.")
        if duplicates:
            warnings.append("Serial numbers repeat in this export. All rows contribute to the counts.")
        if severity_counts["Unknown"] or confidence_counts["Unknown"]:
            warnings.append("Missing, ambiguous or unrecognized ratings are counted as Unknown.")
        return {
            "summary": {
                "issue_count": count,
                "issues_with_type": self.type_rows,
                "distinct_type_count": len(self.types),
                "issues_with_serial": self.serial_rows,
                "distinct_serial_count": len(self.serials),
                "duplicate_serial_count": duplicates,
                "issues_with_remediation": self.guidance_rows,
                "severity_counts": severity_counts,
                "confidence_counts": confidence_counts,
                "severity_by_confidence": self.ratings,
            },
            "warnings": warnings,
            "limitations": [
                "The export may contain a selection of issues. Counts apply only to the supplied records.",
                "Ratings can reflect manual changes. False Positive is a separate severity label.",
                "Serial numbers identify issue instances within one Burp instance.",
                "Remediation coverage means guidance text is present. Completion requires separate evidence.",
            ],
        }


def check_doctype(name, system_id, public_id, internal_subset):
    if name != "issues" or system_id is not None or public_id is not None:
        raise InputError("Only an internal issues document type is supported.")


def reject_declaration(*args):
    raise InputError("XML entity declarations, notations and external references are unsupported.")


def analyze(path):
    path = Path(path)
    if not path.is_file():
        raise InputError("Supply an existing local Burp issue report.")

    summary = IssueSummary()
    parser = expat.ParserCreate(namespace_separator="}")
    # Standard reports can declare an internal DTD. Only trust explicitly supplied attributes.
    parser.specified_attributes = True
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.StartDoctypeDeclHandler = check_doctype
    parser.EntityDeclHandler = reject_declaration
    parser.UnparsedEntityDeclHandler = reject_declaration
    parser.NotationDeclHandler = reject_declaration
    parser.ExternalEntityRefHandler = reject_declaration
    parser.SkippedEntityHandler = reject_declaration
    parser.StartElementHandler = summary.start
    parser.CharacterDataHandler = summary.characters
    parser.EndElementHandler = summary.end

    digest = sha256()
    size = 0
    try:
        with path.open("rb") as stream:
            while chunk := stream.read(64 * 1024):
                size += len(chunk)
                if size > MAX_INPUT_BYTES:
                    raise InputError(f"Input exceeds the {MAX_INPUT_BYTES}-byte limit.")
                digest.update(chunk)
                parser.Parse(chunk, False)
        parser.Parse(b"", True)
    except expat.ExpatError as error:
        raise InputError(f"Malformed XML at line {error.lineno}, column {error.offset}.") from None
    except InputError:
        raise
    except (LookupError, ValueError):
        raise InputError("Unsupported XML encoding.") from None

    return {
        "schema_version": "1.0",
        "source": {
            "filename": path.name,
            "format": "xml",
            "sha256": digest.hexdigest(),
            "size_bytes": size,
            "tool_version": summary.version,
        },
        **summary.report(),
    }


def render_markdown(result):
    source = result["source"]
    summary = result["summary"]
    filename = "".join(c for c in source["filename"] if c.isprintable())
    filename = re.sub(r"([\\*_~|\[\]()!#\x60])", r"\\\1", escape(filename, quote=False))
    lines = [
        "# Burp Suite issue summary", "", "## Source and coverage", "",
        f"- XML file: {filename}",
        f"- SHA-256: {source['sha256']}",
        f"- Size: {source['size_bytes']} bytes",
        f"- Burp version: {source['tool_version'] or 'Unavailable'}",
        f"- Issue records: {summary['issue_count']}",
        f"- Distinct types: {summary['distinct_type_count']} across {summary['issues_with_type']} records with type IDs",
        f"- Distinct serials: {summary['distinct_serial_count']} across {summary['issues_with_serial']} records with serials",
        f"- Repeated serial occurrences: {summary['duplicate_serial_count']}",
        f"- Records with remediation guidance: {summary['issues_with_remediation']}",
        "", "## Severity and confidence", "",
        "| Severity | " + " | ".join(CONFIDENCES) + " | Total |",
        "| --- |" + " ---: |" * (len(CONFIDENCES) + 1),
    ]
    for level, row in summary["severity_by_confidence"].items():
        counts = " | ".join(str(row[label]) for label in CONFIDENCES)
        lines.append(f"| {level} | {counts} | {summary['severity_counts'][level]} |")
    totals = " | ".join(str(summary["confidence_counts"][label]) for label in CONFIDENCES)
    lines.append(f"| Total | {totals} | {summary['issue_count']} |")
    lines.extend(["", "## Warnings and limitations", ""])
    lines.extend(f"- {note}" for note in result["warnings"] + result["limitations"])
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Local Burp Suite issues XML export")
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
