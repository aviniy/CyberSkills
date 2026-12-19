#!/usr/bin/env python3
"""Summarize the contents of a local ZAP Traditional JSON report."""

import argparse
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import re
import sys


MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_ALERTS = 100_000
RISK = ("Informational", "Low", "Medium", "High")
CONFIDENCE = ("False Positive", "Low", "Medium", "High", "Confirmed")
CONFIDENCE_COLUMNS = (*CONFIDENCE, "Unknown")


class InputError(ValueError):
    """A report cannot be interpreted without guessing its structure."""


def unique_object(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise InputError("Duplicate JSON key in the report.")
        fields[key] = value
    return fields


def reject_constant(_value):
    raise InputError("Non-finite JSON numbers are unsupported.")


def read_sites(data):
    try:
        report = json.loads(
            data.decode("utf-8-sig"), object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
    except InputError:
        raise
    except (ValueError, RecursionError):
        raise InputError("Expected well-formed UTF-8 JSON within the parser depth limit.") from None
    if not isinstance(report, dict) or not isinstance(report.get("site"), list):
        raise InputError("Expected a ZAP Traditional JSON report with a site array.")
    version = report.get("@version")
    if not isinstance(version, str) or not re.fullmatch(
        r"Dev Build|D-[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{1,4}(?:\.[0-9]{1,4}){1,3}", version
    ):
        version = None
    return report["site"], version


def alert_groups(sites):
    count = 0
    for site_number, site in enumerate(sites, 1):
        if not isinstance(site, dict) or not isinstance(site.get("alerts"), list):
            raise InputError(f"Site record {site_number} needs an alerts array.")
        count += len(site["alerts"])
        if count > MAX_ALERTS:
            raise InputError(f"Report exceeds {MAX_ALERTS} alert groups.")
        for alert in site["alerts"]:
            if not isinstance(alert, dict) or alert.keys().isdisjoint(
                {"alertRef", "pluginid", "alert", "riskcode", "confidence"}
            ):
                raise InputError(f"Unrecognized alert record in site {site_number}.")
            instances = alert.get("instances")
            if instances is not None and (
                not isinstance(instances, list) or any(not isinstance(item, dict) for item in instances)
            ):
                raise InputError(f"Expected an array of instance objects in site {site_number}.")
            yield alert


def nonnegative_integer(value):
    # The JSON template commonly represents both codes and counts as strings.
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,10}", value):
        return int(value)
    if type(value) is int and 0 <= value <= 9_999_999_999:
        return value
    return None


def classification(value, labels):
    code = nonnegative_integer(value)
    if code is None or code >= len(labels):
        return "Unknown"
    return labels[code]


def summarize(sites, warnings):
    matrix = {risk: dict.fromkeys(CONFIDENCE_COLUMNS, 0) for risk in (*reversed(RISK), "Unknown")}
    references = set()
    rules = set()
    groups = with_reference = with_rule = with_guidance = 0
    listed = declared = with_list = with_count = 0
    comparable = comparable_listed = comparable_declared = mismatches = 0

    for alert in alert_groups(sites):
        groups += 1
        risk = classification(alert.get("riskcode"), RISK)
        confidence = classification(alert.get("confidence"), CONFIDENCE)
        matrix[risk][confidence] += 1

        # A single rule can produce several alert references.
        rule = nonnegative_integer(alert.get("pluginid"))
        if rule is not None:
            rules.add(rule)
            with_rule += 1
        reference = alert.get("alertRef")
        if type(reference) is int:
            reference = str(reference)
        if isinstance(reference, str) and re.fullmatch(r"[0-9]{1,10}(?:-[0-9]{1,10})?", reference):
            references.add(reference)
            with_reference += 1
        guidance = alert.get("solution")
        if isinstance(guidance, str) and guidance.strip():
            with_guidance += 1

        instances = alert.get("instances")
        count = nonnegative_integer(alert.get("count"))
        if instances is not None:
            listed += len(instances)
            with_list += 1
        if count is not None:
            declared += count
            with_count += 1
        if instances is not None and count is not None:
            comparable += 1
            comparable_listed += len(instances)
            comparable_declared += count
            if len(instances) != count:
                mismatches += 1

    risks = {risk: sum(row.values()) for risk, row in matrix.items()}
    confidences = {label: sum(row[label] for row in matrix.values()) for label in CONFIDENCE_COLUMNS}
    if not groups:
        warnings.append("The supplied report contains no alert groups.")
    if risks["Unknown"] or confidences["Unknown"]:
        warnings.append("Missing or unrecognized risk or confidence codes are counted as Unknown.")
    if with_rule < groups or with_reference < groups:
        warnings.append("Distinct identifiers cover only groups with usable rule IDs or alert references.")
    if with_list < groups or with_count < groups:
        warnings.append("Instance totals have incomplete coverage. Check the contributing groups for each total.")
    if mismatches:
        warnings.append("Some group counts differ from the listed instances. Check the export scope and limits.")

    return {
        "site_count": len(sites),
        "alert_group_count": groups,
        "distinct_rule_count": len(rules),
        "groups_with_rule": with_rule,
        "distinct_alert_ref_count": len(references),
        "groups_with_alert_ref": with_reference,
        "groups_with_solution": with_guidance,
        "listed_instance_count": listed if with_list or not groups else None,
        "groups_with_instances": with_list,
        "declared_instance_count": declared if with_count or not groups else None,
        "groups_with_count": with_count,
        "comparable_groups": comparable,
        "comparable_listed_instances": comparable_listed if comparable else None,
        "comparable_declared_instances": comparable_declared if comparable else None,
        "count_mismatch_groups": mismatches,
        "risk_counts": risks,
        "confidence_counts": confidences,
        "risk_by_confidence": matrix,
    }


def analyze(path):
    path = Path(path)
    if not path.is_file():
        raise InputError("Supply an existing local ZAP report.")
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise InputError(f"Report exceeds {MAX_INPUT_BYTES} bytes.")
    sites, version = read_sites(data)
    warnings = []
    if version is None:
        warnings.append("The ZAP version is missing or has an unrecognized format.")
    return {
        "schema_version": "1.0",
        "source": {
            "filename": path.name,
            "format": "json",
            "tool_version": version,
            "sha256": sha256(data).hexdigest(),
            "size_bytes": len(data),
        },
        "summary": summarize(sites, warnings),
        "warnings": warnings,
        "limitations": [
            "Counts cover the supplied export. Site selection, filters and reporting limits can change coverage.",
            "Risk and confidence describe alert groups. False Positive and Confirmed are recorded confidence labels.",
            "A solution field indicates that guidance was supplied. Remediation status requires separate evidence.",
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
        "# ZAP report summary", "", "## Source and coverage", "",
        f"- File: {display(source['filename'])} (Traditional JSON)",
        f"- SHA-256: {source['sha256']}",
        f"- Size: {source['size_bytes']} bytes",
        f"- ZAP version: {display(source['tool_version'])}",
        f"- Site records: {summary['site_count']}",
        f"- Alert groups: {summary['alert_group_count']}",
        f"- Groups with solution text: {summary['groups_with_solution']}",
        "", "| Measure | Count | Groups contributing |", "| --- | ---: | ---: |",
    ]
    for label, count, coverage in (
        ("Distinct rules", "distinct_rule_count", "groups_with_rule"),
        ("Distinct alert references", "distinct_alert_ref_count", "groups_with_alert_ref"),
        ("Listed instances", "listed_instance_count", "groups_with_instances"),
        ("Declared instances", "declared_instance_count", "groups_with_count"),
        ("Count mismatches", "count_mismatch_groups", "comparable_groups"),
    ):
        lines.append(f"| {label} | {display(summary[count])} | {summary[coverage]} |")

    comparable = summary["comparable_groups"]
    if 0 < comparable < max(summary["groups_with_instances"], summary["groups_with_count"]):
        lines.extend([
            "",
            "Instance totals for groups with both measurements — "
            f"{summary['comparable_listed_instances']} listed, "
            f"{summary['comparable_declared_instances']} declared.",
        ])
    lines.extend([
        "", "## Alert groups by risk and confidence", "",
        "| Risk | " + " | ".join(CONFIDENCE_COLUMNS) + " | Total |",
        "| --- |" + " ---: |" * (len(CONFIDENCE_COLUMNS) + 1),
    ])
    for risk, row in summary["risk_by_confidence"].items():
        counts = " | ".join(str(row[key]) for key in CONFIDENCE_COLUMNS)
        lines.append(f"| {risk} | {counts} | {summary['risk_counts'][risk]} |")
    totals = " | ".join(str(summary["confidence_counts"][key]) for key in CONFIDENCE_COLUMNS)
    lines.append(f"| Total | {totals} | {summary['alert_group_count']} |")
    lines.extend(["", "## Warnings and limitations", ""])
    lines.extend(f"- {note}" for note in report["warnings"] + report["limitations"])
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Local ZAP Traditional JSON report")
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
