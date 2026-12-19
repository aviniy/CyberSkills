#!/usr/bin/env python3
"""Summarize an existing Nmap XML artifact for local defensive review."""

import argparse
from collections import Counter
from hashlib import sha256
from html import escape
import ipaddress
import json
from pathlib import Path
import re
import sys
from xml.etree.ElementTree import TreeBuilder
from xml.parsers import expat


PORT_STATES = {"open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"}
HOST_STATES = {"up", "down", "unknown", "skipped"}
TRANSPORT_PROTOCOLS = {"tcp", "udp", "sctp"}
MAX_XML_BYTES = 16 * 1024 * 1024
MAX_POLICY_BYTES = 64 * 1024
MAX_XML_DEPTH = 64
MAX_XML_ELEMENTS = 200_000


class InputError(ValueError):
    """An input could not be safely interpreted."""


def read_bounded(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise InputError(f"Input exceeds the {limit}-byte limit.")
    return data


def parse_xml(data):
    """Parse local XML without loading DTDs, stylesheets or entity declarations."""
    builder = TreeBuilder()
    parser = expat.ParserCreate()
    depth = 0
    elements = 0

    def start_element(name, attributes):
        nonlocal depth, elements
        depth += 1
        elements += 1
        if depth > MAX_XML_DEPTH or elements > MAX_XML_ELEMENTS:
            raise InputError("XML exceeds the structural limits.")
        builder.start(name, attributes)

    def end_element(name):
        nonlocal depth
        builder.end(name)
        depth -= 1

    def doctype(name, system_id, public_id, has_internal_subset):
        if name != "nmaprun" or system_id is not None or public_id is not None or has_internal_subset:
            raise InputError("Only a bare nmaprun DOCTYPE declaration is supported.")

    def reject_entity(*_args):
        raise InputError("XML entity declarations and external references are unsupported.")

    parser.StartElementHandler = start_element
    parser.EndElementHandler = end_element
    parser.StartDoctypeDeclHandler = doctype
    parser.EntityDeclHandler = reject_entity
    parser.ExternalEntityRefHandler = reject_entity
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    # The fields below are attributes. Discard free-form element text and processing instructions.
    try:
        parser.Parse(data, True)
    except expat.ExpatError as error:
        raise InputError(f"Malformed XML at line {error.lineno}, column {error.offset}.") from None
    root = builder.close()
    if root.tag != "nmaprun" or root.get("scanner") != "nmap":
        raise InputError("Expected an Nmap nmaprun document with scanner='nmap'.")
    return root


def clean_text(value, limit=256):
    if value is None:
        return None
    cleaned = " ".join(value.split())
    cleaned = "".join(character for character in cleaned if character.isprintable())
    if len(cleaned) > limit:
        cleaned = cleaned[:limit] + "…"
    return cleaned or None


def integer(value, maximum):
    if value is None or re.fullmatch(r"[0-9]{1,10}", value) is None:
        return None
    result = int(value)
    return result if result <= maximum else None


def state_value(value, expected, warnings, label):
    if value in expected:
        return value
    warnings.add(f"Missing or unsupported {label}; recorded as unknown.")
    return "unknown"


def address_value(element, warnings):
    kind = element.get("addrtype", "ipv4")
    value = element.get("addr", "")
    if kind in {"ipv4", "ipv6"}:
        try:
            address = ipaddress.ip_address(value)
            if f"ipv{address.version}" == kind and "%" not in value:
                return {"type": kind, "value": str(address)}
        except ValueError:
            pass
    elif kind == "mac" and re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", value):
        return {"type": kind, "value": value.upper()}
    warnings.add("An invalid or unsupported address was omitted.")
    return None


def read_service(element, warnings):
    if element is None:
        return None
    confidence = integer(element.get("conf"), 10)
    method = element.get("method")
    if method not in {"table", "probed"}:
        method = None
    if confidence is None or method is None:
        warnings.add("Some service identification metadata was missing or unsupported.")
    return {
        "name": clean_text(element.get("name")),
        "product": clean_text(element.get("product")),
        "version": clean_text(element.get("version")),
        "method": method,
        "confidence": confidence,
    }


def read_port(element, warnings, allowed_ports):
    protocol = element.get("protocol")
    maximum = 255 if protocol == "ip" else 65535
    port = integer(element.get("portid"), maximum)
    if protocol not in TRANSPORT_PROTOCOLS | {"ip"} or port is None:
        warnings.add("An invalid or unsupported protocol/port record was omitted.")
        return None
    state_element = element.find("state")
    state = state_value(state_element.get("state") if state_element is not None else None,
                        PORT_STATES, warnings, "port state")
    policy_status = None
    if allowed_ports is not None and state == "open" and protocol in TRANSPORT_PROTOCOLS:
        policy_status = "allowed" if (protocol, port) in allowed_ports else "outside_baseline"
    return {
        "protocol": protocol,
        "port": port,
        "state": state,
        "service": read_service(element.find("service"), warnings),
        "policy_status": policy_status,
    }


def read_host(element, warnings, allowed_ports):
    status_element = element.find("status")
    status = state_value(status_element.get("state") if status_element is not None else None,
                         HOST_STATES, warnings, "host state")
    addresses = []
    for address_element in element.findall("address"):
        address = address_value(address_element, warnings)
        if address is not None:
            addresses.append(address)
    if not addresses:
        warnings.add("A host record has no usable address.")
    hostnames = []
    for hostname_element in element.findall("hostnames/hostname"):
        name = clean_text(hostname_element.get("name"))
        if name is not None:
            hostnames.append(name)
    ports = []
    for port_element in element.findall("ports/port"):
        port = read_port(port_element, warnings, allowed_ports)
        if port is not None:
            ports.append(port)
    extraports = []
    for summary in element.findall("ports/extraports"):
        state = state_value(summary.get("state"), PORT_STATES, warnings, "aggregate port state")
        count = integer(summary.get("count"), 2**32 - 1)
        if count is None:
            warnings.add("An invalid aggregate port count was omitted.")
            continue
        extraports.append({"state": state, "count": count})
    timed_out = element.get("timedout") == "true"
    if timed_out:
        warnings.add("At least one host timed out; its observations may be incomplete.")
    return {
        "status": status,
        "timed_out": timed_out,
        "addresses": addresses,
        "hostnames": hostnames,
        "ports": ports,
        "extraports": extraports,
    }


def read_completion(root, warnings):
    finished = root.find("runstats/finished")
    result = finished.get("exit") if finished is not None else None
    status = {"success": "complete", "error": "error"}.get(result, "unconfirmed")
    if status != "complete":
        warnings.add("The scan did not report successful completion; observations may be incomplete.")
    declared = root.find("runstats/hosts")
    declared_hosts = None
    if declared is None:
        warnings.add("The runstats host totals are missing.")
    else:
        declared_hosts = {key: integer(declared.get(key), 2**32 - 1) for key in ("up", "down", "total")}
        if any(value is None for value in declared_hosts.values()):
            warnings.add("The runstats host totals are incomplete or invalid.")
        elif declared_hosts["up"] + declared_hosts["down"] != declared_hosts["total"]:
            warnings.add("The runstats host totals are inconsistent.")
    return {"status": status, "declared_hosts": declared_hosts}


def load_policy(path):
    def unique_keys(pairs):
        mapping = {}
        for key, value in pairs:
            if key in mapping:
                raise InputError("Policy contains a duplicate JSON key.")
            mapping[key] = value
        return mapping

    try:
        data = json.loads(read_bounded(path, MAX_POLICY_BYTES), object_pairs_hook=unique_keys)
    except (ValueError, RecursionError) as error:
        if isinstance(error, InputError):
            raise
        raise InputError("Policy must be valid JSON.") from None
    if not isinstance(data, dict) or set(data) != {"allowed_open_ports"}:
        raise InputError("Policy requires an allowed_open_ports array.")
    entries = data["allowed_open_ports"]
    if not isinstance(entries, list):
        raise InputError("Policy requires an allowed_open_ports array.")
    allowed = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"protocol", "port"}:
            raise InputError("Each policy entry requires protocol and port.")
        protocol = entry["protocol"]
        port = entry["port"]
        if (not isinstance(protocol, str) or protocol not in TRANSPORT_PROTOCOLS
                or type(port) is not int or not 0 <= port <= 65535):
            raise InputError("Policy entries require tcp, udp or sctp and a port from 0 to 65535.")
        allowed.add((protocol, port))
    return allowed


def summarize(hosts, allowed_ports):
    host_states = Counter(host["status"] for host in hosts)
    port_states = Counter()
    summarized_states = Counter()
    policy_counts = Counter()
    for host in hosts:
        for port in host["ports"]:
            port_states[port["state"]] += 1
            if port["policy_status"] is not None:
                policy_counts[port["policy_status"]] += 1
        for entry in host["extraports"]:
            summarized_states[entry["state"]] += entry["count"]
    summary = {
        "host_count": len(hosts),
        "host_states": dict(sorted(host_states.items())),
        "explicit_port_count": sum(port_states.values()),
        "port_states": dict(sorted(port_states.items())),
        "summarized_port_states": dict(sorted(summarized_states.items())),
    }
    policy = None
    if allowed_ports is not None:
        policy = {
            "allowed_open_ports": [{"protocol": protocol, "port": port} for protocol, port in sorted(allowed_ports)],
            "evaluated_open_ports": sum(policy_counts.values()),
            "outside_baseline_count": policy_counts["outside_baseline"],
        }
    return summary, policy


def analyze(path, allowed_ports=None):
    data = read_bounded(path, MAX_XML_BYTES)
    digest = sha256(data).hexdigest()
    root = parse_xml(data)
    warnings = set()
    version = clean_text(root.get("version"))
    xml_version = clean_text(root.get("xmloutputversion"))
    if version is None or xml_version is None:
        warnings.add("Nmap or XML output version metadata is missing.")
    completion = read_completion(root, warnings)
    finished = root.find("runstats/finished")
    started_unix_seconds = integer(root.get("start"), 9_999_999_999)
    finished_unix_seconds = integer(finished.get("time") if finished is not None else None,
                                    9_999_999_999)
    hosts = [read_host(host, warnings, allowed_ports) for host in root.findall("host")]
    summary, policy = summarize(hosts, allowed_ports)
    return {
        "schema_version": "1.0",
        "source": {"filename": clean_text(path.name), "sha256": digest, "size_bytes": len(data)},
        "scanner": {"version": version, "xml_output_version": xml_version},
        "scan_timing": {"started_unix_seconds": started_unix_seconds,
                        "finished_unix_seconds": finished_unix_seconds},
        "completion": completion,
        "summary": summary,
        "hosts": hosts,
        "policy": policy,
        "warnings": sorted(warnings),
        "limitations": [
            "Results describe observations from the supplied artifact at its original vantage point.",
            "An open port or reported service version alone does not establish a vulnerability.",
            "Aggregate port counts retain their source state without assigning individual port numbers.",
            "Policy comparison covers explicitly observed open TCP, UDP and SCTP ports only.",
            "Raw command arguments, script results, fingerprints and free-form evidence text are excluded.",
        ],
    }


def markdown_text(value):
    if value is None:
        return "—"
    text = escape(str(value), quote=False)
    return re.sub(r"([\\`*_{\[\]}()#+.!|~])", r"\\\1", text)


def format_counts(counts):
    return ", ".join(f"{markdown_text(key)}: {markdown_text(value)}" for key, value in counts.items()) or "None reported"


def render_markdown(result):
    source = result["source"]
    scanner = result["scanner"]
    timing = result["scan_timing"]
    summary = result["summary"]
    lines = [
        "# Nmap artifact analysis", "", "## Source and coverage", "",
        f"- File: {markdown_text(source['filename'])}",
        f"- SHA-256: `{source['sha256']}`",
        f"- Size: {source['size_bytes']} bytes",
        f"- Nmap version: {markdown_text(scanner['version'])}",
        f"- XML output version: {markdown_text(scanner['xml_output_version'])}",
        f"- Start (Unix seconds): {markdown_text(timing['started_unix_seconds'])}",
        f"- Finish (Unix seconds): {markdown_text(timing['finished_unix_seconds'])}",
        f"- Completion: {markdown_text(result['completion']['status'])}",
        "", "## Summary", "",
        f"- Host records: {summary['host_count']}",
        f"- Host states: {format_counts(summary['host_states'])}",
        f"- Explicit port/protocol records: {summary['explicit_port_count']}",
        f"- Explicit states: {format_counts(summary['port_states'])}",
        f"- Aggregate states: {format_counts(summary['summarized_port_states'])}",
    ]
    declared = result["completion"]["declared_hosts"]
    if declared is not None:
        lines.append(f"- Nmap-declared host totals: {format_counts(declared)}")
    lines.extend(["", "## Host observations", ""])
    if not result["hosts"]:
        lines.append("No host records supplied.")
    for index, host in enumerate(result["hosts"], start=1):
        addresses = ", ".join(markdown_text(address["value"]) for address in host["addresses"]) or "Unknown address"
        lines.extend([f"### Host {index}", "", f"- Addresses: {addresses}",
                      f"- State: {markdown_text(host['status'])}",
                      f"- Timed out: {'yes' if host['timed_out'] else 'no'}"])
        if host["hostnames"]:
            lines.append("- Reported names: " + ", ".join(map(markdown_text, host["hostnames"])))
        if host["ports"]:
            lines.extend(["", "| Protocol | Number | State | Service | Method | Confidence | Policy |",
                          "| --- | ---: | --- | --- | --- | --- | --- |"])
            for port in host["ports"]:
                service = port["service"] or {}
                label = " ".join(value for value in (service.get("name"), service.get("product"), service.get("version")) if value)
                fields = (port["protocol"], port["port"], port["state"], label or None,
                          service.get("method"), service.get("confidence"), port["policy_status"])
                lines.append("| " + " | ".join(map(markdown_text, fields)) + " |")
        else:
            lines.append("- No explicit port/protocol records supplied.")
        if host["extraports"]:
            counts = Counter()
            for entry in host["extraports"]:
                counts[entry["state"]] += entry["count"]
            lines.extend(["", f"Aggregate states: {format_counts(counts)}."])
        lines.append("")
    lines.extend(["## Policy comparison", ""])
    if result["policy"] is None:
        lines.append("No local baseline was supplied.")
    else:
        policy = result["policy"]
        baseline = ", ".join(f"{entry['protocol']}/{entry['port']}" for entry in policy["allowed_open_ports"])
        lines.extend([f"- Allowed open baseline: {baseline or 'Empty list'}",
                      f"- Evaluated open records: {policy['evaluated_open_ports']}",
                      f"- Outside supplied baseline: {policy['outside_baseline_count']}",
                      "",
                      "Review differences with the asset owner and confirm intended exposure."])
    lines.extend(["", "## Warnings and limitations", ""])
    lines.extend(f"- {markdown_text(warning)}" for warning in result["warnings"])
    lines.extend(f"- {markdown_text(limitation)}" for limitation in result["limitations"])
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Existing local Nmap XML artifact")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--policy", type=Path, help="Optional local JSON allowed-port baseline")
    parser.add_argument("--output", type=Path, help="New report file (defaults to stdout)")
    args = parser.parse_args(argv)
    try:
        allowed = load_policy(args.policy) if args.policy is not None else None
        result = analyze(args.input, allowed)
        output = render_markdown(result) if args.format == "markdown" else json.dumps(result, ensure_ascii=True, indent=2) + "\n"
        if args.output is None:
            sys.stdout.write(output)
        else:
            # Exclusive creation also protects existing evidence from accidental overwrite.
            with args.output.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(output)
    except InputError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    except OSError:
        print("Error: Could not read input or create a new output file.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
