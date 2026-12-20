#!/usr/bin/env python3
"""Build CyberSkills as a portable plugin, a local marketplace and individual skills."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import stat
import sys
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"
MARKETPLACE = "cyberskills-local"

# Only reviewed distribution files belong in an archive, even in a working checkout.
# Each entry identifies the analyzer, format guide and synthetic fixtures.
SKILLS = {
    "autopsy-analysis": ("autopsy", "input-format", "basic.csv basic.tsv empty.csv malformed.csv partial.txt"),
    "burp-suite-analysis": ("burp", "xml-format", "basic.xml empty.xml malformed.xml partial.xml unsafe-entity.xml"),
    "ftk-imager-analysis": (
        "ftk", "input-formats", "basic.txt hashes.csv listing.tsv malformed.csv mismatch.txt partial.txt",
    ),
    "ghidra-analysis": ("ghidra", "input-format", "basic.sarif basic.txt basic.xml malformed.sarif partial.xml"),
    "ida-analysis": ("ida", "input-format", "basic.c basic.lst basic.map malformed.map partial.c"),
    "nmap-analysis": (
        "nmap", "xml-format", "basic.xml doctype.xml empty.xml error.xml incomplete.xml ipv6.xml "
        "malformed.xml multiple-hosts.xml policy.json unsafe-entity.xml",
    ),
    "owasp-zap-analysis": ("zap", "input-format", "basic.json empty.json malformed.json partial.json"),
    "volatility3-analysis": (
        "volatility3", "input-format", "basic.json basic.jsonl empty.json generic.json malformed.jsonl "
        "partial.jsonl timeline.json",
    ),
    "wireshark-analysis": (
        "wireshark", "input-formats", "basic.csv basic.json basic.pcap basic.pcapng empty.csv fields.csv "
        "malformed.csv malformed.json partial.json",
    ),
    "x64dbg-analysis": ("x64dbg", "input-format", "basic.txt partial.txt x64.hex x86.hex"),
}


def read_source(root, relative):
    """Read one regular file without traversing links or Windows junctions."""
    path = root
    for component in relative.split("/"):
        path = path / component
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError(f"Linked package path: {relative}")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"Expected a regular file: {relative}")
    data = path.read_bytes()
    if path.suffix not in {".pcap", ".pcapng"}:
        data.decode("utf-8")
        data = data.replace(b"\r\n", b"\n")
    return data


def manifest(data):
    plugin = json.loads(data)
    if not isinstance(plugin, dict) or plugin.get("$schema") != SCHEMA or plugin.get("name") != "cyberskills":
        raise ValueError("Expected a portable CyberSkills plugin manifest.")
    version = plugin.get("version")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Expected a numeric release version.")
    if plugin.get("license") != "Apache-2.0" or not plugin.get("description"):
        raise ValueError("Expected a description and Apache-2.0 license.")
    return plugin


def skill_files(root, name, license_data):
    analyzer, guide, fixtures = SKILLS[name]
    paths = [
        "SKILL.md", "LICENSE", "assets/report-template.md", "references/interpretation.md",
        f"references/{guide}.md", f"scripts/analyze_{analyzer}.py", f"tests/test_analyze_{analyzer}.py",
        *(f"tests/fixtures/{sample}" for sample in fixtures.split()),
    ]
    files = {p: read_source(root, f"skills/{name}/{p}") for p in paths}
    if files["LICENSE"] != license_data:
        raise ValueError(f"{name} license differs from the project license.")
    # Check the simple one-line frontmatter convention used throughout this project.
    match = re.match(r"\A---\n(.*?)\n---\n", files["SKILL.md"].decode("utf-8"), re.S)
    header = match[1] if match else ""
    if (re.findall(r"^name: (.+)$", header, re.M) != [name]
            or not re.search(r"^description: \S", header, re.M)
            or "license: Apache-2.0" not in header.splitlines()):
        raise ValueError(f"Unexpected skill metadata: {name}")
    return files


def catalog(plugin):
    return {
        "name": MARKETPLACE,
        "interface": {"displayName": "CyberSkills Local"},
        "plugins": [{
            "name": plugin["name"],
            "source": {"source": "local", "path": "./plugins/" + plugin["name"]},
            "policy": {"installation": "AVAILABLE", "authentication": "ON_INSTALL"},
            "category": "Security",
        }],
    }


def archive(path, files):
    """Use stable paths, metadata and ordering independent of the checkout."""
    with ZipFile(path, "x") as output:
        for name, data in sorted(files.items()):
            info = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            output.writestr(info, data, compress_type=ZIP_DEFLATED, compresslevel=9)
    return sha256(path.read_bytes()).hexdigest()


def build(root, destination):
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("Choose a new output directory. Existing files are preserved.")
    bundle = {name: read_source(root, name) for name in ("plugin.json", "LICENSE")}
    plugin = manifest(bundle["plugin.json"])
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        stage = Path(temp) / "release"
        (stage / "standalone").mkdir(parents=True)
        hashes = {}
        for name in SKILLS:
            files = skill_files(root, name, bundle["LICENSE"])
            standalone = {f"{name}/{p}": data for p, data in files.items()}
            entry = f"standalone/{name}.zip"
            hashes[entry] = archive(stage / entry, standalone)
            bundle.update({f"skills/{p}": data for p, data in standalone.items()})

        entry = f"{plugin['name']}-{plugin['version']}.zip"
        hashes[entry] = archive(stage / entry, bundle)
        market = stage / "marketplace"
        for relative, data in bundle.items():
            target = market / "plugins" / plugin["name"] / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        index = market / ".agents" / "plugins" / "marketplace.json"
        index.parent.mkdir(parents=True)
        index.write_bytes((json.dumps(catalog(plugin), indent=2) + "\n").encode("utf-8"))
        sums = "".join(f"{digest}  {path}\n" for path, digest in sorted(hashes.items()))
        (stage / "SHA256SUMS").write_bytes(sums.encode("utf-8"))
        stage.rename(destination)
    return entry


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "dist", help="New directory (default: dist)")
    args = parser.parse_args(argv)
    try:
        plugin = build(ROOT, args.output.absolute())
    except (OSError, ValueError) as error:
        print(f"Build failed: {error}", file=sys.stderr)
        return 2
    print(f"Built {plugin}, a local marketplace and {len(SKILLS)} standalone skills in {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
