#!/usr/bin/env python3
"""Prepare a local directory candidate from the published CyberSkills 1.0.0 ZIP."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
import tempfile
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from build_plugin import ROOT, SKILLS, archive, manifest, read_source


SOURCE = "cyberskills-1.0.0.zip"
DIGEST = "8c3eb896dac5c903bc92409925ce8ec7b8cc3acc88da165dae50ec13553534d2"
CANDIDATE = "cyberskills-1.0.0-directory.zip"
PROJECT = "https://github.com/aviniy/CyberSkills"
ICONS = {"logo": "assets/logo.svg", "composerIcon": "assets/composer-icon.svg"}


def check_text(text, limit, multiline=False):
    if (not text.strip() or len(text) > limit
            or any(not c.isprintable() and not (multiline and c == "\n") for c in text)):
        raise ValueError(f"Invalid directory text or exceeded {limit} characters.")


def check_listing(extension):
    ui = extension["interface"]
    if extension.get("requires_local_executor") is not True or ui["category"] != "Security":
        raise ValueError("Expected the desktop Security listing.")
    if ui["websiteURL"] != PROJECT or ui["supportURL"] != PROJECT + "/issues" or "privacyPolicyURL" in ui:
        raise ValueError("Check the listing URLs. Add a published policy with --published-privacy.")
    check_text(ui["displayName"], 30)
    check_text(ui["shortDescription"], 30)
    check_text(ui["developerName"], 80)
    check_text(ui["longDescription"], 4000, multiline=True)
    localized = extension["publication"]["translations"]["ko-KR"]
    check_text(localized["subtitle"], 30)
    check_text(localized["description"], 4000, multiline=True)
    prompts = ui["defaultPrompt"]
    if len(prompts) > 3 or len({" ".join(p.split()).casefold() for p in prompts}) != len(prompts):
        raise ValueError("Use at most three distinct starter prompts.")
    for prompt in prompts:
        check_text(prompt, 128)
        if "@" in prompt:
            raise ValueError("Unexpected mention in a starter prompt.")


def prepare(source, output, published_privacy=False):
    if output.exists() or output.is_symlink():
        raise FileExistsError("Choose a new output directory. Existing files are preserved.")
    data = source.read_bytes()
    if sha256(data).hexdigest() != DIGEST:
        raise ValueError("Expected the original v1.0.0 release ZIP. Check its SHA-256.")
    with ZipFile(BytesIO(data)) as package:
        files = {name: package.read(name) for name in package.namelist()}

    plugin = manifest(files["plugin.json"])
    extension = json.loads(read_source(ROOT, "submission/listing.json"))
    check_listing(extension)
    ui = extension["interface"]
    for field, name in ICONS.items():
        svg = read_source(ROOT, "submission/" + name)
        image = ET.fromstring(svg)
        side = int(image.get("width", "0"))
        if (ui[field] != "./" + name or len(svg) > 5 * 1024**2
                or image.tag != "{http://www.w3.org/2000/svg}svg"
                or side < 48 or int(image.get("height", "0")) != side
                or image.get("viewBox") != "0 0 128 128"):
            raise ValueError(f"Check the listing asset {name}.")
        files[name] = svg
    if published_privacy:
        ui["privacyPolicyURL"] = PROJECT + "/blob/main/PRIVACY.md"
    plugin["extensions"]["com.openai"] = extension
    files["plugin.json"] = (json.dumps(plugin, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    guidance = read_source(ROOT, "submission/before-use.md").strip()
    for name in SKILLS:
        path = f"skills/{name}/SKILL.md"
        intro, section, body = files[path].partition(b"\n## ")
        if not section:
            raise ValueError(f"Expected a workflow section in {path}.")
        files[path] = intro.rstrip() + b"\n\n" + guidance + b"\n" + section + body

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        stage = Path(temp) / "submission"
        stage.mkdir()
        digest = archive(stage / CANDIDATE, files)
        (stage / "SHA256SUMS").write_bytes(f"{digest}  {CANDIDATE}\n".encode("ascii"))
        (stage / "plugin.json").write_bytes(files["plugin.json"])
        stage.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT / "dist" / SOURCE)
    parser.add_argument("--output", type=Path, default=ROOT / "dist/submission-v1.0.0")
    parser.add_argument("--published-privacy", action="store_true",
                        help="Include the main branch PRIVACY.md URL only after verifying public access.")
    args = parser.parse_args()
    try:
        prepare(args.source, args.output.absolute(), args.published_privacy)
    except (OSError, KeyError, ValueError, ET.ParseError) as error:
        print(f"Preparation failed: {error}", file=sys.stderr)
        return 2
    print(f"Local package only: {args.output / CANDIDATE}")
    if not args.published_privacy:
        print("Draft only. Publish and verify the privacy policy before final submission.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
