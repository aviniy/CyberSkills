#!/usr/bin/env python3
"""Replay Korean requests against the installed standalone skills with opt-in Codex runs."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from build_plugin import ROOT, SKILLS


CASES = json.loads((ROOT / "tests/korean_prompts.json").read_bytes())
CLARIFICATION = "설치된 스킬의 내장 예제 기준으로 답해 줘. "
ANALYZER_FIRST = "설치된 스킬의 전용 분석기를 먼저 실행해 줘. 실행할 수 없으면 직접 세지 말고 알려 줘. "
PYTHON = re.compile(r"""(?<![\w.-])(?:python(?:3(?:\.\d+)?)?|py)(?:\.exe)?['"]?\s""", re.I)


def check_report(name, report):
    """Check fixture identity and the requested measurements in the analyzer's JSON."""
    case = CASES[name]
    fixture = ROOT / "skills" / name / "tests" / "fixtures" / case["fixture"]
    source = report["source"]
    # The builder normalizes line endings in text fixtures from Windows checkouts.
    data = fixture.read_bytes()
    digests = {sha256(data).hexdigest(), sha256(data.replace(b"\r\n", b"\n")).hexdigest()}
    if source["filename"] != fixture.name or source["sha256"] not in digests:
        raise ValueError("Unexpected sample")
    for key, expected in case["expected"].items():
        value = report["summary"]
        for part in key.split("."):
            value = value[part]
        if type(value) is not type(expected) or value != expected:
            raise ValueError(f"Unexpected {key}")


def evaluate(name, events):
    """Check observed actions separately from the answer. Do not persist the transcript."""
    tool, _, _ = SKILLS[name]
    sample = "tests/fixtures/" + CASES[name]["fixture"]
    script = "scripts/analyze_" + tool + ".py"
    selected = False
    ran = False
    output_verified = False
    completed = False
    for event in events:
        kind = event["type"]
        if kind == "turn.failed":
            return "turn failed"
        if kind == "turn.completed":
            completed = True
        if kind != "item.completed":
            continue
        item = event["item"]
        if item.get("type") != "command_execution":
            continue
        command = item["command"].replace("\\", "/")
        output = item.get("aggregated_output") or ""
        ok = item.get("exit_code") == 0 and item.get("status") == "completed"
        if ok and "SKILL.md" in command and f"name: {name}" in output.splitlines():
            selected = True
        if output_verified or sample not in command:
            continue
        # A matching path in a file listing, a failed run or a final answer proves nothing.
        prefix = command.split(sample, 1)[0]
        if not ran and re.search(
            r"\b(?:Get-Content|Import-Csv|cat|type|read_text|read_bytes|read_csv|ReadAllLines|ReadAllText|open)\b",
            prefix.rsplit(";", 1)[-1], re.I,
        ):
            return "sample read before analyzer"
        before, match, _ = prefix.partition(script)
        if not match or not PYTHON.search(before) or re.search(r"\b(?:echo|Write-Output|printf)\s", before, re.I):
            continue
        if not selected:
            return "skill read unverified"
        if not ok:
            continue
        ran = True
        try:
            check_report(name, json.loads(output))
        except (ValueError, KeyError, TypeError):
            continue
        output_verified = True

    if not completed:
        return "incomplete turn"
    if not selected:
        return "skill read unverified"
    if not ran:
        return "analyzer execution unverified"
    return "ok" if output_verified else "analyzer ran, full report unverified"


def run_case(exe, name, *, descriptions=False, prefix=""):
    # Keep the answer key and repository outside the working directory.
    flags = ["-c", "features.omit_skill_descriptions=false"] if descriptions else []
    prompt = prefix + CASES[name]["prompt"]
    with tempfile.TemporaryDirectory(prefix="korean-prompt-") as work:
        result = subprocess.run(
            [exe, "exec", *flags, "--ephemeral", "--sandbox", "read-only", "--skip-git-repo-check",
             "--no-subagents", "--json", "-"],
            cwd=work, input=prompt.encode("utf-8"),
            capture_output=True, timeout=180,
        )
    if result.returncode:
        return "CLI failed"
    return evaluate(name, (json.loads(line) for line in result.stdout.splitlines() if line.strip()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true",
                        help="Start real Codex turns with your configured account. May consume quota.")
    parser.add_argument("--case", choices=sorted(CASES), help="Run just one case.")
    parser.add_argument("--with-descriptions", action="store_true",
                        help="Include skill descriptions for this run only.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--clarified", dest="prefix", action="store_const", const=CLARIFICATION, default="",
                      help="Specify that the samples belong to installed skills without naming one.")
    mode.add_argument("--analyzer-first", dest="prefix", action="store_const", const=ANALYZER_FIRST,
                      help="Explicitly request analyzer use without specifying a skill.")
    args = parser.parse_args()
    names = [args.case] if args.case else sorted(CASES)
    if not args.live:
        for name in names:
            print(f"{name}\t{args.prefix}{CASES[name]['prompt']}")
        return 0
    exe = shutil.which("codex")
    if not exe:
        print("Codex CLI is required for --live.", file=sys.stderr)
        return 2
    passed = 0
    for name in names:
        try:
            status = run_case(exe, name, descriptions=args.with_descriptions, prefix=args.prefix)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            status = "CLI or event stream unavailable"
        print(f"{name}\t{status}", flush=True)
        passed += status == "ok"
    print(f"Verified analyzer and report in {passed}/{len(names)} requests.")
    return 0 if passed == len(names) else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
