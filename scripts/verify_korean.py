#!/usr/bin/env python3
"""Replay Korean requests against the installed standalone skills with opt-in Codex runs."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile

from build_plugin import ROOT, SKILLS
from korean_events import inspect_events


CASES = json.loads((ROOT / "tests/korean_prompts.json").read_bytes())
CLARIFICATION = "설치된 스킬의 내장 예제 기준으로 답해 줘. "
ANALYZER_FIRST = "설치된 스킬의 전용 분석기를 먼저 실행해 줘. 실행할 수 없으면 직접 세지 말고 알려 줘. "
PROJECT_GUIDE = (ROOT / "docs/korean-project-guide.md").read_text(encoding="utf-8")


def check_report(name, report, *, fixture=None, expected=None):
    """Require the common report structure, matching input and all fixture checks."""
    case = CASES[name]
    if fixture is None:
        fixture = ROOT / "skills" / name / "tests" / "fixtures" / case["fixture"]
    if expected is None:
        expected = case["expected"] | case.get("checks", {})
    if (not isinstance(report, dict) or report.get("schema_version") != "1.0"
            or not isinstance(report.get("source"), dict) or not isinstance(report.get("summary"), dict)
            or not isinstance(report.get("warnings"), list) or not isinstance(report.get("limitations"), list)):
        raise ValueError("Invalid report structure")
    source = report["source"]
    data = fixture.read_bytes()
    # The builder normalizes CRLF to LF for text exports.
    inputs = {(len(blob), sha256(blob).hexdigest()) for blob in (data, data.replace(b"\r\n", b"\n"))}
    if (source.get("filename") != fixture.name
            or (source.get("size_bytes"), source.get("sha256")) not in inputs):
        raise ValueError("Unexpected sample")
    for key, target in expected.items():
        value = report["summary"]
        for part in key.split("."):
            if not isinstance(value, dict) or part not in value:
                raise ValueError(f"Missing {key}")
            value = value[part]
        if type(value) is not type(target) or value != target:
            raise ValueError(f"Unexpected {key}")


def measure(name, events):
    return inspect_events(name, events, tool=SKILLS[name][0], fixture=CASES[name]["fixture"],
                          check_report=lambda report: check_report(name, report))


def status(record):
    """Keep the strict report check separate from the independent counters."""
    if record["completed"] is not True:
        return "turn failed or incomplete"
    if any(record.get(key, False) is not False for key in ("wrong_guide", "wrong_run", "wrong_input")):
        return "skill or input mismatch or unverified"
    if record["direct"] is not False:
        return "sample read before analyzer or order unverified"
    if record["guide"] is not True:
        return "skill read unverified"
    if record["ran"] is not True:
        return "analyzer execution unverified"
    if record["guide_first"] is not True:
        return "guide order unverified"
    if record["report"] is not True:
        return "analyzer ran, full report unverified"
    return "ok"


def evaluate(name, events):
    return status(measure(name, events))


def plan(*, short=False, name=None, seed=102, repeat=None):
    """Each round samples every eligible question exactly once."""
    rng = random.Random(seed)
    names = [name] if name else sorted(CASES)
    pairs = [(key, i) for key in names for i in (range(len(CASES[key]["short"])) if short else [None])]
    for round_no in range(1, (repeat or (3 if short else 1)) + 1):
        ordered = rng.sample(pairs, len(pairs)) if short else pairs
        if short and round_no == 1 and name is None and seed == 102:
            # Preserve the two opening trials of the published comparison.
            opening = [("autopsy-analysis", 0), ("volatility3-analysis", 1)]
            ordered = opening + [p for p in ordered if p not in opening]
        for key, i in ordered:
            question = CASES[key]["prompt"] if i is None else CASES[key]["short"][i]
            yield key, i, round_no, question


def run_case(exe, name, *, question=None, descriptions=False, prefix="", project_guide=False, skills=None):
    # Keep the answer key and repository outside the working directory.
    flags = ["--disable", "omit_skill_descriptions"] if descriptions else []
    prompt = prefix + (question or CASES[name]["prompt"])
    with tempfile.TemporaryDirectory(prefix="korean-prompt-") as work:
        if project_guide:
            (Path(work) / "AGENTS.md").write_text(PROJECT_GUIDE, encoding="utf-8")
        try:
            result = subprocess.run(
                [exe, "exec", *flags, "--ephemeral", "--sandbox", "read-only", "--skip-git-repo-check",
                 "--no-subagents", "--json", "-"],
                cwd=work, input=prompt.encode("utf-8"), capture_output=True, timeout=180,
            )
        except subprocess.TimeoutExpired as exc:
            if not exc.stdout:
                raise
            return read_events(name, exc.stdout, interrupted=True, skills=skills, cwd=work)
    return read_events(name, result.stdout, interrupted=bool(result.returncode), skills=skills, cwd=work)


def read_events(name, stdout, *, interrupted=False, skills=None, cwd=None):
    """Preserve observations from valid events even when the stream ends early."""
    events = []
    for line in stdout.splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except ValueError:
            interrupted = True
            break
        if not isinstance(event, dict) or not isinstance(event.get("item", {}), dict):
            interrupted = True
            break
        events.append(event)
    if skills is None:
        evidence = measure(name, events)
    else:
        from korean_evidence import assess
        evidence = assess(name, events, skills=skills, cwd=cwd)
    if interrupted:
        evidence["completed"] = False
    return evidence


def summarize(records):
    total = len(records)
    print(f"Requests: {total}")
    for field in ("guide", "ran", "guide_first", "direct", "report", "completed"):
        counts = [sum(r.get(field) is v for r in records) for v in (True, False, None)]
        print(f"{field}: yes {counts[0]}, no {counts[1]}, unknown {counts[2]} ({counts[0] / total:.1%} yes)")
    passed = sum(status(r) == "ok" for r in records)
    print(f"Verified guide, analyzer and report in {passed}/{total} requests.")
    return 0 if passed == total else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true",
                        help="Send real Codex requests using your account. May consume quota.")
    parser.add_argument("--case", choices=sorted(CASES), help="Run one skill's cases.")
    parser.add_argument("--skills", type=Path, default=Path.home() / ".agents" / "skills",
                        help="Installed standalone skills used to verify full reads and executable paths.")
    parser.add_argument("--short", action="store_true", help="Two short variants per skill, three rounds.")
    parser.add_argument("--repeat", type=int, help="Override rounds per question.")
    parser.add_argument("--seed", type=int, default=102, help="Order of short questions.")
    parser.add_argument("--with-descriptions", action="store_true",
                        help="Include descriptions for this run only.")
    parser.add_argument("--project-guide", action="store_true",
                        help="Add a routing example in the disposable working directory.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--clarified", dest="prefix", action="store_const", const=CLARIFICATION, default="",
                      help="Mention that the examples belong to installed skills.")
    mode.add_argument("--analyzer-first", dest="prefix", action="store_const", const=ANALYZER_FIRST,
                      help="Request analyzer use without specifying a skill.")
    args = parser.parse_args()
    if args.repeat is not None and args.repeat < 1:
        parser.error("--repeat must be positive")
    trials = list(plan(short=args.short, name=args.case, seed=args.seed, repeat=args.repeat))
    if not args.live:
        for name, _, _, question in trials:
            print(f"{name}\t{args.prefix}{question}")
        return 0
    exe = shutil.which("codex")
    if not exe:
        print("Codex CLI is required for --live.", file=sys.stderr)
        return 2
    from korean_evidence import installation
    skills = args.skills.absolute()
    try:
        installation(skills, names={row[0] for row in trials})
    except (OSError, ValueError):
        parser.error("Check the requested standalone installation and --skills path.")
    records = []
    for index, (name, variant, round_no, question) in enumerate(trials, 1):
        try:
            record = run_case(exe, name, question=question, descriptions=args.with_descriptions,
                              prefix=args.prefix, project_guide=args.project_guide, skills=skills)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
            record = {key: None for key in ("guide", "ran", "direct", "report", "completed")}
        records.append(record)
        print(json.dumps(dict(index=index, name=name, variant=variant, round=round_no,
                              status=status(record), **record)), flush=True)
    return summarize(records)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
