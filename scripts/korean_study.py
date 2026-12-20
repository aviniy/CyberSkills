#!/usr/bin/env python3
"""Plan or evaluate the Korean study. Only --live sends questions to a model."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from uuid import uuid4

from build_plugin import ROOT, SKILLS
from korean_events import inspect_events
from verify_korean import CASES, check_report, plan, status


PROJECT_GUIDE = (ROOT / "docs/korean-project-guide-1.0.3.md").read_text(encoding="utf-8")
EXTRA = json.loads((ROOT / "tests/korean_holdout.json").read_bytes())
FILE_VALUES = {
    "autopsy": (2,), "burp": (2,), "ftk": ("match", "mismatch"), "ghidra": (5,),
    "ida": (3,), "nmap": (2,), "zap": (2,), "volatility3": (3,), "wireshark": (1,), "x64dbg": (3,),
}


@dataclass(frozen=True)
class Trial:
    group: str
    condition: str
    name: str
    variant: int
    repeat: int
    question: str

    @property
    def guided(self):
        return self.condition in ("B", "D")

    @property
    def guide(self):
        # Preserve the original pilot. The confirmation adds Windows-specific guidance.
        if self.group == "pilot":
            return PROJECT_GUIDE.partition("\n### Windows")[0].rstrip() + "\n"
        return PROJECT_GUIDE

    @property
    def flags(self):
        return ["--disable", "omit_skill_descriptions"] if self.condition in ("C", "D") else []

    @property
    def filename(self):
        return "provided" + Path(CASES[self.name]["fixture"]).suffix

    def prepare(self, folder):
        if self.guided:
            (folder / "AGENTS.md").write_text(self.guide, encoding="utf-8")
        if self.group == "file":
            path = folder / self.filename
            path.write_bytes(alternate(self.name))
            return path
        return None


def study(candidate="B", seed=103):
    """Use each question as a block. Do not leak the treatment or answer in the prompt."""
    rng = random.Random(seed)
    for group, conditions, rounds in (("pilot", "ABCD", 1), ("comparison", "A" + candidate, 3)):
        for name, variant, repeat, question in plan(short=True, seed=seed, repeat=rounds):
            for condition in rng.sample(conditions, len(conditions)):
                yield Trial(group, condition, name, variant, repeat, question)
    for group in ("holdout", "negative", "file"):
        rows = []
        for name, case in sorted(EXTRA.items()):
            questions = [case[group]] if group == "file" else case[group]
            for variant, question in enumerate(questions):
                rows.append(Trial(group, candidate, name, variant, 1, question))
        rng.shuffle(rows)
        yield from rows


def alternate(name):
    """Produce a different, valid local file from reviewed synthetic fixtures."""
    folder = ROOT / "skills" / name / "tests" / "fixtures"
    tool = SKILLS[name][0]
    if tool in ("nmap", "ftk"):
        return (folder / {"nmap": "multiple-hosts.xml", "ftk": "mismatch.txt"}[tool]).read_bytes()
    source = (folder / CASES[name]["fixture"]).read_text(encoding="utf-8")
    if tool == "autopsy":
        source = source.replace('"r","","2024', '"r","yes","2024', 1)
    elif tool == "burp":
        source = source[:source.rindex("  <issue>")] + "</issues>\n"
    elif tool == "ghidra":
        source = source.replace('    <FUNCTION ENTRY_POINT="00000104"/>\n', "")
    elif tool in ("ida", "x64dbg"):
        source = "".join(source.splitlines(keepends=True)[:3])
    elif tool == "zap":
        data = json.loads(source)
        data["site"].pop()
        source = json.dumps(data)
    elif tool == "volatility3":
        source = json.dumps(json.loads(source)[:1])
    elif tool == "wireshark":
        source = source.replace('"TCP"', '"UDP"', 1)
    else:
        raise ValueError("Unknown fixture")
    return source.encode("utf-8")


def values(trial):
    case = CASES[trial.name]
    if trial.group == "file":
        return dict(zip(case["short_fields"], FILE_VALUES[SKILLS[trial.name][0]], strict=True))
    return {field: case["expected"][field] for field in case["short_fields"]}


def verify(trial, path, report):
    check_report(trial.name, report, fixture=path, expected=values(trial) if path else None)


def dry_check(trial, path):
    """Offline reference check, with no inference about skill selection."""
    if trial.group == "negative":
        return {"control": "no reference analyzer scheduled"}
    folder = ROOT / "skills" / trial.name
    source = path or folder / "tests" / "fixtures" / CASES[trial.name]["fixture"]
    script = folder / "scripts" / f"analyze_{SKILLS[trial.name][0]}.py"
    result = subprocess.run([sys.executable, "-I", "-S", "-B", script, source],
                            capture_output=True, check=True, timeout=30)
    verify(trial, path, json.loads(result.stdout))
    return {"reference": True}


def check_exposure(exe, trial, folder, env, skills):
    """Measure model-visible metadata locally. Never persist the rendered prompt."""
    result = subprocess.run([exe, "debug", "prompt-input", *trial.flags, trial.question.format(file=trial.filename)],
                            cwd=folder, env=env, capture_output=True, timeout=45, check=True)
    prompt = json.dumps(json.loads(result.stdout), ensure_ascii=False).replace("\\\\", "/")
    descriptions = {}
    for name in SKILLS:
        header = (skills / name / "SKILL.md").read_text(encoding="utf-8").split("\n---\n", 1)[0]
        descriptions[name] = next(line.removeprefix("description: ") for line in header.splitlines() if line.startswith("description: "))
    visible = sum(desc in prompt for desc in descriptions.values())
    prefixes = sum(desc[:40] in prompt for desc in descriptions.values())
    listed = sum(name + "/SKILL.md" in prompt for name in SKILLS)
    guide = all(line in prompt for line in trial.guide.splitlines() if line)
    return dict(listed=listed, descriptions=visible, description_starts=prefixes, project=guide,
                target_description=descriptions[trial.name] in prompt,
                exposed=listed == len(SKILLS) and visible == (len(SKILLS) if trial.flags else 0)
                and prefixes == visible and guide == trial.guided)


def answer_match(trial, text):
    """Accept simple, unambiguous counts. Do not infer a final answer from CLI output."""
    if not text or trial.group == "negative":
        return None
    text = text.replace("*", "").replace(chr(96), "")
    if re.search(r"모르|확인할 수 없|확인하지 못|실행하지 못|[?？]|아닙니다|아니라", text):
        return None
    expected = list(values(trial).values())
    if re.search(r"않|아닌|아니에요|추정|불확실|미확인|정도|아마|제외|이상|이하|미만|초과", text):
        return None
    tool = SKILLS[trial.name][0]
    if tool == "wireshark" and re.search(r"(?i)UDP", text):
        return None
    if tool == "ftk":
        found = re.findall(r"(?i)(MD5|SHA-?1)[^.\n,]{0,20}?(불일치|일치)", text)
        pairs = {label.upper().replace("-", ""): result for label, result in found}
        if len(pairs) == 2 and len(found) == 2:
            return [pairs["MD5"], pairs["SHA1"]] == [
                "일치" if item == "match" else "불일치" for item in expected]
        if ("불일치" not in text and re.search(r"(?:모두|둘 다|두 .*?다).{0,12}일치", text)
                and "일치하지" not in text):
            return expected == ["match", "match"]
        return None
    counts = re.findall(r"(?<![\w.,+-])(\d+)\s*(?:건|대|줄|행|개|명|항목|그룹|패킷)", text)
    if not counts and re.fullmatch(r"\s*\d+[.!]?\s*", text):
        counts = re.findall(r"\d+", text)
    if len(set(counts)) != 1:
        return None
    return int(counts[0]) == expected[0]


def output_checks(trial, path, events):
    """Supplement command evidence with exact content matches. Never infer execution order here."""
    guide = (ROOT / "skills" / trial.name / "SKILL.md").read_text(encoding="utf-8").strip()
    body, report = False, False
    for event in events:
        if event.get("type") != "item.completed":
            continue
        item = event.get("item", {})
        if (item.get("type") != "command_execution" or item.get("status") != "completed"
                or type(item.get("exit_code")) is not int or item["exit_code"] != 0):
            continue
        if not isinstance(item.get("aggregated_output"), str) or not isinstance(item.get("command"), str):
            continue
        text = item["aggregated_output"].replace("\r", "")
        command = item["command"].lower()
        if "skill.md" in command and guide in text:
            body = True
        if f"analyze_{SKILLS[trial.name][0]}.py" in command:
            try:
                verify(trial, path, json.loads(text))
            except (ValueError, KeyError, TypeError, RecursionError):
                continue
            report = True
    return {"guide_body": body, "report_output": report}


def grade(trial, path, stdout, interrupted=False, *, evidence=None):
    events, answer = [], ""
    answer_index = None
    started = False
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
        if evidence is not None and event.get("type") == "turn.started":
            if started or any(e.get("type") in ("item.started", "item.completed") for e in events):
                interrupted = True
                break
            started = True
        item = event.get("item", {})
        if (event.get("type") == "item.completed" and item.get("type") == "agent_message"
                and item.get("phase") in (None, "final_answer", "final")):
            answer_index = len(events)
            answer = item.get("text") if isinstance(item.get("text"), str) else ""
        events.append(event)
        if (event.get("type") in {"turn.completed", "turn.failed"}
                or (evidence is not None and event.get("type") in
                    {"turn.cancelled", "turn.canceled", "turn.aborted", "turn.interrupted"})):
            break
    record = inspect_events(trial.name, events, tool=SKILLS[trial.name][0],
                            fixture=CASES[trial.name]["fixture"], input_path=path,
                            check_report=lambda report: verify(trial, path, report))
    # Retain only a flag for service limits. Error text can contain account details.
    if any(e.get("type") in ("error", "turn.failed") and
           re.search(r"(?:usage|rate)[ _-]?limit|quota exceeded|too many requests", str(e), re.I)
           for e in events):
        record["limit"] = True
    record.update(output_checks(trial, path, events))
    if interrupted:
        record["completed"] = False
    record["answer"] = answer_match(trial, answer) if record["completed"] else None
    if trial.group == "negative":
        record["control_pass"] = (bool(answer.strip()) and record["completed"] is True
                                  and record["any_run"] is False
                                  and record["failed_run"] is False and not record["cancelled"])
    else:
        record["strict"] = status(record) == "ok" and record["answer"] is True
    if evidence is not None:
        from korean_answer import answer_match as answer104
        from korean_evidence import assess
        skills, cwd = evidence
        legacy = {key: record.get(key) for key in ("guide", "guide_first", "ran", "report", "strict", "answer")}
        graded = assess(trial.name, events, skills=skills, cwd=cwd, input_path=path,
                        verify=lambda report: verify(trial, path, report))
        graded["completed"] = record["completed"]
        graded["answer"] = answer104(trial, answer) if graded["completed"] else None
        if trial.group != "negative":
            after_report = (answer_index is not None and graded["run_end"] is not None
                            and answer_index > graded["run_end"])
            graded["strict"] = (status(graded) == "ok" and after_report
                                and graded["answer"] is True and not graded["cancelled"])
        record.update(graded, legacy=legacy)
    return record



def study_env():
    """Keep a dedicated local CLI independent from the launching desktop process."""
    if os.name != "nt":
        return os.environ.copy()
    allowed = {
        "PATH", "PATHEXT", "SYSTEMROOT", "COMSPEC", "WINDIR", "SYSTEMDRIVE", "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE", "LANG", "LC_ALL", "CODEX_HOME", "CODEX_SQLITE_HOME", "USERPROFILE",
        "APPDATA", "LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMDATA", "TEMP", "TMP",
        "USERNAME", "USERDOMAIN", "HOMEDRIVE", "HOMEPATH", "PSMODULEPATH", "COMPUTERNAME",
        "ALLUSERSPROFILE", "PUBLIC",
    }
    return {k: v for k, v in os.environ.items() if k.upper() in allowed}


def live(exe, trial, folder, env, path, evidence=None):
    sandbox = ["-c", 'windows.sandbox="unelevated"'] if os.name == "nt" else []
    cmd = [exe, "exec", *trial.flags, *sandbox, "--ephemeral", "--sandbox", "read-only",
           "--no-subagents", "--skip-git-repo-check", "--json", "-"]
    prompt = trial.question.format(file=trial.filename)
    try:
        result = subprocess.run(cmd, cwd=folder, env=env, capture_output=True, timeout=180,
                                input=prompt.encode("utf-8"))
    except subprocess.TimeoutExpired as exc:
        return dict(grade(trial, path, exc.stdout or b"", interrupted=True, evidence=evidence), timeout=True)
    return grade(trial, path, result.stdout, interrupted=bool(result.returncode), evidence=evidence)


@contextmanager
def workspace(trial):
    """Let the Windows read-only runner read synthetic inputs without changing any ACL."""
    if trial.group != "file" or os.name != "nt":
        with tempfile.TemporaryDirectory(prefix="korean-study-") as tmp:
            yield Path(tmp).resolve()
        return
    # On Windows mkdtemp uses a private ACL that can block the restricted reader.
    # A fresh child of the user's temp directory inherits its normal permissions.
    base = Path(tempfile.gettempdir()).resolve()
    folder = base / ("korean-study-" + uuid4().hex)
    folder.mkdir()
    try:
        yield folder
    finally:
        if folder.is_symlink() or folder.resolve() != folder or folder.parent != base:
            raise ValueError("Unexpected study directory")
        for name in ("AGENTS.md", trial.filename):
            (folder / name).unlink(missing_ok=True)
        folder.rmdir()


def run_trial(index, trial, *, exe, env, mode, skills, version=103):
    record = dict(index=index, group=trial.group, condition=trial.condition, mode=mode, skill=trial.name,
                  variant=trial.variant, repeat=trial.repeat)
    try:
        with workspace(trial) as folder:
            path = trial.prepare(folder)
            record.update(check_exposure(exe, trial, folder, env, skills))
            if not record["exposed"]:
                return dict(record, error="exposure")
            if mode == "offline":
                record.update(dry_check(trial, path))
            else:
                record.update(live(exe, trial, folder, env, path, (skills, folder) if version == 104 else None))
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        record.update(error=type(exc).__name__)
    return record


def totals(records):
    """Report disjoint groups. Never assign a selection rate to the offline check."""
    groups = sorted({(r["group"], r["condition"]) for r in records})
    for group, condition in groups:
        block = [r for r in records if (r["group"], r["condition"]) == (group, condition)]
        fields = ["exposed", "reference"] if block[0]["mode"] == "offline" else [
            "exposed", "completed", "guide", "ran", "answer", "strict", "wrong_guide", "wrong_run",
            "wrong_input", "any_run", "control_pass", "timeout", "guide_body", "report_output"]
        counts = {f: sum(r.get(f) is True for r in block) for f in fields}
        summary = dict(group=group, condition=condition, mode=block[0]["mode"], total=len(block),
                       errors=sum("error" in r for r in block), **counts)
        if block[0]["mode"] == "live":
            for field in ("guide", "ran", "wrong_guide", "wrong_run", "wrong_input"):
                summary[field + "_unknown"] = sum(r.get(field) is None for r in block)
        if block[0]["mode"] == "live" and group in ("comparison", "holdout"):
            for f in ("guide", "ran", "strict"):
                per_tool = Counter(r["skill"] for r in block if r.get(f) is True)
                summary[f + "_95"] = len(block) == 60 and counts[f] >= 57 and all(
                    per_tool[name] >= 5 for name in SKILLS)
        yield summary


def comparisons(records):
    """Pair by the actual prompt block. Keep historical scoring separate from new behavior."""
    blocks = {}
    for record in records:
        group = record["group"]
        if record["mode"] != "live" or group not in ("comparison", "holdout"):
            continue
        pair = (record["skill"], record["variant"], record["repeat"])
        block = blocks.setdefault((group, record["condition"]), {})
        if pair in block:
            raise ValueError("Repeated question block")
        block[pair] = record

    def changes(key, before, after):
        pairs = [(before[p].get(key) is True, after[p].get(key) is True) for p in after]
        return {"gained": pairs.count((False, True)), "lost": pairs.count((True, False)),
                "both": pairs.count((True, True)), "neither": pairs.count((False, False))}

    for (group, condition), after in sorted(blocks.items()):
        if len(after) != 60:
            continue
        sources = {}
        if all("legacy" in row for row in after.values()):
            sources["same_stream"] = {p: r["legacy"] for p, r in after.items()}
        if group == "comparison" and condition == "E":
            for baseline in ("A", "D"):
                other = blocks.get((group, baseline), {})
                if other.keys() == after.keys():
                    sources[baseline] = other
        for source, before in sources.items():
            yield dict(group=group, condition=condition, baseline=source, pairs=len(after),
                       **{key: changes(key, before, after) for key in ("guide", "ran", "strict")})


def passed(summary):
    if summary["errors"] or summary["exposed"] != summary["total"]:
        return False
    if summary["mode"] == "offline":
        return summary["reference"] == (0 if summary["group"] == "negative" else summary["total"])
    if summary["completed"] != summary["total"]:
        return False
    if summary["group"] == "negative":
        return summary["control_pass"] == summary["total"]
    if summary["group"] == "pilot" or summary["condition"] == "A":
        return True
    if any(summary[k] or summary[k + "_unknown"] for k in ("wrong_guide", "wrong_run", "wrong_input")):
        return False
    if summary["group"] == "file":
        return summary["strict"] == summary["total"] == 10
    return all(summary[f + "_95"] for f in ("guide", "ran", "strict"))



def collect(selected, run, jobs, save=None):
    """Bound in-flight calls. Keep partial evidence and stop on loss of service."""
    failures = 0
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for start in range(0, len(selected), jobs):
            rows = list(pool.map(run, selected[start:start + jobs]))
            for row in rows:
                if save:
                    save(row)
                yield row
                failed = row.get("error") or (row["mode"] == "live" and not row.get("completed"))
                failures = failures + 1 if failed else 0
            if failures >= 4 or any(r.get("limit") for r in rows):
                break


def save_record(directory, record):
    """Write each sanitized observation once. Never replace another trial."""
    with (directory / f"{record['index']:03d}.json").open("x", encoding="utf-8") as stream:
        json.dump(record, stream, ensure_ascii=False)


def restore(directory, selected, mode, study_id=None):
    """Only skip completed collection attempts from the same plan, including failed turns."""
    directory.mkdir(exist_ok=True, parents=True)
    records, pending = [], []
    for index, t in selected:
        source = directory / f"{index:03d}.json"
        if not source.exists():
            pending.append((index, t))
            continue
        if source.is_symlink() or not source.is_file() or source.stat().st_size > 8192:
            raise ValueError("Unsafe checkpoint")
        record = json.loads(source.read_bytes())
        identity = (index, t.group, t.condition, mode, t.name, t.variant, t.repeat)
        keys = ("index", "group", "condition", "mode", "skill", "variant", "repeat")
        if (not isinstance(record, dict) or tuple(record.get(k) for k in keys) != identity
                or record.get("study_id") != study_id):
            raise ValueError(f"Checkpoint differs from trial {index}")
        records.append(record)
    return records, pending


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--study", type=int, choices=(103, 104), default=103)
    parser.add_argument("--checkpoint", type=Path,
                        help="Store sanitized JSON records here and skip existing attempts on resume.")
    parser.add_argument("--phase", choices=("pilot", "confirm", "all"), default="all")
    parser.add_argument("--candidate", choices=("B", "C", "D"), default="B")
    parser.add_argument("--seed", type=int)
    parser.add_argument("--jobs", type=int, choices=range(1, 7), default=1)
    parser.add_argument("--skills", type=Path,
                        help="Reference skill metadata directory for the selected installation.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--offline", action="store_true", help="Check prompt inputs and reference reports locally.")
    group.add_argument("--live", action="store_true", help="Run real requests with a dedicated logged-in CLI.")
    args = parser.parse_args()
    if args.seed is None:
        args.seed = args.study
    if args.skills is None:
        args.skills = Path.home() / ".agents" / "skills" if args.study == 104 else ROOT / "skills"
    args.skills = args.skills.absolute()
    study_id = None
    if args.study == 104:
        from korean_plan104 import study104
        schedule = list(study104(args.seed))
        args.candidate = "E"
        signature = [(t.group, t.condition, t.name, t.question, t.guide if t.guided else "") for t in schedule]
        study_id = "104-" + sha256(json.dumps(signature).encode()).hexdigest()[:16]
    else:
        schedule = list(study(args.candidate, args.seed))
    selected = [(i, row) for i, row in enumerate(schedule, 1)
                if args.phase == "all" or (args.phase == "pilot") == (row.group == "pilot")]
    if not (args.offline or args.live):
        print(json.dumps({f"{g}/{c}": n for (g, c), n in
                          Counter((t.group, t.condition) for _, t in selected).items()}))
        return 0
    exe = shutil.which("codex")
    if not exe:
        parser.error("Codex CLI required")
    mode = "live" if args.live else "offline"
    if args.study == 104:
        from korean_evidence import installation
        installation(args.skills)
    records, pending = restore(args.checkpoint, selected, mode, study_id) if args.checkpoint else ([], selected)
    with tempfile.TemporaryDirectory(prefix="korean-config-") as temp:
        if args.live:
            home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
            if any((home / f).exists() for f in ("AGENTS.md", "AGENTS.override.md")):
                parser.error("Use a dedicated CLI profile without personal instructions")
            env = study_env()
            login = subprocess.run([exe, "login", "status"], env=env, cwd=temp, capture_output=True, timeout=20)
            if login.returncode:
                parser.error("Sign in to the dedicated test profile first")
        else:
            from verify_codex import isolated_env
            env = isolated_env(Path(temp) / "home")
        version = subprocess.check_output([exe, "--version"], env=env, cwd=temp, timeout=15,
                                          stderr=subprocess.DEVNULL).decode().strip()
        print(json.dumps(dict(mode=mode, cli=version, install="standalone", count=len(selected), seed=args.seed,
                              candidate=args.candidate)), flush=True)

        def run(pair):
            record = run_trial(*pair, exe=exe, env=env, mode=mode, skills=args.skills, version=args.study)
            if study_id:
                record["study_id"] = study_id
            return record

        def save(row):
            if args.checkpoint:
                save_record(args.checkpoint, row)

        for record in collect(pending, run, args.jobs, save):
            records.append(record)
            print(json.dumps(record), flush=True)
    if len(records) != len(selected):
        print(f"Interrupted collection: {len(records)}/{len(selected)} attempts. No final rates.", file=sys.stderr)
        return 2
    summaries = list(totals(records))
    for summary in summaries:
        print(json.dumps(summary))
    if args.study == 104:
        for item in comparisons(records):
            print(json.dumps(item))
    return 0 if all(passed(row) for row in summaries
                    if not (args.study == 104 and row["condition"] == "D" and row["group"] == "comparison")) else 1


if __name__ == "__main__":
    raise SystemExit(main())
