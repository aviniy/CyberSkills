"""Bounded, read-only evidence grading for the Korean 1.0.4 study."""

from collections import Counter
from pathlib import Path
import re

from build_plugin import ROOT, SKILLS
from korean_events import (
    COUNT, MENTIONS, READ, _analyzer, _command, _path, _program, _turn, _verified,
    inspect_events,
)
from verify_korean import CASES, check_report


def canonical(text):
    """Keep all content, including spaces, except BOM and the platform line ending."""
    return text.removeprefix("\ufeff").replace("\r\n", "\n")


def installation(skills, *, names=None):
    """Check the files used for grading against this release before launching a study."""
    if not skills.is_absolute() or skills.resolve() != skills:
        raise ValueError("Expected an absolute standalone installation directory")
    for name, (tool, _, _) in SKILLS.items():
        if names is not None and name not in names:
            continue
        for relative in ("SKILL.md", f"scripts/analyze_{tool}.py", "tests/fixtures/" + CASES[name]["fixture"]):
            installed = skills / name / relative
            source = ROOT / "skills" / name / relative
            if (installed.resolve() != installed or not installed.is_file()
                    or installed.read_bytes().replace(b"\r\n", b"\n") != source.read_bytes().replace(b"\r\n", b"\n")):
                raise ValueError(f"Installation mismatch for {name}/{relative}")


def _read_path(words):
    """Accept only a single, literal file. Never execute or expand observed text."""
    program = _program(words[0])
    args = words[1:]
    # PowerShell can launch cmd's type built-in without transcoding its output.
    if program in {"cmd", "cmd.exe"} and args:
        flags = [arg.lower() for arg in args[:-1]]
        if flags in (["/d", "/c", "type"], ["/c", "type"]) and not re.search(r"[&|<>!%^]", args[-1]):
            return args[-1]
        return None
    if program in {"get-content", "gc", "cat", "type"}:
        paths = []
        it = iter(args)
        for word in it:
            flag = word.lower()
            if flag in {"-literalpath", "-path", "-raw", "--"}:
                continue
            if flag == "-encoding" and next(it, "").lower() in {"utf8", "utf-8", "utf8bom", "utf8nobom"}:
                continue
            if word.startswith("-") or word in {",", "|"}:
                return None
            paths.append(word)
        if len(paths) == 1:
            return paths[0]
    return None


def _same(path, expected):
    return path == _path(str(expected), None)


def _paired(command, events, ids):
    if command.end is None or command.start == command.end:
        return False
    item_id = events[command.start]["item"].get("id")
    return (type(item_id) in (str, int) and ids[item_id] == 2
            and events[command.end]["item"].get("id") == item_id)


def _observe_read(state, cmd, words, base, paired, guide, body):
    raw = cmd.text.lower()
    program = _program(words[0]) if words else ""
    if program in MENTIONS | COUNT:
        return
    if "skill.md" not in raw and not (program in READ and "$" in raw):
        return
    state["attempted"] = True
    reasons = state["reasons"]
    if cmd.success is False:
        reasons.add("failed")
        return
    if not paired or not cmd.success:
        reasons.add("unpaired")
        return
    if not words:
        reasons.add("compound" if re.search(r";|&&|[\r\n]", raw) else "unsupported")
        return
    arg = _read_path(words)
    if arg is None:
        if re.search(r"(?i)-totalcount|-first\b|(?:^|\s)(?:head|tail)\s", raw):
            reasons.add("partial")
        else:
            reasons.add("pipeline" if "|" in words else "unsupported")
        return
    if any(c in arg for c in "$*?") or ".." in _path(arg, base).parts:
        reasons.add("unresolved")
        return
    path = _path(arg, base)
    if not _same(path, guide):
        reasons.add("other_skill" if path.parent.name.lower() in SKILLS and
                    path.parent.name.lower() != guide.parent.name else "other_root")
        state["foreign"] = True
        return
    output = canonical(cmd.output)
    state["length"] = max(state["length"], len(output))
    if output in (body, body + "\n"):
        state["ends"].append(cmd.end)
    elif "\ufffd" in output:
        reasons.add("encoding_loss")
    elif not output:
        reasons.add("empty_output")
    elif body.startswith(output.rstrip("\n")) or "tokens truncated" in output:
        reasons.add("partial")
    else:
        reasons.add("body_mismatch")


def assess(name, events, *, skills, cwd, input_path=None, verify=None):
    """Return only non-sensitive counters, never paths, commands or responses."""
    tool = SKILLS[name][0]
    fixture = CASES[name]["fixture"]
    folder = Path(skills) / name
    guide = folder / "SKILL.md"
    body = canonical(guide.read_bytes().decode("utf-8"))
    expected = input_path or folder / "tests" / "fixtures" / fixture
    if verify is None:
        def verify(report):
            check_report(name, report, fixture=input_path)

    # Retain the existing checks for direct reads, other tools and ambiguous commands.
    record = inspect_events(name, events, tool=tool, fixture=fixture,
                            input_path=input_path, check_report=verify)
    commands, completed, cancelled = _turn(events)
    ids = Counter()
    for event in events:
        if event.get("type") in ("turn.completed", "turn.failed", "turn.cancelled"):
            break
        item = event.get("item", {})
        key = item.get("id")
        if (event.get("type") in ("item.started", "item.completed")
                and item.get("type") == "command_execution" and type(key) in (str, int)):
            ids[key] += 1
    state = dict(attempted=False, ends=[], length=0, reasons=set(), foreign=False)
    first = first_attempt = finish = None
    attempt_paired = False
    uncertain_run = False
    verified_report = None
    run_reasons = set()
    for cmd in commands:
        base = cmd.cwd or str(cwd)
        try:
            words, base = _command(cmd.text, base)
        except ValueError:
            words = []
        paired = _paired(cmd, events, ids)
        _observe_read(state, cmd, words, base, paired, guide, body)
        if not words:
            if f"analyze_{tool}.py" in cmd.text.lower():
                if first_attempt is None:
                    first_attempt = cmd.start
                run_reasons.add("compound")
                uncertain_run = True
            continue
        head = words[:words.index("|")] if "|" in words else words
        runner = _analyzer(head, base) if head else None
        if not runner or runner[0] != name:
            if head and _program(head[0]) in {"cmd", "cmd.exe"}:
                arg = _read_path(head)
                if arg and _same(_path(arg, base), expected) and first is None:
                    record["direct"] = True if paired and cmd.success else None
            continue
        if first_attempt is None:
            first_attempt = cmd.start
            attempt_paired = paired
        if cmd.success is False:
            continue
        _, root, src = runner
        if not paired or not cmd.success or not root or not src or "|" in words:
            uncertain_run = True
            run_reasons.add("unpaired" if not paired else "unsupported")
            continue
        if not _same(_path(root, None), folder):
            record["wrong_run"] = True
            run_reasons.add("other_root")
            continue
        path = _path(src, base)
        if ".." in path.parts or any(c in src for c in "$*?"):
            record["wrong_input"] = None if record["wrong_input"] is not True else True
            run_reasons.add("unresolved")
            uncertain_run = True
            continue
        if not _same(path, expected):
            record["wrong_input"] = True
            run_reasons.add("input_conflict")
            continue
        if first is None:
            first = cmd.start
            finish = cmd.end
            verified_report = _verified(cmd.output, verify)
            if verified_report is not True:
                run_reasons.add("report_unverified")

    reasons = state["reasons"]
    if completed is not True or cancelled:
        reasons.add("turn_incomplete")
    ends = state["ends"]
    if ends:
        verdict = "full"
    elif "partial" in reasons:
        verdict = "partial"
    elif reasons == {"failed"}:
        verdict = "failed"
    elif reasons or record["guide"] is None:
        verdict = "unknown"
    else:
        verdict = "none"
    if state["foreign"]:
        record["wrong_guide"] = True
    if first_attempt is None or not ends or not attempt_paired:
        order = None
    else:
        order = min(ends) < first_attempt
        if not order:
            reasons.add("overlap_or_late")
    if first is None and (uncertain_run or record["ran"] is not False):
        ran = None
    else:
        ran = first is not None
    # A header alone must not leak into the new first-guide field.
    record["first_guide"] = name if ends and record["wrong_guide"] is False else None
    record.update(guide=True if ends else None if verdict == "unknown" else False,
                  read_state=verdict, read_attempt=state["attempted"], read_reasons=sorted(reasons),
                  read_length=state["length"], guide_first=order, ran=ran, report=verified_report,
                  run_reasons=sorted(run_reasons), read_end=min(ends, default=None),
                  first_attempt=first_attempt, run_start=first, run_end=finish)
    return record
