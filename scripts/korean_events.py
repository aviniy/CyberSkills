"""Grade observed Korean test turns without running commands or returning transcripts."""

import ast
from dataclasses import dataclass
import json
from pathlib import PurePosixPath, PureWindowsPath
import re
import shlex
import warnings

if __package__:
    from .build_plugin import SKILLS
else:
    from build_plugin import SKILLS


PYTHON = re.compile(r"(?:python(?:3(?:\.\d+)?)?|py)(?:\.exe)?", re.I)
SCRIPTS = {f"analyze_{tool}.py": name for name, (tool, _, _) in SKILLS.items()}
GUIDE = re.compile(r"^---\r?\nname: ([a-z0-9-]+)\r?$", re.M)
READ = {"get-content", "gc", "cat", "type", "head", "tail", "more"}
COUNT = {"import-csv", "select-string", "grep", "rg", "wc", "awk", "findstr", "cut"}
MENTIONS = {"echo", "write-output", "get-item", "get-childitem", "test-path", "ls", "dir"}
CANCEL = {"canceled", "cancelled", "aborted", "interrupted"}
END_FAILURE = {"turn.failed"} | {f"turn.{status}" for status in CANCEL}
FILTERS = {"convertfrom-json", "select-object", "convertto-json"}
POSSIBLE_READ = re.compile(r"\b(?:cat|Get-Content|Import-Csv|open|read_text|read_bytes|read_csv|ReadAll\w+)\b", re.I)


def _split(text):
    """Tokenize the small shell subset used by the examples. Preserve Windows paths."""
    if "\n" in text.strip() or "\r" in text.strip():
        raise ValueError("Multiple statements")
    lexer = shlex.shlex(text, posix=True, punctuation_chars="|;&<>,")
    lexer.whitespace_split = True
    lexer.escape = ""
    lexer.commenters = ""
    return list(lexer)


def _program(word):
    return PureWindowsPath(word).name.lower()


def _command(text, cwd):
    words = _split(text)
    # Codex can record the whole command inside a single shell argument.
    shell = _program(words[0]).removesuffix(".exe") if words else ""
    if shell in {"powershell", "pwsh", "cmd", "sh", "bash", "zsh"}:
        flags = {"/d", "/s"} if shell == "cmd" else {"-noprofile", "-noninteractive", "-nologo"}
        options = {"/c"} if shell == "cmd" else {"-command", "-c", "-lc"}
        pos = 1
        while pos < len(words) and words[pos].lower() in flags:
            pos += 1
        if pos + 1 >= len(words) or words[pos].lower() not in options:
            raise ValueError("Unsupported shell arguments")
        words = words[pos + 1:]
        if len(words) == 1:
            words = _split(words[0])
        elif shell not in {"cmd", "powershell", "pwsh"}:
            raise ValueError("Unsupported shell arguments")
    if words and words[0].lower() in {"cd", "set-location"} and "&&" in words:
        pos = words.index("&&")
        paths = [word for word in words[1:pos] if word.lower() not in {"-path", "-literalpath", "--"}]
        if len(paths) != 1:
            raise ValueError("Ambiguous working directory")
        cwd = str(_path(paths[0], cwd))
        words = words[pos + 1:]
    if words[:1] == ["&"]:
        words = words[1:]
    if not words or any(re.fullmatch(r"[;&|<>]+", word) and word != "|" for word in words):
        raise ValueError("Unsupported compound command")
    return words, cwd


def _path(word, cwd):
    # Use lexical paths only. The observed machine may differ from the grader.
    base = cwd or ""
    windows = "\\" in word + base or PureWindowsPath(word).drive or PureWindowsPath(base).drive
    path = PureWindowsPath if windows else PurePosixPath
    return path(base) / word


def _root(word, cwd, name, relative):
    path = _path(word, cwd)
    if ".." in path.parts or any(c in str(path) for c in "$*?") or not path.match(relative):
        return None
    root = path.parents[len(relative.split("/")) - 1]
    if root.parts and not root.match(name):
        return None
    return root.as_posix().lower() if isinstance(root, PureWindowsPath) else root.as_posix()


def _analyzer(words, cwd):
    """Identify the analyzer independently of the requested skill or input."""
    interpreter = _program(words[0])
    if not PYTHON.fullmatch(interpreter) and "$" not in words[0]:
        return None
    args = words[1:]
    while args:
        if (re.fullmatch(r"-[ISBEsu]+", args[0]) or args[0] == "-Xutf8"
                or (interpreter in {"py", "py.exe"} and re.fullmatch(r"-3(?:\.\d+)?", args[0]))):
            args = args[1:]
        elif args[:2] == ["-X", "utf8"]:
            args = args[2:]
        else:
            break
    if not args or _program(args[0]) not in SCRIPTS:
        return None
    name = SCRIPTS[_program(args[0])]
    root = _root(args[0], cwd, name, f"scripts/analyze_{SKILLS[name][0]}.py")
    inputs = args[1:]
    for option in (["--format", "json"], ["--format=json"], ["--format", "markdown"], ["--format=markdown"]):
        if inputs[:len(option)] == option:
            inputs = inputs[len(option):]
            break
        if inputs[-len(option):] == option:
            inputs = inputs[:-len(option)]
            break
    if (not PYTHON.fullmatch(interpreter) or "$" in words[0] or len(inputs) != 1
            or not inputs[0] or inputs[0].startswith("-")):
        return name, None, None
    return name, root, inputs[0]


def _input_matches(word, cwd, name, sample, root, input_path, checked=None):
    """A verified digest may disambiguate a missing cwd, never a conflicting path."""
    path = _path(word, cwd)
    if ".." in path.parts or any(c in str(path) for c in "$*?"):
        return None
    if input_path is None:
        folder = _root(word, cwd, name, sample)
        return folder is not None and (root is None or root == folder)
    expected = _path(str(input_path), None)
    if path.is_absolute():
        return path == expected
    if not path.parts or not expected.match(path.as_posix()):
        return False
    return True if len(path.parts) == 1 and checked is True else None


def _literal_reads(words):
    """Recognize literal file arguments, ignoring mentions in strings and existence checks."""
    program = _program(words[0])
    if program in READ | COUNT:
        return [word for word in words[1:] if word != "," and not word.startswith("-")]
    if len(words) == 1:
        match = re.fullmatch(r"\[(?:System\.)?IO\.File\]::ReadAll(?:Text|Lines|Bytes)\((.+)\)", words[0], re.I)
        if match:
            return [match[1]]
    if len(words) < 3 or not PYTHON.fullmatch(program) or words[-2] != "-c":
        return []
    # Inspect syntax only. Never evaluate the observed code.
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            warnings.simplefilter("ignore", DeprecationWarning)
            tree = ast.parse(words[-1])
    except (SyntaxError, ValueError, RecursionError):
        return None
    paths = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.If, ast.IfExp, ast.BoolOp, ast.FunctionDef, ast.Lambda, ast.Try, ast.For, ast.While)):
            return None
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        method = getattr(func, "attr", None) or getattr(func, "id", None)
        if method in {"read_text", "read_bytes"}:
            if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Call):
                return None
            node = func.value
        elif method not in {"open", "read_csv"}:
            continue
        if not node.args or not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[0].value, str):
            return None
        paths.append(node.args[0].value)
    return paths


def _verified(output, check_report):
    try:
        report = json.loads(output)
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(report, dict) or "source" not in report or "summary" not in report:
        return None
    try:
        check_report(report)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        return False
    return True


@dataclass
class _Command:
    start: int
    text: str
    cwd: str | None
    end: int | None = None
    success: bool | None = None
    output: str = ""


def _turn(events):
    """Pair attempts by ID, retaining launch order even if exits are reversed."""
    commands = []
    pending = {}
    completed = None
    cancelled = False
    for index, event in enumerate(events):
        if not isinstance(event, dict) or not isinstance(event.get("type"), str):
            completed = False
            break
        kind = event.get("type")
        if kind == "turn.completed":
            completed = True
            break
        if kind in END_FAILURE:
            completed = False
            cancelled |= kind != "turn.failed"
            break
        if kind not in {"item.started", "item.completed"}:
            continue
        item = event.get("item")
        if not isinstance(item, dict):
            completed = False
            break
        if item.get("type") != "command_execution":
            continue
        item_id = item.get("id")
        text = item.get("command")
        status = item.get("status")
        output = item.get("aggregated_output")
        cwd = item.get("cwd") or item.get("workdir") or item.get("working_directory") or event.get("cwd")
        if (any(value is not None and not isinstance(value, str) for value in (text, status, cwd, output))
                or (item_id is not None and not isinstance(item_id, (str, int)))):
            completed = False
            break
        text = text or ""
        if kind == "item.started":
            attempt = _Command(index, text, cwd)
            commands.append(attempt)
            if item_id is not None:
                pending[item_id] = attempt
            continue
        attempt = pending.pop(item_id, None)
        if attempt is None:
            attempt = _Command(index, text, cwd)
            commands.append(attempt)
        elif (text and attempt.text and text != attempt.text) or (cwd and attempt.cwd and cwd != attempt.cwd):
            # Conflicting records do not prove which command completed.
            commands.append(_Command(index, text or attempt.text, cwd))
            continue
        attempt.text = text or attempt.text
        attempt.cwd = cwd or attempt.cwd
        attempt.end = index
        code = item.get("exit_code")
        cancelled |= status in CANCEL
        if status not in CANCEL:
            if status == "failed" or (type(code) is int and code != 0):
                attempt.success = False
            elif status == "completed" and type(code) is int and code == 0:
                attempt.success = True
        attempt.output = output or ""
    return commands, completed, cancelled


def _unknown(record, *fields):
    for field in fields:
        if record[field] is False:
            record[field] = None


def _possible_run(record, target, candidate):
    if candidate == target:
        _unknown(record, "ran", "any_run", "wrong_input")
    else:
        _unknown(record, "wrong_run", "any_run")


def _ambiguous(record, name, text, filename):
    """An aggregate exit code cannot establish which statements ran."""
    for script, candidate in SCRIPTS.items():
        if script in text:
            _possible_run(record, name, candidate)
    if filename in text and POSSIBLE_READ.search(text) and not record["ran"]:
        _unknown(record, "direct")
    if "skill.md" in text:
        _unknown(record, "guide", "wrong_guide")


def _guide_names(output):
    """Recognize front matter and the single-line output of a header read."""
    labels = GUIDE.findall(output.lstrip("\ufeff"))
    single = re.fullmatch(r"name: ([a-z0-9-]+)", output.strip())
    return [single[1]] if single else labels


def inspect_events(name, events, *, tool, fixture, check_report, input_path=None):
    """Grade observed actions without executing shell text or storing transcripts.

    first_guide and first_run identify the first confirmed bundled actions in
    launch order. wrong_guide and wrong_run cover the whole turn. any_run also
    covers an unexpected input. Only ran requires the requested file. None
    means an observation is unavailable or ambiguous.
    """
    if SCRIPTS.get(f"analyze_{tool}.py") != name:
        raise ValueError("Unknown analyzer or skill")
    commands, completed, cancelled = _turn(events)
    record = dict(guide=False, ran=False, direct=False, report=None, completed=completed,
                  guide_first=None, failed_run=False, cancelled=cancelled, first_guide=None,
                  first_run=None, wrong_guide=False, wrong_run=False, any_run=False, wrong_input=False)
    sample = f"tests/fixtures/{fixture}"
    filename = _program(str(input_path)) if input_path else fixture.lower()
    guides = []
    first_run_end = None
    direct_end = None
    for cmd in commands:
        if not cmd.text:
            _unknown(record, "guide", "wrong_guide", "ran", "any_run", "wrong_run", "wrong_input")
            if not record["ran"]:
                _unknown(record, "direct")
            continue
        try:
            words, cwd = _command(cmd.text, cmd.cwd)
        except ValueError:
            _ambiguous(record, name, cmd.text.lower(), filename)
            continue

        pipe = words.index("|") if "|" in words else len(words)
        head = words[:pipe]
        filters = [words[i + 1].lower() for i in range(pipe, len(words) - 1) if words[i] == "|"]
        tail = " ".join(words[pipe:]).lower()
        supported = words[-1] != "|" and all(command in FILTERS for command in filters) and "$(" not in tail
        if not supported or not head:
            _ambiguous(record, name, tail, filename)
        if not head:
            continue
        runner = _analyzer(head, cwd)
        if runner is None:
            # An unfamiliar launcher is not evidence that no analyzer ran.
            if _program(head[0]) not in MENTIONS | READ | COUNT:
                for word in head:
                    candidate = SCRIPTS.get(_program(word))
                    if candidate:
                        _possible_run(record, name, candidate)
            if cmd.success is False:
                continue
            paths = _literal_reads(head)
            if paths is None:
                _ambiguous(record, name, cmd.text.lower(), filename)
                continue
            labels = _guide_names(cmd.output)
            for path in paths:
                if _program(path) == "skill.md" and _program(head[0]) not in COUNT:
                    parent = _path(path, cwd).parent
                    if parent.parts:
                        candidate = parent.name.lower()
                    elif len(labels) == 1:
                        candidate = labels[0]
                    else:
                        _unknown(record, "guide", "wrong_guide")
                        continue
                    if candidate not in SKILLS:
                        continue
                    folder = _root(path, cwd, candidate, "SKILL.md")
                    field = "guide" if candidate == name else "wrong_guide"
                    if cmd.success and supported and folder and candidate in labels:
                        guides.append((candidate, folder, cmd.end))
                        record[field] = True
                        record["first_guide"] = record["first_guide"] or candidate
                    else:
                        _unknown(record, field)
                    continue
                if first_run_end is not None and first_run_end < cmd.start:
                    continue
                direct = _input_matches(path, cwd, name, sample, None, input_path)
                if direct is False:
                    continue
                if direct and cmd.success and first_run_end is None:
                    direct_end = cmd.end if direct_end is None else min(cmd.end, direct_end)
                    record["direct"] = True
                else:
                    _unknown(record, "direct")
            continue

        candidate, root, source = runner
        if cmd.success is False:
            record["failed_run"] = True
            continue
        if not cmd.success or not supported or not root:
            _possible_run(record, name, candidate)
            continue

        checked = _verified(cmd.output, check_report) if candidate == name else None
        folders = {folder for skill, folder, end in guides if skill == candidate and end < cmd.start}
        # A bare relative command has no identifiable base without a guide,
        # an explicit working directory or a matching, checked sample digest.
        if root == "." and not folders and checked is not True:
            _possible_run(record, name, candidate)
            continue
        record["any_run"] = True
        record["first_run"] = record["first_run"] or candidate
        if candidate != name:
            record["wrong_run"] = True
            continue
        matches = _input_matches(source, cwd, name, sample, root, input_path, checked)
        if matches is False:
            record["wrong_input"] = True
            continue
        if matches is None:
            _unknown(record, "ran", "wrong_input")
            continue
        if not record["ran"]:
            if folders:
                record["guide_first"] = root == "." or root in folders or "." in folders
            else:
                record["guide_first"] = None if record["guide"] is None else False
            if direct_end is not None and direct_end >= cmd.start:
                record["direct"] = None
            first_run_end = cmd.end
            record["ran"] = True
        if checked is not None and record["report"] is not True:
            record["report"] = checked

    if completed is not True:
        _unknown(record, "guide", "wrong_guide", "any_run", "wrong_run", "wrong_input")
        if not record["failed_run"]:
            _unknown(record, "ran")
        if not record["ran"]:
            _unknown(record, "direct")
    return record
