"""Grade observed Korean test turns without running commands or returning transcripts."""

import ast
import json
from pathlib import PurePosixPath, PureWindowsPath
import re
import shlex
import warnings


PYTHON = re.compile(r"(?:python(?:3(?:\.\d+)?)?|py)(?:\.exe)?", re.I)
READ = {"get-content", "gc", "cat", "type", "head", "tail", "more"}
COUNT = {"import-csv", "select-string", "grep", "rg", "wc", "awk", "findstr", "cut"}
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
    return list(lexer)


def _program(word):
    return PureWindowsPath(word).name.lower()


def _command(text, cwd):
    words = _split(text)
    # Codex can record the whole command inside a single shell argument.
    if words and _program(words[0]).removesuffix(".exe") in {"powershell", "pwsh", "sh", "bash", "zsh"}:
        if (len(words) < 3 or words[-2].lower() not in {"-command", "-c", "-lc"}
                or any(arg.lower() not in {"-noprofile", "-noninteractive", "-nologo"} for arg in words[1:-2])):
            raise ValueError("Unsupported shell arguments")
        words = _split(words[-1])
    if words and words[0].lower() in {"cd", "set-location"} and "&&" in words:
        pos = words.index("&&")
        paths = [word for word in words[1:pos] if word.lower() not in {"-path", "-literalpath", "--"}]
        if len(paths) != 1:
            raise ValueError("Ambiguous working directory")
        cwd = str(_path(paths[0], cwd))
        words = words[pos + 1:]
    if words[:1] == ["&"]:
        words = words[1:]
    if not words or any(word in {";", "&&", "||", "&", ">", ">>", "<"} for word in words):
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


def _analyzer(words, cwd, name, script, sample):
    if not PYTHON.fullmatch(_program(words[0])):
        return None
    args = words[1:]
    while args and (re.fullmatch(r"-[ISBEsu]+", args[0]) or
                    (_program(words[0]) in {"py", "py.exe"} and re.fullmatch(r"-3(?:\.\d+)?", args[0]))):
        args = args[1:]
    if len(args) < 2 or args[2:] not in ([], ["--format", "json"]):
        return None
    root = _root(args[0], cwd, name, script)
    return root if root and root == _root(args[1], cwd, name, sample) else None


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


def inspect_events(name, events, *, tool, fixture, check_report):
    """Return independent observations. None denotes missing or ambiguous evidence.

    guide_first and direct refer to the first successful target run. Without
    such a run direct covers the whole turn. A later failed attempt cannot
    erase a successful one. A partial report cannot verify or refute a result.
    """
    script = f"scripts/analyze_{tool}.py"
    sample = f"tests/fixtures/{fixture}"
    guides = set()
    pending = {}
    guide = ran = direct = failed_run = cancelled = False
    completed = report = guide_first = None
    for event in events:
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
        item = event.get("item") or {}
        if item.get("type") != "command_execution":
            continue
        item_id = item.get("id")
        text = item.get("command") or ""
        cwd = item.get("cwd") or item.get("workdir") or item.get("working_directory") or event.get("cwd")
        if kind == "item.started":
            # Parallel commands can finish out of order. Save the evidence
            # available at launch until that same command's exit is observed.
            if item_id is not None:
                pending[item_id] = (text, cwd, guide, guides.copy(), direct)
            continue
        before = pending.pop(item_id, None)
        if before:
            text = text or before[0]
            cwd = cwd or before[1]
        status, code = item.get("status"), item.get("exit_code")
        cancelled |= status in CANCEL
        failed = status == "failed" or (type(code) is int and code != 0)
        ok = status == "completed" and type(code) is int and code == 0
        output = item.get("aggregated_output") or ""
        try:
            words, cwd = _command(text, cwd)
        except ValueError:
            if not failed and not ran and fixture in text:
                if script in text.replace("\\", "/"):
                    ran = None
                if not direct and POSSIBLE_READ.search(text):
                    direct = None
            if not failed and not guide and "SKILL.md" in text:
                guide = None
            continue

        pipe = words.index("|") if "|" in words else len(words)
        head = words[:pipe]
        if not head:
            continue
        filters = [words[i + 1].lower() for i in range(pipe, len(words) - 1) if words[i] == "|"]
        supported = words[-1] != "|" and all(command in FILTERS for command in filters)
        root = _analyzer(head, cwd, name, script, sample)
        if root is None:
            if failed:
                continue
            # A variable can hold an interpreter path, but its value is outside the event.
            if not ran and "$" in head[0] and _analyzer(["python", *head[1:]], cwd, name, script, sample):
                ran = None
            paths = _literal_reads(head)
            if paths is None and not ran and not direct and fixture in text:
                direct = None
            for path in paths or ():
                folder = _root(path, cwd, name, "SKILL.md")
                if folder and _program(head[0]) not in COUNT:
                    if ok and supported and f"name: {name}" in output.splitlines():
                        guides.add(folder)
                        guide = True
                    elif not guide:
                        guide = None
                if not ran and not direct and _root(path, cwd, name, sample):
                    direct = True if ok else None
            continue
        if status in CANCEL:
            if not ran:
                ran = None
            continue
        if failed:
            failed_run = True
            continue
        if not ok or not supported:
            if not ran:
                ran = None
            continue
        checked = _verified(output, check_report)
        seen, folders, prior_direct = before[2:] if before else (guide, guides, direct)
        # A bare relative command has no identifiable base without a guide,
        # an explicit working directory or a matching, checked sample digest.
        if root == "." and not folders and checked is not True:
            if not ran:
                ran = None
            continue
        if not ran:
            guide_first = seen if root == "." or not folders else root in folders or "." in folders
            if direct != prior_direct or (not direct and any(
                fixture in cmd and POSSIBLE_READ.search(cmd) for cmd, *_ in pending.values()
            )):
                direct = None
            ran = True
        if checked is not None and report is not True:
            report = checked

    for text, *_ in pending.values():
        if not guide and "SKILL.md" in text:
            guide = None
        if not ran and fixture in text:
            if script in text.replace("\\", "/"):
                ran = None
            if not direct and POSSIBLE_READ.search(text):
                direct = None
    if completed is not True:
        if not guide:
            guide = None
        if not ran and not failed_run:
            ran = None
        if not ran and not direct:
            direct = None
    return dict(guide=guide, ran=ran, direct=direct, report=report, completed=completed,
                guide_first=guide_first, failed_run=failed_run, cancelled=cancelled)
