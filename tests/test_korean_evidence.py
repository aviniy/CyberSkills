"""Check order, identity, truth labels and privacy on synthetic execution events."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from korean_evidence import assess, installation
from korean_plan104 import study104
from korean_study import grade, restore, save_record


SKILLS = ROOT / "skills"
NAME = "autopsy-analysis"
BASE = SKILLS / NAME
PATH = BASE / "SKILL.md"
BODY = PATH.read_text("utf-8")
READ = f"Get-Content -LiteralPath '{PATH}' -Encoding UTF8 -Raw"
RUN = f"python -B '{BASE}/scripts/analyze_autopsy.py' '{BASE}/tests/fixtures/basic.csv'"
REPORT = '{"source": {}, "summary": {"confirmed": true}}'
DONE = {"type": "turn.completed"}


def pair(key, command, output, status="completed", code=0):
    item = dict(id=key, type="command_execution", command=command)
    return [{"type": "item.started", "item": dict(item, status="in_progress")},
            {"type": "item.completed", "item": dict(item, status=status, exit_code=code, aggregated_output=output)}]


def observe(*events, source=None):
    def verify(obj):
        if obj["summary"].get("confirmed") is not True:
            raise ValueError
    return assess(NAME, [*events, DONE], skills=SKILLS, cwd=ROOT, input_path=source, verify=verify)


class EvidenceTests(unittest.TestCase):
    def test_only_complete_guide_at_expected_path(self):
        for text in (BODY, BODY + "\n", "\ufeff" + BODY.replace("\n", "\r\n")):
            row = observe(*pair("a", READ, text))
            self.assertIs(row["guide"], True)
            self.assertEqual(row["read_state"], "full")
        for text in ("", "name: " + NAME, BODY[:100], BODY.replace(" ", "", 1),
                     BODY + "\n\n", "listing\n" + BODY, BODY + BODY, BODY[:-15] + "\ufffd"):
            self.assertIsNot(observe(*pair("a", READ, text))["guide"], True)

    def test_literal_windows_read_and_quoted_delimiters(self):
        for cmd in (f'cmd.exe /d /c type "{PATH}"',
                    f'''powershell.exe -Command "cmd.exe /d /c type '{PATH}'"''',
                    f'''pwsh -NoProfile -Command "{READ}"'''):
            self.assertTrue(observe(*pair("a", cmd, BODY))["guide"])
        with tempfile.TemporaryDirectory() as tmp:
            skills = Path(tmp) / "문서; with spaces"
            guide = skills / NAME / "SKILL.md"
            guide.parent.mkdir(parents=True)
            guide.write_bytes(BODY.encode())
            events = pair(1, f"Get-Content -LiteralPath '{guide}' -Raw", BODY)
            self.assertTrue(assess(NAME, events + [DONE], skills=skills, cwd=ROOT)["guide"])

    def test_unsupported_failed_and_nonread_commands(self):
        for cmd in [READ + "; Get-Location", READ + "\nGet-Location", READ + " | Select-Object -First 2",
                    f"Get-Content '{PATH}', '{PATH}'", f"Write-Output '{PATH}'",
                    f"Test-Path '{PATH}'", READ.replace(str(PATH), "$file"),
                    READ.replace("-Raw", "-TotalCount 2"), f"cmd /d /c echo '{PATH}'"]:
            self.assertIsNot(observe(*pair(1, cmd, BODY))["guide"], True)
        self.assertEqual(observe(*pair(1, READ, BODY, "failed", 1))["read_state"], "failed")
        self.assertIsNot(observe(*pair(1, READ, BODY, code=None))["guide"], True)
        self.assertIsNot(observe(*pair(1, READ, BODY, status="cancelled"))["guide"], True)
        self.assertIsNot(observe({"type": "turn.failed"}, *pair(1, READ, BODY))["guide"], True)

    def test_conflicts_and_unpaired_events(self):
        start, end = pair(1, READ, BODY)
        other = pair(1, "Get-Location", BODY)[0]
        for trace in ([end], [end, start], [other, end], [start, start, end], [start, end, end],
                      [start, pair(2, READ, BODY)[1]], [start, DONE, end]):
            self.assertIsNot(observe(*trace)["guide"], True)
        self.assertIsNot(observe(*pair(1, READ, BODY), pair(2, RUN, REPORT)[1])["ran"], True)

    def test_read_must_finish_before_first_execution(self):
        a, b = pair(1, READ, BODY)
        c, d = pair(2, RUN, REPORT)
        row = observe(a, b, c, d)
        self.assertTrue(row["guide_first"] and row["report"] and row["ran"])
        self.assertLess(row["read_end"], row["run_start"])
        for trace in ([a, c, b, d], [c, a, b, d], [c, d, a, b, *pair(3, RUN, REPORT)]):
            self.assertIs(observe(*trace)["guide_first"], False)
        row = observe(a, b, *pair(2, RUN, "{}"), *pair(3, RUN, REPORT))
        self.assertIsNot(row["report"], True)

    def test_late_retry_keeps_first_attempt(self):
        for earlier in (pair(1, RUN, "", "failed", 1), pair(1, RUN + " | ConvertFrom-Json", REPORT),
                        [pair(1, RUN, REPORT)[1]], pair(1, RUN + "; Get-Location", REPORT)):
            row = observe(*earlier, *pair(2, READ, BODY), *pair(3, RUN, REPORT))
            self.assertTrue(row["ran"] and row["report"])
            self.assertIsNot(row["guide_first"], True)
            self.assertLess(row["first_attempt"], row["read_end"])
        direct = f'''powershell -Command "cmd /d /c type '{BASE}/tests/fixtures/basic.csv'"'''
        row = observe(*pair(1, READ, BODY), *pair(2, direct, "input"), *pair(3, RUN, REPORT))
        self.assertTrue(row["direct"])

    def test_wrong_turn_and_early_answer(self):
        from unittest.mock import patch
        t = next(t for t in study104() if t.name == NAME and t.condition == "E")
        answer = {"type": "item.completed", "item": {"type": "agent_message", "text": "1개"}}
        read, run = pair(1, READ, BODY), pair(2, RUN, REPORT)
        start = {"type": "turn.started"}

        def replay(*items):
            stream = b"\n".join(json.dumps(e).encode() for e in [start, *items, DONE])
            with patch("korean_study.verify"):
                return grade(t, None, stream, evidence=(SKILLS, ROOT))

        self.assertTrue(replay(*read, *run, answer)["strict"])
        self.assertFalse(replay(*read, answer, *run)["strict"])
        self.assertFalse(replay(*read, start, *run, answer)["strict"])
        self.assertFalse(replay(*read, {"type": "turn.cancelled"}, *run, answer)["strict"])
        self.assertFalse(replay(*pair(1, READ, [BODY]), *run, answer)["strict"])

    def test_unrelated_installation_and_bad_input(self):
        other = ROOT / "unrelated" / NAME
        row = observe(*pair(1, READ.replace(str(BASE), str(other)), BODY))
        self.assertIs(row["wrong_guide"], True)
        self.assertIsNot(row["guide"], True)
        row = observe(*pair(1, READ, BODY), *pair(2, RUN.replace(str(BASE), str(other)), REPORT))
        self.assertIs(row["wrong_run"], True)
        self.assertIsNot(row["ran"], True)
        row = observe(*pair(1, READ, BODY), *pair(2, RUN, REPORT), source=ROOT / "provided.csv")
        self.assertIs(row["wrong_input"], True)
        self.assertIsNot(row["ran"], True)
        installation(SKILLS)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                installation(Path(tmp))

    def test_same_stream_and_redaction(self):
        t = next(t for t in study104() if t.name == NAME and t.condition == "E")
        answer = {"type": "item.completed", "item": {"type": "agent_message", "text": "1개"}}
        trace = [*pair(1, READ, BODY[:100]), answer, DONE]
        stream = b"\n".join(json.dumps(e).encode() for e in trace)
        old = grade(t, None, stream)
        new = grade(t, None, stream, evidence=(SKILLS, ROOT))
        self.assertTrue(old["guide"])
        self.assertEqual(new["legacy"]["guide"], old["guide"])
        self.assertEqual(new["read_state"], "partial")
        self.assertFalse(new["strict"])
        for private in (BODY[:100], str(ROOT), "1개", "Get-Content"):
            self.assertNotIn(private, str(new))

    def test_checkpoint_version_is_bound_to_the_question_plan(self):
        t = next(study104())
        row = dict(index=1, skill=t.name, group=t.group, condition=t.condition, variant=t.variant,
                   repeat=t.repeat, mode="live", study_id="new")
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            save_record(folder, row)
            self.assertEqual(restore(folder, [(1, t)], "live", "new"), ([row], []))
            for wrong in (None, "previous"):
                with self.assertRaises(ValueError):
                    restore(folder, [(1, t)], "live", wrong)


if __name__ == "__main__":
    unittest.main()
