"""Local tests only. No login, model requests or persistent config changes."""

from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import korean_study as study


class KoreanStudyTests(unittest.TestCase):
    def test_confirmation_uses_published_guide(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            rows = list(study.study())
            self.assertNotIn("### Windows", rows[0].guide)
            guided = next(t for t in rows if t.group == "comparison" and t.guided)
            guided.prepare(folder)
            self.assertEqual((folder / "AGENTS.md").read_text("utf-8"), study.PROJECT_GUIDE)
            self.assertIn("### Windows", guided.guide)

    def test_paired_groups_and_unseen_prompts(self):
        rows = list(study.study("D"))
        self.assertEqual(len(rows), 290)
        self.assertEqual(rows, list(study.study("D")))
        self.assertNotEqual(rows, list(study.study("D", seed=33)))
        self.assertEqual(Counter(t.group for t in rows), {
            "pilot": 80, "comparison": 120, "holdout": 60, "negative": 20, "file": 10})
        for start, end, conditions in ((0, 80, "ABCD"), (80, 200, "AD")):
            for i in range(start, end, len(conditions)):
                pair = rows[i:i + len(conditions)]
                self.assertEqual({t.condition for t in pair}, set(conditions))
                self.assertEqual(len({(t.name, t.question, t.repeat) for t in pair}), 1)
        self.assertEqual(set(study.EXTRA), set(study.SKILLS))
        self.assertEqual(len({t.question for t in rows[200:]}), 90)
        self.assertFalse({t.question for t in rows[200:]} & {t.question for t in rows[:80]})
        for name, cases in study.EXTRA.items():
            self.assertEqual(len(cases["holdout"]), 6)
            self.assertEqual(len(cases["negative"]), 2)
            self.assertEqual(cases["file"].count("{file}"), 1)
            for question in cases["holdout"]:
                self.assertRegex(question, "[가-힣]")
                self.assertNotRegex(question, r"(?i)[/\\$]|-analysis|SKILL\.md|basic\.|analyze_|CyberSkills|스킬|분석기")

    def test_exposure_checked_without_prompt_echo(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for t in list(study.study())[:4]:
                text = " ".join(name + "/SKILL.md" for name in study.SKILLS)
                if t.guided:
                    text += "\n" + t.guide
                if t.flags:
                    for name in study.SKILLS:
                        path = ROOT / "skills" / name / "SKILL.md"
                        text += "\n" + path.read_text("utf-8").splitlines()[2]
                with patch.object(subprocess, "run") as run:
                    run.return_value.stdout = json.dumps([{"text": text}]).encode()
                    result = study.check_exposure("codex", t, folder, {}, ROOT / "skills")
                    self.assertTrue(result["exposed"])
                    self.assertNotIn(t.question, str(result))
                    run.return_value.stdout = b"[]"
                    self.assertFalse(study.check_exposure("codex", t, folder, {}, ROOT / "skills")["exposed"])

    def test_supplied_files_change_the_answer(self):
        for t in list(study.study())[-10:]:
            with self.subTest(skill=t.name), study.workspace(t) as folder:
                path = t.prepare(folder)
                original = study.CASES[t.name]["expected"]
                self.assertTrue(any(original[key] != value for key, value in study.values(t).items()))
                self.assertTrue(study.dry_check(t, path)["reference"])
                self.assertEqual(path.name, t.filename)
                self.assertEqual(path.read_bytes(), study.alternate(t.name))
            self.assertFalse(folder.exists())

    def test_missing_evidence_and_negative_controls(self):
        row = next(t for t in study.study() if t.group == "negative")
        self.assertNotIn("ran", study.dry_check(row, None))
        done = b'{"type":"turn.completed"}'
        self.assertFalse(study.grade(row, None, done)["control_pass"])
        answer = b'{"type":"item.completed","item":{"type":"agent_message","phase":"final_answer","text":"OK"}}\n'
        self.assertTrue(study.grade(row, None, answer + done)["control_pass"])
        comment = answer.replace(b"final_answer", b"commentary")
        self.assertFalse(study.grade(row, None, comment + done)["control_pass"])
        self.assertFalse(study.grade(row, None, b'{"type":"turn.failed"}')["control_pass"])
        self.assertFalse(study.grade(row, None, done, interrupted=True)["control_pass"])
        event = {"type": "item.completed", "item": {
            "type": "command_execution", "status": "completed", "exit_code": 0,
            "command": "python -B scripts/analyze_autopsy.py tests/fixtures/basic.csv"}}
        record = study.grade(row, None, json.dumps(event).encode() + b"\n" + done)
        self.assertFalse(record["control_pass"])
        self.assertNotIn("command", record)

    def test_final_answer_independent_from_report(self):
        trial = next(t for t in study.study() if t.name == "wireshark-analysis")
        self.assertTrue(study.answer_match(trial, "TCP 패킷은 **2건**입니다."))
        self.assertFalse(study.answer_match(trial, "TCP 패킷은 1건입니다."))
        for text in ("총 3건 중 TCP 2건", "파일 위치는?", "2건이 아닙니다", ""):
            self.assertIsNone(study.answer_match(trial, text))
        self.assertIsNone(study.grade(trial, None, b'{"type":"turn.completed"}')["answer"])
        hashes = next(t for t in study.study() if t.name == "ftk-imager-analysis" and t.group == "file")
        self.assertTrue(study.answer_match(hashes, "MD5 일치, SHA-1 불일치"))
        self.assertFalse(study.answer_match(hashes, "두 값 모두 일치"))
        self.assertIsNone(study.answer_match(trial, "UDP는 2건입니다"))
        self.assertIsNone(study.answer_match(hashes, "MD5 일치하지 않습니다, SHA1 일치하지 않습니다"))

    def test_confirmation_content_evidence_cannot_replace_run_order(self):
        t = next(study.study())
        body = (ROOT / "skills" / t.name / "SKILL.md").read_text(encoding="utf-8")
        item = {"type": "command_execution", "command": "Get-Content SKILL.md; Get-ChildItem",
                "status": "completed", "exit_code": 0, "aggregated_output": body + "\r\nlisting"}
        output = json.dumps({"type": "item.completed", "item": item}).encode()
        record = study.grade(t, None, output + b'\n{"type":"turn.completed"}')
        self.assertTrue(record["guide_body"])
        self.assertFalse(record["strict"])
        self.assertNotIn(body, str(record))
        item["exit_code"] = 1
        self.assertFalse(study.output_checks(t, None, [{"type": "item.completed", "item": item}])["guide_body"])

    def test_stop_on_limit_preserves_partial_and_skips_attempted(self):
        selected = list(enumerate(study.study("D"), 1))[80:95]
        def failed(pair):
            index, t = pair
            return dict(index=index, group=t.group, condition=t.condition, skill=t.name, mode="live",
                        variant=t.variant, repeat=t.repeat, completed=False, limit=index == 81)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            save = lambda row: study.save_record(path, row)
            first = list(study.collect(selected, failed, 2, save))
            self.assertEqual(len(first), 2)
            self.assertEqual(study.restore(path, selected, "live"), (first, selected[2:]))
            with self.assertRaises(FileExistsError):
                save(first[0])
            with self.assertRaises(ValueError):
                study.restore(path, selected, "offline")
            remaining = list(study.collect(selected[2:], failed, 1))
            self.assertEqual(len(remaining), 4)
        record = study.grade(selected[0][1], None, b'{"type":"turn.failed","error":{"message":"usage limit"}}')
        self.assertTrue(record["limit"])
        self.assertNotIn("message", record)

    def test_scoring_denominators_and_minimum_per_tool(self):
        block = [dict(group=t.group, skill=t.name, condition="B", mode="live", exposed=True,
                      completed=True, guide=True, ran=True, strict=True,
                      wrong_input=False, wrong_run=False, wrong_guide=False)
                 for t in study.study() if t.group == "comparison" and t.condition == "B"]
        self.assertEqual(len(block), 60)
        block[0]["wrong_run"] = None
        self.assertFalse(study.passed(next(study.totals(block))))
        block[0]["wrong_run"] = False
        first = block[0]["skill"]
        next(row for row in block if row["skill"] == first)["guide"] = None
        self.assertTrue(study.passed(next(study.totals(block))))
        next(row for row in block if row["skill"] == first and row["guide"])["guide"] = False
        result = next(study.totals(block))
        self.assertEqual(result["guide"], 58)
        self.assertFalse(result["guide_95"])
        self.assertFalse(study.passed(result))
        offline = next(study.totals([dict(group="holdout", condition="B", mode="offline",
                                         exposed=True, reference=True)]))
        self.assertNotIn("guide", offline)
        self.assertNotIn("ran_95", offline)


if __name__ == "__main__":
    unittest.main()
