"""Verify the 1.0.4 trial plan without contacting a model."""

from collections import Counter
from pathlib import Path
import re
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from korean_plan104 import HOLDOUT104, study104
from korean_study import CASES, comparisons, study


class KoreanPlan104Tests(unittest.TestCase):
    def test_balanced_blocks_and_fixed_order(self):
        rows = list(study104())
        self.assertEqual(rows, list(study104(seed=104)))
        self.assertNotEqual(rows, list(study104(seed=105)))
        self.assertEqual(len(rows), 290)
        for start, end, group, conditions, per_skill in (
                (0, 20, "pilot", "DE", 1), (20, 200, "comparison", "ADE", 6),
                (200, 260, "holdout", "E", 6), (260, 280, "negative", "E", 2),
                (280, 290, "file", "E", 1)):
            block = rows[start:end]
            self.assertEqual({t.group for t in block}, {group})
            self.assertEqual(Counter((t.name, t.condition) for t in block),
                             {(name, condition): per_skill for name in CASES for condition in conditions})
            for i in range(0, len(block), len(conditions)):
                matched = block[i:i + len(conditions)]
                self.assertEqual({t.condition for t in matched}, set(conditions))
                self.assertEqual(len({(t.name, t.variant, t.repeat, t.question) for t in matched}), 1)

        def questions(trials, key):
            return Counter((t.name, t.variant, t.repeat, t.question) for t in trials
                           if t.group == "comparison" and t.condition == key)

        old = list(study("D"))
        for condition in ("A", "D", "E"):
            self.assertEqual(questions(rows, condition), questions(old, "D"))
        self.assertEqual({(t.name, t.question) for t in rows[260:]},
                         {(t.name, t.question) for t in old[260:]})

    def test_holdout_is_fresh_and_contains_no_invocation_hints(self):
        def normalize(text):
            return re.sub(r"[\W_]", "", text.casefold())

        old = {normalize(t.question) for t in study("D")}
        old.update(normalize(c["prompt"]) for c in CASES.values())
        fresh = set()
        self.assertEqual(set(HOLDOUT104), set(CASES))
        for trial in study104():
            if trial.group != "holdout":
                continue
            question = trial.question
            self.assertEqual(question, HOLDOUT104[trial.name][trial.variant])
            self.assertRegex(question, "[가-힣]")
            self.assertRegex(question, "예제|샘플")
            self.assertNotRegex(question, r"(?i)[/\\${}]|-analysis|SKILL\.md|basic\.|analyze_|CyberSkills|스킬|분석기")
            fresh.add(normalize(question))
        self.assertEqual(len(fresh), 60)
        self.assertFalse(old & fresh)

    def test_same_event_and_matched_prompt_deltas(self):
        records = [dict(group=t.group, condition=t.condition, mode="live", skill=t.name,
                        variant=t.variant, repeat=t.repeat, guide=t.condition == "E", ran=True,
                        strict=None, legacy=dict(guide=False, ran=True, strict=True))
                   for t in study104() if t.group in ("comparison", "holdout")]
        result = list(comparisons(reversed(records)))
        self.assertEqual(len(result), 6)
        effect = next(item for item in result if item["baseline"] == "D")
        self.assertEqual(effect["guide"]["gained"], 60)
        self.assertEqual(effect["ran"]["both"], 60)
        self.assertEqual(effect["strict"]["neither"], 60)
        self.assertEqual(next(item for item in result if item["group"] == "holdout")["strict"]["lost"], 60)
        self.assertFalse(list(comparisons(records[:30])))
        with self.assertRaises(ValueError):
            list(comparisons(records + [records[0]]))

    def test_only_the_guidance_changes_between_d_and_e(self):
        previous = (ROOT / "docs/korean-project-guide-1.0.3.md").read_text("utf-8")
        proposed = (ROOT / "docs/korean-project-guide.md").read_text("utf-8")
        self.assertNotEqual(previous, proposed)
        self.assertIn("Get-Content -LiteralPath", proposed)
        self.assertIn("-Encoding UTF8 -Raw", proposed)
        pilot = (ROOT / "docs/korean-project-guide-pilot-1.0.4.md").read_text("utf-8")
        self.assertNotIn("cmd.exe", pilot)
        self.assertIn("cmd.exe /d /c type", proposed)
        self.assertIn("### Windows", previous)
        self.assertEqual(next(t.guide for t in study("D") if t.group == "comparison"), previous)
        for t in study104():
            self.assertEqual(t.guided, t.condition != "A")
            self.assertEqual(t.flags, ["--disable", "omit_skill_descriptions"] if t.guided else [])
            if t.guided:
                candidate = pilot if t.group == "pilot" else proposed
                self.assertEqual(t.guide, previous if t.condition == "D" else candidate)

        for t in list(study104())[20:23]:
            with tempfile.TemporaryDirectory() as tmp:
                t.prepare(Path(tmp))
                guide = Path(tmp) / "AGENTS.md"
                self.assertEqual(guide.exists(), t.guided)
                if t.guided:
                    self.assertEqual(guide.read_text("utf-8"), t.guide)


if __name__ == "__main__":
    unittest.main()
