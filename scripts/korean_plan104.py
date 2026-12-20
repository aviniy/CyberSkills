"""Paired Korean requests for the 1.0.4 study. Planning uses no model calls."""

import json
import random

from build_plugin import ROOT
from korean_study import EXTRA, PROJECT_GUIDE as GUIDE103, Trial
from verify_korean import CASES, PROJECT_GUIDE as GUIDE104, plan


HOLDOUT104 = json.loads((ROOT / "tests/korean_holdout_104.json").read_bytes())
PILOT_GUIDE = (ROOT / "docs/korean-project-guide-pilot-1.0.4.md").read_text(encoding="utf-8")


class Trial104(Trial):
    @property
    def guided(self):
        return self.condition in ("D", "E")

    @property
    def guide(self):
        if self.condition == "D":
            return GUIDE103
        return PILOT_GUIDE if self.group == "pilot" else GUIDE104

    @property
    def flags(self):
        return ["--disable", "omit_skill_descriptions"] if self.guided else []


def study104(seed=104):
    """Use identical requests within each block and reserve fresh wording for E."""
    rng = random.Random(seed)
    names = sorted(CASES)
    if set(HOLDOUT104) != set(names) or any(len(rows) != 6 for rows in HOLDOUT104.values()):
        raise ValueError("Expected six new requests per skill")

    # One short question per tool tests both guidance variants before confirmation.
    for name in rng.sample(names, len(names)):
        variant = rng.randrange(len(CASES[name]["short"]))
        question = CASES[name]["short"][variant]
        for condition in rng.sample("DE", 2):
            yield Trial104("pilot", condition, name, variant, 1, question)

    for name, variant, repeat, question in plan(short=True, seed=seed, repeat=3):
        for condition in rng.sample("ADE", 3):
            yield Trial104("comparison", condition, name, variant, repeat, question)

    # Keep the original negative and alternate-file controls comparable across releases.
    for group in ("holdout", "negative", "file"):
        rows = []
        for name in names:
            if group == "holdout":
                questions = HOLDOUT104[name]
            elif group == "negative":
                questions = EXTRA[name]["negative"]
            else:
                questions = [EXTRA[name]["file"]]
            for variant, question in enumerate(questions):
                rows.append(Trial104(group, "E", name, variant, 1, question))
        rng.shuffle(rows)
        yield from rows
