"""Calibrate guide reads offline. Run this file with --real-shells for Windows reads."""

from collections import Counter
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from build_plugin import SKILLS, read_source
from korean_evidence import assess
from verify_korean import measure


REAL = __name__ == "__main__" and "--real-shells" in sys.argv
SKILL_ROOT = ROOT / "skills"


def events(command, output):
    item = dict(type="command_execution", id="read", command=command, cwd=str(ROOT))
    return [
        {"type": "turn.started"},
        {"type": "item.started", "item": dict(item, status="in_progress")},
        {"type": "item.completed", "item": dict(item, status="completed", exit_code=0,
                                                aggregated_output=output)},
        {"type": "turn.completed"},
    ]


def read_command(path):
    quoted = str(path).replace("'", "''")
    return f"Get-Content -LiteralPath '{quoted}'"


def guides():
    for name in sorted(SKILLS):
        content = read_source(ROOT, f"skills/{name}/SKILL.md").decode("utf-8-sig")
        yield name, SKILL_ROOT / name / "SKILL.md", content


class KoreanCalibrationTests(unittest.TestCase):
    def check_case(self, name, command, output, expected, counts):
        trace = events(command, output)
        old = measure(name, trace)["guide"]
        current = assess(name, trace, skills=SKILL_ROOT, cwd=ROOT)["guide"]
        counts["cases"] += 1
        counts["eligible"] += expected
        counts["legacy_confirmed"] += old is True
        counts["confirmed"] += current is True
        counts["unknown"] += current is None
        counts["false_positive"] += current is True and not expected
        counts["missed"] += expected and current is not True
        self.assertIs(current is True, expected)

    def test_synthetic_reads(self):
        counts = Counter()
        for name, path, content in guides():
            wrong = ROOT / "other" / name / "SKILL.md"
            cases = [
                ("variable", "Get-Content -Raw -LiteralPath $path", content),
                ("wrong_root", read_command(wrong) + " -Raw", content),
                ("broken_newlines", read_command(path) + " -Encoding UTF8 -Raw",
                 content.replace("\n", "\r\r\n")),
            ]
            for case, command, output in cases:
                with self.subTest(skill=name, case=case):
                    self.check_case(name, command, output, False, counts)
        if REAL:
            print(json.dumps(dict(group="synthetic", **counts)))
        self.assertEqual(counts["cases"], 30)

    @unittest.skipUnless(REAL and sys.platform == "win32", "Opt in on Windows with --real-shells")
    def test_windows_reads(self):
        pwsh, legacy = shutil.which("pwsh.exe"), shutil.which("powershell.exe")
        if not pwsh or not legacy:
            self.skipTest("PowerShell 7 and Windows PowerShell 5.1 required")
        counts = Counter()
        for name, path, content in guides():
            read = read_command(path)
            utf8 = read + " -Encoding UTF8 -Raw"
            default = read + " -Raw"
            extra = "; Get-Location | Out-Null"
            cases = [
                ("utf8", pwsh, utf8),
                ("compound", pwsh, utf8 + extra),
                ("header", pwsh, read + " -Encoding UTF8 -TotalCount 2"),
                ("legacy_default", legacy, default),
                ("legacy_utf8", legacy, utf8),
                ("legacy_default_compound", legacy, default + extra),
                ("legacy_utf8_compound", legacy, utf8 + extra),
            ]
            for case, shell, command in cases:
                with self.subTest(skill=name, case=case):
                    result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", command],
                                            cwd=ROOT, capture_output=True, timeout=20)
                    self.assertEqual(result.returncode, 0)
                    self.assertFalse(bool(result.stderr))
                    output = result.stdout.decode("utf-8", errors="replace")
                    normalized = output.removeprefix("\ufeff").replace("\r\n", "\n")
                    full = normalized in (content, content + "\n")
                    if case == "header":
                        self.assertEqual(normalized.splitlines(), content.splitlines()[:2])
                    elif "default" not in case:
                        self.assertTrue(full)
                    # A combined status cannot establish the success of an individual read.
                    eligible = full and not case.endswith("compound")
                    counts["full_output"] += full
                    counts["full_but_compound"] += full and not eligible
                    self.check_case(name, command, output, eligible, counts)
        print(json.dumps(dict(group="windows", **counts)))
        self.assertEqual(counts["cases"], 70)


if __name__ == "__main__":
    if REAL:
        sys.argv.remove("--real-shells")
    unittest.main()
