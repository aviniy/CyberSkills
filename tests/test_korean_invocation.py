"""Exercise Korean prompts, the documented commands and conservative grading without a model."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import verify_korean as korean


def completed(command, output="", exit_code=0):
    return {"type": "item.completed", "item": {
        "type": "command_execution", "status": "completed" if not exit_code else "failed",
        "command": command, "aggregated_output": output, "exit_code": exit_code,
    }}


DONE = {"type": "turn.completed"}


class KoreanInvocationTests(unittest.TestCase):
    def test_each_prompt_has_a_working_example(self):
        self.assertEqual(set(korean.CASES), set(korean.SKILLS))
        self.assertEqual(len({c["prompt"] for c in korean.CASES.values()}), 10)
        for name, case in korean.CASES.items():
            with self.subTest(skill=name):
                prompt = case["prompt"]
                self.assertRegex(prompt, "[가-힣]")
                self.assertNotRegex(prompt, r"(?i)[/\\$]|-analysis|SKILL\.md|analyze_|basic\.|CyberSkills")
                self.assertTrue(case["expected"])
                folder = ROOT / "skills" / name
                text = (folder / "SKILL.md").read_text(encoding="utf-8")
                header, body = text.split("\n---\n", 1)
                self.assertRegex(header, r"description: .*[가-힣].*분석기.*먼저")
                self.assertIn("Run the analyzer first", body.split("```text", 1)[0])
                # Validate arguments against the allowlist before executing anything from a guide.
                tool, _, fixtures = korean.SKILLS[name]
                self.assertIn(case["fixture"], fixtures.split())
                command = body.split("```text\n", 1)[1].splitlines()[0]
                args = ["-B", f"scripts/analyze_{tool}.py", "tests/fixtures/" + case["fixture"]]
                self.assertEqual(command.split(), ["python", *args])
                result = subprocess.check_output([sys.executable, "-I", "-S", *args], cwd=folder, timeout=30)
                report = json.loads(result)
                korean.check_report(name, report)
                # Replay a successful command pair with real local output.
                read = completed("cat SKILL.md", text)
                run = completed(command, result.decode("utf-8"))
                self.assertEqual(korean.evaluate(name, [read, run, DONE]), "ok")
                self.assertNotEqual(korean.evaluate(name, [run, read, DONE]), "ok")
                self.assertNotEqual(korean.evaluate(name, [read, run]), "ok")
                direct = completed("Get-Content tests/fixtures/" + case["fixture"])
                self.assertNotEqual(korean.evaluate(name, [read, direct, run, DONE]), "ok")
                mention = completed("echo " + command, result.decode("utf-8"))
                self.assertNotEqual(korean.evaluate(name, [read, mention, DONE]), "ok")

    def test_direct_count_or_mention_cannot_pass(self):
        for name in ("autopsy-analysis", "burp-suite-analysis", "owasp-zap-analysis", "volatility3-analysis"):
            with self.subTest(skill=name):
                case = korean.CASES[name]
                read = completed("Get-Content SKILL.md", f"name: {name}\r\n")
                raw = completed("Get-Content tests/fixtures/" + case["fixture"], str(case["expected"]))
                message = {"type": "item.completed", "item": {"type": "agent_message", "text": name}}
                self.assertNotEqual(korean.evaluate(name, [read, message, DONE]), "ok")
                self.assertNotEqual(korean.evaluate(name, [read, raw, DONE]), "ok")

    def test_failed_command_wrong_source_and_wrong_result(self):
        name = "autopsy-analysis"
        read = completed("Get-Content SKILL.md", f"name: {name}\n")
        command = r"python -B scripts\analyze_autopsy.py tests\fixtures\basic.csv"
        report = {"source": {"filename": "basic.csv", "sha256": "invalid"},
                  "summary": {"deletion": {"marked": 1}}}
        for run in (completed(command, exit_code=2), completed(command, json.dumps(report)),
                    completed(command, "1"), completed("Get-Content scripts/analyze_autopsy.py")):
            self.assertNotEqual(korean.evaluate(name, [read, run, DONE]), "ok")
        with self.assertRaises(ValueError):
            korean.check_report(name, report)
        fixture = ROOT / "skills" / name / "tests/fixtures/basic.csv"
        report["source"]["sha256"] = sha256(fixture.read_bytes()).hexdigest()
        report["summary"]["deletion"]["marked"] = 0
        with self.assertRaises(ValueError):
            korean.check_report(name, report)

    def test_live_runner_only_supplies_the_natural_question(self):
        name = "autopsy-analysis"
        with patch.object(korean.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stdout=b'{"type":"turn.completed"}\n')
            self.assertNotEqual(korean.run_case("codex", name), "ok")
            args, kwargs = run.call_args
            self.assertEqual(kwargs["input"].decode(), korean.CASES[name]["prompt"])
            self.assertIn("--ephemeral", args[0])
            self.assertIn("read-only", args[0])
            self.assertNotIn(name, " ".join(args[0]))
            self.assertNotIn("features.omit_skill_descriptions=false", args[0])
            korean.run_case("codex", name, descriptions=True, prefix=korean.CLARIFICATION)
            args, kwargs = run.call_args
            self.assertIn("features.omit_skill_descriptions=false", args[0])
            self.assertEqual(kwargs["input"].decode(), korean.CLARIFICATION + korean.CASES[name]["prompt"])
            self.assertNotIn(name, kwargs["input"].decode())
            korean.run_case("codex", name, prefix=korean.ANALYZER_FIRST)
            self.assertEqual(run.call_args.kwargs["input"].decode(),
                             korean.ANALYZER_FIRST + korean.CASES[name]["prompt"])

    def test_packaged_text_matches_a_windows_checkout_but_other_content_fails(self):
        name = "autopsy-analysis"
        source = {"filename": "basic.csv", "sha256": sha256(b"sample\n").hexdigest()}
        report = {"source": source, "summary": {"deletion": {"marked": 1}}}
        with patch.object(Path, "read_bytes", return_value=b"sample\r\n"):
            korean.check_report(name, report)
        with patch.object(Path, "read_bytes", return_value=b"different\r\n"):
            with self.assertRaises(ValueError):
                korean.check_report(name, report)

    def test_question_previews_are_offline_and_never_name_skills_in_prompt(self):
        for flag, prefix in (([], ""), (["--clarified"], korean.CLARIFICATION),
                             (["--analyzer-first"], korean.ANALYZER_FIRST)):
            output = subprocess.check_output(
                [sys.executable, "-S", "-B", str(ROOT / "scripts/verify_korean.py"), *flag],
                timeout=15,
            ).decode("utf-8")
            self.assertEqual(output.splitlines(), [
                f"{name}\t{prefix}{case['prompt']}" for name, case in sorted(korean.CASES.items())
            ])
            self.assertNotRegex(prefix, r"[/\\$]|-analysis|SKILL\.md|analyze_")

    def test_valid_output_after_retry_and_windows_paths(self):
        name = "autopsy-analysis"
        folder = ROOT / "skills" / name
        result = subprocess.check_output(
            [sys.executable, "-I", "-S", "-B", "scripts/analyze_autopsy.py", "tests/fixtures/basic.csv"],
            cwd=folder, timeout=30,
        )
        text = (folder / "SKILL.md").read_text(encoding="utf-8")
        read = completed("Get-Content SKILL.md", text.replace("\n", "\r\n"))
        command = r'& "C:\Python\python.exe" -B scripts\analyze_autopsy.py tests\fixtures\basic.csv'
        run = completed(command, result.decode("utf-8"))
        filtered = completed(command + " | ConvertFrom-Json", "1")
        self.assertEqual(korean.evaluate(name, [read, filtered, DONE]), "analyzer ran, full report unverified")
        failed = completed(command, exit_code=1)
        self.assertEqual(korean.evaluate(name, [read, failed, run, DONE]), "ok")
        self.assertNotEqual(korean.evaluate(name, [read, run, {"type": "turn.failed"}]), "ok")
        different = completed("Get-Content SKILL.md", "name: wireshark-analysis\n")
        self.assertNotEqual(korean.evaluate(name, [different, run, DONE]), "ok")


if __name__ == "__main__":
    unittest.main()
