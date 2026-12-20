"""Synthetic CLI events only. No CLI, analyzer, account or local fixtures required."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from korean_events import inspect_events


NAME = "autopsy-analysis"
FOLDER = "/skills/" + NAME
HEADER = f"---\r\nname: {NAME}\r\n---\r\n"
RUN = "python -B scripts/analyze_autopsy.py tests/fixtures/basic.csv"
REPORT = '{"source":{"filename":"basic.csv"},"summary":{"marked":1}}'
DONE = {"type": "turn.completed"}


def command(text, output="", *, code=0, status="completed", cwd=None):
    return {"type": "item.completed", "item": {
        "type": "command_execution", "command": text, "cwd": cwd,
        "exit_code": code, "status": status, "aggregated_output": output,
    }}


def inspect(*events):
    def check(report):
        if report["source"]["filename"] != "basic.csv" or report["summary"]["marked"] != 1:
            raise ValueError("Invalid report")

    return inspect_events(NAME, iter(events), tool="autopsy", fixture="basic.csv", check_report=check)


READ = command("cat SKILL.md", HEADER)
SUCCESS = command(RUN, REPORT)
DIRECT = command("Import-Csv tests/fixtures/basic.csv | Measure-Object")


class KoreanEventTests(unittest.TestCase):
    def test_dynamic_interpreter_is_unknown(self):
        run = command(RUN.replace("python", "& $interpreter"), REPORT)
        result = inspect(READ, run, DONE)
        self.assertIsNone(result["ran"])
        self.assertIsNone(result["report"])
        self.assertIs(inspect(READ, run, SUCCESS, DONE)["ran"], True)

    def test_guide_and_run_are_independent(self):
        for events in [(SUCCESS, DONE), (SUCCESS, READ, DONE)]:
            result = inspect(*events)
            self.assertIs(result["ran"], True)
            self.assertIs(result["report"], True)
            self.assertIs(result["guide_first"], False)
        self.assertIs(inspect(SUCCESS, DONE)["guide"], False)
        self.assertIs(inspect(SUCCESS, READ, DONE)["guide"], True)
        self.assertIs(inspect(READ, SUCCESS, DONE)["guide_first"], True)
        self.assertIs(inspect(READ, DONE)["ran"], False)

    def test_quoted_windows_paths_and_shell_wrapper(self):
        folder = r"C:\demo skills\autopsy-analysis"
        read = command(fr"""powershell.exe -Command "Get-Content -Raw -LiteralPath '{folder}\SKILL.md'" """, HEADER)
        run = command(fr'& "C:\Python Tools\python.exe" -I -S -B "{folder}\scripts\analyze_autopsy.py" '
                      fr'"{folder}\tests\fixtures\basic.csv"', REPORT)
        result = inspect(read, run, DONE)
        for key in ("guide_first", "ran", "report", "completed"):
            self.assertIs(result[key], True)
        self.assertIs(result["direct"], False)
        self.assertTrue(all(type(value) in (bool, type(None)) for value in result.values()))

    def test_working_directory_and_file_identity(self):
        for run in (command(RUN, REPORT, cwd=FOLDER),
                    command(f"bash -lc 'cd {FOLDER} && {RUN}'", REPORT),
                    command(RUN.replace("python", "py -3.12"), REPORT, cwd=FOLDER)):
            self.assertIs(inspect(run, DONE)["ran"], True)
        for run in (
            command(RUN, REPORT, cwd="/skills/wireshark-analysis"),
            command(RUN, REPORT, cwd="/unrelated"),
            command(RUN.replace("basic.csv", "basic.csv.bak"), REPORT),
            command(RUN.replace("scripts/", "other/scripts/"), REPORT),
            command(RUN.replace("scripts/", FOLDER + "/scripts/").replace("tests/", "/other/tests/"), REPORT),
            command(RUN.replace("scripts/", FOLDER + "/scripts/").replace("tests/", "/alt" + FOLDER + "/tests/"), REPORT),
            command(RUN.replace("tests/", "../wireshark-analysis/tests/"), REPORT),
        ):
            with self.subTest(command=run):
                self.assertIsNot(inspect(READ, run, DONE)["ran"], True)

    def test_mentions_and_file_listing_are_not_execution(self):
        for text in ("echo " + RUN, "Write-Output '" + RUN + "'", "Get-ChildItem " + RUN,
                     "python --version; Get-Item scripts/analyze_autopsy.py tests/fixtures/basic.csv",
                     "python --version scripts/analyze_autopsy.py tests/fixtures/basic.csv",
                     RUN + "; echo ignored", RUN + " | echo 1", RUN + " |", RUN + " --help",
                     RUN + " | ConvertFrom-Json | Write-Output 1"):
            with self.subTest(text=text):
                result = inspect(READ, command(text, REPORT), DONE)
                self.assertIsNot(result["ran"], True)
                self.assertIsNone(result["report"])
        message = {"type": "item.completed", "item": {"type": "agent_message", "text": RUN + REPORT}}
        self.assertIs(inspect(READ, message, DONE)["ran"], False)

    def test_guide_needs_path_and_matching_output(self):
        for read in (command("echo SKILL.md", HEADER), command("Test-Path SKILL.md", HEADER),
                     command("cat SKILL.md", HEADER, code=1), command("cat SKILL.md", "name: other-analysis"),
                     command("cat /skills/other-analysis/SKILL.md", HEADER)):
            self.assertIsNot(inspect(read, SUCCESS, DONE)["guide"], True)
        both = command(f"cat /skills/other-analysis/SKILL.md {FOLDER}/SKILL.md", "name: other-analysis\n" + HEADER)
        self.assertIs(inspect(both, SUCCESS, DONE)["guide"], True)
        both = command(f"Get-Content '{FOLDER}/SKILL.md','/skills/other-analysis/SKILL.md'", HEADER + "name: other-analysis")
        self.assertIs(inspect(both, SUCCESS, DONE)["guide"], True)

    def test_literal_read_calls_and_path_mentions(self):
        sample = "tests/fixtures/basic.csv"
        for text in (f"""python -c "print(open('{sample}').read())" """,
                     f"""python -c "from pathlib import Path; Path('{sample}').read_bytes()" """,
                     f"[IO.File]::ReadAllLines('{sample}')"):
            self.assertIs(inspect(READ, command(text), SUCCESS, DONE)["direct"], True)
        for text in (f"""python -c "from pathlib import Path; Path('{sample}').exists()" """,
                     f"""python -c "print('open({sample})')" """, f"""echo "open('{sample}')" """):
            self.assertIs(inspect(READ, command(text), SUCCESS, DONE)["direct"], False)
        conditional = command(f"""python -c "if something: open('{sample}')" """)
        self.assertIsNone(inspect(READ, conditional, SUCCESS, DONE)["direct"])

    def test_direct_reads_respect_status_path_and_order(self):
        for read in (command("Test-Path tests/fixtures/basic.csv"), command("Get-Item tests/fixtures/basic.csv"),
                     command("Get-Content tests/fixtures/basic.csv", code=1),
                     command("cat /skills/wireshark-analysis/tests/fixtures/basic.csv"),
                     command("cat tests/fixtures/basic.csv", cwd="/skills/wireshark-analysis")):
            self.assertIs(inspect(READ, read, SUCCESS, DONE)["direct"], False)
        self.assertIs(inspect(READ, DIRECT, SUCCESS, DONE)["direct"], True)
        self.assertIs(inspect(READ, SUCCESS, DIRECT, DONE)["direct"], False)
        self.assertIs(inspect(DIRECT, DONE)["direct"], True)
        self.assertIs(inspect(READ, command("cat tests/fixtures/basic.csv", code=None), SUCCESS, DONE)["direct"], None)

    def test_filtered_truncated_and_incorrect_reports(self):
        for text, output in ((RUN, REPORT[:-2]), (RUN, '{"marked":1}'), (RUN + " | ConvertFrom-Json", "1")):
            result = inspect(READ, command(text, output), DONE)
            self.assertIs(result["ran"], True)
            self.assertIsNone(result["report"])
        for output in (REPORT.replace("1", "2"), REPORT.replace("marked", "absent"),
                       REPORT.replace("basic.csv", "wrong.csv"), '{"source":null,"summary":{}}'):
            result = inspect(READ, command(RUN, output), DONE)
            self.assertIs(result["ran"], True)
            self.assertIs(result["report"], False)

    def test_failure_cancel_and_retry(self):
        failed = command(RUN, REPORT, code=1, status="failed")
        self.assertIs(inspect(READ, failed, DONE)["ran"], False)
        self.assertIs(inspect(READ, failed, DONE)["report"], None)
        result = inspect(READ, failed, DIRECT, SUCCESS, failed, DONE)
        for key in ("failed_run", "ran", "report", "direct"):
            self.assertIs(result[key], True)
        cancelled = inspect(READ, command(RUN, REPORT, code=None, status="cancelled"), DONE)
        self.assertIs(cancelled["cancelled"], True)
        self.assertIsNot(cancelled["ran"], True)
        self.assertIsNone(inspect(READ, command(RUN, REPORT, code=None), DONE)["ran"])

    def test_command_start_and_exit_are_correlated_by_id(self):
        start = {"type": "item.started", "item": {
            "id": "a", "type": "command_execution", "command": RUN, "cwd": FOLDER,
        }}
        finish = command("", REPORT)
        finish["item"]["id"] = "a"
        self.assertIs(inspect(READ, start, finish, DONE)["guide_first"], True)
        self.assertIs(inspect(start, READ, finish, DONE)["guide_first"], False)
        self.assertIsNone(inspect(READ, start, DIRECT, finish, DONE)["direct"])
        finish["item"]["id"] = "b"
        self.assertIsNone(inspect(READ, start, finish, DONE)["ran"])

    def test_turn_outcome_does_not_erase_evidence(self):
        self.assertIsNone(inspect(READ, SUCCESS)["completed"])
        for kind in ("turn.failed", "turn.cancelled"):
            result = inspect(READ, SUCCESS, {"type": kind})
            self.assertIs(result["completed"], False)
            self.assertIs(result["ran"], True)
            self.assertIs(result["report"], True)
            self.assertIs(result["cancelled"], kind == "turn.cancelled")


if __name__ == "__main__":
    unittest.main()
