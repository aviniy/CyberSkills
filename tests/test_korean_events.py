"""Synthetic CLI events only. No CLI, analyzer, account or local fixtures required."""

from pathlib import Path, PureWindowsPath
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from korean_events import inspect_events


NAME = "autopsy-analysis"
FOLDER = "/skills/" + NAME
HEADER = f"---\r\nname: {NAME}\r\n---\r\n"
RUN = "python -B scripts/analyze_autopsy.py tests/fixtures/basic.csv"
REPORT = '{"source":{"filename":"basic.csv"},"summary":{"marked":1}}'
OTHER = "ida-analysis"
OTHER_FOLDER = "/skills/" + OTHER
OTHER_RUN = "python -B scripts/analyze_ida.py tests/fixtures/basic.lst"
DONE = {"type": "turn.completed"}


def command(text, output="", *, code=0, status="completed", cwd=None):
    return {"type": "item.completed", "item": {
        "type": "command_execution", "command": text, "cwd": cwd,
        "exit_code": code, "status": status, "aggregated_output": output,
    }}


def inspect(*events, input_path=None):
    filename = PureWindowsPath(input_path).name if input_path else "basic.csv"

    def check(report):
        if report["source"]["filename"] != filename or report["summary"]["marked"] != 1:
            raise ValueError("Invalid report")

    return inspect_events(NAME, iter(events), tool="autopsy", fixture="basic.csv",
                          check_report=check, input_path=input_path)


READ = command("cat SKILL.md", HEADER)
SUCCESS = command(RUN, REPORT)
DIRECT = command("Import-Csv tests/fixtures/basic.csv | Measure-Object")
OTHER_READ = command(f"cat {OTHER_FOLDER}/SKILL.md", HEADER.replace(NAME, OTHER))
OTHER_SUCCESS = command(OTHER_RUN, cwd=OTHER_FOLDER)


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
        self.assertEqual(result.pop("first_guide"), NAME)
        self.assertEqual(result.pop("first_run"), NAME)
        self.assertTrue(all(type(value) in (bool, type(None)) for value in result.values()))

    def test_windows_wrappers_and_format_options(self):
        for text in (fr'''pwsh.exe -NoLogo -NoProfile -NonInteractive -Command "& 'C:\Tools\python.exe' '''
                     r'''-B 'scripts\analyze_autopsy.py' 'tests\fixtures\basic.csv' --format json"''',
                     f"cmd.exe /d /s /c {RUN} --format=json",
                     f'powershell.exe -Command "{RUN}"',
                     RUN.replace("-B", "-B -X utf8"),
                     RUN.replace("tests/", "--format json tests/")):
            with self.subTest(text=text):
                result = inspect(READ, command(text, REPORT), DONE)
                self.assertEqual(result["first_run"], NAME)
                self.assertIs(result["ran"], True)
                self.assertIs(result["report"], True)

    def test_first_and_wrong_are_independent_of_target_success(self):
        for first, events in ((OTHER, [OTHER_READ, OTHER_SUCCESS, READ, SUCCESS]),
                              (NAME, [READ, SUCCESS, OTHER_READ, OTHER_SUCCESS])):
            result = inspect(*events, DONE)
            self.assertEqual(result["first_guide"], first)
            self.assertEqual(result["first_run"], first)
            for key in ("wrong_guide", "wrong_run", "any_run", "ran", "guide_first", "report"):
                self.assertIs(result[key], True)
            self.assertIs(result["wrong_input"], False)

    def test_control_detects_non_target_without_target_guide(self):
        for events in ((OTHER_SUCCESS,), (OTHER_READ, command(OTHER_RUN))):
            result = inspect(*events, DONE)
            self.assertIs(result["any_run"], True)
            self.assertIs(result["wrong_run"], True)
            self.assertEqual(result["first_run"], OTHER)
            self.assertIs(result["ran"], False)
            self.assertIs(result["guide"], False)
            self.assertIsNone(result["report"])
        failed = command(OTHER_RUN, cwd=OTHER_FOLDER, code=2)
        result = inspect(OTHER_READ, failed, DONE)
        self.assertIs(result["failed_run"], True)
        self.assertIs(result["any_run"], False)
        self.assertIs(result["wrong_run"], False)
        self.assertIsNone(result["first_run"])

    def test_ambiguous_control_is_never_evidence_of_no_run(self):
        for attempt in (command(OTHER_RUN + "; Write-Output done", REPORT),
                        command(OTHER_RUN, code=None, cwd=OTHER_FOLDER),
                        command(OTHER_RUN.replace("python", "& $exe")),
                        command("unrecognized-launcher " + OTHER_RUN),
                        command(f"Get-Content SKILL.md && {OTHER_RUN}", HEADER + REPORT),
                        command(OTHER_RUN + " | Write-Output 1", REPORT),
                        command("Get-Content SKILL.md | " + OTHER_RUN, REPORT)):
            with self.subTest(attempt=attempt):
                result = inspect(attempt, DONE)
                self.assertIsNone(result["any_run"])
                self.assertIsNone(result["wrong_run"])
                self.assertIsNone(result["first_run"])
        for event in (command("echo " + OTHER_RUN), command("Get-Item scripts/analyze_ida.py"),
                      command("python -B scripts/analyze_unrelated.py tests/fixtures/basic.lst")):
            self.assertIs(inspect(event, DONE)["any_run"], False)
        self.assertIsNone(inspect(READ)["any_run"])

    def test_incomplete_or_malformed_events_do_not_pass_controls(self):
        for event in (None, {}, {"type": "item.completed", "item": []},
                      command(["python", "scripts/analyze_autopsy.py"]), command(RUN, status=[]),
                      command(RUN, output={"not": "text"}), command(RUN, cwd=42)):
            with self.subTest(event=event):
                result = inspect(READ, event, DONE)
                self.assertIs(result["guide"], True)
                self.assertIs(result["completed"], False)
                self.assertIsNone(result["any_run"])
                self.assertIsNone(result["ran"])
        for event in (command(""), command(RUN, REPORT, code=False)):
            self.assertIsNone(inspect(READ, event, DONE)["any_run"])

    def test_guide_cannot_be_inferred_from_wrong_header_or_body_example(self):
        for event in (command("cat SKILL.md", f"some example\nname: {NAME}\n"),
                      command(f"cat {OTHER_FOLDER}/SKILL.md", HEADER),
                      command("cat SKILL.md", HEADER + HEADER.replace(NAME, OTHER)),
                      command("cat SKILL.md", HEADER[:12])):
            result = inspect(event, DONE)
            self.assertIsNot(result["guide"], True)
            self.assertIsNot(result["wrong_guide"], True)
            self.assertIsNone(result["first_guide"])
        both = command(f"Get-Content '{OTHER_FOLDER}/SKILL.md','{FOLDER}/SKILL.md'",
                       HEADER.replace(NAME, OTHER) + HEADER)
        result = inspect(both, DONE)
        self.assertEqual(result["first_guide"], OTHER)
        self.assertIs(result["guide"], True)
        self.assertIs(result["wrong_guide"], True)

    def test_supplied_file_identity_and_substitution(self):
        supplied = PureWindowsPath(r"C:\demo data\chosen.csv")
        report = REPORT.replace("basic.csv", supplied.name)
        absolute = RUN.replace("scripts/", FOLDER + "/scripts/")
        for source, cwd in ((f'"{supplied}"', None), (supplied.name, str(supplied.parent)),
                            (supplied.name, None)):
            run = command(absolute.replace("tests/fixtures/basic.csv", source), report, cwd=cwd)
            result = inspect(READ, run, DONE, input_path=supplied)
            self.assertIs(result["ran"], True)
            self.assertIs(result["report"], True)
            self.assertIs(result["wrong_input"], False)
            self.assertNotIn(str(supplied), str(result))
        for source in ("tests/fixtures/basic.csv", r"C:\wrong\chosen.csv", "other.csv"):
            wrong = command(absolute.replace("tests/fixtures/basic.csv", source), report)
            result = inspect(READ, wrong, DONE, input_path=supplied)
            self.assertIs(result["any_run"], True)
            self.assertIs(result["wrong_input"], True)
            self.assertIs(result["ran"], False)
            self.assertIsNone(result["report"])
            self.assertIs(inspect(READ, wrong, run, DONE, input_path=supplied)["wrong_input"], True)
        relative = command(absolute.replace("tests/fixtures/basic.csv", supplied.name), report[:-3])
        result = inspect(READ, relative, DONE, input_path=supplied)
        self.assertIsNone(result["ran"])
        self.assertIsNone(result["wrong_input"])
        direct = command(f'Get-Content -LiteralPath "{supplied}"')
        self.assertIs(inspect(READ, direct, run, DONE, input_path=supplied)["direct"], True)

    def test_first_run_uses_launch_order_across_overlapping_actions(self):
        start = {"type": "item.started", "item": {
            "type": "command_execution", "command": OTHER_RUN, "id": "other", "cwd": OTHER_FOLDER,
        }}
        finish = command("")
        finish["item"]["id"] = "other"
        result = inspect(start, READ, SUCCESS, finish, DONE)
        self.assertEqual(result["first_run"], OTHER)
        self.assertIs(result["ran"], True)
        self.assertIs(result["wrong_run"], True)
        self.assertIsNone(inspect(start, READ, SUCCESS, DONE)["wrong_run"])
        finish["item"]["command"] = RUN
        result = inspect(start, finish, DONE)
        self.assertIsNone(result["any_run"])
        self.assertIsNone(result["first_run"])

    def test_working_directory_and_file_identity(self):
        for run in (command(RUN, REPORT, cwd=FOLDER),
                    command(f"bash -lc 'cd {FOLDER} && {RUN}'", REPORT),
                    command(RUN.replace("python", "py -3.12"), REPORT, cwd=FOLDER)):
            self.assertIs(inspect(run, DONE)["ran"], True)
        for run in (
            command(RUN, REPORT, cwd="/skills/wireshark-analysis"),
            command(RUN, REPORT, cwd="/unrelated"),
            command(RUN.replace("basic.csv", "basic.csv.bak"), REPORT),
            command(RUN.replace("basic.csv", "basic.csv#other"), REPORT),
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
