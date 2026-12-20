# Contributing

Contributions should improve the accuracy, portability, or usability of an individual CyberSkills skill.

## Development workflow

1. Identify the defensive analysis task and the exact tool data format.
2. Read the tool's official documentation for the applicable version.
3. Define the input and output contract. Record assumptions and limitations.
4. Implement the skill in its own directory under `skills/`.
5. Include only the instructions and resources required for that workflow.
6. Add small, synthetic fixtures and tests for normal, incomplete, and malformed inputs.
7. Test the skill independently from its repository.

Run all suites from the repository root before proposing changes.

```powershell
python -m unittest discover -s skills/nmap-analysis/tests -p "test_*.py"
python -m unittest discover -s skills/wireshark-analysis/tests -p "test_*.py"
python -m unittest discover -s skills/burp-suite-analysis/tests -p "test_*.py"
python -m unittest discover -s skills/owasp-zap-analysis/tests -p "test_*.py"
python -m unittest discover -s skills/ftk-imager-analysis/tests -p "test_*.py"
python -m unittest discover -s skills/autopsy-analysis/tests -p "test_*.py"
python -m unittest discover -s skills/volatility3-analysis/tests -p "test_*.py"
python -m unittest discover -s skills/ida-analysis/tests -p "test_*.py"
python -m unittest discover -s skills/ghidra-analysis/tests -p "test_*.py"
python -m unittest discover -s skills/x64dbg-analysis/tests -p "test_*.py"
```

The Wireshark capture integration tests use local TShark when available. See the [development guide](docs/development-guide.md) for skill structure and documentation requirements.

## Data handling

Use synthetic test data with fictional names and reserved example addresses. Keep real evidence files, private capture data, credentials, tool caches, generated reports, and machine-specific settings outside committed content.

Treat the source artifact as read-only. Handle unexpected or incomplete records explicitly, and cite the relevant official documentation when adding a new parser field or interpretation rule.

Keep workflows scoped to authorized local analysis of results supplied by the user. A tool's output is evidence from a particular run and a particular vantage point. A conclusion about vulnerability status needs supporting evidence.

## Commit and review

Use a commit message that describes the actual change. Review the changed files and staged content before committing. Review dependency additions, format compatibility, input validation, and evidence handling before merging a new skill.

Repository publishing, licensing, and remote Git operations are managed by the maintainer.
