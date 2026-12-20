"""Include each standalone suite in repository-level unittest discovery."""

from pathlib import Path
import unittest


def load_tests(loader, tests, pattern):
    root = Path(__file__).resolve().parents[1] / "skills"
    for skill in sorted(root.glob("*/SKILL.md")):
        # Each skill is a standalone directory, with no shared Python package.
        suite = unittest.TestLoader().discover(str(skill.parent / "tests"), pattern="test_*.py")
        if not suite.countTestCases():
            raise RuntimeError(f"No tests found for {skill.parent.name}.")
        tests.addTests(suite)
    return tests
