"""Distinguish disposable installations from a user's existing standalone copy."""

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify_codex


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.project = root / "workspace"
        self.home = root / "home"
        self.name = "autopsy-analysis"

        def install(folder, scope):
            path = folder / ".agents" / "skills" / self.name / "SKILL.md"
            path.parent.mkdir(parents=True)
            path.write_text("test", encoding="utf-8")
            return dict(name=self.name, path=str(path), scope=scope, enabled=True)

        self.repo = install(self.project, "repo")
        self.user = install(self.home, "user")

    def check_discovery(self, *skills):
        expected = {self.project: {self.name: Path(self.repo["path"])}}
        response = [{"cwd": str(self.project), "skills": skills, "errors": []}]
        with patch.object(Path, "home", return_value=self.home), \
                patch.object(verify_codex, "list_skills", return_value=response):
            verify_codex.verify_discovery("codex", self.project, {}, expected)

    def test_personal_skill_can_coexist_but_cannot_satisfy_a_project_install(self):
        self.check_discovery(self.user, self.repo)
        with self.assertRaises(RuntimeError):
            self.check_discovery(self.user)

    def test_duplicate_or_disabled_project_copy_still_fails(self):
        with self.assertRaises(RuntimeError):
            self.check_discovery(self.repo, self.repo)
        with self.assertRaises(RuntimeError):
            self.check_discovery(self.user, dict(self.repo, enabled=False))
        with self.assertRaises(RuntimeError):
            self.check_discovery(self.repo, dict(self.user, scope="repo"))
