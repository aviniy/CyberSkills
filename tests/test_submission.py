"""Check directory packaging without downloading or publishing a release."""

from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_plugin
import prepare_submission as submission


class SubmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        folder = cls.work / "release"
        cls.source = folder / build_plugin.build(ROOT, folder)
        # Exercise the transformation on the current build. Production still pins the v1.0.0 ZIP.
        cls.fixture_digest = sha256(cls.source.read_bytes()).hexdigest()

    def test_reject_non_release_input(self):
        changed = self.work / "different.zip"
        changed.write_bytes(self.source.read_bytes() + b"extra")
        dest = self.work / "refused"
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            submission.prepare(changed, dest)
        self.assertFalse(dest.exists())

    def test_candidate_changes_only_listing_assets_and_guidance(self):
        dest = self.work / "draft"
        with patch.object(submission, "DIGEST", self.fixture_digest):
            submission.prepare(self.source, dest)
            with self.assertRaises(FileExistsError):
                submission.prepare(self.source, dest)
        self.assertEqual(self.fixture_digest, sha256(self.source.read_bytes()).hexdigest())
        result = dest / submission.CANDIDATE
        expected = f"{sha256(result.read_bytes()).hexdigest()}  {result.name}\n"
        self.assertEqual((dest / "SHA256SUMS").read_text(encoding="ascii"), expected)
        with ZipFile(self.source) as original, ZipFile(result) as candidate:
            self.assertIsNone(candidate.testzip())
            self.assertEqual(set(candidate.namelist()), set(original.namelist()) | set(submission.ICONS.values()))
            self.assertEqual((dest / "plugin.json").read_bytes(), candidate.read("plugin.json"))
            manifest = json.loads(candidate.read("plugin.json"))
            self.assertEqual(manifest["version"], json.loads(original.read("plugin.json"))["version"])
            ext = manifest["extensions"]["com.openai"]
            self.assertIs(ext["requires_local_executor"], True)
            self.assertNotIn("privacyPolicyURL", ext["interface"])
            for key, name in submission.ICONS.items():
                self.assertEqual(ext["interface"][key], "./" + name)
                self.assertEqual(candidate.read(name), build_plugin.read_source(ROOT, "submission/" + name))
            notice = build_plugin.read_source(ROOT, "submission/before-use.md").strip()
            for path in original.namelist():
                if path == "plugin.json":
                    continue
                content = candidate.read(path)
                if path.endswith("/SKILL.md"):
                    self.assertEqual(content.count(notice), 1)
                    self.assertEqual(content.index(notice), content.index(b"## "))
                    content = content.replace(notice + b"\n\n", b"")
                self.assertEqual(content, original.read(path), path)

    def test_published_policy_url_requires_opt_in(self):
        dest = self.work / "linked"
        with patch.object(submission, "DIGEST", self.fixture_digest):
            submission.prepare(self.source, dest, published_privacy=True)
        with ZipFile(dest / submission.CANDIDATE) as candidate:
            ui = json.loads(candidate.read("plugin.json"))["extensions"]["com.openai"]["interface"]
            self.assertEqual(ui["privacyPolicyURL"], "https://github.com/aviniy/CyberSkills/blob/main/PRIVACY.md")


if __name__ == "__main__":
    unittest.main()
