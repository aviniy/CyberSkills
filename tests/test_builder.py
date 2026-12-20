"""Exercise the package boundary using disposable copies of the release."""

import json
from pathlib import Path
import re
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_plugin as builder


class BuilderTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.release = self.work / "release"
        self.bundle = builder.build(ROOT, self.release)
        self.source = self.release / "marketplace/plugins/cyberskills"
        self.destination = self.work / "next"

    def test_ignore_unlisted_files_and_repeat_build(self):
        folder = self.source / "skills/autopsy-analysis"
        for name in (".env", "tests/fixtures/local.csv", "scripts/extra.py"):
            (folder / name).write_text("unlisted", encoding="utf-8")
        builder.build(self.source, self.destination)
        for original in self.release.rglob("*.zip"):
            rebuilt = self.destination / original.relative_to(self.release)
            self.assertEqual(rebuilt.read_bytes(), original.read_bytes())
        with ZipFile(self.destination / self.bundle) as package:
            self.assertFalse(any(n.endswith((".env", "local.csv", "extra.py")) for n in package.namelist()))

    def test_existing_destination_is_preserved(self):
        original = (self.release / "SHA256SUMS").read_bytes()
        with self.assertRaises(FileExistsError):
            builder.build(ROOT, self.release)
        self.assertEqual((self.release / "SHA256SUMS").read_bytes(), original)

    def test_documented_versions_match_packages(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(self.bundle, readme)
        self.assertIn(self.bundle, (ROOT / "docs/packaging.md").read_text(encoding="utf-8"))
        for name in builder.SKILLS:
            with self.subTest(skill=name):
                guide = self.source / "skills" / name / "SKILL.md"
                header = guide.read_text(encoding="utf-8").split("\n---\n", 1)[0]
                version, = re.findall(r'^  version: "(\d+\.\d+\.\d+)"$', header, re.M)
                self.assertIn(f"(skills/{name}/SKILL.md) | {version} |", readme)

    def test_inconsistent_skill_name_prevents_partial_release(self):
        skill = self.source / "skills/x64dbg-analysis/SKILL.md"
        skill.write_text(skill.read_text(encoding="utf-8").replace("name: x64dbg-analysis", "name: other"),
                         encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "metadata"):
            builder.build(self.source, self.destination)
        self.assertFalse(self.destination.exists())

    def test_inconsistent_license_prevents_release(self):
        (self.source / "skills/ida-analysis/LICENSE").write_text("different", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "license"):
            builder.build(self.source, self.destination)
        self.assertFalse(self.destination.exists())

    def test_source_links_rejected_before_reading(self):
        original = Path.lstat

        def linked(path):
            if path.name == "skills":
                return SimpleNamespace(st_mode=stat.S_IFLNK)
            return original(path)

        with patch.object(Path, "lstat", linked), self.assertRaisesRegex(ValueError, "Linked"):
            builder.read_source(self.source, "skills/ida-analysis/LICENSE")

    def test_unsafe_version_cannot_control_output_paths(self):
        manifest = self.source / "plugin.json"
        obj = json.loads(manifest.read_bytes())
        obj["version"] = "../../elsewhere"
        manifest.write_text(json.dumps(obj), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "version"):
            builder.build(self.source, self.destination)
        self.assertFalse(self.destination.exists())

    def test_portable_skills_only_package(self):
        data = json.loads((self.source / "plugin.json").read_bytes())
        self.assertEqual(data["$schema"], "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json")
        self.assertNotIn("skills", data)
        self.assertEqual(set(data["extensions"]["com.openai"]), {"interface"})
        ui = data["extensions"]["com.openai"]["interface"]
        self.assertEqual(ui["displayName"], "CyberSkills")
        self.assertLessEqual(len(ui["shortDescription"]), 30)
        self.assertLessEqual(len(ui["defaultPrompt"]), 3)
        self.assertTrue(all(0 < len(prompt) <= 128 for prompt in ui["defaultPrompt"]))
        entry, = builder.catalog(data)["plugins"]
        self.assertEqual(entry["category"], ui["category"])
        self.assertEqual(entry["policy"], {"installation": "AVAILABLE", "authentication": "ON_INSTALL"})


if __name__ == "__main__":
    unittest.main()
