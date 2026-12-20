"""Exercise the release archives from fresh, isolated installations."""

from hashlib import sha256
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
VERSION = json.loads((ROOT / "plugin.json").read_bytes())["version"]
BUNDLE = f"cyberskills-{VERSION}.zip"
PYTHON = [sys.executable, "-I", "-S", "-B"]
# Each example uses only the standard library, including the Wireshark CSV case.
CASES = {
    "autopsy-analysis": ("autopsy", "basic.csv", "row_count", 3),
    "burp-suite-analysis": ("burp", "basic.xml", "issue_count", 3),
    "ftk-imager-analysis": ("ftk", "basic.txt", "segment_count", 2),
    "ghidra-analysis": ("ghidra", "basic.xml", "record_count", 6),
    "ida-analysis": ("ida", "basic.lst", "distinct_positions", 3),
    "nmap-analysis": ("nmap", "basic.xml", "host_count", 1),
    "owasp-zap-analysis": ("zap", "basic.json", "alert_group_count", 3),
    "volatility3-analysis": ("volatility3", "basic.json", "row_count", 4),
    "wireshark-analysis": ("wireshark", "basic.csv", "packet_count", 3),
    "x64dbg-analysis": ("x64dbg", "basic.txt", "recognized_lines", 6),
}


def files(directory):
    return {p.relative_to(directory).as_posix() for p in directory.rglob("*") if p.is_file()}


def source_bytes(path):
    data = path.read_bytes()
    return data if path.suffix in (".pcap", ".pcapng") else data.replace(b"\r\n", b"\n")


def extract(archive, destination):
    """Reject unsafe or colliding paths before extracting a test build."""
    with ZipFile(archive) as package:
        seen = set()
        for member in package.infolist():
            name = member.filename.removesuffix("/")
            if (any(part in ("", ".", "..") for part in name.split("/"))
                    or "\\" in name or ":" in name or name.casefold() in seen
                    or stat.S_ISLNK(member.external_attr >> 16)):
                raise AssertionError(f"Unsafe or duplicate archive member in {archive.name}")
            seen.add(name.casefold())
        package.extractall(destination)


class ReleaseIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        work = Path(temp.name)
        cls.output = work / "release files"
        cls.cwd = work / "unrelated workspace"
        cls.cwd.mkdir()
        subprocess.run(
            [*PYTHON, ROOT / "scripts/build_plugin.py", "--output", cls.output],
            cwd=cls.cwd, check=True, capture_output=True, timeout=60,
        )
        cls.bundle = work / "unpacked"
        extract(cls.output / BUNDLE, cls.bundle)
        cls.marketplace = cls.output / "marketplace"
        cls.local = cls.marketplace / "plugins/cyberskills"
        cls.standalone = {}
        for name in CASES:
            discovery = work / name / ".agents/skills"
            extract(cls.output / "standalone" / (name + ".zip"), discovery)
            cls.standalone[name] = discovery / name

    def test_checksums_cover_all_archives(self):
        expected = {BUNDLE, *(f"standalone/{name}.zip" for name in CASES)}
        self.assertEqual({p for p in files(self.output) if p.endswith(".zip")}, expected)
        lines = (self.output / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), len(expected))
        checksums = {}
        for line in lines:
            digest, filename = line.split(maxsplit=1)
            checksums[filename] = digest
        self.assertEqual(set(checksums), expected)
        for filename in expected:
            self.assertEqual(checksums[filename], sha256((self.output / filename).read_bytes()).hexdigest())

    def test_plugin_and_local_marketplace(self):
        manifest = json.loads((self.bundle / "plugin.json").read_bytes())
        self.assertEqual(manifest["name"], "cyberskills")
        self.assertEqual(manifest["version"], VERSION)
        self.assertEqual(manifest["license"], "Apache-2.0")
        catalog = json.loads((self.marketplace / ".agents/plugins/marketplace.json").read_bytes())
        self.assertEqual(catalog["name"], "cyberskills-local")
        entry, = catalog["plugins"]
        self.assertEqual(entry["name"], manifest["name"])
        self.assertEqual(entry["source"], {"source": "local", "path": "./plugins/cyberskills"})
        self.assertEqual({p.name for p in (self.bundle / "skills").iterdir()}, set(CASES))
        self.assertEqual({p.name for p in self.bundle.iterdir()}, {"plugin.json", "LICENSE", "skills"})
        self.assertEqual(files(self.bundle), files(self.local))
        for path in files(self.bundle):
            with self.subTest(path=path):
                data = (self.bundle / path).read_bytes()
                self.assertEqual(data, (self.local / path).read_bytes())
                self.assertEqual(data, source_bytes(ROOT / path))

    def test_standalone_archives_have_only_one_complete_skill(self):
        for name, (tool, sample, _, _) in CASES.items():
            with self.subTest(name=name):
                standalone = self.standalone[name]
                self.assertEqual(list(standalone.parent.iterdir()), [standalone])
                bundle = self.bundle / "skills" / name
                paths = files(standalone)
                self.assertEqual(paths, files(bundle))
                self.assertTrue({
                    "SKILL.md", "LICENSE", "references/interpretation.md", "assets/report-template.md",
                    f"scripts/analyze_{tool}.py", f"tests/test_analyze_{tool}.py", f"tests/fixtures/{sample}",
                }.issubset(paths))
                self.assertEqual((standalone / "LICENSE").read_bytes(), (self.bundle / "LICENSE").read_bytes())
                header = (standalone / "SKILL.md").read_text(encoding="utf-8").split("---", 2)[1]
                self.assertIn(f"name: {name}", header.splitlines())
                for path in paths:
                    self.assertFalse(any(p.startswith(".") or p == "__pycache__" for p in Path(path).parts))
                    self.assertNotIn(Path(path).suffix, {".pyc", ".pyo", ".log", ".key", ".pem"})
                    self.assertEqual((standalone / path).read_bytes(), (bundle / path).read_bytes())

    def run_sample(self, skill):
        tool, sample, key, expected = CASES[skill.name]
        source = skill / "tests/fixtures" / sample
        original = source.read_bytes()
        command = [*PYTHON, skill / "scripts" / f"analyze_{tool}.py", source]
        raw = subprocess.check_output(command, cwd=self.cwd, timeout=30)
        markdown = subprocess.check_output(command + ["--format", "markdown"], cwd=self.cwd, timeout=30)
        report = json.loads(raw)
        digest = sha256(original).hexdigest()
        self.assertEqual(report["source"]["sha256"], digest)
        self.assertEqual(report["source"]["size_bytes"], len(original))
        self.assertEqual(report["source"]["filename"], sample)
        self.assertEqual(report["summary"][key], expected)
        self.assertIn(digest, markdown.decode("utf-8"))
        self.assertNotIn(b"SYNTHETIC_PRIVATE", raw + markdown)
        self.assertEqual(source.read_bytes(), original)
        return report, markdown

    def test_all_analyzers_match_across_installations(self):
        for name in CASES:
            with self.subTest(name=name):
                standalone = self.run_sample(self.standalone[name])
                bundled = self.run_sample(self.bundle / "skills" / name)
                self.assertEqual(bundled, standalone)

    def test_two_skills_preserve_distinct_reports_in_one_project(self):
        with tempfile.TemporaryDirectory() as temp:
            project = Path(temp)
            reports = {}
            for name, time_field, comparable in (
                ("autopsy-analysis", "File Created", 2),
                ("volatility3-analysis", "CreateTime", 3),
            ):
                folder = self.local / "skills" / name
                tool, sample, field, count = CASES[name]
                if name == "volatility3-analysis":
                    sample = "basic.jsonl"
                source = folder / "tests/fixtures" / sample
                contents = source.read_bytes()
                target = project / (name + ".json")
                command = [*PYTHON, folder / "scripts" / f"analyze_{tool}.py", source, "--output"]
                subprocess.run([*command, target], cwd=project, check=True, timeout=30)
                if reports:
                    existing = next(iter(reports))
                    conflict = subprocess.run([*command, existing], cwd=project, capture_output=True, timeout=30)
                    self.assertEqual(conflict.returncode, 2)
                reports[target] = target.read_bytes()
                report = json.loads(reports[target])
                self.assertEqual(report["summary"][field], count)
                coverage = report["summary"]["timestamps"][time_field]
                self.assertEqual(coverage["comparable"], comparable)
                self.assertEqual(coverage["unresolved_zone"], 1)
                self.assertEqual(report["source"]["sha256"], sha256(contents).hexdigest())
                self.assertEqual(source.read_bytes(), contents)
            self.assertEqual({path: path.read_bytes() for path in project.iterdir()}, reports)


if __name__ == "__main__":
    unittest.main()
