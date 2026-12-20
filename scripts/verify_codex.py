#!/usr/bin/env python3
"""Verify both installation modes with a local Codex CLI and disposable profiles."""

import json
import os
from pathlib import Path
from queue import Empty, Queue
import shutil
import subprocess
import sys
import tempfile
from threading import Thread
from zipfile import ZipFile

from build_plugin import MARKETPLACE, ROOT, SKILLS, build


VERSION = json.loads((ROOT / "plugin.json").read_bytes())["version"]


def isolated_env(home):
    """Keep the CLI's configuration, caches and database inside this run."""
    state = home / ".codex"
    state.mkdir(parents=True)
    allowed = {
        "PATH", "PATHEXT", "SYSTEMROOT", "COMSPEC", "WINDIR", "SYSTEMDRIVE",
        "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "LANG", "LC_ALL",
    }
    env = {k: v for k, v in os.environ.items() if k.upper() in allowed}
    env.update(
        HOME=str(home), USERPROFILE=str(home), APPDATA=str(home), LOCALAPPDATA=str(home),
        CODEX_HOME=str(state), CODEX_SQLITE_HOME=str(state), XDG_CONFIG_HOME=str(home / "config"),
        XDG_CACHE_HOME=str(home / "cache"), XDG_DATA_HOME=str(home / "data"),
        TMP=str(home), TEMP=str(home), TMPDIR=str(home), NO_COLOR="1",
        HTTP_PROXY="http://127.0.0.1:1", HTTPS_PROXY="http://127.0.0.1:1",
    )
    return env


def list_skills(exe, cwd, env, projects):
    """Request local discovery over stdio. No session or model turn is started."""
    messages = Queue()
    with subprocess.Popen(
        [exe, "app-server"], cwd=cwd, env=env, stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ) as server:
        def read_output():
            for line in server.stdout:
                messages.put(line)
            messages.put(None)

        def send(message):
            server.stdin.write(json.dumps(message).encode("utf-8") + b"\n")
            server.stdin.flush()

        def request(number, method, params):
            send({"id": number, "method": method, "params": params})
            while True:
                try:
                    line = messages.get(timeout=30)
                except Empty:
                    raise RuntimeError(f"Timed out waiting for {method}.") from None
                if not line:
                    raise RuntimeError(f"Server closed before {method} completed.")
                reply = json.loads(line)
                if reply.get("id") == number:
                    if "error" in reply:
                        raise RuntimeError(f"Server rejected {method}.")
                    return reply["result"]

        reader = Thread(target=read_output, daemon=True)
        reader.start()
        try:
            request(0, "initialize", {
                "clientInfo": {"name": "cyberskills_check", "title": "CyberSkills Check", "version": VERSION},
            })
            send({"method": "initialized", "params": {}})
            return request(1, "skills/list", {
                "cwds": [str(p) for p in projects], "forceReload": True,
            })["data"]
        finally:
            server.stdin.close()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
            reader.join(timeout=2)


def verify_discovery(exe, cwd, env, projects):
    rows = list_skills(exe, cwd, env, projects)
    if len(rows) != len(projects) or {Path(row["cwd"]) for row in rows} != set(projects):
        raise RuntimeError("Codex did not report every project.")
    for row in rows:
        project = Path(row["cwd"])
        expected = projects[project]
        found = []
        for skill in row["skills"]:
            name = skill["name"]
            if name not in SKILLS and not name.startswith("cyberskills:"):
                continue
            # Windows can still discover the real user's skills under a temporary HOME.
            if name in SKILLS and skill.get("scope") == "user":
                personal = Path.home() / ".agents" / "skills" / name / "SKILL.md"
                if Path(skill["path"]).resolve() == personal.resolve() and expected.get(name) != personal:
                    continue
            found.append(skill)
        if row.get("errors") or len(found) != len(expected) or {s["name"] for s in found} != set(expected):
            raise RuntimeError(f"Unexpected skill set or discovery errors in {project.name}.")
        for skill in found:
            if not skill["enabled"] or not Path(skill["path"]).samefile(expected[skill["name"]]):
                raise RuntimeError(f"Disabled skill or unexpected source for {skill['name']}.")


def verify_standalone(exe, work, release):
    env = isolated_env(work / "individual-home")
    projects = {}
    for name in SKILLS:
        project = work / name
        target = project / ".agents" / "skills"
        with ZipFile(release / "standalone" / f"{name}.zip") as package:
            package.extractall(target)
        projects[project] = {name: target / name / "SKILL.md"}
    verify_discovery(exe, work, env, projects)
    print(f"Standalone discovery passed in {len(projects)} separate projects.")


def verify_bundle(exe, work, release):
    env = isolated_env(work / "bundle-home")
    project = work / "bundle-project"
    project.mkdir()

    def plugin(*args):
        result = subprocess.run(
            [exe, "plugin", *args, "--json"], cwd=project, env=env,
            capture_output=True, timeout=45, check=True,
        )
        return json.loads(result.stdout)

    identity = f"cyberskills@{MARKETPLACE}"
    plugin("marketplace", "add", str(release / "marketplace"))
    installed = plugin("add", identity)
    if installed["version"] != VERSION:
        raise RuntimeError("The installed plugin version differs from the source manifest.")
    cached = Path(installed["installedPath"]).resolve()
    if not cached.is_relative_to(Path(env["CODEX_HOME"]).resolve()):
        raise RuntimeError("Unexpected plugin cache path.")
    listed = plugin("list", "--marketplace", MARKETPLACE)
    if not any(p["pluginId"] == identity and p["enabled"] for p in listed["installed"]):
        raise RuntimeError("The bundled plugin was not enabled.")
    source = release / "marketplace" / "plugins" / "cyberskills"
    for path in source.rglob("*"):
        if path.is_file() and path.read_bytes() != (cached / path.relative_to(source)).read_bytes():
            raise RuntimeError("Cached files differ from the local marketplace.")
    expected = {f"cyberskills:{name}": cached / "skills" / name / "SKILL.md" for name in SKILLS}
    verify_discovery(exe, project, env, {project: expected})
    print(f"{identity} {installed['version']} passed with {len(expected)} active skills.")


def main():
    exe = shutil.which("codex")
    if not exe:
        print("A local Codex CLI with plugin and app-server support is required.", file=sys.stderr)
        return 2
    try:
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp).resolve()
            release = work / "release"
            build(ROOT, release)
            verify_standalone(exe, work, release)
            verify_bundle(exe, work, release)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Local Codex check failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
