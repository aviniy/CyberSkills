# Install CyberSkills 1.0.3

Choose one installation mode per project. The plugin makes all ten skills available together. A standalone installation adds only the skills you select. Installing both can leave duplicate choices in the skill picker.

## Build from a local checkout

Run the commands from the CyberSkills repository root with Python 3.10 or later. The builder and analyzers use the Python standard library. Only saved PCAP and PCAPNG inputs require a local TShark installation.

```powershell
python scripts/build_plugin.py
```

The builder creates a new `dist/` directory and preserves existing directories. For another build, choose a fresh path with `python scripts/build_plugin.py --output ./dist/next` and adjust the paths below.

| Output under `dist/` | Use |
| --- | --- |
| `cyberskills-1.0.3.zip` | Portable plugin with [plugin.json](../plugin.json), the Apache-2.0 license and all ten folders under `skills/` at the archive root. |
| `marketplace/` | Local Codex catalog and unpacked plugin for installation. |
| `standalone/<skill-name>.zip` | One complete skill folder with its instructions, scripts, references, template, license, tests and synthetic samples. |
| `SHA256SUMS` | SHA-256 values for the plugin ZIP and ten standalone ZIPs. |

The [directory submission guide](../submission/README.md) and its preparation script are specific to the original v1.0.0 release ZIP. The script checks that file's SHA-256 and will reject a v1.0.3 build.

For a local packaging check, run `python -B -m unittest discover -s tests -p "test_*.py"`. The integration tests build in a temporary directory and compare the packaged analyzers with their standalone copies.

To verify discovery with the installed Codex CLI, run `python -B scripts/verify_codex.py`. The check uses temporary profiles for one bundled installation and ten separate projects with one standalone skill each. It compares the cached plugin files and uses the [local App Server](https://learn.chatgpt.com/docs/app-server) to check the names, paths and enabled state of the skills. It starts no model turns and leaves the normal Codex profile unchanged.

## Install all ten skills

Use a Codex CLI with [plugin management commands](https://learn.chatgpt.com/docs/developer-commands?surface=cli#codex-plugin). The following commands were tested with `codex-cli 0.179.0-alpha.5.1`. The two `add` commands register a local catalog and install a cached copy of the plugin for the current Codex user. Run them only in an environment you control.

```powershell
codex plugin marketplace add ./dist/marketplace --json
codex plugin list --marketplace cyberskills-local --available --json
codex plugin add cyberskills@cyberskills-local --json
codex plugin list --marketplace cyberskills-local --json
```

Check that the final list shows `cyberskills` installed and enabled. Start a new Codex session and look for `cyberskills:autopsy-analysis` and the other bundled skills. Keep the marketplace directory available. When updating a local build, check the installed version and cached files. Editing the original checkout alone leaves the cached copy unchanged.

The catalog at `marketplace/.agents/plugins/marketplace.json` points to `./plugins/cyberskills` relative to the marketplace directory. The [portable plugin format](https://developers.openai.com/plugins/build/plugins) discovers skills under `skills/`. The build and local installation do not publish to the public plugin directory.

## Install one skill

Extract the desired ZIP into the target project's [`.agents/skills/` directory](https://learn.chatgpt.com/docs/build-skills#where-codex-loads-local-skills). Each ZIP already contains its named folder. For example, to install Autopsy in the current checkout with PowerShell, choose a destination where that skill folder is absent.

```powershell
Expand-Archive -LiteralPath ./dist/standalone/autopsy-analysis.zip -DestinationPath ./.agents/skills
```

Confirm that `.agents/skills/autopsy-analysis/SKILL.md` exists. Start a new Codex session in the project and select `$autopsy-analysis`. Repeat with another standalone archive only if you need that skill.

## Optional Korean project guidance

For short Korean requests, merge the [guidance snippet](korean-project-guide.md) into the effective `AGENTS.md` of the project where you analyze exports. Keep existing instructions and check for an `AGENTS.override.md` in the same directory. Start a new session. Installing a ZIP does not write project instructions or change personal settings.

For the CLI, compare the default skill list with `codex --disable omit_skill_descriptions` in a separate session if your version supports that feature. This option affects that process. The [evaluation guide](korean-invocation.md) explains how to check actual visibility and avoid duplicated installations.

## Compare two reports

With the plugin installed, open the repository in Codex and try this request using the synthetic fixtures.

> Use cyberskills:autopsy-analysis on `skills/autopsy-analysis/tests/fixtures/basic.csv` and cyberskills:volatility3-analysis on `skills/volatility3-analysis/tests/fixtures/basic.jsonl`. Compare the UTC coverage of File Created and CreateTime in a Markdown table. Include each export's SHA-256, total rows, comparable timestamps and unresolved time zones. Keep the sources separate and omit individual names, paths, identifiers and commands.

The Autopsy sample has two comparable creation times across three rows. Volatility has three across four rows, including descendants. Each has one timestamp without a resolved offset. The hashes identify the separate exports. The two time fields describe different events and cannot establish a link between a file and a process.

Keep original evidence read-only. The analyzers run locally, but any content you include in a chat or shared report may leave the machine. Use authorized inputs and review filenames and summaries before sharing.
