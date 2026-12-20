# Development guide

## Skill contract

Each skill implements a focused task around an officially documented tool output. Its directory name matches the `name` in `SKILL.md`.

The required YAML frontmatter contains `name` and `description`. The description states the analysis task and suitable inputs. Additional supported metadata is optional.

Use progressive disclosure to keep the primary instructions concise.

| File or directory | Purpose |
| --- | --- |
| `SKILL.md` | Skill entry point, workflow, constraints, and resource references |
| `scripts/` | Executable helpers for deterministic tasks |
| `references/` | Focused format and interpretation documentation |
| `assets/` | Reusable report templates and other output resources |
| `tests/fixtures/` | Small local synthetic input samples |
| `tests/` | Automated, offline validation |

The skill should function after copying its directory to a local skill discovery location documented by the host.

## Implementing an analyzer

1. Document a supported artifact format with an official source.
2. Select the smallest useful set of input fields and preserve their documented meaning.
3. Define how malformed, absent, unknown, and partially recorded fields are handled.
4. Implement deterministic parsing and output with minimal dependencies.
5. Track provenance, including the source format, available tool version, and source hash where applicable.
6. Add concise instructions for interpreting the structured output and identifying limitations.

When a parser supports XML, use local parsing and prevent external resource retrieval. Treat structured formats and text fields as untrusted input and keep data handling bounded by the expected artifact.

Prefer local processing with the supplied files. Tools, integrations, privileges, and network access are only necessary when the documented workflow explicitly depends on them.

## Validation

Use `python -B -m unittest discover -s tests -p "test_*.py"` from the repository root to run every skill suite and the release checks. The tests build temporary archives, verify checksums and run each analyzer in both installation modes. Individual suites can still run from a copied skill directory with `python -B -m unittest discover -s tests`.

Cover normal inputs, multiple records, missing fields, unexpected values, malformed files, and incomplete results. For defensive interpretation, verify that policy observations and uncertainties follow the source evidence.

Test the structured output and the equivalent human-readable report. Tests must run using bundled fixtures without requiring access to real systems or personal data.

For FTK Imager, test matching, conflicting and missing verification checksums separately. For Autopsy, vary the selected columns and include timestamps with unresolved time zones. Check that each analyzer hashes the supplied export and omits evidence paths and individual file digests in both output formats.

For Volatility 3, compare summaries of the same nested rows in JSON and JSONL. Check each export's SHA-256 separately. Include repeated PIDs, zero and false values, nulls and timestamps without offsets. Verify that process names, commands and free text stay out of both output formats.

For IDA, test listing prefixes, optional MAP sections and decompilation error markers. For Ghidra, test XML and SARIF record counts independently and verify that external references remain unopened. For x64dbg, cover log encodings and both trace architectures. Include incomplete records and confirm that a parse error leaves no partial output.

Run the Python standard library test suites from the repository root. With TShark available, the Wireshark suite also checks saved synthetic captures against the local decoder.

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

Review skill metadata against the [Agent Skills specification](https://agentskills.io/specification). Validate independently after any change to helper scripts, the supported input format, or the reporting contract.

## Release checks

1. Confirm the [portable manifest](../plugin.json) follows the [OpenAI packaging guide](https://developers.openai.com/plugins/build/plugins). Keep the plugin version independent of each skill's version.
2. Check the reviewed inputs in [build_plugin.py](../scripts/build_plugin.py) against the files needed by each skill. The builder excludes unlisted files, rejects source links, normalizes CRLF to LF in text and preserves capture bytes. ZIP paths, ordering, permissions and timestamps are fixed for repeatable builds on the same toolchain.
3. Run the full test command above. Run `python -B scripts/verify_codex.py` to check actual local discovery with a compatible Codex CLI. This is a separate host check because the Python suite requires no Codex installation.
4. Build into a new output directory. Check the archive hashes against `SHA256SUMS` and inspect the [distribution layout](packaging.md#build-from-a-local-checkout) before sharing any files. Generated packages remain in the ignored `dist/` directory by default.

## Official tool references

Use version-appropriate official documentation before adding or changing a workflow.

| Tool | Official documentation |
| --- | --- |
| Nmap | [XML output](https://nmap.org/book/output-formats-xml-output.html), [XML DTD](https://nmap.org/book/nmap-dtd.html), [port states](https://nmap.org/book/man-port-scanning-basics.html) |
| Burp Suite | [Issue report settings](https://portswigger.net/burp/documentation/desktop/running-scans/reporting/report-settings), [issue classifications](https://portswigger.net/burp/documentation/desktop/running-scans/results/issues) |
| OWASP ZAP | [Report templates](https://www.zaproxy.org/docs/desktop/addons/report-generation/templates/), [Traditional JSON](https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json/), [alert classifications](https://www.zaproxy.org/docs/desktop/start/features/alerts/) |
| FTK Imager | [8.2 User Guide](https://d1kpmuwb7gvu1i.cloudfront.net/Imager/8.2/Exterro%20FTK%20Imager%208.2%20-%20User%20Guide%20.pdf#page=85), [evidence handling capabilities](https://www.exterro.com/digital-forensics-software/ftk-imager) |
| Wireshark | [Packet exports](https://www.wireshark.org/docs/wsug_html_chunked/ChIOExportSection.html), [frame fields](https://www.wireshark.org/docs/dfref/f/frame.html), [timestamps](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTimestamps.html), [TShark](https://www.wireshark.org/docs/man-pages/tshark.html) |
| IDA | [MAP and LST exports](https://docs.hex-rays.com/ida-9.2/user-guide/user-interface/menu-bar/common-actions), [Create C file](https://docs.hex-rays.com/ida-9.2/user-guide/decompiler/interactive#file-produce-file-create-c-file-hotkey-ctrl-f5) |
| Ghidra | [Export formats](https://ghidra.re/ghidra_docs/GhidraClass/Beginner/Introduction_to_Ghidra_Student_Guide.html), [Exporter help](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/help/help/topics/ExporterPlugin/exporter.htm) |
| x64dbg | [Log view](https://help.x64dbg.com/en/latest/gui/views/Log.html), [Trace view](https://help.x64dbg.com/en/latest/gui/views/Trace.html), [trace file specification](https://help.x64dbg.com/en/latest/developers/tracefile.html) |
| Volatility 3 | [CLI documentation](https://volatility3.readthedocs.io/en/stable/vol-cli.html), [JSON and JSONL renderers](https://volatility3.readthedocs.io/en/stable/_modules/volatility3/cli/text_renderer.html#JsonRenderer.render), [TreeGrid](https://volatility3.readthedocs.io/en/stable/volatility3.framework.interfaces.renderers.html#volatility3.framework.interfaces.renderers.TreeGrid) |
| Autopsy | [Data sources](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/ds_page.html), [reporting](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/reporting_page.html), [data source integrity](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/data_source_integrity_page.html) |

Record the specific tool version or validated format where known. Confirm newly supported options and fields against the relevant documentation before implementing their use.
