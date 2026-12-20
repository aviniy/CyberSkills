# Ghidra export formats

The [Ghidra user guide](https://ghidra.re/ghidra_docs/GhidraClass/Beginner/Introduction_to_Ghidra_Student_Guide.html) and [Exporter help](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/help/help/topics/ExporterPlugin/exporter.htm) describe the available formats, selection scope and configurable output. This analyzer supports the following subset based on the file extension.

## Program XML

For `.xml`, use a named `PROGRAM` root and at least one recognized header or section from the [Program DTD](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/resources/PROGRAM.DTD). The [Program XML writer](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/java/ghidra/app/util/xml/ProgramXmlMgr.java) records its producer in `INFO_SOURCE`. If provided, `TOOL` must identify Ghidra. A numeric suffix such as `11.4.2` supplies the version.

The [XML writer](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Framework/Generic/src/main/java/ghidra/util/xml/XmlWriter.java) embeds the Program DTD. The parser accepts an internal `DOCTYPE PROGRAM` subset. It ignores default attributes and rejects entity declarations, external DTDs and notations. Repeated recognized sections and XML deeper than 64 levels are rejected. Parsing checks structure without validating the entire DTD. The [XML sample](../tests/fixtures/basic.xml) uses an abbreviated internal declaration.

## SARIF

For `.sarif` or `.json`, supply a UTF-8 [Ghidra SARIF export](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Sarif/src/main/java/sarif/managers/ProgramSarifMgr.java) with schema version `2.1.0`. At least one run must be present. Each run must identify `Ghidra` in `tool.driver.name` and include a `results` array. The report shows a tool version only if every run provides the same supported numeric `tool.driver.version`.

Each [result object](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Sarif/src/main/java/sarif/export/SarifObject.java) needs a nonempty string `ruleId` and a string `message.text`. Optional run `artifacts` and result `locations` must be arrays of objects. The parser rejects duplicate JSON keys and non-finite numbers. The [SARIF sample](../tests/fixtures/basic.sarif) illustrates coverage counts. This profile does not validate all SARIF properties.

## ASCII listings

Use `.txt` only for a known plain text export. The listing reader supports UTF-8, including ASCII. Both text and SARIF allow a UTF-8 BOM. Tabs and conventional CR, LF or CRLF endings are supported. Other control characters and blank-only input are rejected. Layout and included fields depend on exporter settings. The [text sample](../tests/fixtures/basic.txt) illustrates physical line counts.

## Limits

Use one regular file up to 16 MiB. The analyzer never opens referenced resources, original programs or project files. Errors return status 2. Output paths must be new. Review the source basename before sharing.
