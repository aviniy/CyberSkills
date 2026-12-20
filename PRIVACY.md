# CyberSkills privacy policy

This policy covers versions 1.0.0 through 1.0.2 of the CyberSkills plugin and its ten standalone skills, maintained by [aviniy](https://github.com/aviniy).

## Before you use a skill

Use synthetic samples or a sanitized copy of an export you are authorized to analyze. Keep only the fields and time range needed for the task. Remove identifying details from filenames, paths, embedded messages and packet contents before providing a file to an assistant or analyzer.

Do not provide payment card data covered by PCI DSS, protected health information, government identifiers, credentials, authentication secrets or other sensitive personal data. If you cannot verify the contents, use a synthetic sample. Omitting a field from a report does not prevent the analyzer from reading it.

## What the analyzers process

The Python scripts read the selected file and, for Nmap, an optional local policy. They summarize the exported records and include the filename and SHA-256 digest to identify the source. Reports may include hostnames, IP addresses, ports, service details, process statistics, file metadata and timestamps. These details can identify people or systems. The scripts use them to describe the supplied records and their timing.

For PCAP and PCAPNG files, the Wireshark skill passes the capture to a locally installed TShark process to extract packet fields with name resolution disabled. CSV and JSON exports do not require TShark.

## Who receives data and how long it stays

The analyzers do not send inputs, reports or telemetry to the maintainer. They print results by default and keep no separate database. Files you save remain until you or your storage provider remove them. Review reports before sharing. Manage local files, terminal history, backups and synced copies separately.

When you use an assistant, its provider may process prompts, files and tool output under its own policies and your workspace settings. Use the host's access, retention and deletion controls for those records. You can run the scripts directly without an assistant.

## Support and privacy questions

Contact aviniy through [GitHub Issues](https://github.com/aviniy/CyberSkills/issues). The maintainer uses your public GitHub username and post to respond. Posts stay public until removed, even after an issue closes. Use synthetic examples only. Never post private files, real reports or sensitive details. Use GitHub's controls to edit or remove content where available.
