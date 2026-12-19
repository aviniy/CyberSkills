# Reading the issue summary

## Coverage

Each direct issue record contributes one row. Burp allows reporting a subset of issue types and instances. The summary describes that selection. An empty export establishes only that zero rows were supplied.

- Compare distinct types with the number of rows containing a valid type ID. Several rows can share the same type.
- Serial numbers identify instances within a given Burp instance. The repeated serial count measures occurrences after the first. Three records with the same serial count as two repeats. Review the export's scope if repeats affect comparisons.
- Missing or unsupported IDs are excluded from distinct counts. Their rows remain in the rating distributions.

## Ratings

Burp allows users to change both ratings. The severity categories are High, Medium, Low, Information and False Positive. The reader combines Information and Informational. Confidence is Certain, Firm or Tentative. Report unavailable and unsupported values as Unknown in their own dimension.

The matrix counts each row once, including rows flagged as false positives. Ratings alone cannot establish verification or remediation status. Use the report's coverage warnings when explaining any differences between exports.

## Remediation documentation

The guidance count measures rows containing either standard background guidance or issue-specific remediation text. Some reports omit these optional fields by design. A separate change record is needed to establish whether work was completed.

## Official references

- [Issue ratings and manual changes](https://portswigger.net/burp/documentation/desktop/running-scans/results/issues)
- [Site map rating terminology](https://portswigger.net/burp/documentation/desktop/tools/target/site-map)
- [Report filtering and detail options](https://portswigger.net/burp/documentation/desktop/running-scans/reporting/report-settings)
