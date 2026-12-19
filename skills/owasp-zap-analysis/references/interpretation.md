# Reading a ZAP summary

## Classification

| Code | Risk | Confidence |
| ---: | --- | --- |
| 0 | Informational | False Positive |
| 1 | Low | Low |
| 2 | Medium | Medium |
| 3 | High | High |
| 4 | Unknown | Confirmed |

The matrix counts each alert group once. Risk and confidence are separate dimensions. False Positive and Confirmed are confidence values that can reflect manual decisions or alert filters. Both remain visible under the risk recorded in the export. Textual labels such as `riskdesc` can be localized and are ignored. Missing or out-of-range codes appear as Unknown.

## Coverage

- **Sites and groups** count array entries. The same reference on two sites contributes two groups and one distinct reference. A single rule can have multiple references.
- **Listed instances** count the objects actually present in each group. **Declared instances** sum valid `count` values. Each measure reports the number of groups contributing. For a nonempty report, a total with no contributing groups is unavailable.
- **Count mismatches** compare the two counts within the same group. Equal global totals can hide offsetting differences. When coverage differs, compare the subtotals for groups with both measurements. For example, in `partial.json` only one group supplies both values. It lists one instance and declares three. The other group declares two without providing an instance list.
- **Groups with solution text** count any nonblank guidance field, including generic text. Confirm completed work separately using the owner's change records.

The report describes a selected export. Filters can omit false positives or restrict the number of instances. A zero count only describes the supplied data.

## Official references

- [Alert levels, references and manual overrides](https://www.zaproxy.org/docs/desktop/start/features/alerts/)
- [Numeric risk and confidence codes](https://www.zaproxy.org/docs/api/)
- [Report generation filters](https://www.zaproxy.org/docs/desktop/addons/report-generation/automation/)
- [Alert options and report limits](https://www.zaproxy.org/docs/desktop/ui/dialogs/options/alert/)
