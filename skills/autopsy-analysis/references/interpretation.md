# Reading the Autopsy summary

## Scope and measurements

Count exported rows. Directories and repeated entries can contribute to totals. A missing column makes the corresponding summary unavailable. For a selected `Size` column, a sum of zero requires at least one measured row. A null sum means no usable size was present. Avoid using summed file sizes as a disk usage measurement.

Autopsy sets the deletion marker for unallocated metadata. A blank marker means unmarked in this export. Neither category establishes whether contents can be recovered or who acted on a file. Treat known status as a label supplied by the case, without making conclusions about intent.

The MD5 count measures whether a field has the expected syntax. The analyzer never reads or rehashes the underlying files. The SHA-256 identifies the exact supplied report bytes, including the BOM and line endings. Assess image verification separately using the case's [Data Source Integrity results](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/data_source_integrity_page.html).

Record what is known about [ingest modules and file filters](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/ingest_page.html). A module can be disabled, still running or limited to a subset of files. Missing hashes or unknown labels alone cannot establish processing errors or absence of relevant evidence.

## Time coverage

The [Sleuth Kit time formatter](https://github.com/sleuthkit/sleuthkit/blob/sleuthkit-4.14.0/bindings/java/src/org/sleuthkit/datamodel/TimeUtilities.java) supplies a date, time to the second and zone. The analyzer treats blank values and `0000-00-00 00:00:00` as missing.

- Values such as `2024-06-01 11:00:00 GMT+09:00` become UTC before comparison. UTC, GMT, Z and explicit offsets such as `+0900` or `+09:00` are supported.
- A valid wall clock without an explicit zone, or with an abbreviation such as CST, counts as unresolved. The analyzer never uses the local machine's time zone to interpret it.
- Invalid calendar dates and unsupported formats count as invalid. Each field shows its own earliest and latest comparable times. Bounds are unavailable when no timestamps qualify.

Keep the number of comparable rows next to each range. Filesystem behavior, clock settings and collection history can affect these values. A timestamp alone cannot identify an actor or establish the sequence of user actions.
