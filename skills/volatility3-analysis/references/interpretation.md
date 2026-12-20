# Reading the Volatility 3 summary

## Scope

The SHA-256 covers the exact export bytes, including any BOM and line endings. The export basename can be identifying. Review it before sharing. Record the plugin, version, original filters, collection context and memory image verification separately when known.

The [TreeGrid](https://volatility3.readthedocs.io/en/stable/volatility3.framework.interfaces.renderers.html#volatility3.framework.interfaces.renderers.TreeGrid) supplies the row hierarchy. Roots start at level one. A filtered parent can leave a child at the top level. Describe the exported shape without inferring process ancestry. An empty result can also reflect selection or incomplete processing.

## Counting rules

- Rows include every root and descendant once. A leaf has no children. The empty tree has maximum depth zero.
- The column count is the union of nonstructural keys. Each row contributes one cell per column in that union. A missing key counts as omitted. JSON nulls, empty strings and literal `N/A` or `-` strings have separate buckets. Zero and false are populated values. Marker strings may also be literal data.
- Numeric and time fields have their own coverage counts. A field absent from all rows has no specialized entry. A non-null value can be populated yet invalid for the specialized measurement.
- For each identifier field, repeated occurrences equal valid observations minus distinct values. Repeated PIDs can occur with multiple threads, reused IDs or repeated observations. Avoid counting them as unique processes or inferring suspicious activity.
- Thread and handle sums include every row with a valid count. A null sum means no usable values. The sum cannot establish a live system total.

## Times and follow-up

UTC bounds cover only timestamps with explicit offsets. A valid wall clock without an offset is unresolved. Avoid applying the local time zone. Keep [Timeliner](../tests/fixtures/timeline.json) date fields separate.

When both Windows time columns are available, compare creation and exit within each row that has two comparable values. A reversed pair calls for review of source records and collection context. Missing exit times alone cannot establish whether a process was active. A timestamp or a repeated identifier alone cannot establish intent or attribution.
