# Export saved reports

Use the scan ID shown by `nuqs history` to export a saved report:

```bash
nuqs show 3 --html > report.html
nuqs show 3 --csv > findings.csv
nuqs show 3 --json > report.json
```

HTML is self-contained and printable: open it in a browser and choose Print
to save a PDF. CSV contains one row per finding. JSON retains the full report.
Only one output format can be selected. HTML and CSV export scan reports and
cannot be combined with `--finding` timeline output.

Report data goes to stdout; errors and notes go to stderr. Check the command's
exit status before using an exported file, since a failed write may leave it partial.
