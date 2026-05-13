# EntraGuard — Report Generator

Automated PowerPoint report generator for EntraGuard IAM assessment findings.

## Description

The EntraGuard report generator is a Python script that takes the `findings.csv` exported by the EntraGuard toolkit and produces a fully formatted `.pptx` PowerPoint report. The report includes an executive summary with charts, one detailed slide per finding, CIS control mapping, and tenant scope information.

### Dependencies

- Python **3.8 or later**
- A `findings.csv` file exported from the EntraGuard toolkit
- The following Python packages must be installed:

| Package | Required For |
|---------|-------------|
| `python-pptx` | Building the `.pptx` slide deck |
| `pandas` | Loading and processing `findings.csv` |
| `matplotlib` | Generating embedded charts (donut, bar charts) |

### Installing

1. Clone or download this repository to your local machine (if not already done for the main toolkit)
2. Install the required Python packages:

```bash
pip install python-pptx pandas matplotlib
```
3. Confirm the `findings.csv` you want to report on is accessible — by default the script looks for it in the same directory it is run from.

### Executing Program

1. Navigate to the `reports/` folder and run the script with basic defaults:

```bash
python generate_report.py
```

2. Or run with all options to customise the output:

```bash
python generate_report.py \
    --csv findings.csv \
    --org "Contoso Ltd" \
    --subscriptions "Sub-Prod, Sub-Dev" \
    --output "Contoso_IAM_Report.pptx"
```

3. The script will print progress as it builds each section:

```
[INFO] Loading findings.csv ...
[INFO] 42 controls  |  18 passed  |  16 failed  |  6 warnings  |  2 API errors
[INFO] Title slide ...
[INFO] Executive summary ...
[INFO] Module: GlobalAdminRoles  (3 findings)
...
[DONE] Saved → Contoso_IAM_Report.pptx
       48 slides (1 title + 1 summary + 10 module dividers + 34 findings + appendices)
```

4. The completed `.pptx` is saved to the path specified by `--output` (default: `IAM_Assessment_Report.pptx` in the current directory).

### Arguments

| Argument | Default | Description |
|----------|---------|-------------|
| `--csv` | `findings.csv` | Path to the findings CSV exported by the toolkit |
| `--org` | `Your Organisation` | Organisation name shown on the title slide |
| `--subscriptions` | `Not provided` | Subscription names listed in Appendix B |
| `--output` | `IAM_Assessment_Report.pptx` | Output filename for the generated `.pptx` |

## Help

**`ModuleNotFoundError` on launch** — one or more packages are not installed. Run `pip install python-pptx pandas matplotlib` and try again.

**`[ERROR] CSV not found`** — the script cannot find `findings.csv` in the current directory. Either copy the CSV into the same folder or pass the full path using `--csv C:\path\to\findings.csv`.

**`[ERROR] Missing columns`** — the CSV is missing one or more required columns. Ensure the file was exported directly from the EntraGuard toolkit and has not been manually edited in a way that renamed or removed columns.

**Evidence shows as raw JSON in slides** — this is expected for any module whose evidence field contains a deeply nested object. The script parses the most useful fields and truncates the rest to keep slides readable.

**`Error` status slides have no remediation block** — this is intentional. `Error` rows indicate a Graph API permission gap, not a security finding. Grant the missing permission and re-run the affected module to get a proper result.

**Report is very large** — a full 15-module run against a large tenant can produce 50+ slides. If you need a focused report, pre-filter the CSV to only `Fail` and `Warning` rows before running the script.


## Acknowledgments

- [python-pptx](https://python-pptx.readthedocs.io/)
- [pandas](https://pandas.pydata.org/)
- [matplotlib](https://matplotlib.org/)