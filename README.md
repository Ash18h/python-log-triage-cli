# LogTriageTool

A standalone Python command-line utility that scans application logs for HTTP error responses (`4xx` and `5xx` by default), prints a grouped incident summary in the console, and exports all matching web calls into a single triage spreadsheet (`errors_report.csv`) ready for filtering in Excel.

## Extracted CSV Columns

| Column | Purpose |
|---|---|
| `line_number` | Exact line in the raw log file for inspecting surrounding context or stack traces |
| `timestamp` | Date and time of the failed call |
| `log_level` | Severity recorded by the application (`WARN`, `ERROR`) |
| `status` | HTTP status code (`401`, `404`, `429`, `500`, `503`, etc.) |
| `issue_type` | Primary triage bucket: `Client / App (4xx)` or `Server / Infrastructure (5xx)` |
| `tenant_id` | Affected customer or tenant identifier (`N/A` if not present in the log) |
| `http_method` | HTTP verb (`GET`, `POST`, etc.) for replaying requests in Postman |
| `endpoint` | Target API route to isolate affected services |
| `duration_ms` | Response latency in milliseconds (`N/A` if not present) to separate fast crashes from timeouts |
| `corr_id` | Correlation ID for end-to-end log tracing |
| `error_message` | Captured error detail |

## Requirements

- Python 3.10 or later
- Python standard library only (no third-party packages required)

## Usage

From the repository root in PowerShell (on macOS/Linux, replace `py` with `python3`):

```powershell
cd .\LogTriageTool

# Default: capture all HTTP error codes (4xx and 5xx) in a single spreadsheet
py LogTriageTool.py .\sample_app.log

# Optional: filter to a specific status code or list of codes
py LogTriageTool.py .\sample_app.log --status 401,500 --output .\errors_report.csv

# Display all CLI options
py LogTriageTool.py --help
```