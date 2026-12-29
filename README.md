# LogTriageTool — IIS W3C & HTTP.sys (`HTTPERR`) Incident Triage CLI

[![CI](https://github.com/Ash18h/python-log-triage-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/Ash18h/python-log-triage-cli/actions/workflows/ci.yml)

A portable, zero-dependency Python CLI utility for Windows and Azure IIS incident triage. It dynamically parses raw **IIS W3C (`u_ex*.log`)** and **Windows `HTTP.sys` (`httperr*.log`)** files via their `#Fields:` headers, merges matching `4xx`/`5xx` failures into a single UTC-sorted CSV, and enriches each row with plain-English `probable_cause` and `next_investigation_step` columns ready for Excel filtering.

## What It Solves in Live Troubleshooting

- **Covers both web server and kernel layers:** Combines IIS `W3SVC` substatus errors (`401.1`, `401.3`, `404.11`, `500.19`, `502.5`) with `HTTP.sys` `HTTPERR` drops (`400 FieldLength`, `503 AppOffline`, `503 QueueFull`, `Connection_Abandoned_By_AppPool`) that never reach IIS logs.
- **Adapts to custom IIS logging setups:** Reads the `#Fields:` header dynamically rather than relying on hardcoded column positions.
- **Built-in triage guidance:** Translates common `4xx.xx` / `5xx.xx` substatus codes, `sc-win32-status` codes, and `s-reason` values straight inside the exported spreadsheet.
- **Jump-box portable:** Uses Python's standard library only—no `pip` installs or external packages required.

## Requirements

- **Python 3.8 or later** (CI-tested on Windows across Python 3.8–3.13)
- Python standard library only

## Usage

> **Production tip:** Never run ad-hoc triage scripts directly on a live IIS server. Copy read-only log files from `C:\inetpub\logs\LogFiles\W3SVC<SiteID>\` and `C:\Windows\System32\LogFiles\HTTPERR\` (or Azure App Service raw logs) onto an admin jump box or local machine first.

From the repository root in PowerShell (on macOS/Linux, replace `py` with `python3`):

```powershell
cd .\LogTriageTool

# Merge an IIS log and an HTTPERR log into one chronological triage CSV (all 4xx/5xx by default)
py LogTriageTool.py .\sample_iis_u_ex.log .\sample_httperr.log

# Scan an entire folder of copied .log files in one command
py LogTriageTool.py . --output .\incident_timeline.csv

# Filter by specific HTTP codes or substatus values
py LogTriageTool.py .\sample_iis_u_ex.log .\sample_httperr.log --status 500.19,503 --output .\critical_5xx.csv

# Include non-HTTP HTTP.sys connection events (e.g. Timer_ConnectionIdle)
py LogTriageTool.py .\sample_httperr.log --include-non-http --output .\httperr_full.csv

# Show all CLI options
py LogTriageTool.py --help
```

## Exported CSV Columns (15)

| Column | Description |
|---|---|
| `timestamp_utc` | Event timestamp in UTC (aligned across IIS and `HTTPERR`) |
| `log_source` | Auto-detected source (`IIS-W3SVC` or `HTTPERR`) |
| `source_file` | Input filename for traceability when merging multiple logs |
| `line_number` | Exact line number in the raw log file |
| `full_status` | Combined HTTP `status.substatus` (e.g. `500.19`, `401.3`) or `HTTPERR` status |
| `issue_type` | `Client / App (4xx)`, `Server / Infrastructure (5xx)`, or `HTTP.sys Connection Event` |
| `reason_or_win32` | `HTTPERR` `s-reason` or non-zero IIS `sc-win32-status` with plain-English note |
| `site_or_pool` | IIS site/server endpoint or `HTTPERR` Site ID & App Pool queue name |
| `client_ip` | Caller IP (`c-ip`) |
| `username` | Authenticated username (`cs-username`, if logged) |
| `http_method` | HTTP verb (`GET`, `POST`, etc.) |
| `endpoint` | Target URI path (`cs-uri-stem` / `cs-uri`) |
| `duration_ms` | IIS `time-taken` in milliseconds (`N/A` for `HTTPERR`) |
| `probable_cause` | Built-in diagnostic explanation for the substatus or `HTTP.sys` reason |
| `next_investigation_step` | Practical next check (Event Viewer, NTFS ACLs, `web.config`, `stdout`/App Insights) |

## Output and Data Handling

- CSV files are written as plain UTF-8 without a BOM. If a Windows Excel double-click open displays text with the wrong encoding, import the file using **Data -> From Text/CSV -> 65001: Unicode (UTF-8)**.
- Input lines are streamed, but matching error rows are held in memory for chronological sorting across files; memory use therefore scales with the number of matching rows in very large logs.
- CSV exports retain raw `client_ip` and `username` values, including `DOMAIN\user` names. Review and redact data before sharing reports or sending them to external LLMs; downstream regex redaction may not recognize every account-name format.
- Text fields beginning with spreadsheet formula characters are neutralized in CSV output. The tool also refuses to overwrite an input log and validates every `--status` filter token. Run the offline tests with `python -m unittest -v test_log_triage_tool`.
