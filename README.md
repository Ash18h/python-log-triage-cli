# LogTriageTool

A command-line utility that scans a log file for a selected HTTP status, groups matches by error message, and writes the extracted timestamp, correlation ID, and message to CSV. The parser expects the status and message in formats recognized by its regular expressions.

## Requirements

- Python 3.10 or later
- Python standard library only

## Usage

From the repository root in PowerShell, run the commands from the project directory:

```powershell
cd .\LogTriageTool
py LogTriageTool.py .\sample_app.log
py LogTriageTool.py .\sample_app.log --status 404 --output .\not_found.csv
py LogTriageTool.py --help