import argparse
from collections import Counter
import csv
from pathlib import Path
import re
import sys

# Match lines in the format:
# YYYY-MM-DD HH:MM:SS LEVEL corr_id=<id> [tenant_id=<id>] METHOD /path STATUS [duration_ms=<ms>] <message>
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+(?P<log_level>\S+)"
    r"\s+corr_id=(?P<corr_id>\S+)"
    r"(?:\s+tenant_id=(?P<tenant_id>\S+))?"
    r"\s+(?P<http_method>[A-Z]+)"
    r"\s+(?P<endpoint>\S+)"
    r"\s+(?P<status>\d{3})"
    r"(?:\s+duration_ms=(?P<duration_ms>\d+))?"
    r"\s+(?P<error_message>.+?)\s*$"
)

CSV_FIELDNAMES = [
    "line_number",
    "timestamp",
    "log_level",
    "status",
    "issue_type",
    "tenant_id",
    "http_method",
    "endpoint",
    "duration_ms",
    "corr_id",
    "error_message",
]


def parse_args():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Extract HTTP error web calls from a log file into a single triage CSV."
    )
    parser.add_argument("log_file", type=Path, help="input log file path")
    parser.add_argument(
        "--status",
        default="errors",
        help=(
            'HTTP status filter: "errors" for all 4xx/5xx (default), '
            '"4xx", "5xx", or specific code(s) like "401" or "401,500"'
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("errors_report.csv"),
        help="CSV output path (default: errors_report.csv)",
    )
    return parser.parse_args()


def matches_status(status_code: str, status_filter: str) -> bool:
    """Return True if a 3-digit HTTP status code matches the filter."""
    code_num = int(status_code)
    tokens = [
        item.strip().lower() for item in status_filter.split(",") if item.strip()
    ]

    for token in tokens:
        if token == "errors" and 400 <= code_num <= 599:
            return True
        if token == "4xx" and 400 <= code_num <= 499:
            return True
        if token == "5xx" and 500 <= code_num <= 599:
            return True
        if token == status_code:
            return True

    return False


def classify_issue(status_code: str) -> str:
    """Classify an HTTP status code into its primary triage bucket."""
    code_num = int(status_code)
    if 400 <= code_num <= 499:
        return "Client / App (4xx)"
    if 500 <= code_num <= 599:
        return "Server / Infrastructure (5xx)"
    return "Other"


def parse_log(log_file: Path, status_filter: str) -> list[dict]:
    """Extract matching log entries and return structured rows."""
    rows = []
    with log_file.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            match = LOG_PATTERN.match(line)
            if not match:
                continue

            status_code = match.group("status")
            if matches_status(status_code, status_filter):
                rows.append({
                    "line_number": line_number,
                    "timestamp": match.group("timestamp"),
                    "log_level": match.group("log_level"),
                    "status": status_code,
                    "issue_type": classify_issue(status_code),
                    "tenant_id": match.group("tenant_id") or "N/A",
                    "http_method": match.group("http_method"),
                    "endpoint": match.group("endpoint"),
                    "duration_ms": match.group("duration_ms") or "N/A",
                    "corr_id": match.group("corr_id"),
                    "error_message": match.group("error_message"),
                })
    return rows


def write_report(rows: list[dict], output_path: Path) -> None:
    """Write extracted entries to a CSV file."""
    with output_path.open("w", newline="", encoding="utf-8") as report_file:
        writer = csv.DictWriter(report_file, fieldnames=CSV_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)


def main() -> int:
    """Run the log parsing, summary, and report export."""
    args = parse_args()

    try:
        rows = parse_log(args.log_file, args.status)
        if not rows:
            print(
                f"No lines matching HTTP status '{args.status}' found; no report created."
            )
            return 0

        print(f"HTTP errors matching '{args.status}':")
        summary = Counter(
            (row["issue_type"], row["status"], row["endpoint"], row["error_message"])
            for row in rows
        )
        for (issue_type, status, endpoint, message), count in summary.most_common():
            print(f"{count}: [{status} | {issue_type}] {endpoint} - {message}")

        write_report(rows, args.output)
        print(f"\nWrote {len(rows)} rows to {args.output}")
        return 0
    except OSError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())