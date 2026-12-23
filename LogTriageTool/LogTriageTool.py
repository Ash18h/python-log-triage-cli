import argparse
from collections import Counter
import csv
from pathlib import Path
import re
import sys

# Match lines in the format:
# YYYY-MM-DD HH:MM:SS LEVEL corr_id=<id> METHOD /path STATUS <message>
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+\S+\s+corr_id=(?P<corr_id>\S+)"
    r"\s+\S+\s+\S+\s+(?P<status>\d{3})\s+"
    r"(?P<error_message>.+?)\s*$"
)


def parse_args():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Extract matching HTTP errors from a log file."
    )
    parser.add_argument("log_file", type=Path, help="input log file path")
    parser.add_argument(
        "--status", default="500", help='HTTP status to match (default: "500")'
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("errors_report.csv"),
        help="CSV output path (default: errors_report.csv)",
    )
    return parser.parse_args()


def parse_log(log_file, status):
    """Extract matching log entries and return their fields."""
    rows = []
    with log_file.open(encoding="utf-8") as source:
        for line in source:
            match = LOG_PATTERN.match(line)
            if match and match.group("status") == status:
                rows.append({
                    "timestamp": match.group("timestamp"),
                    "corr_id": match.group("corr_id"),
                    "error_message": match.group("error_message"),
                })
    return rows


def write_report(rows, output_path):
    """Write extracted entries to a CSV file."""
    with output_path.open("w", newline="", encoding="utf-8") as report_file:
        writer = csv.DictWriter(
            report_file,
            fieldnames=["timestamp", "corr_id", "error_message"],
        )
        writer.writeheader()
        writer.writerows(rows)


def main():
    """Run the log parsing, summary, and report export."""
    args = parse_args()

    try:
        rows = parse_log(args.log_file, args.status)
        if not rows:
            print(f"No lines with HTTP status {args.status} found; no report created.")
            return 0

        print(f"HTTP {args.status} errors by message:")
        for message, count in Counter(
            row["error_message"] for row in rows
        ).most_common():
            print(f"{count}: {message}")

        write_report(rows, args.output)
        print(f"\nWrote {len(rows)} rows to {args.output}")
        return 0
    except OSError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())