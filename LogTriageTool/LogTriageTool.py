import argparse
from collections import Counter
import csv
from pathlib import Path
import re
import sys


# Match timestamps, correlation IDs, statuses, and labeled error messages.
timestamp_re = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
)
corr_id_re = re.compile(
    r"""["']?corr_id["']?\s*[:=]\s*(?:"([^"]*)"|'([^']*)'|([^,\s|;}]+))""",
    re.IGNORECASE,
)
message_re = re.compile(
    r"""["']?(?:error(?:_message)?|message)["']?\s*[:=]\s*"""
    r"""(?:"([^"]*)"|'([^']*)'|(.+))""",
    re.IGNORECASE,
)


def parse_args():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Extract matching HTTP errors from a log file."
    )
    parser.add_argument("log_file", type=Path, help="input log file path")
    parser.add_argument("--status", default="500", help='HTTP status to match (default: "500")')
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("errors_report.csv"),
        help="CSV output path (default: errors_report.csv)",
    )
    return parser.parse_args()


def parse_log(log_file, status):
    """Extract matching log entries and return their fields."""
    status_re = re.compile(
        rf"""(?:["']?(?:http_)?status(?:_code)?["']?\s*[:=]\s*"""
        rf"""|HTTP(?:/\d(?:\.\d)?)?\s+){re.escape(status)}\b""",
        re.IGNORECASE,
    )

    rows = []
    with log_file.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if not status_re.search(line):
                continue

            timestamp_match = timestamp_re.search(line)
            corr_match = corr_id_re.search(line)
            message_match = message_re.search(line)

            if not timestamp_match or not corr_match or not message_match:
                raise ValueError(
                    f"Matching status on line {line_number} is missing a "
                    "timestamp, corr_id, or error/message field."
                )

            corr_id = next(value for value in corr_match.groups() if value is not None)
            error_message = next(
                value for value in message_match.groups() if value is not None
            ).strip()

            rows.append({
                "timestamp": timestamp_match.group(),
                "corr_id": corr_id,
                "error_message": error_message,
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
        for message, count in sorted(
            Counter(row["error_message"] for row in rows).items()
        ):
            print(f"{count}: {message}")

        write_report(rows, args.output)
        print(f"\nWrote {len(rows)} rows to {args.output}")
        return 0
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())