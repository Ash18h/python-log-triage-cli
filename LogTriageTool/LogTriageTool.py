from __future__ import annotations

import argparse
from collections import Counter
import csv
import os
from pathlib import Path
import re
import sys

MIN_PYTHON = (3, 8)
if sys.version_info < MIN_PYTHON:
    sys.exit(
        f"Error: Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+ is required "
        f"(detected {sys.version_info.major}.{sys.version_info.minor})."
    )

CSV_FIELDNAMES = [
    "timestamp_utc",
    "log_source",
    "source_file",
    "line_number",
    "full_status",
    "issue_type",
    "reason_or_win32",
    "site_or_pool",
    "client_ip",
    "username",
    "http_method",
    "endpoint",
    "duration_ms",
    "probable_cause",
    "next_investigation_step",
]

# Common Windows Win32 status codes logged in IIS sc-win32-status.
WIN32_STATUS_NOTES = {
    "2": "File not found",
    "5": "Access denied",
    "50": "ERROR_NOT_SUPPORTED (operation not supported)",
    "64": "Client disconnected",
    "121": "Semaphore timeout expired",
    "995": "I/O operation aborted",
    "1236": "Connection aborted by local system",
    "1326": "Logon failure",
}

# Built-in IIS status/substatus lookup: code -> (probable_cause, next_investigation_step).
IIS_DIAGNOSIS = {
    "400.0": (
        "Bad Request: Malformed request syntax, invalid header, or routing mismatch",
        "Inspect request payload/headers in client HAR trace or API Gateway logs",
    ),
    "401.1": (
        "Logon failed: Invalid credentials, expired password, or bad auth token",
        "Verify caller credentials/token and check Windows Security Event Log (Event ID 4625)",
    ),
    "401.2": (
        "Logon failed due to server authentication configuration",
        "Check IIS Authentication settings (Anonymous, Windows, OIDC/Bearer middleware)",
    ),
    "401.3": (
        "Unauthorized due to ACL on resource (NTFS permission denied)",
        "Check NTFS permissions on the target file/folder for the caller or App Pool identity",
    ),
    "403.14": (
        "Directory listing denied or default document missing",
        "Verify Default Document settings and application routing/deployment files",
    ),
    "403.16": (
        "Client certificate is untrusted or invalid",
        "Verify client cert chain and Trusted Root Certification Authorities store",
    ),
    "404.0": (
        "Resource or API route not found",
        "Verify URL path, deployed files, and application route mappings",
    ),
    "404.3": (
        "MIME type or handler mapping restriction",
        "Check IIS MIME Types and Handler Mappings for the requested file extension",
    ),
    "404.11": (
        "Request Filtering blocked a double-escaped URL sequence (e.g. %2520); literal '+' in a path is also commonly blocked when allowDoubleEscaping is disabled",
        "Review IIS Request Filtering and allowDoubleEscaping settings for the requested URL",
    ),
    "404.13": (
        "Content length exceeded IIS Request Filtering maxAllowedContentLength",
        "Inspect upload size and review requestLimits/maxAllowedContentLength in web.config",
    ),
    "404.15": (
        "Query string exceeded IIS Request Filtering maxQueryString limit",
        "Inspect long query strings or review requestLimits/maxQueryString in web.config",
    ),
    "405.0": (
        "HTTP verb not allowed for this endpoint or handler",
        "Confirm caller HTTP method (GET/POST/PUT) and IIS Handler Mappings/WebDAV rules",
    ),
    "429.0": (
        "Too Many Requests: Rate limit or throttling threshold exceeded",
        "Identify bursting client IP/caller and review API rate-limiting policies",
    ),
    "500.0": (
        "Internal server error: Unhandled application exception or downstream timeout",
        "Check duration_ms (high latency suggests SQL/upstream timeout), Application Insights, stdout logs, or Event Viewer",
    ),
    "500.19": (
        "Invalid or unreadable IIS configuration (web.config syntax, locked section, or missing module)",
        "Validate web.config XML and ACLs; sc-win32-status 50 typically indicates a missing/unsupported IIS module, feature, or configuration element",
    ),
    "500.30": (
        "ASP.NET Core in-process app failed to start (ANCM Startup Failure)",
        "Check Event Viewer Application log (IIS AspNetCore Module) and enable stdoutLogEnabled temporarily",
    ),
    "500.31": (
        "Failed to load ASP.NET Core runtime",
        "Verify the required .NET Hosting Bundle version is installed on the server",
    ),
    "500.32": (
        "Failed to load ASP.NET Core host DLL (often 32-bit vs 64-bit mismatch)",
        "Check App Pool Enable 32-Bit Applications setting against the published app architecture",
    ),
    "500.37": (
        "ASP.NET Core app failed to start within the startup time limit",
        "Check startup dependencies (DB/Key Vault/config) and Event Viewer Application log",
    ),
    "502.3": (
        "Bad Gateway: Reverse proxy/ARR forwarder connection error or backend timeout",
        "Check backend health, ARR timeout settings, and upstream service logs",
    ),
    "502.5": (
        "ASP.NET Core out-of-process startup or process communication failure",
        "Check Event Viewer (IIS AspNetCore Module), .NET Hosting Bundle, and enable stdoutLogEnabled temporarily",
    ),
    "503.0": (
        "Service Unavailable: Application Pool stopped, paused, or restarting",
        "Check App Pool status in IIS Manager and System Event Log (Source: WAS)",
    ),
    "503.2": (
        "Service Unavailable: Concurrent request limit exceeded",
        "Check worker process saturation, long-running requests, and appConcurrentRequestLimit",
    ),
    "504.0": (
        "Gateway Timeout: Upstream service did not respond in time",
        "Compare duration_ms against proxy/gateway timeouts and inspect backend/SQL latency",
    ),
}

# Built-in HTTP.sys (HTTPERR) s-reason lookup: reason -> (probable_cause, next_investigation_step).
HTTPERR_DIAGNOSIS = {
    "FieldLength": (
        "HTTP header field exceeded HTTP.sys MaxFieldLength (often an oversized auth/Kerberos token or cookie)",
        "Check caller token/group bloat or review HTTP.sys registry limits (MaxFieldLength/MaxRequestBytes)",
    ),
    "Connection_Abandoned_By_AppPool": (
        "Worker process (w3wp.exe) crashed, recycled, or closed while processing an active request",
        "Check Application and System (WAS) Event Logs for the named App Pool around this UTC timestamp",
    ),
    "AppOffline": (
        "Application Pool is stopped or offline (often triggered by Rapid-Fail Protection after repeated crashes)",
        "Check App Pool state in IIS Manager and System Event Log (WAS Event ID 5002) for crash triggers",
    ),
    "QueueFull": (
        "App Pool HTTP.sys request queue saturated (exceeded queueLength)",
        "Investigate blocked threads, high CPU, or slow SQL/downstream calls in the named App Pool",
    ),
    "Disabled": (
        "Application Pool or site was administratively stopped/disabled",
        "Confirm planned maintenance or restart the target App Pool/site in IIS Manager",
    ),
    "AppShutdown": (
        "Request arrived while the Application Pool was shutting down or recycling",
        "Check overlapping recycle settings and WAS Event Logs for unexpected recycles",
    ),
    "EntityTooLarge": (
        "Request body exceeded HTTP.sys maximum allowed size",
        "Verify payload size and HTTP.sys / IIS upload limits",
    ),
    "URL": (
        "Malformed or disallowed URL syntax rejected by HTTP.sys before reaching IIS",
        "Inspect raw client URL encoding and HTTP.sys UrlSegmentMaxLength / syntax rules",
    ),
    "Hostname": (
        "Invalid or unrecognised Host header rejected by HTTP.sys",
        "Verify IIS site bindings, DNS records, and Host header sent by client/gateway",
    ),
    "Verb": (
        "Invalid HTTP verb rejected by HTTP.sys",
        "Inspect caller request formatting or security scanner traffic",
    ),
    "Header": (
        "Malformed HTTP header rejected by HTTP.sys",
        "Capture raw request headers via browser HAR trace or proxy logs",
    ),
    "Timer_EntityBody": (
        "Client timed out while uploading the request body",
        "Check client network stability, proxy upload timeouts, or large payload transfers",
    ),
    "Timer_ConnectionIdle": (
        "HTTP.sys closed an idle keep-alive connection (usually normal traffic behaviour)",
        "Typically benign unless paired with client-side socket reset complaints",
    ),
    "Connection_Dropped": (
        "TCP connection closed unexpectedly before response completed",
        "Correlate with client network drops, load balancer idle timeouts, or w3wp.exe recycles",
    ),
}


def parse_args():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Parse IIS W3C (u_ex*.log) and Windows HTTPERR logs, merge matching "
            "errors chronologically, and export a single triage CSV."
        )
    )
    parser.add_argument(
        "inputs",
        nargs="+",
        type=Path,
        help="One or more IIS/HTTPERR log files or folders containing .log files",
    )
    parser.add_argument(
        "--status",
        default="errors",
        help=(
            'HTTP status filter: "errors" for all 4xx/5xx (default), "4xx", '
            '"5xx", or specific code(s)/substatus like "401", "500.19", or "401.3,503"'
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("errors_report.csv"),
        help="CSV output path (default: errors_report.csv)",
    )
    parser.add_argument(
        "--include-non-http",
        action="store_true",
        help="Also include HTTPERR entries with no HTTP status code (e.g. Timer_ConnectionIdle)",
    )
    return parser.parse_args()


def validate_status_filter(status_filter: str) -> None:
    """Reject empty or unsupported HTTP status filter tokens."""
    tokens = [token.strip().lower() for token in status_filter.split(",")]
    if not tokens or any(not token for token in tokens):
        raise ValueError("--status must contain one or more non-empty comma-separated tokens")

    supported = re.compile(r"(?:errors|4xx|5xx|\d{3}(?:\.\d+)?)\Z")
    for token in tokens:
        if not supported.fullmatch(token):
            raise ValueError(f"Unsupported --status token: {token!r}")


def output_matches_input(output_path: Path, input_files: list[Path]) -> bool:
    """Compare resolved, normalized paths to protect input logs from overwrite."""
    normalized_output = os.path.normcase(str(output_path.resolve()))
    return any(
        normalized_output == os.path.normcase(str(input_path.resolve()))
        for input_path in input_files
    )


def clean_value(value: str | None) -> str:
    """Normalise blank or '-' W3C placeholders to N/A."""
    if not value or value == "-":
        return "N/A"
    return value


def expand_inputs(paths: list[Path]) -> list[Path]:
    """Resolve input files and folders into a deduplicated list of log files."""
    resolved_files: list[Path] = []
    seen: set[Path] = set()

    for input_path in paths:
        if not input_path.exists():
            raise FileNotFoundError(f"Path not found: {input_path}")

        candidates = (
            sorted(p for p in input_path.glob("*.log") if p.is_file())
            if input_path.is_dir()
            else [input_path]
        )

        for candidate in candidates:
            resolved = candidate.resolve()
            if resolved not in seen:
                seen.add(resolved)
                resolved_files.append(candidate)

    return resolved_files


def matches_status(base_status: str, full_status: str, status_filter: str) -> bool:
    """Return True if an HTTP status/substatus matches the user's filter."""
    if not base_status.isdigit():
        return False

    code_num = int(base_status)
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
        if "." in token and token == full_status.lower():
            return True
        if token == base_status:
            return True

    return False


def classify_issue(base_status: str, log_source: str) -> str:
    """Classify an entry into its primary triage bucket."""
    if not base_status.isdigit():
        return "HTTP.sys Connection Event" if log_source == "HTTPERR" else "Other"

    code_num = int(base_status)
    if 400 <= code_num <= 499:
        return "Client / App (4xx)"
    if 500 <= code_num <= 599:
        return "Server / Infrastructure (5xx)"
    return "Other"


def format_win32(win32_code: str | None) -> str:
    """Format non-zero IIS Win32 status codes with a short plain-English note."""
    if not win32_code or win32_code in {"-", "0"}:
        return "N/A"
    note = WIN32_STATUS_NOTES.get(win32_code)
    return f"win32={win32_code} ({note})" if note else f"win32={win32_code}"


def diagnose(
    log_source: str, base_status: str, full_status: str, reason: str
) -> tuple[str, str]:
    """Return (probable_cause, next_investigation_step) for an IIS or HTTPERR row."""
    if log_source == "HTTPERR" and reason != "N/A":
        if reason in HTTPERR_DIAGNOSIS:
            return HTTPERR_DIAGNOSIS[reason]
        return (
            f"HTTP.sys rejected or dropped request (s-reason={reason})",
            "Check Windows HTTPERR documentation, App Pool state, and WAS Event Logs",
        )

    if full_status in IIS_DIAGNOSIS:
        return IIS_DIAGNOSIS[full_status]

    base_zero = f"{base_status}.0"
    if base_zero in IIS_DIAGNOSIS:
        return IIS_DIAGNOSIS[base_zero]

    if base_status.isdigit():
        code_num = int(base_status)
        if 400 <= code_num <= 499:
            return (
                f"Client, auth, or request-filtering failure (HTTP {full_status})",
                "Verify caller URL, credentials, headers, and IIS Request Filtering rules",
            )
        if 500 <= code_num <= 599:
            return (
                f"Server or backend infrastructure failure (HTTP {full_status})",
                "Correlate UTC timestamp with Event Viewer, Application Insights, and stdout logs",
            )

    return (
        "Unclassified log event",
        "Inspect surrounding raw log lines and Windows Event Viewer around this timestamp",
    )


def format_site_or_pool(log_source: str, record: dict[str, str]) -> str:
    """Build a readable site ID / App Pool / server endpoint label."""
    if log_source == "HTTPERR":
        parts = []
        site_id = clean_value(record.get("s-siteid"))
        queue = clean_value(record.get("s-queuename"))
        if site_id != "N/A":
            parts.append(f"Site {site_id}")
        if queue != "N/A":
            parts.append(queue)
        if parts:
            return " / ".join(parts)
    else:
        site_name = clean_value(record.get("s-sitename"))
        if site_name != "N/A":
            return site_name

    server_ip = clean_value(record.get("s-ip"))
    server_port = clean_value(record.get("s-port"))
    if server_ip != "N/A" and server_port != "N/A":
        return f"{server_ip}:{server_port}"
    return server_ip


def parse_w3c_file(
    log_file: Path, status_filter: str, include_non_http: bool
) -> tuple[list[dict[str, str | int]], bool]:
    """Parse an IIS W3C or Windows HTTPERR log file using its #Fields header."""
    rows: list[dict[str, str | int]] = []
    fields: list[str] = []
    log_source = ""
    found_fields_header = False

    # utf-8-sig handles UTF-8 BOMs often added by Windows editors.
    with log_file.open(encoding="utf-8-sig", errors="replace") as source:
        for line_number, raw_line in enumerate(source, start=1):
            line = raw_line.strip()
            if not line:
                continue

            if line.startswith("#Fields:"):
                fields = line.split(":", 1)[1].strip().split()
                log_source = "HTTPERR" if "s-reason" in fields else "IIS-W3SVC"
                found_fields_header = True
                continue

            if line.startswith("#") or not fields:
                continue

            parts = line.split()
            if len(parts) < len(fields):
                continue

            record = dict(zip(fields, parts))
            base_status = clean_value(record.get("sc-status"))
            substatus = clean_value(record.get("sc-substatus"))

            if log_source == "IIS-W3SVC" and base_status != "N/A" and substatus != "N/A":
                full_status = f"{base_status}.{substatus}"
            else:
                full_status = base_status

            is_non_http_event = log_source == "HTTPERR" and not base_status.isdigit()
            if is_non_http_event:
                if not include_non_http:
                    continue
            elif not matches_status(base_status, full_status, status_filter):
                continue

            date_val = clean_value(record.get("date"))
            time_val = clean_value(record.get("time"))
            timestamp_utc = (
                f"{date_val} {time_val}"
                if date_val != "N/A" and time_val != "N/A"
                else date_val
            )

            if log_source == "HTTPERR":
                reason_or_win32 = clean_value(record.get("s-reason"))
                endpoint = clean_value(record.get("cs-uri"))
                duration_ms = "N/A"
                username = "N/A"
            else:
                reason_or_win32 = format_win32(record.get("sc-win32-status"))
                endpoint = clean_value(record.get("cs-uri-stem"))
                duration_ms = clean_value(record.get("time-taken"))
                username = clean_value(record.get("cs-username"))

            probable_cause, next_step = diagnose(
                log_source,
                base_status,
                full_status,
                reason_or_win32 if log_source == "HTTPERR" else "N/A",
            )

            rows.append({
                "timestamp_utc": timestamp_utc,
                "log_source": log_source,
                "source_file": log_file.name,
                "line_number": line_number,
                "full_status": full_status,
                "issue_type": classify_issue(base_status, log_source),
                "reason_or_win32": reason_or_win32,
                "site_or_pool": format_site_or_pool(log_source, record),
                "client_ip": clean_value(record.get("c-ip")),
                "username": username,
                "http_method": clean_value(record.get("cs-method")),
                "endpoint": endpoint,
                "duration_ms": duration_ms,
                "probable_cause": probable_cause,
                "next_investigation_step": next_step,
            })

    return rows, found_fields_header


def neutralize_csv_value(field_name: str, value: str | int) -> str | int:
    """Prefix formula-like text while preserving numeric values and their fields."""
    if not isinstance(value, str):
        return value

    if field_name in {"line_number", "duration_ms"}:
        try:
            float(value)
            return value
        except ValueError:
            pass

    if value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def write_report(rows: list[dict[str, str | int]], output_path: Path) -> None:
    """Write merged triage rows to a single CSV report."""
    with output_path.open("w", newline="", encoding="utf-8") as report_file:
        writer = csv.DictWriter(report_file, fieldnames=CSV_FIELDNAMES)
        writer.writeheader()
        writer.writerows(
            {key: neutralize_csv_value(key, value) for key, value in row.items()}
            for row in rows
        )


def main() -> int:
    """Run multi-file IIS/HTTPERR triage, console summary, and CSV export."""
    args = parse_args()

    try:
        validate_status_filter(args.status)
        log_files = expand_inputs(args.inputs)
        if not log_files:
            print("No .log files found in the specified path(s).", file=sys.stderr)
            return 1

        if output_matches_input(args.output, log_files):
            print(
                f"Error: output path '{args.output}' matches an input log; refusing to overwrite it.",
                file=sys.stderr,
            )
            return 2

        all_rows: list[dict[str, str | int]] = []
        for log_file in log_files:
            file_rows, is_w3c = parse_w3c_file(
                log_file, args.status, args.include_non_http
            )
            if not is_w3c:
                print(
                    f"Warning: Skipped {log_file.name} (no W3C #Fields: header found).",
                    file=sys.stderr,
                )
                continue
            all_rows.extend(file_rows)

        if not all_rows:
            print(
                f"No entries matching '{args.status}' found across {len(log_files)} file(s); "
                "no report created."
            )
            return 0

        # Merge IIS and HTTPERR entries into one chronological UTC timeline.
        all_rows.sort(
            key=lambda row: (
                str(row["timestamp_utc"]),
                str(row["source_file"]),
                int(row["line_number"]),
            )
        )

        print(
            f"Matched {len(all_rows)} error(s) across {len(log_files)} file(s) "
            f"(filter: '{args.status}'):"
        )
        summary = Counter(
            (
                str(row["log_source"]),
                str(row["full_status"]),
                str(row["reason_or_win32"]),
                str(row["endpoint"]),
            )
            for row in all_rows
        )
        for (source, status, reason, endpoint), count in summary.most_common():
            detail = f" ({reason})" if reason != "N/A" else ""
            print(f"{count}: [{source} | {status}{detail}] {endpoint}")

        write_report(all_rows, args.output)
        print(f"\nWrote {len(all_rows)} merged rows to {args.output}")
        return 0
    except OSError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    except ValueError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())