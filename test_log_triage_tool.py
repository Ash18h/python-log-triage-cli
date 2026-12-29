import csv
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import patch


REPOSITORY_ROOT = Path(__file__).resolve().parent
TOOL_DIRECTORY = REPOSITORY_ROOT / "LogTriageTool"
sys.path.insert(0, str(TOOL_DIRECTORY))

import LogTriageTool as tool


class LogTriageToolTests(unittest.TestCase):
    def run_main(self, arguments):
        stdout = StringIO()
        stderr = StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            with patch.object(sys, "argv", ["LogTriageTool.py"] + arguments):
                result = tool.main()
        return result, stdout.getvalue(), stderr.getvalue()

    def write_iis_log(self, directory, name="iis.log"):
        path = Path(directory) / name
        path.write_text(
            "# IIS synthetic test log\n"
            "#Fields: date time cs-uri-stem sc-status sc-substatus sc-win32-status c-ip cs-username\n"
            "2026-01-02 12:00:00 /one 401 3 5 192.0.2.10 -\n"
            "# changed IIS logging fields\n"
            "#Fields: date time sc-status sc-substatus sc-win32-status cs-uri-stem c-ip cs-username\n"
            "2026-01-02 12:02:00 500 19 50 /two 192.0.2.11 CONTOSO\\user\n"
            "2026-01-02 12:03:00 503 0 0 /three 192.0.2.12 -\n"
            "2026-01-02 12:04:00 404 11 0 /four 192.0.2.13 -\n",
            encoding="utf-8",
        )
        return path

    def test_iis_dynamic_fields_placeholders_and_diagnostics(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = self.write_iis_log(temporary_directory)
            rows, has_header = tool.parse_w3c_file(path, "errors", False)

        self.assertTrue(has_header)
        self.assertEqual(
            [row["full_status"] for row in rows],
            ["401.3", "500.19", "503.0", "404.11"],
        )
        self.assertEqual(rows[0]["timestamp_utc"], "2026-01-02 12:00:00")
        self.assertEqual(rows[0]["username"], "N/A")
        self.assertEqual(rows[1]["username"], "CONTOSO\\user")
        self.assertIn("ERROR_NOT_SUPPORTED", tool.format_win32("50"))
        self.assertIn("missing/unsupported IIS module", rows[1]["next_investigation_step"])
        self.assertIn("double-escaped", rows[3]["probable_cause"].lower())

    def test_httperr_include_non_http_and_na_status(self):
        content = (
            "#Fields: date time c-ip cs-method cs-uri sc-status s-siteid s-reason s-queuename\n"
            "2026-01-02 12:00:00 192.0.2.1 GET /api 503 1 QueueFull PoolA\n"
            "2026-01-02 12:01:00 192.0.2.2 - - - - Timer_ConnectionIdle -\n"
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "httperr.log"
            path.write_text(content, encoding="utf-8")
            http_rows, _ = tool.parse_w3c_file(path, "errors", False)
            all_rows, _ = tool.parse_w3c_file(path, "errors", True)

        self.assertEqual(len(http_rows), 1)
        self.assertEqual(len(all_rows), 2)
        self.assertEqual(all_rows[1]["full_status"], "N/A")
        self.assertEqual(all_rows[1]["issue_type"], "HTTP.sys Connection Event")

    def test_supported_status_filters(self):
        statuses = [
            ("401", "3"),
            ("500", "19"),
            ("503", "0"),
            ("200", "0"),
        ]
        expected = {
            "errors": 3,
            "4xx": 1,
            "5xx": 2,
            "401": 1,
            "500.19": 1,
            "401.3,503": 2,
        }
        with tempfile.TemporaryDirectory() as temporary_directory:
            log_path = Path(temporary_directory) / "statuses.log"
            lines = ["#Fields: date time sc-status sc-substatus cs-uri-stem"]
            lines.extend(
                "2026-01-02 12:00:{:02d} {} {} /resource".format(index, base, substatus)
                for index, (base, substatus) in enumerate(statuses)
            )
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            for status_filter, expected_count in expected.items():
                with self.subTest(status=status_filter):
                    output = Path(temporary_directory) / (status_filter.replace(",", "_") + ".csv")
                    result, _, stderr = self.run_main(
                        [str(log_path), "--status", status_filter, "--output", str(output)]
                    )
                    self.assertEqual(result, 0, stderr)
                    with output.open(encoding="utf-8", newline="") as report:
                        self.assertEqual(len(list(csv.DictReader(report))), expected_count)

    def test_invalid_status_tokens_exit_two_before_reading_input(self):
        invalid_filters = ["", "401,", ",401", "401,,503", "unknown"]
        for status_filter in invalid_filters:
            with self.subTest(status=status_filter):
                result, _, stderr = self.run_main(
                    ["missing.log", "--status", status_filter]
                )
                self.assertEqual(result, 2)
                self.assertIn("--status", stderr)

    def test_empty_and_malformed_input_and_zero_matches(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            empty = Path(temporary_directory) / "empty.log"
            empty.write_bytes(b"")
            malformed = Path(temporary_directory) / "malformed.log"
            malformed.write_bytes(
                b"#Fields: date time sc-status sc-substatus cs-uri-stem\n"
                b"\xff\xfe\x80\x81\n"
                b"2026-01-02 12:00:00 200 0 /ok\n"
            )
            empty_output = Path(temporary_directory) / "empty.csv"
            result, _, _ = self.run_main([str(empty), "--output", str(empty_output)])
            self.assertEqual(result, 0)
            self.assertFalse(empty_output.exists())

            rows, has_header = tool.parse_w3c_file(malformed, "errors", False)
            self.assertTrue(has_header)
            self.assertEqual(rows, [])

            no_match_output = Path(temporary_directory) / "no-match.csv"
            result, stdout, _ = self.run_main(
                [str(malformed), "--output", str(no_match_output)]
            )
            self.assertEqual(result, 0)
            self.assertIn("no report created", stdout)
            self.assertFalse(no_match_output.exists())

    def test_chronological_merge_sort_across_files(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            first = Path(temporary_directory) / "first.log"
            second = Path(temporary_directory) / "second.log"
            header = "#Fields: date time sc-status sc-substatus cs-uri-stem\n"
            first.write_text(header + "2026-01-02 12:05:00 500 0 /late\n", encoding="utf-8")
            second.write_text(header + "2026-01-02 12:01:00 503 0 /early\n", encoding="utf-8")
            output = Path(temporary_directory) / "merged.csv"
            result, _, stderr = self.run_main(
                [str(first), str(second), "--output", str(output)]
            )
            self.assertEqual(result, 0, stderr)
            with output.open(encoding="utf-8", newline="") as report:
                rows = list(csv.DictReader(report))
        self.assertEqual([row["endpoint"] for row in rows], ["/early", "/late"])

    def test_csv_formula_neutralization_and_schema(self):
        formula_values = ["=1+1", "+cmd", "-1+2", "@SUM(A1)", "\tformula", "\rformula"]
        expected_headers = [
            "timestamp_utc", "log_source", "source_file", "line_number", "full_status",
            "issue_type", "reason_or_win32", "site_or_pool", "client_ip", "username",
            "http_method", "endpoint", "duration_ms", "probable_cause",
            "next_investigation_step",
        ]
        with tempfile.TemporaryDirectory() as temporary_directory:
            output = Path(temporary_directory) / "report.csv"
            rows = []
            for value in formula_values:
                row = {field: "N/A" for field in tool.CSV_FIELDNAMES}
                row.update({"line_number": 12, "duration_ms": "-17", "endpoint": value})
                rows.append(row)
            tool.write_report(rows, output)
            with output.open(encoding="utf-8", newline="") as report:
                reader = csv.DictReader(report)
                exported = list(reader)
                headers = reader.fieldnames

        self.assertEqual(headers, expected_headers)
        self.assertEqual([row["endpoint"] for row in exported], ["'" + value for value in formula_values])
        self.assertTrue(all(row["line_number"] == "12" for row in exported))
        self.assertTrue(all(row["duration_ms"] == "-17" for row in exported))
        self.assertTrue(all(row["username"] == "N/A" for row in exported))

    def test_output_collision_protection_direct_and_directory(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_file = Path(temporary_directory) / "source.log"
            input_file.write_text(
                "#Fields: date time sc-status sc-substatus cs-uri-stem\n"
                "2026-01-02 12:00:00 200 0 /ok\n",
                encoding="utf-8",
            )
            original = input_file.read_bytes()
            result, _, stderr = self.run_main([str(input_file), "--output", str(input_file)])
            self.assertEqual(result, 2)
            self.assertIn("refusing to overwrite", stderr)
            self.assertEqual(input_file.read_bytes(), original)

            result, _, stderr = self.run_main(
                [temporary_directory, "--output", str(input_file)]
            )
            self.assertEqual(result, 2)
            self.assertIn("refusing to overwrite", stderr)
            self.assertEqual(input_file.read_bytes(), original)

    @unittest.skipUnless(os.name == "nt", "Case-insensitive path collision is Windows-specific")
    def test_output_collision_case_variation_on_windows(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_file = Path(temporary_directory) / "source.log"
            input_file.write_text("#Fields: date time sc-status\n", encoding="utf-8")
            case_variant = input_file.with_name(input_file.name.upper())
            original = input_file.read_bytes()
            result, _, stderr = self.run_main(
                [str(input_file), "--output", str(case_variant)]
            )
            self.assertEqual(result, 2)
            self.assertIn("refusing to overwrite", stderr)
            self.assertEqual(input_file.read_bytes(), original)

    def test_end_to_end_cli_with_repository_samples(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            output = Path(temporary_directory) / "samples.csv"
            command = [
                sys.executable,
                str(TOOL_DIRECTORY / "LogTriageTool.py"),
                str(TOOL_DIRECTORY / "sample_iis_u_ex.log"),
                str(TOOL_DIRECTORY / "sample_httperr.log"),
                "--output",
                str(output),
            ]
            completed = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            with output.open(encoding="utf-8", newline="") as report:
                rows = list(csv.DictReader(report))
        self.assertEqual(len(rows), 10)
        self.assertEqual(
            [row["timestamp_utc"] for row in rows],
            sorted(row["timestamp_utc"] for row in rows),
        )


if __name__ == "__main__":
    unittest.main()
