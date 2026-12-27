
import unittest
import pandas as pd

from log_analyzer import (
    extract_ip,
    extract_timestamp,
    analyze_log_line,
    analyze_logs,
    detect_time_based_brute_force
)


class TestLogValidation(unittest.TestCase):

    # IP Address Validation Tests

    def test_valid_ip_address(self):
        log = "Failed password from 192.168.1.10"
        self.assertEqual(extract_ip(log), "192.168.1.10")

    def test_invalid_ip_address(self):
        log = "Failed password from 999.999.999.999"
        self.assertEqual(extract_ip(log), "Not found")

    def test_no_ip_address(self):
        log = "User login successful"
        self.assertEqual(extract_ip(log), "Not found")

    def test_multiple_ip_addresses(self):
        log = "Connection from 999.999.999.999 and 10.0.0.5"
        self.assertEqual(extract_ip(log), "10.0.0.5")

    # Timestamp Validation Tests

    def test_valid_timestamp(self):
        log = "2026-12-27 10:30:45 Failed password"
        self.assertEqual(
            extract_timestamp(log),
            "2026-12-27 10:30:45"
        )

    def test_missing_timestamp(self):
        log = "Failed password from 192.168.1.10"
        self.assertEqual(extract_timestamp(log), "Not available")

    def test_malformed_timestamp_format(self):
        log = "27-12-2026 10:30 Failed password"
        self.assertEqual(extract_timestamp(log), "Not available")

    # Log File Validation Tests

    def test_empty_log_file(self):
        result = analyze_logs("")
        self.assertTrue(result.empty)

    def test_blank_lines_are_ignored(self):
        logs = """


2026-12-27 10:30:45 192.168.1.10 Failed password


"""
        result = analyze_logs(logs)
        self.assertEqual(len(result), 1)

    def test_log_without_timestamp(self):
        log = "192.168.1.10 Failed password"
        result = analyze_log_line(log)
        self.assertEqual(result["timestamp"], "Not available")

    # Security Threat Detection Tests

    def test_malware_detection(self):
        result = analyze_log_line(
            "2026-12-27 10:30:45 Malware detected"
        )
        self.assertEqual(result["event"], "Malware Alert")

    def test_port_scan_detection(self):
        result = analyze_log_line(
            "2026-12-27 10:30:45 Port scan detected"
        )
        self.assertEqual(result["event"], "Port Scanning")

    def test_privilege_escalation_detection(self):
        result = analyze_log_line(
            "2026-12-27 10:30:45 Unauthorized root access"
        )
        self.assertEqual(result["event"], "Privilege Escalation")

    def test_blocked_access_detection(self):
        result = analyze_log_line(
            "2026-12-27 10:30:45 Firewall blocked access"
        )
        self.assertEqual(result["event"], "Blocked Access")

    # Additional Code Coverage Tests

    def test_empty_dataframe(self):
        df = pd.DataFrame()

        result = detect_time_based_brute_force(df)

        self.assertTrue(result.empty)

    def test_time_window_expiration(self):
        logs = """
2026-12-27 10:00:00 192.168.1.10 Failed password
2026-12-27 10:03:00 192.168.1.10 Failed password
2026-12-27 10:06:00 192.168.1.10 Failed password
2026-12-27 10:09:00 192.168.1.10 Failed password
2026-12-27 10:12:00 192.168.1.10 Failed password
"""

        result = analyze_logs(logs)

        self.assertTrue(
            (result["event"] == "Failed Login").all()
        )


if __name__ == "__main__":
    unittest.main()
