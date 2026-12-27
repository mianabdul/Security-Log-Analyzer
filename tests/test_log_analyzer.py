
import unittest

from log_analyzer import analyze_log_line, analyze_logs


class TestLogAnalyzer(unittest.TestCase):

    def test_normal_login(self):
        log = "2026-12-27 10:00:00 192.168.1.10 Successful login"
        result = analyze_log_line(log)

        self.assertEqual(result["event"], "Normal Activity")

    def test_failed_login(self):
        log = "2026-12-27 10:00:00 192.168.1.10 Failed password"
        result = analyze_log_line(log)

        self.assertEqual(result["event"], "Failed Login")

    def test_sql_injection(self):
        log = "2026-12-27 10:00:00 192.168.1.10 SQL injection detected"
        result = analyze_log_line(log)

        self.assertEqual(result["event"], "Possible SQL Injection")

    def test_invalid_ip(self):
        log = "2026-12-27 10:00:00 999.999.999.999 Failed password"
        result = analyze_log_line(log)

        self.assertEqual(result["ip_address"], "Not found")

    def test_empty_logs(self):
        result = analyze_logs("")

        self.assertTrue(result.empty)

    def test_brute_force_detection(self):
        logs = ""

        for second in range(5):
            logs += (
                f"2026-12-27 10:00:0{second} "
                "192.168.1.20 Failed password\n"
            )

        result = analyze_logs(logs)

        self.assertTrue(
            (result["event"] == "Brute Force Attempt").all()
        )


if __name__ == "__main__":
    unittest.main()
