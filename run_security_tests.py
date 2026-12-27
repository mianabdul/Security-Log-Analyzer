
import unittest
from datetime import datetime


class SecurityTestResult(unittest.TextTestResult):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.passed_tests = []
        self.failed_tests = []
        self.error_tests = []
        self.skipped_tests = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed_tests.append(test.id())

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.failed_tests.append((test.id(), self._exc_info_to_string(err, test)))

    def addError(self, test, err):
        super().addError(test, err)
        self.error_tests.append((test.id(), self._exc_info_to_string(err, test)))

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.skipped_tests.append((test.id(), reason))


def generate_report(result):

    total = result.testsRun
    passed = len(result.passed_tests)
    failed = len(result.failed_tests)
    errors = len(result.error_tests)
    skipped = len(result.skipped_tests)

    report = []

    report.append("SECURITY LOG ANALYZER - TEST REPORT")
    report.append("=" * 45)
    report.append(f"Date and Time: {datetime.now()}")
    report.append("")
    report.append("TEST SUMMARY")
    report.append("-" * 45)
    report.append(f"Total Tests: {total}")
    report.append(f"Passed: {passed}")
    report.append(f"Failed: {failed}")
    report.append(f"Errors: {errors}")
    report.append(f"Skipped: {skipped}")

    if total > 0:
        pass_rate = (passed / total) * 100
    else:
        pass_rate = 0

    report.append(f"Pass Rate: {pass_rate:.2f}%")
    report.append("")

    report.append("PASSED TESTS")
    report.append("-" * 45)

    for test in result.passed_tests:
        report.append(f"[PASS] {test}")

    report.append("")
    report.append("FAILED TESTS")
    report.append("-" * 45)

    for test, error in result.failed_tests:
        report.append(f"[FAIL] {test}")
        report.append(error)

    report.append("")
    report.append("TEST ERRORS")
    report.append("-" * 45)

    for test, error in result.error_tests:
        report.append(f"[ERROR] {test}")
        report.append(error)

    report.append("")
    report.append("SKIPPED TESTS")
    report.append("-" * 45)

    for test, reason in result.skipped_tests:
        report.append(f"[SKIPPED] {test}: {reason}")

    report.append("")

    if result.wasSuccessful():
        report.append("FINAL RESULT: ALL EXECUTED TESTS PASSED")
    else:
        report.append("FINAL RESULT: SOME TESTS FAILED OR HAD ERRORS")

    report.append("=" * 45)

    report_text = "\n".join(report)

    with open("security_test_report.txt", "w", encoding="utf-8") as file:
        file.write(report_text)

    print("\n" + report_text)
    print("\nReport saved as security_test_report.txt")


def main():

    print("Running Security Log Analyzer Tests...\n")

    loader = unittest.TestLoader()
    test_suite = loader.discover("tests")

    runner = unittest.TextTestRunner(
        verbosity=2,
        resultclass=SecurityTestResult
    )

    result = runner.run(test_suite)

    generate_report(result)


if __name__ == "__main__":
    main()
