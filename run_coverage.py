
import coverage
import unittest


def main():

    print("\nSECURITY LOG ANALYZER - CODE COVERAGE")
    print("=" * 45)

    # Start measuring code coverage
    cov = coverage.Coverage(
        source=["log_analyzer"],
        omit=["*/__pycache__/*"]
    )

    cov.start()

    # Discover and run all tests
    loader = unittest.TestLoader()
    test_suite = loader.discover("tests")

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(test_suite)

    # Stop coverage measurement
    cov.stop()
    cov.save()

    print("\nCOVERAGE SUMMARY")
    print("=" * 45)

    # Display coverage percentage
    cov.report()

    # Generate HTML report
    cov.html_report(directory="coverage_html")

    print("\nHTML report generated successfully!")
    print("Open coverage_html/index.html in your browser.")

    if result.wasSuccessful():
        print("\nTEST RESULT: ALL TESTS PASSED")
    else:
        print("\nTEST RESULT: SOME TESTS FAILED")

    print("=" * 45)


if __name__ == "__main__":
    main()
