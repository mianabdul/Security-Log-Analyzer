\# Security Test Cases

\*\*Project:\*\* Security Log Analyzer  

\*\*Contributor:\*\* Abdullah  

\*\*Branch:\*\* abdullah-work



\## 1. Purpose

This document describes the test cases used to check the Security Log Analyzer. The tests focus on log analysis, IP extraction, severity classification, brute-force detection, and SQL injection detection.



\## 2. Test Environment

\- Operating System: Windows

\- Programming Language: Python

\- Framework: Streamlit

\- Application command: `python -m streamlit run app.py`



\## 3. Test Cases



| Test ID | Feature | Test Description | Expected Result | Actual Result | Status |

|---|---|---|---|---|---|

| TC-01 | Application Startup | Run the Streamlit application. | Application opens successfully in the browser. | Pending | Not tested |

| TC-02 | Log Analysis | Upload a supported log file containing log entries. | Application reads and displays the log entries. | Pending | Not tested |

| TC-03 | IP Extraction | Analyze log entries containing IP addresses. | IP addresses are extracted from the entries. | Pending | Not tested |

| TC-04 | Severity Classification | Analyze log entries with different severity levels. | Entries are assigned severity classifications. | Pending | Not tested |

| TC-05 | Brute-Force Detection | Test five failed login attempts from the same IP within 120 seconds. | The application identifies a brute-force attempt and reports High severity. | Pending | Not tested |

| TC-06 | SQL Injection Detection | Test a log entry containing a SQL injection pattern. | The application identifies the suspicious pattern if it matches the implemented detection rules. | Pending | Not tested |



\## 4. Brute-Force Test Details



\*\*Scenario:\*\* Five failed login attempts from the same IP address within 120 seconds.



\*\*Test IP:\*\* `192.168.10.50`



\*\*Expected Result:\*\*

\- The application detects the repeated failed login attempts.

\- The event is identified as `Brute Force Attempt`.

\- The severity is reported as `High`.



\## 5. Test Summary



The test cases above cover the main security-analysis features of the project. Actual results will be recorded after each test is performed.



\## 6. Conclusion



Security testing helps verify that the Security Log Analyzer processes log entries and identifies suspicious activity as expected. Any failed tests or unexpected results should be reported to the development team for investigation.

