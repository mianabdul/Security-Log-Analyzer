# Security Log Analyzer

A Python-based security log analysis dashboard that helps identify suspicious activities from system and network logs.

## Project Overview

Security Log Analyzer is designed to analyze uploaded security log files, identify potentially suspicious events, classify their severity, and present the results through an interactive dashboard.

## Features

- Upload `.log` and `.txt` files.
- Extract timestamps and IP addresses.
- Detect suspicious activities using rule-based detection.
- Identify possible brute-force login attempts.
- Classify events by severity:
  - Critical
  - High
  - Medium
  - Low
- Monitor successful and failed login activity.
- Search and filter security events.
- Generate suspicious IP reports.
- Export analyzed results as CSV.
- Interactive charts and dashboard.

## Technologies Used

- Python
- Streamlit
- Pandas
- Plotly
- Regular Expressions
- Git and GitHub

## Installation

Clone the repository:

```bash
git clone https://github.com/mianabdul/Security-Log-Analyzer.git
```

Open the project directory:

```bash
cd Security-Log-Analyzer
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Run the application:

```bash
python -m streamlit run app.py
```

The dashboard will open in your browser.

## Project Structure

```text
Security-Log-Analyzer/
│
├── app.py
├── log_analyzer.py
├── requirements.txt
├── brute_force_test.log
│
└── sample_logs/
    └── security.log
```

## Detection Method

The project currently uses rule-based detection to identify suspicious log patterns.

For example, repeated failed login attempts from the same IP address can be classified as a possible brute-force attempt when at least three failed login entries are detected.

This is a heuristic detection method and does not independently prove that an attack occurred.

## Project Status

Development in progress.

## Author

Abdul Rehman

GitHub: https://github.com/mianabdul