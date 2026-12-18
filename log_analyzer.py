
import re
import ipaddress
import pandas as pd
from collections import Counter

# ==========================================
# SECURITY LOG ANALYZER ENGINE
# ==========================================

IP_PATTERN = r"\b(?:\d{1,3}\.){4}\b|\b(?:\d{1,3}\.){3}\d{1,3}\b"

TIMESTAMP_PATTERN = (
    r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}"
)

# ==========================================
# THREAT DETECTION RULES
# ==========================================

THREAT_RULES = [
    {
        "keywords": [
            "sql injection",
            "union select",
            "or 1=1"
        ],
        "severity": "Critical",
        "event": "Possible SQL Injection",
        "description": "Possible SQL injection attack detected."
    },
    {
        "keywords": [
            "privilege escalation",
            "unauthorized root"
        ],
        "severity": "Critical",
        "event": "Privilege Escalation",
        "description": "Possible unauthorized privilege escalation."
    },
    {
        "keywords": [
            "ransomware",
            "malware",
            "virus detected"
        ],
        "severity": "Critical",
        "event": "Malware Alert",
        "description": "Malicious software activity reported."
    },
    {
        "keywords": [
            "brute force",
            "multiple failed login"
        ],
        "severity": "High",
        "event": "Brute Force Attempt",
        "description": "Possible repeated login attack."
    },
    {
        "keywords": [
            "port scan",
            "scan detected"
        ],
        "severity": "High",
        "event": "Port Scanning",
        "description": "Possible network scanning activity."
    },
    {
        "keywords": [
            "failed password",
            "login failed",
            "authentication failure"
        ],
        "severity": "Medium",
        "event": "Failed Login",
        "description": "Unsuccessful login attempt."
    },
    {
        "keywords": [
            "firewall blocked",
            "access denied"
        ],
        "severity": "Low",
        "event": "Blocked Access",
        "description": "Access was blocked by a security control."
    }
]

# ==========================================
# IP ADDRESS EXTRACTION
# ==========================================

def extract_ip(line):

    matches = re.findall(IP_PATTERN, line)

    for candidate in matches:

        try:
            ipaddress.ip_address(candidate)
            return candidate

        except ValueError:
            continue

    return "Not found"


# ==========================================
# TIMESTAMP EXTRACTION
# ==========================================

def extract_timestamp(line):

    match = re.search(
        TIMESTAMP_PATTERN,
        line
    )

    if match:

        return match.group()

    return "Not available"


# ==========================================
# ANALYZE SINGLE LOG
# ==========================================

def analyze_log_line(line):

    result = {
        "timestamp": extract_timestamp(line),
        "ip_address": extract_ip(line),
        "event": "Normal Activity",
        "severity": "Low",
        "description": "No known suspicious pattern detected.",
        "raw_log": line.strip()
    }

    text = line.lower()

    for rule in THREAT_RULES:

        if any(
            keyword in text
            for keyword in rule["keywords"]
        ):

            result["severity"] = rule["severity"]
            result["event"] = rule["event"]
            result["description"] = rule["description"]

            break

    return result


# ==========================================
# ANALYZE COMPLETE LOG FILE
# ==========================================

def analyze_logs(log_text):

    results = []

    lines = log_text.splitlines()

    # Analyze individual log entries
    for line in lines:

        if line.strip():

            result = analyze_log_line(line)

            results.append(result)

    if not results:

        return pd.DataFrame(
            columns=[
                "timestamp",
                "ip_address",
                "event",
                "severity",
                "description",
                "raw_log"
            ]
        )

    df = pd.DataFrame(results)

    # ======================================
    # AUTOMATIC BRUTE FORCE DETECTION
    # ======================================

    failed_logins = df[
        df["event"] == "Failed Login"
    ]

    # Count failed login attempts per IP
    ip_counts = Counter(
        failed_logins[
            failed_logins["ip_address"] != "Not found"
        ]["ip_address"]
    )

    # Three or more failed logins from one IP
    # are flagged as a possible brute force attempt
    for ip, count in ip_counts.items():

        if count >= 3:

            mask = (
                (df["ip_address"] == ip)
                & (df["event"] == "Failed Login")
            )

            df.loc[mask, "event"] = "Brute Force Attempt"

            df.loc[mask, "severity"] = "High"

            df.loc[mask, "description"] = (
                f"{count} failed login attempts detected "
                f"from this IP address."
            )

    return df
