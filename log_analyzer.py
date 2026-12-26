
import re
import ipaddress
import pandas as pd
from collections import Counter

# Detection settings
DETECTION_THRESHOLD = 5
WINDOW_SECONDS = 120

IP_PATTERN = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"

TIMESTAMP_PATTERN = (
    r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}"
)

THREAT_RULES = [
    {
        "keywords": ["sql injection", "union select", "or 1=1"],
        "severity": "Critical",
        "event": "Possible SQL Injection",
        "description": "Possible SQL injection attack detected."
    },
    {
        "keywords": ["privilege escalation", "unauthorized root"],
        "severity": "Critical",
        "event": "Privilege Escalation",
        "description": "Possible unauthorized privilege escalation."
    },
    {
        "keywords": ["ransomware", "malware", "virus detected"],
        "severity": "Critical",
        "event": "Malware Alert",
        "description": "Malicious software activity reported."
    },
    {
        "keywords": ["brute force", "multiple failed login"],
        "severity": "High",
        "event": "Brute Force Attempt",
        "description": "Possible repeated login attack."
    },
    {
        "keywords": ["port scan", "scan detected"],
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
        "keywords": ["firewall blocked", "access denied"],
        "severity": "Low",
        "event": "Blocked Access",
        "description": "Access was blocked by a security control."
    }
]


def extract_ip(line):
    matches = re.findall(IP_PATTERN, line)

    for candidate in matches:
        try:
            ipaddress.ip_address(candidate)
            return candidate
        except ValueError:
            continue

    return "Not found"


def extract_timestamp(line):
    match = re.search(TIMESTAMP_PATTERN, line)

    if match:
        return match.group()

    return "Not available"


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
        if any(keyword in text for keyword in rule["keywords"]):
            result["severity"] = rule["severity"]
            result["event"] = rule["event"]
            result["description"] = rule["description"]
            break

    return result


def detect_time_based_brute_force(df):
    """
    Detect 5 or more failed login attempts from
    the same IP within a 2-minute time window.
    """

    if df.empty:
        return df

    # Identify individual failed login events
    failed_mask = df["event"] == "Failed Login"

    # Only use records with a valid IP and timestamp
    candidates = df[
        failed_mask &
        (df["ip_address"] != "Not found")
    ].copy()

    candidates["_datetime"] = pd.to_datetime(
        candidates["timestamp"],
        errors="coerce"
    )

    candidates = candidates.dropna(subset=["_datetime"])

    suspicious_indices = set()

    # Analyze each IP separately
    for ip, group in candidates.groupby("ip_address"):

        group = group.sort_values("_datetime")

        times = group["_datetime"].tolist()
        indices = group.index.tolist()

        left = 0

        for right in range(len(times)):

            # Keep only attempts within the 2-minute window
            while (
                left <= right and
                (times[right] - times[left]).total_seconds()
                > WINDOW_SECONDS
            ):
                left += 1

            attempt_count = right - left + 1

            if attempt_count >= DETECTION_THRESHOLD:

                for position in range(left, right + 1):
                    suspicious_indices.add(indices[position])

    # Update detected brute-force events
    for index in suspicious_indices:

        ip = df.loc[index, "ip_address"]

        df.loc[index, "event"] = "Brute Force Attempt"
        df.loc[index, "severity"] = "High"

        df.loc[index, "description"] = (
            f"At least {DETECTION_THRESHOLD} failed login attempts "
            f"detected from {ip} within "
            f"{WINDOW_SECONDS // 60} minutes."
        )

    return df


def analyze_logs(log_text):

    results = []

    lines = log_text.splitlines()

    for line in lines:

        if line.strip():
            results.append(analyze_log_line(line))

    columns = [
        "timestamp",
        "ip_address",
        "event",
        "severity",
        "description",
        "raw_log"
    ]

    if not results:
        return pd.DataFrame(columns=columns)

    df = pd.DataFrame(results)

    # Apply time-based brute-force detection
    df = detect_time_based_brute_force(df)

    return df
