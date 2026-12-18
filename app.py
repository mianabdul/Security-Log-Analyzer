
import streamlit as st
import pandas as pd
import plotly.express as px
from log_analyzer import analyze_logs

# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="Security Log Analyzer",
    page_icon="🛡️",
    layout="wide"
)

# ==========================================
# CUSTOM DESIGN
# ==========================================

st.markdown("""
<style>
.stApp {
    background-color: #0b1120;
}

h1, h2, h3, p, label {
    color: #e2e8f0;
}

div[data-testid="stMetric"] {
    background: #172033;
    padding: 18px;
    border-radius: 12px;
    border: 1px solid #29364d;
}

div[data-testid="stMetricValue"] {
    color: #60a5fa;
}

</style>
""", unsafe_allow_html=True)

# ==========================================
# HEADER
# ==========================================

st.title("🛡️ Security Log Analyzer")

st.caption(
    "Cybersecurity Monitoring | Threat Detection | Log Investigation"
)

st.divider()

# ==========================================
# SIDEBAR
# ==========================================

st.sidebar.title("⚙️ Control Panel")

st.sidebar.write(
    "Upload your security log file for analysis."
)

uploaded_file = st.sidebar.file_uploader(
    "Upload Security Logs",
    type=["log", "txt"]
)

# ==========================================
# SAMPLE SECURITY LOGS
# ==========================================

sample_logs = """
2026-12-18 10:00:01 INFO User admin logged in successfully from 192.168.1.10
2026-12-18 10:01:12 WARNING Failed password for root from 203.0.113.45
2026-12-18 10:02:30 ALERT Multiple failed login attempts from 198.51.100.23
2026-12-18 10:03:15 CRITICAL SQL injection attempt UNION SELECT from 192.0.2.55
2026-12-18 10:04:10 INFO Firewall blocked connection from 203.0.113.77
2026-12-18 10:05:20 ALERT Port scan detected from 198.51.100.88
2026-12-18 10:06:30 INFO User guest logged in successfully from 192.168.1.20
2026-12-18 10:07:40 CRITICAL Ransomware malware detected on workstation
"""

# ==========================================
# READ LOG FILE
# ==========================================

if uploaded_file is not None:

    log_text = uploaded_file.getvalue().decode(
        "utf-8",
        errors="replace"
    )

    source = uploaded_file.name

else:

    log_text = sample_logs
    source = "Built-in Sample Logs"

# ==========================================
# ANALYZE LOGS
# ==========================================

df = analyze_logs(log_text)

st.info(f"Current Data Source: {source}")

if df.empty:

    st.warning(
        "No log entries found. Please upload a valid log file."
    )

    st.stop()

# ==========================================
# SECURITY OVERVIEW
# ==========================================

total_logs = len(df)

critical = (df["severity"] == "Critical").sum()
high = (df["severity"] == "High").sum()
medium = (df["severity"] == "Medium").sum()
low = (df["severity"] == "Low").sum()

st.subheader("📊 Security Overview")

col1, col2, col3, col4, col5 = st.columns(5)

col1.metric("Total Logs", total_logs)
col2.metric("🔴 Critical", critical)
col3.metric("🟠 High", high)
col4.metric("🟡 Medium", medium)
col5.metric("🟢 Low", low)

st.divider()

# ==========================================
# THREAT ANALYTICS
# ==========================================

st.subheader("📈 Threat Analytics")

chart_col1, chart_col2 = st.columns(2)

with chart_col1:

    severity_counts = (
        df["severity"]
        .value_counts()
        .reindex(
            ["Critical", "High", "Medium", "Low"],
            fill_value=0
        )
        .reset_index()
    )

    severity_counts.columns = ["Severity", "Count"]

    fig = px.pie(
        severity_counts,
        names="Severity",
        values="Count",
        title="Log Severity Distribution",
        hole=0.45
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )

with chart_col2:

    event_counts = (
        df["event"]
        .value_counts()
        .reset_index()
    )

    event_counts.columns = ["Event", "Count"]

    fig2 = px.bar(
        event_counts,
        x="Event",
        y="Count",
        title="Security Events",
        color="Count"
    )

    st.plotly_chart(
        fig2,
        use_container_width=True
    )

st.divider()

# ==========================================
# ADVANCED LOG INVESTIGATION
# ==========================================

st.subheader("🔍 Log Investigation")

# Severity filter

severity_filter = st.multiselect(
    "Filter by Severity",
    ["Critical", "High", "Medium", "Low"],
    default=["Critical", "High", "Medium", "Low"]
)

# Search box

search_query = st.text_input(
    "🔎 Search by IP Address, Event or Keyword",
    placeholder="Example: 192.0.2.55 or SQL Injection"
)

# Apply severity filtering

filtered_df = df[
    df["severity"].isin(severity_filter)
].copy()

# Apply keyword searching

if search_query:

    searchable_columns = [
        "ip_address",
        "event",
        "description",
        "raw_log"
    ]

    search_mask = filtered_df[
        searchable_columns
    ].apply(
        lambda column: column.astype(str).str.contains(
            search_query,
            case=False,
            na=False,
            regex=False
        )
    ).any(axis=1)

    filtered_df = filtered_df[search_mask]

# Show results

st.write(
    f"Showing {len(filtered_df)} of {total_logs} log entries."
)

st.dataframe(
    filtered_df[
        [
            "timestamp",
            "ip_address",
            "event",
            "severity",
            "description",
            "raw_log"
        ]
    ],
    use_container_width=True,
    hide_index=True
)

st.divider()

# ==========================================
# SUSPICIOUS IP ACTIVITY
# ==========================================

st.subheader("🚨 Suspicious IP Activity")

suspicious_df = df[
    df["severity"].isin(["Critical", "High"])
    & (df["ip_address"] != "Not found")
]

if not suspicious_df.empty:

    ip_report = (
        suspicious_df
        .groupby("ip_address")
        .agg(
            Suspicious_Events=("event", "count"),

            Detected_Activities=(
                "event",
                lambda values: ", ".join(
                    sorted(set(values))
                )
            )
        )
        .reset_index()
        .sort_values(
            "Suspicious_Events",
            ascending=False
        )
    )

    col1, col2 = st.columns(2)

    col1.metric(
        "Unique IPs Associated With High/Critical Events",
        len(ip_report)
    )

    col2.metric(
        "Total High/Critical IP-Associated Events",
        len(suspicious_df)
    )

    st.dataframe(
        ip_report,
        use_container_width=True,
        hide_index=True
    )

else:

    st.success(
        "No high or critical IP-associated events found."
    )

st.divider()

# ==========================================
# DOWNLOAD SECURITY REPORT
# ==========================================

st.subheader("📥 Export Security Report")

csv_data = filtered_df.to_csv(
    index=False
).encode("utf-8")

st.download_button(
    label="Download Security Report (CSV)",
    data=csv_data,
    file_name="security_analysis_report.csv",
    mime="text/csv"
)

# ==========================================
# FOOTER
# ==========================================

st.divider()

st.caption(
    "Security Log Analyzer | Academic Cybersecurity Project | "
    "Rule-Based Threat Detection Prototype"
)
