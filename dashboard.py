import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd
import plotly.express as px
import streamlit as st

# =========================================================
# Optional bot import from separate folder
# =========================================================
BOT_DIR = Path(__file__).resolve().parent / "soc_llm_bot"
if BOT_DIR.exists() and str(BOT_DIR) not in sys.path:
    sys.path.append(str(BOT_DIR))

try:
    from soc_gemini_bot import SocGeminiBot
    BOT_AVAILABLE = True
    BOT_IMPORT_ERROR = None
except Exception as e:
    SocGeminiBot = None
    BOT_AVAILABLE = False
    BOT_IMPORT_ERROR = str(e)

# =========================================================
# Page config
# =========================================================
st.set_page_config(
    page_title="SOC Web Detection Dashboard",
    page_icon="🛡️",
    layout="wide",
)

# =========================================================
# Styling
# =========================================================
st.markdown(
    """
    <style>
    .block-container {
        padding-top: 4.8rem;
        padding-bottom: 1rem;
        max-width: 1500px;
    }

    .main-title {
        font-size: 2rem;
        font-weight: 800;
        margin-top: 0.2rem;
        margin-bottom: 0.35rem;
        line-height: 1.2;
    }

    .subtitle {
        color: #94a3b8;
        margin-bottom: 1.2rem;
        line-height: 1.5;
    }

    .section-title {
        font-size: 1.15rem;
        font-weight: 700;
        margin-top: 0.35rem;
        margin-bottom: 0.6rem;
    }

    .metric-card {
        background: linear-gradient(180deg, #0f172a 0%, #111827 100%);
        border: 1px solid rgba(148,163,184,0.18);
        border-radius: 18px;
        padding: 16px 18px;
        box-shadow: 0 10px 24px rgba(0,0,0,0.18);
        min-height: 110px;
    }

    .metric-label {
        color: #94a3b8;
        font-size: 0.9rem;
        margin-bottom: 0.4rem;
    }

    .metric-value {
        font-size: 1.95rem;
        font-weight: 800;
        color: #f8fafc;
        line-height: 1;
        margin-bottom: 0.4rem;
    }

    .metric-helper {
        color: #cbd5e1;
        font-size: 0.82rem;
    }

    .panel-card {
        background: #0f172a;
        border: 1px solid rgba(148,163,184,0.16);
        border-radius: 18px;
        padding: 16px 18px;
        margin-bottom: 12px;
    }

    .investigation-card {
        background: #0b1220;
        border: 1px solid rgba(148,163,184,0.16);
        border-left: 5px solid #475569;
        border-radius: 16px;
        padding: 14px 16px;
        margin-bottom: 10px;
    }

    .critical-border { border-left-color: #ef4444 !important; }
    .high-border { border-left-color: #f97316 !important; }
    .medium-border { border-left-color: #facc15 !important; }
    .low-border { border-left-color: #22c55e !important; }
    .none-border { border-left-color: #64748b !important; }

    .severity-badge {
        display: inline-block;
        padding: 0.25rem 0.6rem;
        border-radius: 999px;
        font-size: 0.78rem;
        font-weight: 700;
        margin-left: 0.35rem;
        vertical-align: middle;
    }

    .sev-critical { background: rgba(239,68,68,0.15); color: #fecaca; border: 1px solid rgba(239,68,68,0.35); }
    .sev-high     { background: rgba(249,115,22,0.15); color: #fed7aa; border: 1px solid rgba(249,115,22,0.35); }
    .sev-medium   { background: rgba(250,204,21,0.15); color: #fef08a; border: 1px solid rgba(250,204,21,0.35); }
    .sev-low      { background: rgba(34,197,94,0.15); color: #bbf7d0; border: 1px solid rgba(34,197,94,0.35); }
    .sev-none     { background: rgba(100,116,139,0.15); color: #cbd5e1; border: 1px solid rgba(100,116,139,0.35); }

    .small-muted {
        color: #94a3b8;
        font-size: 0.85rem;
    }

    .triage-box {
        background: linear-gradient(180deg, #111827 0%, #0f172a 100%);
        border: 1px solid rgba(148,163,184,0.16);
        border-radius: 16px;
        padding: 12px 14px;
        margin-bottom: 10px;
    }

    .finding-box {
        background: rgba(30,41,59,0.65);
        border: 1px solid rgba(148,163,184,0.16);
        border-radius: 14px;
        padding: 12px 14px;
        margin-bottom: 10px;
    }

    div[data-testid="stDataFrame"] {
        border-radius: 14px;
        overflow: hidden;
    }

    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
    }

    .stTabs [data-baseweb="tab"] {
        border-radius: 999px;
        padding-left: 14px;
        padding-right: 14px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# =========================================================
# Data loading
# =========================================================
@st.cache_data
def load_report_from_path(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


@st.cache_data
def load_report_from_upload(uploaded_file) -> Dict[str, Any]:
    return json.load(uploaded_file)


def detect_report_source() -> Dict[str, Any]:
    st.sidebar.header("Data Source")
    uploaded = st.sidebar.file_uploader(
        "Upload comprehensive_soc_report.json",
        type=["json"],
    )

    if uploaded is not None:
        st.sidebar.success("Using uploaded report")
        return load_report_from_upload(uploaded)

    default_path = "comprehensive_soc_report.json"
    if Path(default_path).exists():
        st.sidebar.info(f"Using local file: {default_path}")
        return load_report_from_path(default_path)

    st.error("No report found. Put `comprehensive_soc_report.json` next to this app or upload it.")
    st.stop()


def persist_report_for_bot(report: Dict[str, Any]) -> str:
    """
    Persist the current report to a temp JSON file so the Gemini bot can read
    the exact same data whether the source is upload or local file.
    """
    temp_dir = Path(tempfile.gettempdir()) / "soc_gemini_dashboard"
    temp_dir.mkdir(parents=True, exist_ok=True)

    temp_path = temp_dir / "active_comprehensive_soc_report.json"
    with open(temp_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    os.environ["SOC_REPORT_PATH"] = str(temp_path.resolve())
    return str(temp_path.resolve())


# =========================================================
# Helpers
# =========================================================
def severity_rank(sev: str) -> int:
    return {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(str(sev).lower(), 0)


def severity_badge(sev: str) -> str:
    sev = str(sev).lower()
    css = f"sev-{sev}" if sev in {"none", "low", "medium", "high", "critical"} else "sev-none"
    label = sev.upper()
    return f'<span class="severity-badge {css}">{label}</span>'


def border_class_for_severity(sev: str) -> str:
    sev = str(sev).lower()
    if sev in {"critical", "high", "medium", "low", "none"}:
        return f"{sev}-border"
    return "none-border"


def safe_json(data: Any) -> str:
    try:
        return json.dumps(data, ensure_ascii=False, indent=2)
    except Exception:
        return str(data)


def infer_priority(score: int, severity: str) -> str:
    rank = severity_rank(severity)
    if score >= 85 or rank >= 4:
        return "P1"
    if score >= 65 or rank >= 3:
        return "P2"
    if score >= 40 or rank >= 2:
        return "P3"
    return "P4"


def infer_status(score: int, alert_count: int) -> str:
    if score >= 80 or alert_count >= 4:
        return "Investigating"
    if score >= 50 or alert_count >= 2:
        return "New"
    return "Monitor"


def risk_label(score: int) -> str:
    if score >= 85:
        return "Critical Risk"
    if score >= 70:
        return "High Risk"
    if score >= 40:
        return "Elevated Risk"
    if score > 0:
        return "Low Risk"
    return "No Material Risk"


def prepare_df_for_streamlit(df: pd.DataFrame) -> pd.DataFrame:
    if df is None or df.empty:
        return df.copy()

    safe_df = df.copy()
    for col in safe_df.columns:
        if safe_df[col].dtype == "object":
            safe_df[col] = safe_df[col].apply(
                lambda x: "" if pd.isna(x) else str(x)
            )
    return safe_df


def build_top_risky_df(report: Dict[str, Any]) -> pd.DataFrame:
    rows = []
    for item in report.get("top_risky_ips", []):
        rows.append({
            "IP": item.get("ip"),
            "Threat Score": item.get("threat_score", 0),
            "Overall Severity": item.get("overall_severity", "none"),
            "Alert Count": item.get("alert_count", 0),
            "Triggered Rules": ", ".join(item.get("triggered_rules", [])),
            "Reasons": " | ".join(item.get("reasons", [])),
            "Priority": infer_priority(item.get("threat_score", 0), item.get("overall_severity", "none")),
            "Status": infer_status(item.get("threat_score", 0), item.get("alert_count", 0)),
        })

    df = pd.DataFrame(rows)
    if not df.empty:
        df["Severity Rank"] = df["Overall Severity"].map(severity_rank)
        df = df.sort_values(
            ["Threat Score", "Severity Rank", "Alert Count"],
            ascending=[False, False, False],
        )
        df = df.drop(columns=["Severity Rank"])
    return df


def build_grouped_alerts_df(report: Dict[str, Any]) -> pd.DataFrame:
    rows = []
    grouped = report.get("grouped_alerts_by_ip", {})

    for ip, details in grouped.items():
        score = report.get("ip_risk_summary", {}).get(ip, {}).get("threat_score", 0)

        if isinstance(details, dict):
            sev = details.get("overall_severity", "none")
            alert_count = details.get("alert_count", 0)
            triggered_rules = details.get("triggered_rules", [])
        else:
            sev = report.get("ip_risk_summary", {}).get(ip, {}).get("overall_severity", "none")
            alert_count = len(details) if isinstance(details, list) else 0
            triggered_rules = report.get("ip_risk_summary", {}).get(ip, {}).get("triggered_rules", [])

        rows.append({
            "IP": ip,
            "Threat Score": score,
            "Alert Count": alert_count,
            "Overall Severity": sev,
            "Triggered Rules": ", ".join(triggered_rules),
            "Priority": infer_priority(score, sev),
            "Status": infer_status(score, alert_count),
        })

    df = pd.DataFrame(rows)
    if not df.empty:
        df["Severity Rank"] = df["Overall Severity"].map(severity_rank)
        df = df.sort_values(
            ["Threat Score", "Severity Rank", "Alert Count", "IP"],
            ascending=[False, False, False, True],
        ).drop(columns=["Severity Rank"])
    return df


def build_rule_distribution_df(report: Dict[str, Any]) -> pd.DataFrame:
    dist = report.get("executive_summary", {}).get("rule_distribution", {})
    rows = [{"Rule": rule, "Count": count} for rule, count in dist.items()]
    df = pd.DataFrame(rows)
    if not df.empty:
        df = df.sort_values("Count", ascending=False)
    return df


def build_severity_distribution_df(report: Dict[str, Any]) -> pd.DataFrame:
    dist = report.get("executive_summary", {}).get("severity_distribution", {})
    rows = [{"Severity": sev, "Count": count} for sev, count in dist.items()]
    df = pd.DataFrame(rows)
    if not df.empty:
        df["Rank"] = df["Severity"].map(severity_rank)
        df = df.sort_values("Rank").drop(columns=["Rank"])
    return df


def build_alert_catalogue_df(report: Dict[str, Any]) -> pd.DataFrame:
    rows = []
    alert_catalogue = report.get("alert_catalogue", [])

    if isinstance(alert_catalogue, dict):
        # fallback shape if alert_catalogue is a dict by rule
        for rule_name, meta in alert_catalogue.items():
            rows.append({
                "IP": "",
                "Rule": rule_name,
                "Severity": meta.get("severity", "") if isinstance(meta, dict) else "",
                "Category": meta.get("category", "") if isinstance(meta, dict) else "",
                "MITRE Tactic": meta.get("mitre_tactic", "") if isinstance(meta, dict) else "",
                "MITRE Technique": meta.get("mitre_technique", "") if isinstance(meta, dict) else "",
                "Description": meta.get("description", "") if isinstance(meta, dict) else str(meta),
                "Recommended Action": meta.get("recommended_action", "") if isinstance(meta, dict) else "",
                "Evidence": safe_json(meta.get("evidence", {})) if isinstance(meta, dict) else "",
            })
    else:
        for alert in alert_catalogue:
            rows.append({
                "IP": alert.get("ip"),
                "Rule": alert.get("rule_id"),
                "Severity": alert.get("severity"),
                "Category": alert.get("category"),
                "MITRE Tactic": alert.get("mitre_tactic"),
                "MITRE Technique": alert.get("mitre_technique"),
                "Description": alert.get("description"),
                "Recommended Action": alert.get("recommended_action"),
                "Evidence": safe_json(alert.get("evidence", {})),
            })

    df = pd.DataFrame(rows)
    if not df.empty and "Severity" in df.columns:
        df["Severity Rank"] = df["Severity"].map(severity_rank)
        df = df.sort_values(
            ["Severity Rank", "IP"],
            ascending=[False, True],
        ).drop(columns=["Severity Rank"])
    return df


def build_behavioral_ai_df(report: Dict[str, Any]) -> pd.DataFrame:
    rows = []
    for alert in report.get("behavioral_ai_alerts", []):
        ev = alert.get("evidence", {})
        rows.append({
            "IP": alert.get("ip"),
            "Severity": alert.get("severity"),
            "Anomaly Score": ev.get("anomaly_score"),
            "Model": ev.get("ml_model"),
            "Request Count": ev.get("request_count"),
            "Failed Logins": ev.get("failed_login_count"),
            "Suspicious Status Hits": ev.get("suspicious_status_hits"),
            "Unique Endpoint Count": ev.get("unique_endpoint_count"),
            "Sensitive Path Hits": ev.get("sensitive_path_hits"),
            "Request Rate": ev.get("request_rate"),
            "Error Ratio": ev.get("error_ratio"),
            "Rule Count": ev.get("rule_count"),
            "Web Attack Hit Count": ev.get("web_attack_hit_count"),
        })

    df = pd.DataFrame(rows)
    if not df.empty:
        df["Severity Rank"] = df["Severity"].map(severity_rank)
        df = df.sort_values(
            ["Anomaly Score", "Severity Rank"],
            ascending=[False, False],
        ).drop(columns=["Severity Rank"])
    return df


def build_future_targets_df(report: Dict[str, Any]) -> pd.DataFrame:
    rows = []
    future_targets = report.get("future_threat_targets", {}).get("ranked_targets", [])

    for item in future_targets:
        score = item.get("threat_score", 0)
        sev = item.get("overall_severity", "none")
        rows.append({
            "IP": item.get("ip"),
            "Threat Score": score,
            "Overall Severity": sev,
            "Triggered Rules": ", ".join(item.get("triggered_rules", [])),
            "Priority": infer_priority(score, sev),
        })

    return pd.DataFrame(rows)


def build_ai_summary_df(report: Dict[str, Any]) -> pd.DataFrame:
    rows = []
    ai_summaries = report.get("ai_analyst_summaries", {})

    if isinstance(ai_summaries, dict):
        for ip, summary in ai_summaries.items():
            rows.append({"IP": ip, "AI Analyst Summary": summary})
    elif isinstance(ai_summaries, list):
        for item in ai_summaries:
            if isinstance(item, dict):
                rows.append({
                    "IP": item.get("ip", ""),
                    "AI Analyst Summary": item.get("summary", ""),
                })

    return pd.DataFrame(rows)


def build_ip_lookup(report: Dict[str, Any]) -> List[str]:
    grouped = report.get("grouped_alerts_by_ip", {})
    if isinstance(grouped, dict):
        return sorted(grouped.keys())
    return []


def filter_dataframe(
    df: pd.DataFrame,
    selected_ip: str,
    selected_severity: str,
    selected_rule: str,
    show_only_flagged: bool,
) -> pd.DataFrame:
    filtered = df.copy()

    if filtered.empty:
        return filtered

    if "Alert Count" in filtered.columns and show_only_flagged:
        filtered = filtered[filtered["Alert Count"] > 0]

    if selected_ip != "(None)" and "IP" in filtered.columns:
        filtered = filtered[filtered["IP"] == selected_ip]

    if selected_severity != "all":
        if "Overall Severity" in filtered.columns:
            filtered = filtered[filtered["Overall Severity"] == selected_severity]
        elif "Severity" in filtered.columns:
            filtered = filtered[filtered["Severity"] == selected_severity]

    if selected_rule != "all" and "Rule" in filtered.columns:
        filtered = filtered[filtered["Rule"] == selected_rule]

    return filtered


def make_download_bytes(df: pd.DataFrame) -> bytes:
    return prepare_df_for_streamlit(df).to_csv(index=False).encode("utf-8")


def build_triage_queue(report: Dict[str, Any]) -> pd.DataFrame:
    rows = []
    risk_summary = report.get("ip_risk_summary", {})
    grouped = report.get("grouped_alerts_by_ip", {})

    for ip, details in risk_summary.items():
        grouped_entry = grouped.get(ip, {})
        if isinstance(grouped_entry, dict):
            alert_count = grouped_entry.get("alert_count", details.get("alert_count", 0))
        elif isinstance(grouped_entry, list):
            alert_count = len(grouped_entry)
        else:
            alert_count = details.get("alert_count", 0)

        sev = details.get("overall_severity", "none")
        score = details.get("threat_score", 0)

        if alert_count == 0 and score == 0:
            continue

        rows.append({
            "IP": ip,
            "Priority": infer_priority(score, sev),
            "Status": infer_status(score, alert_count),
            "Threat Score": score,
            "Overall Severity": sev,
            "Alert Count": alert_count,
            "Triggered Rules": ", ".join(details.get("triggered_rules", [])),
        })

    df = pd.DataFrame(rows)
    if not df.empty:
        priority_order = {"P1": 4, "P2": 3, "P3": 2, "P4": 1}
        df["Priority Rank"] = df["Priority"].map(priority_order)
        df["Severity Rank"] = df["Overall Severity"].map(severity_rank)
        df = df.sort_values(
            ["Priority Rank", "Threat Score", "Severity Rank", "Alert Count"],
            ascending=[False, False, False, False],
        ).drop(columns=["Priority Rank", "Severity Rank"])
    return df


def get_generated_at(report: Dict[str, Any]) -> str:
    return report.get("report_metadata", {}).get("generated_at", "N/A")


# =========================================================
# Load report
# =========================================================
report = detect_report_source()
active_report_path_for_bot = persist_report_for_bot(report)

grouped_alerts = report.get("grouped_alerts_by_ip", {})
available_ips = build_ip_lookup(report)

rule_df = build_rule_distribution_df(report)
rule_options = ["all"] + (rule_df["Rule"].tolist() if not rule_df.empty else [])

# =========================================================
# Sidebar filters
# =========================================================
st.sidebar.header("Filters")
selected_ip = st.sidebar.selectbox("Investigation IP", ["(None)"] + available_ips)
selected_severity = st.sidebar.selectbox(
    "Alert Severity Filter",
    ["all", "low", "medium", "high", "critical"],
    index=0,
)
selected_rule = st.sidebar.selectbox("Rule Filter", rule_options, index=0)
show_only_flagged = st.sidebar.checkbox("Show only flagged IPs", value=True)
high_priority_only = st.sidebar.checkbox("Only show P1 / P2", value=False)

st.sidebar.markdown("---")
st.sidebar.caption(f"Generated at: {get_generated_at(report)}")
st.sidebar.caption(f"Bot report path: {active_report_path_for_bot}")

# =========================================================
# Header
# =========================================================
st.markdown('<div class="main-title">🛡️ SOC Web Detection Dashboard</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="subtitle">Rule-based detections, IP correlation, explainable scoring, behavioral anomaly detection, and analyst-oriented triage.</div>',
    unsafe_allow_html=True,
)

# =========================================================
# KPI cards
# =========================================================
exec_summary = report.get("executive_summary", {})

metric_cols = st.columns(5)
metric_data = [
    ("Total Log Entries", exec_summary.get("total_log_entries", 0), "Events parsed from the input log"),
    ("Unique IPs", exec_summary.get("total_unique_ips", 0), "Distinct sources observed"),
    ("Total Alerts", exec_summary.get("total_alerts", 0), "Unified detections generated"),
    ("Flagged IPs", exec_summary.get("flagged_ips", 0), "IPs with correlated suspicious activity"),
    ("High-Risk IPs", exec_summary.get("high_risk_ips", 0), "Score ≥ 70"),
]

for col, (label, value, helper) in zip(metric_cols, metric_data):
    with col:
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">{label}</div>
                <div class="metric-value">{value}</div>
                <div class="metric-helper">{helper}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

st.markdown("")

# =========================================================
# Precomputed dataframes
# =========================================================
top_risky_df = build_top_risky_df(report)
grouped_df = build_grouped_alerts_df(report)
severity_df = build_severity_distribution_df(report)
alert_catalogue_df = build_alert_catalogue_df(report)
behavioral_ai_df = build_behavioral_ai_df(report)
future_targets_df = build_future_targets_df(report)
ai_summary_df = build_ai_summary_df(report)
triage_df = build_triage_queue(report)

if high_priority_only:
    if not top_risky_df.empty and "Priority" in top_risky_df.columns:
        top_risky_df = top_risky_df[top_risky_df["Priority"].isin(["P1", "P2"])]
    if not grouped_df.empty and "Priority" in grouped_df.columns:
        grouped_df = grouped_df[grouped_df["Priority"].isin(["P1", "P2"])]
    if not future_targets_df.empty and "Priority" in future_targets_df.columns:
        future_targets_df = future_targets_df[future_targets_df["Priority"].isin(["P1", "P2"])]
    if not triage_df.empty and "Priority" in triage_df.columns:
        triage_df = triage_df[triage_df["Priority"].isin(["P1", "P2"])]

# =========================================================
# Tabs
# =========================================================
tabs = st.tabs([
    "SOC Overview",
    "Investigation",
    "Rule Monitoring",
    "AI Insights",
    "Executive Summary",
    "Analyst Assistant",
])

# =========================================================
# TAB 1 - SOC OVERVIEW
# =========================================================
with tabs[0]:
    st.markdown('<div class="section-title">SOC Overview</div>', unsafe_allow_html=True)

    left, right = st.columns([1.15, 0.85])

    with left:
        st.markdown("#### Triage Queue")
        triage_display = triage_df.copy()
        triage_display = filter_dataframe(
            triage_display,
            selected_ip=selected_ip,
            selected_severity=selected_severity,
            selected_rule="all",
            show_only_flagged=show_only_flagged,
        )
        st.dataframe(
            prepare_df_for_streamlit(triage_display),
            width="stretch",
            hide_index=True,
        )

        if not triage_display.empty:
            st.download_button(
                "Download triage queue (CSV)",
                data=make_download_bytes(triage_display),
                file_name="soc_triage_queue.csv",
                mime="text/csv",
            )

    with right:
        st.markdown("#### Alert Severity Distribution")
        if not severity_df.empty:
            fig_sev = px.bar(
                severity_df,
                x="Severity",
                y="Count",
                title="Alerts by Severity",
                text="Count",
            )
            fig_sev.update_layout(height=350)
            st.plotly_chart(fig_sev, use_container_width=True)
        else:
            st.info("No severity data available.")

    bottom_left, bottom_right = st.columns(2)

    with bottom_left:
        st.markdown("#### Alerts by Rule")
        if not rule_df.empty:
            fig_rules = px.bar(
                rule_df,
                x="Rule",
                y="Count",
                title="Rule Trigger Volume",
                text="Count",
            )
            fig_rules.update_layout(height=380, xaxis_title="", yaxis_title="Count")
            st.plotly_chart(fig_rules, use_container_width=True)
        else:
            st.info("No rule data available.")

    with bottom_right:
        st.markdown("#### Correlated IPs")
        if not grouped_df.empty:
            chart_df = filter_dataframe(
                grouped_df,
                selected_ip=selected_ip,
                selected_severity=selected_severity,
                selected_rule="all",
                show_only_flagged=show_only_flagged,
            )
            fig_grouped = px.bar(
                chart_df,
                x="IP",
                y="Alert Count",
                hover_data=["Threat Score", "Overall Severity", "Triggered Rules", "Priority", "Status"],
                title="Alert Count by IP",
            )
            fig_grouped.update_layout(height=380, xaxis_title="", yaxis_title="Alert Count")
            st.plotly_chart(fig_grouped, use_container_width=True)
        else:
            st.info("No grouped alert data available.")

    st.markdown("#### Alert Catalogue")
    filtered_catalogue = filter_dataframe(
        alert_catalogue_df,
        selected_ip=selected_ip,
        selected_severity=selected_severity,
        selected_rule=selected_rule,
        show_only_flagged=show_only_flagged,
    )
    st.dataframe(
        prepare_df_for_streamlit(filtered_catalogue),
        width="stretch",
        hide_index=True,
    )

    if not filtered_catalogue.empty:
        st.download_button(
            "Download filtered alert catalogue (CSV)",
            data=make_download_bytes(filtered_catalogue),
            file_name="soc_alert_catalogue_filtered.csv",
            mime="text/csv",
        )

# =========================================================
# TAB 2 - INVESTIGATION
# =========================================================
with tabs[1]:
    st.markdown('<div class="section-title">Investigation View</div>', unsafe_allow_html=True)

    if selected_ip == "(None)":
        st.info("Choose an IP in the sidebar to inspect its correlated activity.")
    else:
        details = grouped_alerts.get(selected_ip)
        risk_summary = report.get("ip_risk_summary", {}).get(selected_ip, {})
        ai_summary = None

        ai_summaries = report.get("ai_analyst_summaries", {})
        if isinstance(ai_summaries, dict):
            ai_summary = ai_summaries.get(selected_ip)
        elif isinstance(ai_summaries, list):
            for item in ai_summaries:
                if isinstance(item, dict) and item.get("ip") == selected_ip:
                    ai_summary = item.get("summary")
                    break

        if not details and not risk_summary:
            st.warning("No investigation data found for this IP.")
        else:
            if isinstance(details, dict):
                details_alerts = details.get("alerts", [])
                details_overall_sev = details.get("overall_severity", "none")
                details_alert_count = details.get("alert_count", 0)
                details_triggered_rules = details.get("triggered_rules", [])
            elif isinstance(details, list):
                details_alerts = details
                details_overall_sev = risk_summary.get("overall_severity", "none")
                details_alert_count = len(details)
                details_triggered_rules = risk_summary.get("triggered_rules", [])
            else:
                details_alerts = []
                details_overall_sev = "none"
                details_alert_count = 0
                details_triggered_rules = []

            threat_score = risk_summary.get("threat_score", 0)
            overall_severity = risk_summary.get("overall_severity", details_overall_sev)
            alert_count = risk_summary.get("alert_count", details_alert_count)
            triggered_rules = risk_summary.get("triggered_rules", details_triggered_rules)
            priority = infer_priority(threat_score, overall_severity)
            status = infer_status(threat_score, alert_count)

            header_cols = st.columns(5)
            header_metrics = [
                ("Selected IP", selected_ip, "Investigation target"),
                ("Threat Score", threat_score, risk_label(threat_score)),
                ("Severity", overall_severity.upper(), "Correlated max severity"),
                ("Priority", priority, "Suggested triage level"),
                ("Status", status, "Suggested case status"),
            ]

            for col, (label, value, helper) in zip(header_cols, header_metrics):
                with col:
                    st.markdown(
                        f"""
                        <div class="metric-card">
                            <div class="metric-label">{label}</div>
                            <div class="metric-value" style="font-size:1.5rem;">{value}</div>
                            <div class="metric-helper">{helper}</div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

            st.markdown("")

            left, right = st.columns([1.05, 0.95])

            with left:
                st.markdown("#### Why this IP matters")
                st.markdown(
                    f"""
                    <div class="triage-box">
                        <strong>{selected_ip}</strong> {severity_badge(overall_severity)}
                        <div class="small-muted" style="margin-top:8px;">
                            This source triggered <strong>{alert_count}</strong> correlated alert(s) and is currently
                            assessed with a threat score of <strong>{threat_score}</strong>.
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                st.markdown("#### Triggered Rules")
                if triggered_rules:
                    for rule in triggered_rules:
                        st.markdown(f"- **{rule}**")
                else:
                    st.write("None")

                st.markdown("#### Explainable Scoring")
                reasons = risk_summary.get("reasons", [])
                if reasons:
                    for reason in reasons:
                        st.markdown(f"- {reason}")
                else:
                    st.write("No detailed reasons available.")

                if ai_summary:
                    st.markdown("#### AI Analyst Summary")
                    st.info(ai_summary)

            with right:
                st.markdown("#### Recommended Analyst Actions")
                recommended_actions = []

                for alert in details_alerts:
                    if not isinstance(alert, dict):
                        continue
                    rule_id = alert.get("rule_id") or alert.get("rule")
                    for item in report.get("alert_catalogue", []):
                        if item.get("ip") == selected_ip and (item.get("rule_id") == rule_id or item.get("rule") == rule_id):
                            action = item.get("recommended_action")
                            if action and action not in recommended_actions:
                                recommended_actions.append(action)

                if recommended_actions:
                    for action in recommended_actions:
                        st.markdown(
                            f"""
                            <div class="finding-box">
                                - {action}
                            </div>
                            """,
                            unsafe_allow_html=True,
                        )
                else:
                    st.write("No recommended actions available.")

            st.markdown("#### Alert Details")
            if details_alerts:
                for idx, alert in enumerate(details_alerts, start=1):
                    if not isinstance(alert, dict):
                        continue

                    sev = alert.get("severity", "none")
                    border_class = border_class_for_severity(sev)
                    rule_id = alert.get("rule_id", alert.get("rule", "UNKNOWN"))
                    description = alert.get("description", alert.get("reason", ""))
                    evidence = alert.get("evidence", alert)

                    st.markdown(
                        f"""
                        <div class="investigation-card {border_class}">
                            <strong>#{idx} — {rule_id}</strong> {severity_badge(sev)}
                            <div style="margin-top:8px;">{description}</div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

                    with st.expander(f"View evidence for {rule_id}"):
                        st.json(evidence)

                    matching_meta = None
                    for item in report.get("alert_catalogue", []):
                        if item.get("ip") == selected_ip and (
                            item.get("rule_id") == rule_id or item.get("rule") == rule_id
                        ):
                            matching_meta = item
                            break

                    if matching_meta:
                        meta_cols = st.columns(3)
                        with meta_cols[0]:
                            st.caption("Category")
                            st.write(matching_meta.get("category", "N/A"))
                        with meta_cols[1]:
                            st.caption("MITRE Tactic")
                            st.write(matching_meta.get("mitre_tactic", "N/A"))
                        with meta_cols[2]:
                            st.caption("MITRE Technique")
                            st.write(matching_meta.get("mitre_technique", "N/A"))

                        st.caption("Recommended Action")
                        st.write(matching_meta.get("recommended_action", "N/A"))
            else:
                st.info("No detailed alerts available for this IP.")

# =========================================================
# TAB 3 - RULE MONITORING
# =========================================================
with tabs[2]:
    st.markdown('<div class="section-title">Rule Monitoring</div>', unsafe_allow_html=True)

    col_a, col_b = st.columns([0.95, 1.05])

    with col_a:
        st.markdown("#### Rule Distribution")
        st.dataframe(
            prepare_df_for_streamlit(rule_df),
            width="stretch",
            hide_index=True,
        )

        if not rule_df.empty:
            st.download_button(
                "Download rule distribution (CSV)",
                data=make_download_bytes(rule_df),
                file_name="soc_rule_distribution.csv",
                mime="text/csv",
            )

    with col_b:
        if not rule_df.empty:
            fig = px.pie(rule_df, names="Rule", values="Count", title="Rule Contribution")
            fig.update_layout(height=420)
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No rule data available.")

    st.markdown("#### MITRE / Rule Mapping")
    if not alert_catalogue_df.empty:
        mitre_columns = [col for col in ["Rule", "Category", "MITRE Tactic", "MITRE Technique", "Recommended Action"] if col in alert_catalogue_df.columns]
        mitre_df = alert_catalogue_df[mitre_columns].drop_duplicates()

        st.dataframe(
            prepare_df_for_streamlit(mitre_df),
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("No alert catalogue available.")

# =========================================================
# TAB 4 - AI INSIGHTS
# =========================================================
with tabs[3]:
    st.markdown('<div class="section-title">AI Insights</div>', unsafe_allow_html=True)

    c1, c2 = st.columns(2)

    with c1:
        st.markdown("#### Behavioral AI Alerts")
        ai_filtered = filter_dataframe(
            behavioral_ai_df,
            selected_ip=selected_ip,
            selected_severity=selected_severity,
            selected_rule="all",
            show_only_flagged=show_only_flagged,
        )
        st.dataframe(
            prepare_df_for_streamlit(ai_filtered),
            width="stretch",
            hide_index=True,
        )

    with c2:
        st.markdown("#### Potential Future Threat Targets")
        future_filtered = filter_dataframe(
            future_targets_df,
            selected_ip=selected_ip,
            selected_severity=selected_severity,
            selected_rule="all",
            show_only_flagged=show_only_flagged,
        )
        st.dataframe(
            prepare_df_for_streamlit(future_filtered),
            width="stretch",
            hide_index=True,
        )

    if not behavioral_ai_df.empty:
        st.markdown("#### Behavioral Anomaly Scores by IP")
        fig_ai = px.bar(
            behavioral_ai_df,
            x="IP",
            y="Anomaly Score",
            hover_data=[
                "Severity",
                "Request Count",
                "Failed Logins",
                "Unique Endpoint Count",
                "Error Ratio",
                "Rule Count",
            ],
            title="Behavioral Anomaly Scores",
            text="Anomaly Score",
        )
        fig_ai.update_layout(height=420, xaxis_title="", yaxis_title="Anomaly Score")
        st.plotly_chart(fig_ai, use_container_width=True)

    st.markdown("#### AI-Assisted Analyst Summaries")
    ai_summary_filtered = filter_dataframe(
        ai_summary_df,
        selected_ip=selected_ip,
        selected_severity="all",
        selected_rule="all",
        show_only_flagged=False,
    )
    st.dataframe(
        prepare_df_for_streamlit(ai_summary_filtered),
        width="stretch",
        hide_index=True,
    )

# =========================================================
# TAB 5 - EXECUTIVE SUMMARY
# =========================================================
with tabs[4]:
    st.markdown('<div class="section-title">Executive Summary</div>', unsafe_allow_html=True)

    summary_rows = [
        {"Metric": "Total Log Entries", "Value": str(exec_summary.get("total_log_entries", 0))},
        {"Metric": "Unique IPs", "Value": str(exec_summary.get("total_unique_ips", 0))},
        {"Metric": "Total Alerts", "Value": str(exec_summary.get("total_alerts", 0))},
        {"Metric": "Flagged IPs", "Value": str(exec_summary.get("flagged_ips", 0))},
        {"Metric": "High-Risk IPs", "Value": str(exec_summary.get("high_risk_ips", 0))},
        {"Metric": "Report Generated At", "Value": str(get_generated_at(report))},
    ]
    summary_df = pd.DataFrame(summary_rows)

    st.dataframe(
        prepare_df_for_streamlit(summary_df),
        width="stretch",
        hide_index=True,
    )

    st.markdown("#### Top Risk Narrative")
    if not top_risky_df.empty:
        for _, row in top_risky_df.head(5).iterrows():
            st.markdown(
                f"""
                <div class="finding-box">
                    <strong>{row['IP']}</strong> is currently assessed as
                    <strong>{row['Overall Severity']}</strong> with a threat score of
                    <strong>{row['Threat Score']}</strong>, priority <strong>{row['Priority']}</strong>,
                    and triggered: {row['Triggered Rules'] or 'No rules'}.
                </div>
                """,
                unsafe_allow_html=True,
            )
    else:
        st.info("No risky IPs available.")

    st.markdown("#### Executive Takeaways")
    takeaways = []

    if exec_summary.get("high_risk_ips", 0) > 0:
        takeaways.append(
            f"{exec_summary.get('high_risk_ips', 0)} high-risk IP(s) require prioritised triage."
        )
    if exec_summary.get("total_alerts", 0) > 0:
        takeaways.append(
            f"{exec_summary.get('total_alerts', 0)} unified alert(s) were generated across the analysed traffic."
        )
    if not rule_df.empty:
        top_rule = rule_df.iloc[0]["Rule"]
        top_rule_count = rule_df.iloc[0]["Count"]
        takeaways.append(f"The most frequent triggered rule is {top_rule} ({top_rule_count} alert(s)).")
    if not behavioral_ai_df.empty:
        top_ai = behavioral_ai_df.iloc[0]
        takeaways.append(
            f"Behavioral AI highlighted {top_ai['IP']} as the strongest anomaly with a score of {top_ai['Anomaly Score']}."
        )

    if takeaways:
        for takeaway in takeaways:
            st.markdown(f"- {takeaway}")
    else:
        st.info("No executive takeaways available.")

    st.markdown("#### Analyst Findings")
    findings = report.get("analyst_findings", [])
    if findings:
        for finding in findings:
            st.markdown(f"- {finding}")
    else:
        st.info("No analyst findings available.")


    def safe_bot_answer(user_prompt: str) -> str:
        try:
            return st.session_state.soc_bot.ask(user_prompt)
        except Exception as e:
            return f"Gemini error: {e}"

# =========================================================
# TAB 6 - ANALYST ASSISTANT
# =========================================================
# =========================================================
# TAB 6 - ANALYST ASSISTANT
# =========================================================
with tabs[5]:
    st.markdown('<div class="section-title">Analyst Assistant</div>', unsafe_allow_html=True)
    st.caption("Gemini-powered SOC assistant grounded in the current report.")

    if not BOT_AVAILABLE:
        st.error(
            "The Gemini bot module could not be loaded. "
            "Make sure `soc_llm_bot/soc_gemini_bot.py` exists and installs correctly."
        )
        if BOT_IMPORT_ERROR:
            st.code(BOT_IMPORT_ERROR)
    else:
        if "soc_bot" not in st.session_state:
            try:
                st.session_state.soc_bot = SocGeminiBot()
            except Exception as e:
                st.error(f"Bot initialization error: {e}")
                st.stop()

        if "soc_chat_messages" not in st.session_state:
            st.session_state.soc_chat_messages = [
                {
                    "role": "assistant",
                    "content": (
                        "Hello. I can help investigate risky IPs, explain rules, "
                        "summarize suspicious activity, and recommend triage actions."
                    ),
                }
            ]

        quick_col1, quick_col2, quick_col3 = st.columns(3)

        with quick_col1:
            if st.button("Top risky IPs"):
                user_prompt = "Show the top 5 risky IPs in the current SOC report."
                st.session_state.soc_chat_messages.append({"role": "user", "content": user_prompt})
                with st.spinner("Thinking..."):
                    answer = safe_bot_answer(user_prompt)
                st.session_state.soc_chat_messages.append({"role": "assistant", "content": answer})
                st.rerun()

        with quick_col2:
            if st.button("Explain selected IP"):
                if selected_ip != "(None)":
                    user_prompt = f"Why is {selected_ip} suspicious?"
                else:
                    user_prompt = "Give me a concise overview of the current SOC report."
                st.session_state.soc_chat_messages.append({"role": "user", "content": user_prompt})
                with st.spinner("Thinking..."):
                    answer = safe_bot_answer(user_prompt)
                st.session_state.soc_chat_messages.append({"role": "assistant", "content": answer})
                st.rerun()

        with quick_col3:
            if st.button("Recommend triage"):
                if selected_ip != "(None)":
                    user_prompt = f"Recommend triage actions for {selected_ip}."
                else:
                    user_prompt = "What should the analyst triage first in this report?"
                st.session_state.soc_chat_messages.append({"role": "user", "content": user_prompt})
                with st.spinner("Thinking..."):
                    answer = safe_bot_answer(user_prompt)
                st.session_state.soc_chat_messages.append({"role": "assistant", "content": answer})
                st.rerun()

        st.markdown("---")

        for msg in st.session_state.soc_chat_messages:
            with st.chat_message(msg["role"]):
                st.markdown(msg["content"])

        prompt = st.chat_input("Ask about an IP, a rule, anomaly detection, or triage...")

        if prompt:
            st.session_state.soc_chat_messages.append({"role": "user", "content": prompt})
            with st.chat_message("user"):
                st.markdown(prompt)

            with st.chat_message("assistant"):
                with st.spinner("Thinking..."):
                    answer = safe_bot_answer(prompt)
                st.markdown(answer)

            st.session_state.soc_chat_messages.append({"role": "assistant", "content": answer})

        with st.expander("Example prompts"):
            st.markdown("""
- Show the top 5 risky IPs
- Why is 192.168.1.10 suspicious?
- Explain rule BRUTEFORCE_LOGIN
- Build a timeline for 10.0.0.8
- Recommend triage actions for 172.16.0.5
- What is happening in the current SOC report?
- Which IPs were flagged by behavioral anomaly detection?
""")

        if st.button("Clear chat history"):
            st.session_state.soc_chat_messages = [
                {
                    "role": "assistant",
                    "content": "Chat history cleared. Ask me a new SOC investigation question.",
                }
            ]
            st.session_state.soc_bot.reset()
            st.rerun()