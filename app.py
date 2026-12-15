import os
import io
import json
from datetime import datetime
import pandas as pd
import plotly.express as px
import streamlit as st

from backend import run_incident_triage, IncidentAnalysisReport
from generate_mock_events import (
    generate_background_noise,
    inject_incident_1_impossible_travel_and_exfil,
    inject_incident_2_physical_tailgating_server_room,
    inject_incident_3_service_account_ransomware_prep,
)

# ==============================================================================
# Page Configuration & Styling
# ==============================================================================
st.set_page_config(
    page_title="TESS-SOC: AI-Powered Security Incident Correlation",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .severity-badge {
        padding: 4px 10px;
        border-radius: 6px;
        font-weight: 700;
        font-size: 0.85rem;
        display: inline-block;
    }
    .sev-Critical { background-color: #7f1d1d; color: #fecaca; border: 1px solid #ef4444; }
    .sev-High { background-color: #7c2d12; color: #fed7aa; border: 1px solid #f97316; }
    .sev-Medium { background-color: #713f12; color: #fef08a; border: 1px solid #eab308; }
    .sev-Low { background-color: #1e3a8a; color: #bfdbfe; border: 1px solid #3b82f6; }
    </style>
    """,
    unsafe_allow_html=True,
)


def generate_in_memory_sample(noise_count: int = 120) -> pd.DataFrame:
    start_time = datetime(2026, 12, 3, 0, 0, 0)
    events = []
    events.extend(generate_background_noise(start_time, duration_hours=24, count=noise_count))
    events.extend(inject_incident_1_impossible_travel_and_exfil(start_time + pd.Timedelta(hours=3, minutes=15)))
    events.extend(inject_incident_2_physical_tailgating_server_room(start_time + pd.Timedelta(hours=11, minutes=40)))
    events.extend(inject_incident_3_service_account_ransomware_prep(start_time + pd.Timedelta(hours=18, minutes=5)))
    df = pd.DataFrame(events).sort_values("timestamp").reset_index(drop=True)
    return df


# ==============================================================================
# Sidebar: LLM Configuration & Data Ingestion
# ==============================================================================
with st.sidebar:
    st.title("🛡️ TESS-SOC")
    st.caption("AI-Powered Event Correlation & Incident Summarization")
    st.divider()

    st.subheader("LLM Backend")
    provider = st.selectbox(
        "AI Provider",
        ["Google Gemini", "OpenAI", "Demo Heuristic"],
        index=0,
    )

    api_key = ""
    model_name = ""
    if provider == "Google Gemini":
        default_key = os.getenv("GEMINI_API_KEY", "")
        api_key = st.text_input("Gemini API Key", value=default_key, type="password", placeholder="AIza...")
        model_name = st.selectbox("Model", ["gemini-2.5-flash", "gemini-2.5-pro"])
    elif provider == "OpenAI":
        default_key = os.getenv("OPENAI_API_KEY", "")
        api_key = st.text_input("OpenAI API Key", value=default_key, type="password", placeholder="sk-...")
        model_name = st.selectbox("Model", ["gpt-4o-mini", "gpt-4o"])
    else:
        st.info("Running local deterministic correlation rules. Switch to Gemini or OpenAI for live LLM reasoning.")

    st.divider()
    st.subheader("2. Event Telemetry Source")
    uploaded_file = st.file_uploader("Upload Security Events CSV", type=["csv"])

    if st.button("Generate Synthetic Event Chain", use_container_width=True):
        st.session_state["events_df"] = generate_in_memory_sample(noise_count=135)
        st.session_state.pop("analysis_report", None)
        st.toast("Generated 155 synthetic security events with 3 hidden attack chains!")

    if uploaded_file is not None:
        df_uploaded = pd.read_csv(uploaded_file)
        st.session_state["events_df"] = df_uploaded

    if "events_df" not in st.session_state:
        st.session_state["events_df"] = generate_in_memory_sample(noise_count=135)

    events_df: pd.DataFrame = st.session_state["events_df"]

    st.download_button(
        label="Download Current CSV",
        data=events_df.to_csv(index=False).encode("utf-8"),
        file_name="security_events_export.csv",
        mime="text/csv",
        use_container_width=True,
    )


# ==============================================================================
# Main Header & Execution Trigger
# ==============================================================================
col_title, col_action = st.columns([3, 1])
with col_title:
    st.title("Security Incident Correlation Dashboard")
    st.markdown(
        "Ingest high-volume physical & cyber event logs and distill them into actionable, deduplicated security incidents."
    )

with col_action:
    st.write("")
    st.write("")
    analyze_clicked = st.button("Correlate & Summarize Incidents", type="primary", use_container_width=True)

if analyze_clicked:
    if provider != "Demo Heuristic" and not api_key:
        st.error(f"Please provide an API key for {provider} in the sidebar, or select 'Demo Heuristic (No API Key)'.")
    else:
        with st.spinner(f"Analyzing {len(events_df)} events via {provider}..."):
            try:
                report: IncidentAnalysisReport = run_incident_triage(
                    df=events_df,
                    provider=provider,
                    api_key=api_key,
                    model_name=model_name,
                )
                st.session_state["analysis_report"] = report
            except Exception as exc:
                st.error(f"LLM Analysis failed: {exc}")


# ==============================================================================
# Telemetry Overview (Pre-Triage Visuals)
# ==============================================================================
with st.expander("Raw Telemetry Overview & Event Stream", expanded=("analysis_report" not in st.session_state)):
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Raw Events", len(events_df))
    alert_count = events_df["status"].astype(str).str.upper().isin(["ALERT", "CRITICAL"]).sum()
    fail_count = events_df["status"].astype(str).str.upper().isin(["FAILURE", "DENIED"]).sum()
    c2.metric("Critical / Alert Signals", int(alert_count))
    c3.metric("Auth / Door Denials", int(fail_count))
    c4.metric("Unique Assets", events_df["target_asset"].nunique() if "target_asset" in events_df.columns else 0)

    chart_col1, chart_col2 = st.columns(2)
    with chart_col1:
        if "event_type" in events_df.columns:
            type_counts = events_df["event_type"].value_counts().reset_index()
            type_counts.columns = ["Event Type", "Count"]
            fig_types = px.bar(
                type_counts,
                x="Count",
                y="Event Type",
                orientation="h",
                title="Events by Telemetry Category",
                color="Count",
                color_continuous_scale="Blues",
            )
            fig_types.update_layout(height=300, margin=dict(l=10, r=10, t=40, b=10), showlegend=False)
            st.plotly_chart(fig_types, use_container_width=True)

    with chart_col2:
        if "timestamp" in events_df.columns and "status" in events_df.columns:
            temp_df = events_df.copy()
            temp_df["hour"] = pd.to_datetime(temp_df["timestamp"]).dt.floor("h")
            timeline = temp_df.groupby(["hour", "status"]).size().reset_index(name="count")
            fig_time = px.area(
                timeline,
                x="hour",
                y="count",
                color="status",
                title="Event Volume Over Time by Status",
                color_discrete_map={
                    "SUCCESS": "#22c55e",
                    "FAILURE": "#f59e0b",
                    "DENIED": "#f97316",
                    "ALERT": "#ef4444",
                    "CRITICAL": "#991b1b",
                },
            )
            fig_time.update_layout(height=300, margin=dict(l=10, r=10, t=40, b=10))
            st.plotly_chart(fig_time, use_container_width=True)

    st.dataframe(events_df, use_container_width=True, height=240)


# ==============================================================================
# Incident Triage Results
# ==============================================================================
if "analysis_report" in st.session_state:
    report: IncidentAnalysisReport = st.session_state["analysis_report"]
    st.divider()

    # Top KPI Ribbon
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Overall Threat Posture", report.overall_threat_level)
    k2.metric("Incidents Identified", len(report.incidents))
    k3.metric("Noise Events Filtered", report.benign_noise_filtered_count)
    noise_reduction = (
        round((report.benign_noise_filtered_count / max(1, report.total_events_analyzed)) * 100, 1)
    )
    k4.metric("Noise Reduction Ratio", f"{noise_reduction}%")

    st.info(f"**SOC Analyst Briefing:** {report.analyst_briefing}")

    # Export JSON Report button
    st.download_button(
        label="Export Incident Report (JSON)",
        data=report.model_dump_json(indent=2).encode("utf-8"),
        file_name="correlated_security_incidents.json",
        mime="application/json",
    )

    st.subheader(f"Correlated Security Incidents ({len(report.incidents)})")

    if not report.incidents:
        st.success("No actionable multi-stage security incidents were detected in this log batch.")

    for inc in report.incidents:
        with st.container(border=True):
            header_l, header_r = st.columns([4, 1])
            with header_l:
                st.markdown(
                    f"### {inc.incident_id}: {inc.title} &nbsp; "
                    f"<span class='severity-badge sev-{inc.severity}'>{inc.severity.upper()}</span>",
                    unsafe_allow_html=True,
                )
                st.caption(
                    f"**Kill Chain:** {inc.attack_pattern} &nbsp;|&nbsp; "
                    f"**Window:** `{inc.start_time}` → `{inc.end_time}` &nbsp;|&nbsp; "
                    f"**Confidence:** {inc.confidence_score}%"
                )
            with header_r:
                st.metric("Correlated Events", len(inc.related_event_ids))

            st.markdown(f"**Executive Summary:** {inc.executive_summary}")

            meta1, meta2, meta3 = st.columns(3)
            meta1.markdown(f"**Affected Users:** `{', '.join(inc.affected_users)}`")
            meta2.markdown(f"**Target Assets:** `{', '.join(inc.affected_assets)}`")
            meta3.markdown(f"**Source IPs / Readers:** `{', '.join(inc.source_ips)}`")

            st.markdown("**Recommended Containment & Response:**")
            for action in inc.recommended_actions:
                st.markdown(f"- {action}")

            with st.expander(f"Inspect Underlying Event Chain ({len(inc.related_event_ids)} raw events)"):
                correlated_df = events_df[events_df["event_id"].isin(inc.related_event_ids)].sort_values("timestamp")
                if correlated_df.empty:
                    st.warning(f"Referenced Event IDs: {inc.related_event_ids}")
                else:
                    st.dataframe(correlated_df, use_container_width=True, hide_index=True)
