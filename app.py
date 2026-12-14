import json
from datetime import datetime
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from analyzer import analyze_entries
from database import (
    init_db, save_analysis, get_dashboard_data, get_analyses,
    get_analysis_detail, delete_analysis, get_database_path
)
from log_parser import parse_log_text

st.set_page_config(page_title="Sentinel | Network Log Analyzer", page_icon="🛡️", layout="wide")

# --------------------------- Styling ---------------------------
st.markdown("""
<style>
    .stApp { background: #0b1220; color: #e8edf7; }
    [data-testid="stSidebar"] { background: #111c30; }
    [data-testid="stMetric"] {
        background: #15243a; border: 1px solid #263b59;
        padding: 16px; border-radius: 12px;
    }
    .hero { padding: 8px 0 18px 0; }
    .muted { color: #9aa9bd; }
    div[data-testid="stAlert"] { border-radius: 10px; }
    .small-note { color:#9aa9bd; font-size: 0.86rem; }
</style>
""", unsafe_allow_html=True)

init_db()

def show_header():
    st.markdown(
        '<div class="hero"><h1 style="font-size:2.55rem;margin-bottom:0;">🛡️ Sentinel</h1>'
        '<p class="muted">Network Log Analyzer &amp; Security Event Detection System</p>'
        '<p>Turn raw server logs into understandable activity, trends, and security alerts.</p></div>',
        unsafe_allow_html=True
    )

def fmt_time(value):
    if not value:
        return "—"
    return str(value).replace("T", " ")[:19]

def render_overview(data):
    entries = data["entries"]
    alerts = data["alerts"]
    total = len(entries)
    unique_ips = entries["ip_address"].replace("", pd.NA).nunique() if total else 0
    failed = int((entries["event_type"] == "failed_login").sum()) if total else 0
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total log entries", f"{total:,}")
    c2.metric("Unique IP addresses", f"{unique_ips:,}")
    c3.metric("Security alerts", f"{len(alerts):,}")
    c4.metric("Failed login events", f"{failed:,}")

    left, right = st.columns(2)
    with left:
        st.subheader("HTTP status distribution")
        if total:
            status = entries["status_code"].fillna("Unknown").astype(str).value_counts().rename_axis("Status").reset_index(name="Count")
            fig = px.pie(status, names="Status", values="Count", hole=0.55)
            fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", margin=dict(t=20,b=10,l=10,r=10))
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("Upload a log file to see status-code trends.")
    with right:
        st.subheader("Top source IP addresses")
        if total:
            ip_counts = entries[entries["ip_address"] != ""]["ip_address"].value_counts().head(8)
            if len(ip_counts):
                chart = ip_counts.rename_axis("IP address").reset_index(name="Requests")
                fig = px.bar(chart, x="Requests", y="IP address", orientation="h", text="Requests")
                fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", yaxis={"categoryorder":"total ascending"}, margin=dict(t=20,b=10,l=10,r=10))
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No IP addresses could be extracted from these entries.")
        else:
            st.info("IP address statistics will appear here.")

    st.subheader("Recent security alerts")
    if alerts:
        alert_df = pd.DataFrame(alerts)
        st.dataframe(alert_df[["severity", "alert_type", "ip_address", "description", "created_at"]].head(10),
                     use_container_width=True, hide_index=True)
    else:
        st.success("No alerts were generated for this analysis. This does not guarantee that the system is secure.")

def main():
    show_header()
    with st.sidebar:
        st.header("⚙️ Analysis settings")
        threshold = st.slider("Failed login threshold", min_value=2, max_value=20, value=5,
                              help="Create an alert when one IP has at least this many failed-login entries.")
        st.divider()
        st.subheader("How to use")
        st.markdown("1. Upload a `.log` or `.txt` file.\n\n2. Review activity and security alerts.\n\n3. Download a report or revisit saved analyses.")
        st.caption("Alerts are indicators for investigation, not proof of an attack.")
        st.divider()
        st.caption(f"Database: `{get_database_path()}`")
        if st.button("Delete all saved analyses", type="secondary", use_container_width=True):
            st.session_state["confirm_delete"] = True
        if st.session_state.get("confirm_delete"):
            st.warning("This permanently deletes saved analysis history and parsed records.")
            yes, no = st.columns(2)
            if yes.button("Confirm delete", type="primary"):
                from database import clear_all_data
                clear_all_data()
                st.session_state["confirm_delete"] = False
                st.success("Saved history cleared.")
                st.rerun()
            if no.button("Cancel"):
                st.session_state["confirm_delete"] = False
                st.rerun()

    st.subheader("Upload a server or network log file")
    uploaded = st.file_uploader("Choose a .log or .txt file", type=["log", "txt"])
    use_sample = st.toggle("Use the included sample log file", value=False)
    raw_text = None
    source_name = None
    if uploaded is not None and not use_sample:
        try:
            raw_text = uploaded.getvalue().decode("utf-8", errors="replace")
            source_name = uploaded.name
        except Exception as exc:
            st.error(f"Could not read this file: {exc}")
    elif use_sample:
        sample_path = Path(__file__).parent / "sample_logs" / "sample_server.log"
        raw_text = sample_path.read_text(encoding="utf-8")
        source_name = sample_path.name

    if raw_text is not None:
        st.caption(f"Selected file: **{source_name}** · {len(raw_text.splitlines()):,} lines")
        if st.button("Analyze log file", type="primary", use_container_width=False):
            with st.spinner("Reading entries and checking for suspicious patterns..."):
                parsed, stats = parse_log_text(raw_text)
                alerts = analyze_entries(parsed, threshold=threshold)
                analysis_id = save_analysis(source_name, raw_text, parsed, alerts, stats, threshold)
            st.session_state["active_analysis_id"] = analysis_id
            st.success(f"Analysis complete — {len(parsed):,} log entries processed and saved.")
            st.rerun()

    analyses = get_analyses()
    if not analyses:
        st.info("No saved analysis yet. Upload a log file or switch on the sample log to try Sentinel.")
        st.markdown("**Tip:** Start with the included sample file. It contains normal traffic and deliberately suspicious examples for demonstration.")
        return

    selected_id = st.session_state.get("active_analysis_id")
    valid_ids = [a["id"] for a in analyses]
    if selected_id not in valid_ids:
        selected_id = valid_ids[0]
    labels = {a["id"]: f'#{a["id"]} · {a["file_name"]} · {fmt_time(a["created_at"])}' for a in analyses}
    chosen = st.selectbox("Viewing saved analysis", options=valid_ids, index=valid_ids.index(selected_id),
                          format_func=lambda x: labels[x])
    st.session_state["active_analysis_id"] = chosen
    data = get_dashboard_data(chosen)
    if data is None:
        st.error("This saved analysis could not be loaded.")
        return

    st.markdown("---")
    tab_overview, tab_alerts, tab_explorer, tab_reports, tab_history = st.tabs(
        ["📊 Overview", "🚨 Security alerts", "📄 Log explorer", "⬇️ Reports", "🗂️ History"]
    )
    with tab_overview:
        render_overview(data)

    with tab_alerts:
        st.subheader("Security alerts")
        if data["alerts"]:
            adf = pd.DataFrame(data["alerts"])
            severity_filter = st.multiselect("Filter by severity", ["Critical", "High", "Medium", "Low"],
                                             default=["Critical", "High", "Medium", "Low"])
            filtered = adf[adf["severity"].isin(severity_filter)]
            st.dataframe(filtered[["severity", "alert_type", "ip_address", "description", "evidence", "created_at"]],
                         use_container_width=True, hide_index=True)
            st.caption("A rule-based alert is a lead for a human analyst. Verify the source, context, and surrounding events.")
        else:
            st.success("No rule-based alerts found in this saved analysis.")

    with tab_explorer:
        st.subheader("Parsed log entries")
        df = data["entries"].copy()
        if len(df):
            search = st.text_input("Search message, IP, path, or event type")
            if search:
                mask = df.astype(str).apply(lambda col: col.str.contains(search, case=False, na=False)).any(axis=1)
                df = df[mask]
            event_types = sorted(df["event_type"].dropna().unique().tolist())
            chosen_events = st.multiselect("Event type", event_types, default=event_types)
            df = df[df["event_type"].isin(chosen_events)]
            st.dataframe(df, use_container_width=True, hide_index=True)
        else:
            st.info("No entries were parsed.")

    with tab_reports:
        st.subheader("Download analysis report")
        entries = data["entries"]
        alerts = data["alerts"]
        report = {
            "application": "Sentinel Network Log Analyzer",
            "analysis_id": chosen,
            "file_name": data["analysis"]["file_name"],
            "created_at": data["analysis"]["created_at"],
            "settings": {"failed_login_threshold": data["analysis"]["threshold"]},
            "summary": {
                "total_entries": len(entries),
                "unique_ip_addresses": int(entries["ip_address"].replace("", pd.NA).nunique()) if len(entries) else 0,
                "security_alerts": len(alerts),
                "failed_login_events": int((entries["event_type"] == "failed_login").sum()) if len(entries) else 0
            },
            "alerts": alerts,
            "entries": entries.where(pd.notnull(entries), None).to_dict(orient="records")
        }
        c1, c2 = st.columns(2)
        with c1:
            st.download_button("Download JSON report", json.dumps(report, indent=2, default=str),
                               file_name=f"sentinel_report_{chosen}.json", mime="application/json")
        with c2:
            st.download_button("Download parsed entries (CSV)", entries.to_csv(index=False),
                               file_name=f"sentinel_entries_{chosen}.csv", mime="text/csv")
        st.write("**Analysis summary**")
        st.json(report["summary"])

    with tab_history:
        st.subheader("Saved analysis history")
        history_df = pd.DataFrame(analyses)
        st.dataframe(history_df[["id", "file_name", "created_at", "total_entries", "alert_count", "threshold"]],
                     use_container_width=True, hide_index=True)
        st.caption("Analyses are stored in a local SQLite database and remain available after restarting the app.")
        if st.button("Delete this analysis", type="secondary"):
            delete_analysis(chosen)
            st.session_state.pop("active_analysis_id", None)
            st.rerun()

if __name__ == "__main__":
    main()
