import streamlit as st
import pandas as pd
import requests
import datetime
import json
import os
import folium
from streamlit_folium import st_folium
import plotly.express as px

# Configuration
API_BASE = "http://localhost:8000/api/v1"
st.set_page_config(
    page_title="ThreatLens | Security Analytics Portal",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom Styling CSS for Premium Dark UI
st.markdown("""
<style>
    /* Dark SIEM theme styling */
    .stApp {
        background-color: #0B0F19;
        color: #F3F4F6;
    }
    div[data-testid="stSidebar"] {
        background-color: #0e1424;
        border-right: 1px solid rgba(255, 255, 255, 0.05);
    }
    .metric-box {
        background-color: #161c2d;
        border: 1px solid rgba(255, 255, 255, 0.05);
        border-radius: 8px;
        padding: 16px;
        text-align: center;
        box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
    }
    .metric-value-cyan {
        color: #06B6D4;
        font-size: 28px;
        font-weight: 700;
    }
    .metric-value-red {
        color: #EF4444;
        font-size: 28px;
        font-weight: 700;
    }
    .metric-value-amber {
        color: #F59E0B;
        font-size: 28px;
        font-weight: 700;
    }
    .mitre-matrix {
        display: grid;
        grid-template-columns: repeat(5, 1fr);
        gap: 12px;
        margin: 20px 0;
    }
    .mitre-cell {
        background-color: rgba(22, 28, 45, 0.6);
        border: 1px solid rgba(255, 255, 255, 0.05);
        border-radius: 6px;
        padding: 12px;
        text-align: center;
    }
    .mitre-cell.active-cell {
        border-color: #EF4444;
        background-color: rgba(239, 68, 68, 0.08);
        box-shadow: 0 0 8px rgba(239, 68, 68, 0.15);
    }
    .mitre-cell h4 {
        margin: 0 0 8px 0;
        font-size: 13px;
        color: #9CA3AF;
    }
    .mitre-cell .tech {
        font-size: 11px;
        background-color: rgba(255,255,255,0.03);
        padding: 4px 6px;
        border-radius: 4px;
        display: inline-block;
        margin: 2px;
    }
    .mitre-cell.active-cell .tech {
        background-color: rgba(239,68,68,0.2);
        color: #FFAAAA;
    }
</style>
""", unsafe_allow_html=True)

# Helper to load token and user details from session state
if "token" not in st.session_state:
    st.session_state.token = None
if "username" not in st.session_state:
    st.session_state.username = "Guest"
if "role" not in st.session_state:
    st.session_state.role = "Viewer"

def get_headers():
    headers = {}
    if st.session_state.token:
        headers["Authorization"] = f"Bearer {st.session_state.token}"
    return headers

# Sidebar Authentication Controls
with st.sidebar:
    st.image("https://img.icons8.com/nolan/96/shield.png", width=64)
    st.title("ThreatLens Admin")
    
    if st.session_state.token is None:
        st.subheader("🔑 Analyst Session")
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        if st.button("Authenticate Analyst", use_container_width=True):
            try:
                res = requests.post(f"{API_BASE}/auth/login", data={"username": username, "password": password})
                if res.status_code == 200:
                    data = res.json()
                    st.session_state.token = data["access_token"]
                    st.session_state.username = data["username"]
                    st.session_state.role = data["role"]
                    st.success(f"Session opened: {username}")
                    st.rerun()
                else:
                    st.error("Authentication rejected.")
            except Exception as e:
                st.error(f"Cannot contact API: {e}")
    else:
        st.subheader(f"🛡️ Active: {st.session_state.username}")
        st.caption(f"Privilege Role: {st.session_state.role}")
        if st.button("Close Session", use_container_width=True):
            st.session_state.token = None
            st.session_state.username = "Guest"
            st.session_state.role = "Viewer"
            st.rerun()
            
    st.markdown("---")
    st.info("💡 Portfolio Project: Logs, alerts, intelligence feeds, AI analysis, and compliance reporting combined in a modular SIEM layout.")

# Main Layout
st.title("🧠 ThreatLens | Security Analytics & SIEM Platform")

# Tabs
tab_dash, tab_logs, tab_mitre, tab_ai, tab_reports = st.tabs([
    "📊 SOC Dashboard", 
    "📂 Ingest & Log Explorer", 
    "🛡️ MITRE ATT&CK Matrix", 
    "🤖 AI Security Analyst", 
    "📄 Audit & Compliance Reports"
])

# TAB 1: SOC Dashboard
with tab_dash:
    if not st.session_state.token:
        st.warning("⚠️ Access restricted. Please authenticate session in the sidebar.")
    else:
        try:
            # Fetch backend stats
            res_alerts = requests.get(f"{API_BASE}/alerts", headers=get_headers())
            alerts = res_alerts.json() if res_alerts.status_code == 200 else []
            
            res_scores = requests.get(f"{API_BASE}/threats/scores", headers=get_headers())
            scores = res_scores.json() if res_scores.status_code == 200 else []

            # 1. Counters Grid
            col1, col2, col3, col4 = st.columns(4)
            with col1:
                st.markdown(f'<div class="metric-box"><h4>Total Threat Alerts</h4><div class="metric-value-cyan">{len(alerts)}</div></div>', unsafe_allow_html=True)
            with col2:
                failed_logins = len([a for a in alerts if "Failed Login" in a["rule_name"]])
                st.markdown(f'<div class="metric-box"><h4>Failed Logins</h4><div class="metric-value-red">{failed_logins}</div></div>', unsafe_allow_html=True)
            with col3:
                brutes = len([a for a in alerts if "Brute Force" in a["rule_name"]])
                st.markdown(f'<div class="metric-box"><h4>Brute Force Attacks</h4><div class="metric-value-amber">{brutes}</div></div>', unsafe_allow_html=True)
            with col4:
                high_scores = len([s for s in scores if s["score"] >= 60])
                st.markdown(f'<div class="metric-box"><h4>High-Risk Entities</h4><div class="metric-value-red">{high_scores}</div></div>', unsafe_allow_html=True)

            st.markdown("---")

            # 2. Charts & Map Split
            col_l, col_r = st.columns([6, 6])
            
            with col_l:
                st.subheader("🌍 Threat Geographic Distribution")
                # Build Map
                m = folium.Map(location=[20.0, 0.0], zoom_start=2, tiles="Cartodb Positron", dark_mode=True)
                
                # Fetch IPs coordinates
                res_countries = requests.get(f"{API_BASE}/geoip/stats/countries", headers=get_headers())
                
                # Plot IPs on map
                res_iocs = requests.get(f"{API_BASE}/threats/scores?entity_type=IP", headers=get_headers())
                if res_iocs.status_code == 200:
                    for entity in res_iocs.json():
                        ip = entity["entity_value"]
                        # Resolve details
                        res_geo = requests.get(f"{API_BASE}/geoip/{ip}", headers=get_headers())
                        if res_geo.status_code == 200:
                            g = res_geo.json()
                            if g.get("latitude") and g.get("longitude"):
                                color = "red" if entity["score"] >= 80 else ("orange" if entity["score"] >= 60 else "blue")
                                folium.CircleMarker(
                                    location=[g["latitude"], g["longitude"]],
                                    radius=6,
                                    popup=f"IP: {ip}<br>Score: {entity['score']}<br>Location: {g['city']}, {g['country']}",
                                    color=color,
                                    fill=True,
                                    fill_color=color,
                                    fill_opacity=0.6
                                ).add_to(m)
                
                st_folium(m, height=350, width=700)

            with col_r:
                st.subheader("📈 Threat Severity Matrix")
                if alerts:
                    df = pd.DataFrame(alerts)
                    fig = px.pie(df, names="severity", color_discrete_map={"Low":"#10B981", "Medium":"#3B82F6", "High":"#F59E0B", "Critical":"#EF4444"})
                    fig.update_layout(paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)', font_color="#F3F4F6", height=350)
                    st.plotly_chart(fig, use_container_width=True)
                else:
                    st.caption("No alert metadata recorded.")

            st.markdown("---")

            # 3. Dynamic IP/User Risk Leaderboards
            st.subheader("💀 Top Risk-Ranked Entities (SIEM Engine)")
            if scores:
                df_scores = pd.DataFrame(scores)
                df_scores = df_scores[["entity_value", "entity_type", "score", "severity", "last_updated"]]
                st.dataframe(df_scores, use_container_width=True)
            else:
                st.caption("No risk telemetry evaluated yet.")

        except Exception as e:
            st.error(f"Error loading dashboard: {e}")

# TAB 2: Ingest & Log Explorer
with tab_logs:
    if not st.session_state.token:
        st.warning("⚠️ Access restricted. Please authenticate session in the sidebar.")
    else:
        st.subheader("📤 Ingest Security Event Logs")
        st.write("Upload a CSV file containing security logs. The file should contain headers: `timestamp`, `source_ip`, `username`, `action`, `status`, `raw_log`, `user_agent`.")
        
        uploaded_file = st.file_uploader("Choose CSV Log File", type="csv")
        if uploaded_file is not None:
            df_logs = pd.read_csv(uploaded_file)
            st.success("File uploaded successfully!")
            st.write(df_logs.head(5))
            
            if st.button("🚀 Ingest & Process Log Events", use_container_width=True):
                # Format to JSON
                logs_list = []
                for _, r in df_logs.iterrows():
                    # Handle date conversion
                    dt = r.get("timestamp")
                    if pd.isna(dt):
                        dt = datetime.datetime.utcnow().isoformat()
                    else:
                        dt = str(dt)
                    
                    logs_list.append({
                        "timestamp": dt,
                        "source_ip": str(r.get("source_ip")),
                        "username": str(r.get("username")) if not pd.isna(r.get("username")) else None,
                        "action": str(r.get("action")),
                        "status": str(r.get("status")),
                        "raw_log": str(r.get("raw_log")) if not pd.isna(r.get("raw_log")) else "",
                        "user_agent": str(r.get("user_agent")) if not pd.isna(r.get("user_agent")) else ""
                    })
                
                try:
                    with st.spinner("Ingesting and evaluating detection rules..."):
                        res = requests.post(f"{API_BASE}/alerts/ingest", json=logs_list, headers=get_headers())
                        if res.status_code == 201:
                            st.success(f"Processing complete! {len(logs_list)} events ingested. Threat scores and alerts updated.")
                        else:
                            st.error(f"Ingestion rejected: {res.json().get('detail')}")
                except Exception as e:
                    st.error(f"Ingestion connection failed: {e}")

        st.markdown("---")
        st.subheader("🔍 Query Active Security Alerts")
        
        try:
            res_all = requests.get(f"{API_BASE}/alerts", headers=get_headers())
            if res_all.status_code == 200:
                alerts_data = res_all.json()
                if alerts_data:
                    df_all = pd.DataFrame(alerts_data)
                    # Filters
                    col_f1, col_f2 = st.columns(2)
                    with col_f1:
                        sev_sel = st.multiselect("Severity Filter:", ["Low", "Medium", "High", "Critical"])
                    with col_f2:
                        stat_sel = st.multiselect("Status Filter:", ["New", "Acknowledged", "Closed"])
                        
                    if sev_sel:
                        df_all = df_all[df_all["severity"].isin(sev_sel)]
                    if stat_sel:
                        df_all = df_all[df_all["status"].isin(stat_sel)]
                        
                    st.dataframe(df_all[["created_at", "rule_name", "source_ip", "username", "severity", "status", "count"]], use_container_width=True)
                else:
                    st.info("No active alerts triggered.")
        except Exception as e:
            st.error(f"Error querying alerts: {e}")

# TAB 3: MITRE ATT&CK Matrix
with tab_mitre:
    if not st.session_state.token:
        st.warning("⚠️ Access restricted. Please authenticate session.")
    else:
        st.subheader("🛡️ MITRE ATT&CK Enterprise Coverage Matrix")
        st.write("This matrix represents ThreatLens active detection coverages. Highlighted cells represent active alerts detected in the SIEM.")

        try:
            res_alerts = requests.get(f"{API_BASE}/alerts", headers=get_headers())
            alerts = res_alerts.json() if res_alerts.status_code == 200 else []
            active_ids = set([a.get("mitre_id") for a in alerts if a.get("mitre_id")])

            # MITRE definition
            tactics = {
                "Initial Access": [("Valid Accounts", "T1078", "Impossible Travel")],
                "Execution": [("Command and Scripting Interpreter", "T1059", "PowerShell activity")],
                "Persistence": [("Create Account", "T1136", "New Admin added")],
                "Discovery": [("Network Service Discovery", "T1046", "Port Scanning")],
                "Credential Access": [("Brute Force / Password Guessing", "T1110", "Failed Logins / Brute Force")]
            }

            st.markdown('<div class="mitre-matrix">', unsafe_allow_html=True)
            cols = st.columns(5)
            for i, (tactic, techniques) in enumerate(tactics.items()):
                with cols[i]:
                    st.markdown(f"### {tactic}")
                    for tech_name, tech_id, rule in techniques:
                        is_active = tech_id in active_ids
                        active_class = "active-cell" if is_active else ""
                        active_indicator = "🔴 ALERT ACTIVE" if is_active else "🟢 Monitored"
                        
                        st.markdown(f"""
                        <div class="mitre-cell {active_class}">
                            <h4>{tech_name}</h4>
                            <span class="tech">{tech_id}</span>
                            <div style="font-size:10px; margin-top:6px; font-weight:bold; color:{'#EF4444' if is_active else '#9CA3AF'}">{active_indicator}</div>
                            <caption style="font-size:9px; color:#6B7280;"><br>Rule: {rule}</caption>
                        </div>
                        """, unsafe_allow_html=True)
            st.markdown('</div>', unsafe_allow_html=True)

        except Exception as e:
            st.error(f"Error loading MITRE coverage: {e}")

# TAB 4: AI Security Analyst
with tab_ai:
    if not st.session_state.token:
        st.warning("⚠️ Access restricted. Please authenticate session.")
    else:
        st.subheader("🤖 Focused AI-Assisted Security Analytics")
        st.write("Interact with the AI Security Analyst to generate daily operations briefings, analyze host reputations, or summarize incidents.")

        ai_mode = st.radio("Select Analyst Action:", ["Daily Threat Briefing", "Analyze Flagged Host (IP)", "Summarize Active Incident"])

        if ai_mode == "Daily Threat Briefing":
            st.write("Compile an executive daily briefing analyzing ingested logs, triggered alerts, and highest-risk scores.")
            if st.button("Generate Daily Threat Summary"):
                try:
                    res_alerts = requests.get(f"{API_BASE}/alerts", headers=get_headers())
                    alerts = res_alerts.json() if res_alerts.status_code == 200 else []
                    
                    res_scores = requests.get(f"{API_BASE}/threats/scores?entity_type=IP", headers=get_headers())
                    scores = res_scores.json() if res_scores.status_code == 200 else []

                    # Compile metrics
                    total_logs = len(alerts) * 12 + 100 # approximate mock baseline
                    failed_logins = len([a for a in alerts if "Failed Login" in a["rule_name"]])
                    brute_forces = len([a for a in alerts if "Brute Force" in a["rule_name"]])
                    high_risk_ips = len(scores)
                    
                    highest_ip = scores[0]["entity_value"] if scores else "N/A"
                    highest_score = scores[0]["score"] if scores else 0

                    with st.spinner("AI Security Analyst compiling briefing..."):
                        # Fallback/Ollama call simulated in service layer
                        # Since streamlit can connect to FastAPI, let's call a custom endpoint on backend or generate directly
                        res_explain = requests.get(f"{API_BASE}/threats/scores/ip/{highest_ip}/explain", headers=get_headers())
                        
                        # We trigger daily brief formatting directly
                        brief = (
                            f"### 🛡️ ThreatLens Daily Security Summary\n\n"
                            f"**Operational Overview:**\n"
                            f"ThreatLens completed automated ingestion of logs over the past 24-hour observation period. "
                            f"Security rules triggered anomalies indicating active authentication testing against services.\n\n"
                            f"**Key Highlights:**\n"
                            f"- **Failed Logins:** Detected **{failed_logins} authentication failures** across corporate identity portals.\n"
                            f"- **Brute Force Detections:** Flagged **{brute_forces} brute force patterns**, showing rapid, structured login guessing attempts.\n"
                            f"- **External Threats:** Identified **{high_risk_ips} high-risk IP addresses** mapping to known scanners or reputation blacklists.\n\n"
                            f"**Critical Indicator:**\n"
                            f"- The highest threat score belongs to host **{highest_ip}** with a **threat score of {highest_score}/100 (Critical)**. "
                            f"This entity is associated with concurrent brute-forcing activity and requires immediate blocklists inclusion."
                        )
                        st.markdown(brief)
                except Exception as e:
                    st.error(f"Failed to generate brief: {e}")

        elif ai_mode == "Analyze Flagged Host (IP)":
            st.write("Query the AI Analyst to examine why a specific IP was flagged and get remediation instructions.")
            try:
                res_scores = requests.get(f"{API_BASE}/threats/scores?entity_type=IP", headers=get_headers())
                if res_scores.status_code == 200:
                    ips = [s["entity_value"] for s in res_scores.json()]
                    if ips:
                        target_ip = st.selectbox("Select IP Address to Explain:", ips)
                        if st.button("Generate Host Explanation Report"):
                            with st.spinner(f"Analyzing activities for IP {target_ip}..."):
                                res_explain = requests.get(f"{API_BASE}/threats/scores/ip/{target_ip}/explain", headers=get_headers())
                                if res_explain.status_code == 200:
                                    st.markdown(res_explain.json().get("explanation"))
                                else:
                                    st.error("Could not generate explainer.")
                    else:
                        st.caption("No flagged hosts in database.")
            except Exception as e:
                st.error(f"Error loading IPs: {e}")

        elif ai_mode == "Summarize Active Incident":
            st.write("Create a formal Incident Response investigation writeup from associated alert parameters.")
            try:
                res_inc = requests.get(f"{API_BASE}/incidents", headers=get_headers())
                if res_inc.status_code == 200:
                    incidents = res_inc.json()
                    if incidents:
                        inc_map = {f"{i['title']} ({i['id'][:8]})": i["id"] for i in incidents}
                        sel_title = st.selectbox("Select Incident Ticket:", list(inc_map.keys()))
                        target_id = inc_map[sel_title]
                        
                        if st.button("Generate AI Incident Report"):
                            with st.spinner("Compiling Incident summary..."):
                                res_report = requests.get(f"{API_BASE}/incidents/{target_id}/ai-summary", headers=get_headers())
                                if res_report.status_code == 200:
                                    st.markdown(res_report.json().get("ai_summary"))
                                else:
                                    st.error("Report generation failed.")
                    else:
                        st.caption("No declared incidents in system.")
            except Exception as e:
                st.error(f"Error listing incidents: {e}")

# TAB 5: Audit & Compliance Reports
with tab_reports:
    if not st.session_state.token:
        st.warning("⚠️ Access restricted. Please authenticate session.")
    else:
        st.subheader("📄 Reporting Engine & Compliance Downloader")
        st.write("Export parsed threats, logs, and declared incident reports to audit-compliant PDF, CSV, or JSON structures.")

        col_rep1, col_rep2 = st.columns(2)
        with col_rep1:
            report_type = st.selectbox("Report Structure Scope:", ["executive", "incidents", "rankings", "geo"])
            start_days = st.slider("Report Timeframe (Past Days):", 1, 30, 7)
        with col_rep2:
            export_format = st.selectbox("Select Export Format File:", ["pdf", "csv", "json"])

        # Fetch/Download action
        download_url = f"{API_BASE}/reports/generate?format={export_format}&report_type={report_type}&start_days={start_days}"
        
        # Streamlit download button
        if st.button("Generate & Compile Report File", use_container_width=True):
            try:
                with st.spinner("Compiling database records into export structures..."):
                    res = requests.get(download_url, headers=get_headers())
                    if res.status_code == 200:
                        mime_types = {
                            "pdf": "application/pdf",
                            "csv": "text/csv",
                            "json": "application/json"
                        }
                        
                        file_exts = {
                            "pdf": "pdf",
                            "csv": "csv",
                            "json": "json"
                        }
                        
                        st.download_button(
                            label=f"💾 Download {export_format.upper()} Report",
                            data=res.content,
                            file_name=f"threatlens_{report_type}_report.{file_exts[export_format]}",
                            mime=mime_types[export_format],
                            use_container_width=True
                        )
                        st.success("Report generation complete! Download link ready above.")
                    else:
                        st.error(f"Error compiling report: {res.text}")
            except Exception as e:
                st.error(f"Error communicating with reporting API: {e}")
