import json
from datetime import datetime
from io import BytesIO
import pandas as pd
import plotly.express as px
import streamlit as st
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from core.engine import load_catalog, load_samples, classify_alert, risk_score, build_remediation, make_audit_observation

st.set_page_config(page_title="CyberSentinel AI", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
.block-container {padding-top: 1.5rem; padding-bottom: 2rem;}
.hero {padding: 1.2rem 1.4rem; border-radius: 14px; background: linear-gradient(120deg,#101c35,#173b5e); color:white; margin-bottom:1rem;}
.hero h1 {margin:0; color:white;} .hero p {margin:.35rem 0 0 0; color:#d9e8f5;}
.small-muted {color:#6b7280; font-size:.85rem;}
</style>
""", unsafe_allow_html=True)

catalog = load_catalog()
if "alerts" not in st.session_state:
    st.session_state.alerts = load_samples()
if "audit" not in st.session_state:
    st.session_state.audit = pd.DataFrame(columns=["observation_id","title","risk_category","severity","condition","recommendation","evidence","owner","status","source_alert"])

st.markdown('<div class="hero"><h1>🛡️ CyberSentinel AI</h1><p>AI-assisted security alert triage • OWASP GenAI 2026 • OWASP Web 2025 • Audit-ready remediation</p></div>', unsafe_allow_html=True)
st.caption("MVP demonstration. Uses transparent rules and synthetic data. It is not a certified scanner, penetration-testing tool, malware verdict engine or substitute for a qualified security assessment.")

alerts = st.session_state.alerts.copy()
total = len(alerts)
open_count = int((alerts["status"] == "Open").sum()) if total else 0
critical_count = int((alerts["severity"] == "Critical").sum()) if total else 0
resolved_count = int((alerts["status"] == "Resolved").sum()) if total else 0
c1,c2,c3,c4 = st.columns(4)
c1.metric("Total alerts", total)
c2.metric("Open alerts", open_count)
c3.metric("Critical alerts", critical_count)
c4.metric("Resolved", resolved_count)

tabs = st.tabs(["Overview","Alert Triage","OWASP Risk Library","Audit & Evidence","Import / Export","About & Safety"])

with tabs[0]:
    left,right = st.columns([1.3,1])
    with left:
        st.subheader("Alert severity distribution")
        if total:
            fig = px.histogram(alerts, x="severity", color="severity",
                               category_orders={"severity":["Critical","High","Medium","Low"]},
                               title="Alerts by severity")
            fig.update_layout(showlegend=False, xaxis_title="", yaxis_title="Alert count")
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No alerts loaded.")
    with right:
        st.subheader("Risk category distribution")
        if total:
            counts = alerts["category"].value_counts().reset_index()
            counts.columns = ["category","count"]
            fig2 = px.pie(counts, names="category", values="count", hole=.45)
            st.plotly_chart(fig2, use_container_width=True)
    st.subheader("Latest alerts")
    st.dataframe(alerts.sort_values("detected_at", ascending=False), use_container_width=True, hide_index=True)

with tabs[1]:
    st.subheader("Investigate and classify an alert")
    with st.form("new_alert"):
        title = st.text_input("Alert title", placeholder="Example: Possible prompt injection in retrieved content")
        description = st.text_area("Description / observed behaviour", height=110)
        source = st.text_input("Detection source", value="Analyst submission")
        asset = st.text_input("Affected asset", value="Demo application")
        evidence = st.text_area("Evidence (remove secrets and personal data)", height=75)
        submitted = st.form_submit_button("Analyse alert", type="primary")
    if submitted:
        result = classify_alert(title + " " + description, catalog)
        st.session_state.last_analysis = {"title":title,"description":description,"source":source,"asset":asset,"evidence":evidence,**result}
    if "last_analysis" in st.session_state:
        result = st.session_state.last_analysis
        st.divider()
        st.markdown(f"**Suggested category:** `{result['category_id']}` — {result['category']}")
        st.markdown(f"**Suggested severity:** {result['severity']}  •  **Rule confidence:** {result['confidence']}")
        st.warning("This is a keyword-assisted suggestion. An analyst must validate the category, severity and evidence.")
        st.markdown("**Recommended remediation**")
        for solution in result["solutions"]:
            st.write("• " + solution)
        if st.button("Save as alert"):
            new_id = f"CS-{datetime.now().strftime('%H%M%S')}"
            row = {"alert_id":new_id,"title":result["title"],"source":result["source"],
                   "asset":result["asset"],"description":result["description"],
                   "category":result["category_id"],"severity":result["severity"],
                   "status":"Open","owner":"Unassigned",
                   "detected_at":datetime.now().strftime("%Y-%m-%d %H:%M"),
                   "evidence":result["evidence"]}
            st.session_state.alerts = pd.concat([st.session_state.alerts,pd.DataFrame([row])],ignore_index=True)
            st.success(f"Saved {new_id}.")
    st.divider()
    st.subheader("Existing alert workbench")
    current = st.session_state.alerts
    if len(current):
        selected_id = st.selectbox("Select alert", current["alert_id"].tolist())
        row = current[current["alert_id"] == selected_id].iloc[0].to_dict()
        st.write(f"**{row['title']}**")
        st.write(row["description"])
        item = catalog.get(row["category"], {})
        remediation = item.get("solutions", classify_alert(row["title"]+" "+row["description"],catalog)["solutions"])
        exposure = st.selectbox("Exposure context", ["Internal","Internet-facing","Lab"], key="exposure_"+selected_id)
        confidence = st.selectbox("Analyst confidence", ["High","Medium","Low"], index=1, key="confidence_"+selected_id)
        score = risk_score(row["severity"],confidence,exposure)
        st.metric("Illustrative risk score (0–10)", score)
        st.markdown("**Remediation plan**")
        for step in remediation:
            st.write("• " + step)
        new_status = st.selectbox("Update status", ["Open","Investigating","Resolved","Accepted Risk"],
                                  index=["Open","Investigating","Resolved","Accepted Risk"].index(row["status"]) if row["status"] in ["Open","Investigating","Resolved","Accepted Risk"] else 0,
                                  key="status_"+selected_id)
        owner = st.text_input("Control / remediation owner", value=str(row.get("owner","Unassigned")), key="owner_"+selected_id)
        if st.button("Update alert record"):
            idx = st.session_state.alerts.index[st.session_state.alerts["alert_id"] == selected_id][0]
            st.session_state.alerts.loc[idx,"status"] = new_status
            st.session_state.alerts.loc[idx,"owner"] = owner
            st.success("Alert record updated.")
        if st.button("Create audit observation"):
            obs = make_audit_observation(row, remediation)
            st.session_state.audit = pd.concat([st.session_state.audit,pd.DataFrame([obs])],ignore_index=True)
            st.success("Audit observation added to Audit & Evidence.")

with tabs[2]:
    st.subheader("Security risk library")
    family = st.radio("Risk framework", ["OWASP GenAI LLM Top 10:2026","OWASP Web Top 10:2025"], horizontal=True)
    entries = [v for v in catalog.values() if (v["id"].startswith("LLM") if family.startswith("OWASP GenAI") else v["id"].startswith("A"))]
    query = st.text_input("Search risks")
    for item in entries:
        if query and query.lower() not in (item["id"]+" "+item["name"]+" "+item["description"]).lower():
            continue
        with st.expander(f"{item['id']} — {item['name']}  |  {item.get('severity','') }"):
            st.write(item["description"])
            st.markdown("**Detection indicators**")
            for x in item.get("indicators", ["Review the application against the category and test scope."]):
                st.write("• "+x)
            st.markdown("**Recommended solutions**")
            for x in item.get("solutions", []):
                st.write("• "+x)
            st.markdown("**Suggested audit evidence**")
            for x in item.get("evidence", ["Document test method, evidence, owner and retest result."]):
                st.write("• "+x)

with tabs[3]:
    st.subheader("Audit observations and evidence register")
    st.caption("Use synthetic or sanitised evidence only. Never upload bank customer data, credentials, internal logs or confidential production records.")
    if len(st.session_state.audit):
        st.dataframe(st.session_state.audit, use_container_width=True, hide_index=True)
        obs_id = st.selectbox("Select observation", st.session_state.audit["observation_id"].tolist())
        obs_idx = st.session_state.audit.index[st.session_state.audit["observation_id"] == obs_id][0]
        status = st.selectbox("Observation status", ["Open","In Progress","Pending Retest","Closed","Risk Accepted"], key="obs_status")
        if st.button("Update observation status"):
            st.session_state.audit.loc[obs_idx,"status"] = status
            st.success("Observation updated.")
    else:
        st.info("No observations yet. Create one from an alert in Alert Triage.")
    st.markdown("**Audit lifecycle**")
    st.write("Finding → Risk assessment → Evidence → Remediation owner → Due date → Retest → Closure approval")

with tabs[4]:
    st.subheader("Import and export")
    uploaded = st.file_uploader("Import alerts as CSV or JSON", type=["csv","json"])
    if uploaded:
        try:
            if uploaded.name.lower().endswith(".csv"):
                incoming = pd.read_csv(uploaded)
            else:
                incoming = pd.DataFrame(json.load(uploaded))
            required = {"alert_id","title","description","severity","status","category"}
            missing = required - set(incoming.columns)
            if missing:
                st.error("Missing required columns: "+", ".join(sorted(missing)))
            else:
                st.dataframe(incoming, use_container_width=True)
                if st.button("Append imported alerts"):
                    st.session_state.alerts = pd.concat([st.session_state.alerts,incoming],ignore_index=True)
                    st.success("Imported alerts appended.")
        except Exception as e:
            st.error(f"Could not read file: {e}")
    st.divider()
    export_csv = st.session_state.alerts.to_csv(index=False).encode("utf-8")
    st.download_button("Download alerts CSV", export_csv, "cybersentinel_alerts.csv", "text/csv")
    export_json = st.session_state.alerts.to_json(orient="records", indent=2).encode("utf-8")
    st.download_button("Download alerts JSON", export_json, "cybersentinel_alerts.json", "application/json")
    if len(st.session_state.audit):
        st.download_button("Download audit register CSV", st.session_state.audit.to_csv(index=False).encode("utf-8"),
                           "cybersentinel_audit_register.csv","text/csv")
    def create_pdf(alert_df, audit_df):
        buffer = BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=36,leftMargin=36,topMargin=36,bottomMargin=36)
        styles = getSampleStyleSheet()
        story = [Paragraph("CyberSentinel AI — Security Assessment Report", styles["Title"]),
                 Paragraph("Generated: "+datetime.now().strftime("%Y-%m-%d %H:%M"), styles["Normal"]),Spacer(1,12),
                 Paragraph("Alert Summary",styles["Heading2"])]
        data = [["Alert ID","Title","Category","Severity","Status"]]
        for _,r in alert_df.iterrows():
            data.append([str(r.get("alert_id","")),str(r.get("title",""))[:42],str(r.get("category","")),str(r.get("severity","")),str(r.get("status",""))])
        t = Table(data, repeatRows=1, colWidths=[58,170,90,65,65])
        t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#173b5e")),("TEXTCOLOR",(0,0),(-1,0),colors.white),
                               ("GRID",(0,0),(-1,-1),.35,colors.grey),("FONTSIZE",(0,0),(-1,-1),7),("VALIGN",(0,0),(-1,-1),"TOP")]))
        story += [t,Spacer(1,14),Paragraph("Audit Observations",styles["Heading2"])]
        if len(audit_df):
            for _,r in audit_df.iterrows():
                story.append(Paragraph(f"<b>{r['observation_id']}: {r['title']}</b>",styles["Normal"]))
                story.append(Paragraph(f"Risk: {r['risk_category']} | Severity: {r['severity']} | Status: {r['status']}",styles["Normal"]))
                story.append(Paragraph(str(r["recommendation"]).replace("&","&amp;"),styles["BodyText"]))
                story.append(Spacer(1,8))
        else:
            story.append(Paragraph("No audit observations recorded.",styles["Normal"]))
        story.append(Spacer(1,12))
        story.append(Paragraph("Important: This report is generated from user-entered or synthetic records. It is not an independent security certification or proof that an asset is secure.",styles["Italic"]))
        doc.build(story)
        return buffer.getvalue()
    st.download_button("Generate PDF assessment report", create_pdf(st.session_state.alerts,st.session_state.audit),
                       "cybersentinel_assessment.pdf","application/pdf")

with tabs[5]:
    st.subheader("Scope, limitations and safe use")
    st.markdown("""
**What this MVP does**
- Demonstrates alert intake, OWASP mapping, basic keyword-assisted classification, remediation guidance and audit tracking.
- Includes synthetic demonstration alerts.
- Provides CSV, JSON and PDF exports.

**What it does not do**
- It does not scan arbitrary networks, exploit systems, inspect uploaded files for malware or provide a verified malware verdict.
- It does not connect to OPSWAT MetaDefender or any commercial threat-intelligence service.
- Its keyword classifier is not an AI model and its risk score is illustrative.

**Safe extension path**
1. Add a scanner adapter for a local, deliberately vulnerable training application.
2. Add a properly authenticated OPSWAT MetaDefender API integration only if you have an authorised API key and have reviewed its terms.
3. Add an LLM provider behind a server-side secret and a strict redaction layer.
4. Add role-based access, immutable audit events, database persistence and tests before handling real organisational records.

Only test assets you own or have explicit written permission to assess.
""")
    st.markdown("**Official references**")
    st.markdown("- [OWASP GenAI LLM Top 10:2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)")
    st.markdown("- [OWASP Web Top 10:2025](https://owasp.org/projects/top-ten/)")
    st.markdown("- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)")
    st.markdown("- [OPSWAT MetaDefender](https://www.opswat.com/products/metadefender)")

st.caption("CyberSentinel AI • Educational MVP • Review all suggested classifications and remediations before operational use.")
