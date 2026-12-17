import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

try:
    from hindsight_client import Hindsight
except ImportError:
    Hindsight = None

try:
    from google import genai
except ImportError:
    genai = None

ROOT = Path(__file__).parent
DB_PATH = ROOT / "incidentiq.db"
st.set_page_config(page_title="IncidentIQ", page_icon="🛡️", layout="wide")

def config(key, default=""):
    try:
        return st.secrets.get(key, os.getenv(key, default))
    except Exception:
        return os.getenv(key, default)

def database():
    con = sqlite3.connect(DB_PATH)
    con.execute("""CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at TEXT, filename TEXT, severity TEXT, category TEXT,
        summary TEXT, root_cause TEXT, resolution TEXT, verified INTEGER DEFAULT 0, fingerprint TEXT
    )""")
    con.execute("""CREATE TABLE IF NOT EXISTS action_approvals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id INTEGER NOT NULL,
        action TEXT NOT NULL,
        approved_at TEXT NOT NULL,
        approver TEXT NOT NULL DEFAULT 'Operator'
    )""")
    columns = {row[1] for row in con.execute("PRAGMA table_info(incidents)").fetchall()}
    if "fingerprint" not in columns:
        con.execute("ALTER TABLE incidents ADD COLUMN fingerprint TEXT")
    con.commit()
    return con

from analyzer import analyze_rules, build_timeline, incident_fingerprint
from correlation import correlate_incidents
from impact import estimate_blast_radius
from dependency_map import trace_dependency_chain
from ai_guardrails import sanitize_ai_result
from root_cause_engine import analyze_root_cause
from incident_priority import score_priority
from azure_logs import fetch_workspace_logs
from postmortem import build_postmortem, build_postmortem_pdf


def recurrence_count(fingerprint):
    con = database()
    count = con.execute("SELECT COUNT(*) FROM incidents WHERE fingerprint=?", (fingerprint,)).fetchone()[0]
    con.close()
    return count

def analyze_gemini(log_text, fallback):
    key = config("GEMINI_API_KEY")
    if not key or genai is None:
        return fallback, "Gemini is not configured; rule-based analysis is active."
    model = config("GEMINI_MODEL", "gemini-3.5-flash-lite")
    prompt = (
        "Act as a careful site reliability engineer. Analyze these logs. Do not invent facts. "
        "Return only JSON with keys severity, category, summary, root_cause, evidence "
        "(exact log lines), recommendations (actionable list), confidence. Distinguish "
        "observed evidence from hypotheses. Logs:\n" + log_text[:18000]
    )
    try:
        client = genai.Client(api_key=key)
        response = client.models.generate_content(model=model, contents=prompt)
        raw = (response.text or "").strip()
        raw = re.sub(r"^\x60{3}(?:json)?|\x60{3}$", "", raw, flags=re.I).strip()
        result = json.loads(raw)
        result = sanitize_ai_result(result, fallback, log_text)
        return result, "Gemini AI analysis completed with evidence validation."
    except Exception as exc:
        return fallback, f"Gemini unavailable; rule-based analysis shown. Details: {exc}"

def hindsight_client():
    if Hindsight is None:
        return None
    if str(config("HINDSIGHT_ENABLED", "true")).lower() in {"false", "0", "no", "off"}:
        return None
    base_url = config("HINDSIGHT_BASE_URL", "http://localhost:8888")
    api_key = config("HINDSIGHT_API_KEY")
    try:
        return Hindsight(base_url=base_url, api_key=api_key) if api_key else Hindsight(base_url=base_url)
    except Exception:
        return None

def memory_recall(query):
    client = hindsight_client()
    if not client:
        return None, "Hindsight memory is disabled or unavailable in this hosted deployment. Core incident analysis remains available."
    try:
        bank = config("HINDSIGHT_BANK_ID", "incidentiq-memory")
        response = client.recall(bank_id=bank, query=query)
        results = getattr(response, "results", None)
        if results is None and isinstance(response, dict):
            results = response.get("results", [])
        memories = []
        for item in (results or []):
            if isinstance(item, dict):
                memories.append(item.get("text") or item.get("content") or str(item))
            else:
                memories.append(getattr(item, "text", str(item)))
        return memories, "Hindsight memory search completed."
    except Exception as exc:
        return None, f"Hindsight recall failed: {exc}"

def memory_retain(content):
    client = hindsight_client()
    if not client:
        return False, "Hindsight memory is disabled or unavailable; this resolution remains saved in SQLite."
    try:
        client.retain(bank_id=config("HINDSIGHT_BANK_ID", "incidentiq-memory"), content=content)
        return True, "Verified resolution retained in Hindsight."
    except Exception as exc:
        return False, f"Local save succeeded, but Hindsight retain failed: {exc}"

def save_approved_actions(incident_id, actions, approver):
    con = database()
    stamp = datetime.now().isoformat(timespec="seconds")
    for action in actions:
        con.execute(
            "INSERT INTO action_approvals(incident_id,action,approved_at,approver) VALUES(?,?,?,?)",
            (incident_id, action, stamp, approver.strip() or "Operator")
        )
    con.commit()
    con.close()

def save_incident(filename, result):
    con = database()
    cursor = con.execute(
        "INSERT INTO incidents(created_at,filename,severity,category,summary,root_cause,fingerprint) VALUES(?,?,?,?,?,?,?)",
        (datetime.now().isoformat(timespec="seconds"), filename, result.get("severity"),
         result.get("category"), result.get("summary"), result.get("root_cause"), result.get("fingerprint"))
    )
    incident_id = cursor.lastrowid
    con.commit()
    con.close()
    return incident_id

st.title("🛡️ IncidentIQ")
st.caption("AI-powered incident investigation · Evidence-based root cause analysis · Reusable incident knowledge")
investigate, history, about = st.tabs(["🔎 Investigate", "🧠 Incident Memory", "ℹ️ About"])

with investigate:
    with st.expander("☁️ Azure Monitor — read-only log ingestion"):
        st.caption("Connect to an Azure Log Analytics workspace using your signed-in Azure identity. Requires Azure CLI login and Log Analytics Reader permission.")
        workspace_id = st.text_input(
            "Log Analytics workspace ID",
            value=config("AZURE_LOG_ANALYTICS_WORKSPACE_ID"),
            help="Use the workspace GUID. You can also set AZURE_LOG_ANALYTICS_WORKSPACE_ID in Streamlit secrets."
        )
        default_kql = """AppTraces
| where TimeGenerated > ago(1h)
| project TimeGenerated, SeverityLevel, Message
| order by TimeGenerated desc
| take 200"""
        kql_query = st.text_area("Kusto Query Language (KQL)", value=default_kql, height=130)
        if st.button("Fetch Azure logs", use_container_width=True):
            if not workspace_id.strip():
                st.warning("Enter your Log Analytics workspace ID.")
            elif not kql_query.strip():
                st.warning("Enter a KQL query.")
            else:
                with st.spinner("Querying Azure Log Analytics (read-only)..."):
                    azure_content, azure_status = fetch_workspace_logs(workspace_id.strip(), kql_query.strip())
                if azure_content:
                    st.session_state["incident_log_input"] = azure_content
                    st.session_state["azure_log_source"] = True
                    st.success(azure_status + " Logs are loaded below; click Analyze incident to investigate them.")
                    st.code(azure_content[:12000], language="text")
                else:
                    st.error(azure_status)

    with st.expander("🎮 Live incident simulator — generate a safe demo"):
        st.caption("Creates clearly labelled synthetic application logs. No real service is contacted or changed.")
        from incident_scenarios import SCENARIOS, build_scenario
        scenario_name = st.selectbox("Choose an incident scenario", list(SCENARIOS.keys()))
        if st.button("Generate simulated incident", use_container_width=True):
            st.session_state["demo_log_text"] = build_scenario(scenario_name)
            st.session_state["demo_scenario_name"] = scenario_name
            st.session_state["incident_log_input"] = st.session_state["demo_log_text"]
            st.success(f"Generated: {scenario_name}. Review the logs below, then click Analyze incident.")
        if st.session_state.get("demo_log_text"):
            st.code(st.session_state["demo_log_text"], language="text")

    upload = st.file_uploader("Upload application logs", type=["log", "txt", "csv"])
    pasted = st.text_area("Or paste log content", value=st.session_state.get("demo_log_text", ""), height=180, placeholder="Paste application logs here...", key="incident_log_input")
    if st.button("Analyze incident", type="primary", use_container_width=True):
        content = pasted.strip()
        filename = "Azure Monitor logs" if st.session_state.pop("azure_log_source", False) else "Pasted logs"
        if content and st.session_state.get("demo_log_text") == content:
            filename = "Simulated demo: " + st.session_state.get("demo_scenario_name", "incident")

        if upload is not None:
            filename = upload.name
            if upload.name.lower().endswith(".csv"):
                content = pd.read_csv(upload).to_string(index=False)
            else:
                content = upload.getvalue().decode("utf-8", errors="replace")
        if not content:
            st.warning("Upload a log file or paste some log lines first.")
        else:
            with st.spinner("Investigating logs..."):
                fallback = analyze_rules(content)
                result, status = analyze_gemini(content, fallback)
                result["fingerprint"] = incident_fingerprint(content)
                st.session_state["incident_timeline"] = build_timeline(content)
                incident_id = save_incident(filename, result)
                st.session_state["incident_id"] = incident_id
                st.session_state["recurrence_count"] = recurrence_count(result["fingerprint"])
                st.session_state["incident_result"] = result
                st.session_state["incident_log_text"] = content
                st.session_state["incident_status"] = status
                st.session_state["incident_filename"] = filename
            st.success(status)

    if "incident_result" in st.session_state:
        result = st.session_state["incident_result"]
        one, two, three = st.columns(3)
        one.metric("Severity", result.get("severity", "Unknown"))
        two.metric("Error indicators", result.get("error_count", 0))
        three.metric("Category", result.get("category", "Unknown"))
        st.metric("Matching log signatures", st.session_state.get("recurrence_count", 1), help="Count of investigations with the same normalized log fingerprint; this is a similarity signal, not proof of a shared cause.")
        priority = score_priority(
            result.get("severity"),
            st.session_state.get("impact_level", "Unknown"),
            st.session_state.get("recurrence_count", 1),
            0
        )
        st.subheader("🚦 Incident priority & response target")
        priority_a, priority_b, priority_c = st.columns(3)
        priority_a.metric("Suggested priority", priority["priority"])
        priority_b.metric("Priority score", str(priority["score"]) + " / 100")
        priority_c.metric("Demo response target", str(priority["sla_target_minutes"]) + " min")
        st.caption(priority["notice"])
        st.subheader("Incident summary")
        st.write(result.get("summary", ""))
        st.subheader("Likely root cause")
        st.write(result.get("root_cause", ""))

        st.subheader("🧠 Correlated root-cause investigation")
        root_analysis = analyze_root_cause(
            st.session_state.get("incident_log_text", ""),
            result.get("category")
        )
        root_a, root_b = st.columns(2)
        root_a.metric("Evidence status", root_analysis["status"])
        root_b.metric("Signal strength", root_analysis["confidence"])
        st.markdown("**Leading candidate:** " + root_analysis["candidate"])
        st.write(root_analysis["explanation"])
        if root_analysis.get("evidence"):
            st.markdown("**Earliest matching evidence**")
            for item in root_analysis["evidence"]:
                st.code("Line " + str(item["line_number"]) + ": " + item["line"])
        if root_analysis.get("additional_cause_signals"):
            with st.expander("Other matching cause signals"):
                for item in root_analysis["additional_cause_signals"]:
                    st.write("Line " + str(item["line_number"]) + ": " + item["candidate"])
                    st.code(item["line"])
        if root_analysis.get("downstream_symptoms"):
            st.markdown("**Possible downstream symptoms**")
            for item in root_analysis["downstream_symptoms"]:
                st.write("Line " + str(item["line_number"]) + ": " + item["line"])
        st.caption(root_analysis["notice"])
        confidence = result.get("confidence")
        if confidence is not None:
            try:
                confidence_value = float(confidence)
                confidence_display = f"{confidence_value * 100:.0f}%" if 0 <= confidence_value <= 1 else f"{confidence_value:.0f}"
                confidence_help = "Numeric confidence estimate. Treat as an indicator, not a calibrated probability."
            except (TypeError, ValueError):
                confidence_display = str(confidence)
                confidence_help = "Qualitative confidence label returned by the AI model; it is not a calibrated probability."
            st.metric("Analysis confidence", confidence_display, help=confidence_help)
        signals = result.get("matched_signals", [])
        if signals:
            st.caption("Matched log signals: " + ", ".join(signals))
        alternatives = result.get("alternative_hypotheses", [])
        if alternatives:
            with st.expander("Other possible failure areas"):
                for hypothesis in alternatives:
                    st.write(f"**{hypothesis['category']}** — signals: {', '.join(hypothesis['matched_signals'])}")
        st.subheader("🕒 Incident event timeline")
        timeline_events = st.session_state.get("incident_timeline", [])
        if timeline_events:
            timeline_frame = pd.DataFrame([
                {"Time": event["time_label"], "Level": event["level"],
                 "Event": event["event"], "Log line": event["line_number"]}
                for event in timeline_events
            ])
            st.dataframe(timeline_frame, use_container_width=True, hide_index=True)
            st.caption("Events are ordered by parsed timestamps when available; otherwise original log order is preserved.")
        else:
            st.info("No readable log events were found for the timeline.")

        st.subheader("🌐 Estimated service impact & blast radius")
        impact = estimate_blast_radius(
            result.get("category"),
            st.session_state.get("incident_log_text", "")
        )
        st.session_state["impact_level"] = impact["level"]
        priority = score_priority(
            result.get("severity"),
            impact["level"],
            st.session_state.get("recurrence_count", 1),
            0
        )
        sla_col1, sla_col2 = st.columns(2)
        sla_col1.metric("Updated priority", priority["priority"])
        sla_col2.metric("SLA risk status", priority["sla_status"])
        impact_col1, impact_col2 = st.columns(2)
        impact_col1.metric("Potential impact level", impact["level"])
        impact_col2.metric("Matched impact signals", len(impact["matched_signals"]))
        st.markdown("**Primary affected component(s)**")
        for service in impact["primary_services"]:
            st.write("• " + service)
        st.markdown("**Potentially affected dependent services**")
        for service in impact["potential_services"]:
            st.write("• " + service)
        st.caption(impact["reason"])
        if impact["matched_signals"]:
            st.caption("Impact clues: " + ", ".join(impact["matched_signals"]))
        st.caption(impact["notice"])

        st.subheader("🧩 Dependency failure mapping")
        dependency_trace = trace_dependency_chain(result.get("category"))
        st.caption("Illustrative dependency paths for the detected incident category.")
        st.write("**Likely starting component:** " + dependency_trace["root"])
        if dependency_trace["chains"]:
            for chain_index, chain in enumerate(dependency_trace["chains"], start=1):
                st.markdown(f"**Path {chain_index}:** " + " → ".join(chain))
            st.markdown("**Interactive service dependency map**")
            graph_lines = [
                "digraph IncidentDependencies {",
                '  graph [rankdir=LR, bgcolor="transparent", pad="0.25", nodesep="0.45", ranksep="0.65"];',
                '  node [shape=box, style="rounded,filled", fontname="Arial", color="#64748b", fillcolor="#e2e8f0", fontcolor="#0f172a", margin="0.16,0.10"];',
                '  edge [color="#64748b", penwidth="1.6", arrowsize="0.8"];',
                '  "' + dependency_trace["root"].replace('"', '') + '" [fillcolor="#f59e0b", color="#b45309", penwidth="2"];'
            ]
            seen_edges = set()
            for chain in dependency_trace["chains"]:
                for source, target in zip(chain, chain[1:]):
                    edge = (source, target)
                    if edge not in seen_edges:
                        seen_edges.add(edge)
                        source_label = source.replace('"', '')
                        target_label = target.replace('"', '')
                        graph_lines.append('  "' + source_label + '" -> "' + target_label + '";')
            graph_lines.append("}")
            st.graphviz_chart("\n".join(graph_lines), use_container_width=True)
            st.caption("Amber node = mapped starting component. Arrows show illustrative downstream dependencies, not live-discovered infrastructure.")
            st.markdown("**Potential downstream components**")
            st.write(" · ".join(dependency_trace["downstream"]))
        else:
            st.info("No dependency template is available for this category.")
        st.caption(dependency_trace["notice"])

        st.subheader("Evidence from logs")
        for line in result.get("evidence", []):
            st.code(str(line))
        st.subheader("Recommended actions")
        for item in result.get("recommendations", []):
            st.markdown("- " + str(item))
        st.caption(f"Incident ID: #{st.session_state.get('incident_id', '—')} · Fingerprint: {result.get('fingerprint', 'unavailable')}")
        report = {"incident_id": st.session_state.get("incident_id"), "generated_at": datetime.now().isoformat(timespec="seconds"), "analysis": result, "analysis_status": st.session_state.get("incident_status"), "notice": "AI root causes are hypotheses. Validate evidence and recommendations before taking action."}
        st.download_button("⬇️ Download incident report (JSON)", data=json.dumps(report, indent=2), file_name=f"incidentiq-report-{st.session_state.get('incident_id', 'latest')}.json", mime="application/json")
        postmortem = build_postmortem(
            st.session_state.get("incident_id"), st.session_state.get("incident_filename", "Uploaded logs"), result, timeline_events,
            impact, root_analysis, st.session_state.get("incident_status", "Rule-based analysis")
        )
        with st.expander("📄 Preview incident postmortem", expanded=False):
            st.markdown(postmortem)
            st.download_button(
                "⬇️ Download postmortem (Markdown)",
                data=postmortem,
                file_name="incidentiq-postmortem-" + str(st.session_state.get("incident_id", "latest")) + ".md",
                mime="text/markdown"
            )
            st.download_button(
                "⬇️ Download postmortem (PDF)",
                data=build_postmortem_pdf(postmortem),
                file_name="incidentiq-postmortem-" + str(st.session_state.get("incident_id", "latest")) + ".pdf",
                mime="application/pdf"
            )

        with st.expander("🛡️ Human-approved remediation plan"):
            st.caption("Select the actions you have reviewed. IncidentIQ records approval for audit purposes; it never runs commands or changes production systems.")
            selected_actions = []
            for index, action in enumerate(result.get("recommendations", [])):
                if st.checkbox(str(action), key=f"approve_action_{st.session_state.get('incident_id')}_{index}"):
                    selected_actions.append(str(action))
            approver = st.text_input("Approver / operator", value="Operator", key=f"approver_{st.session_state.get('incident_id')}")
            confirmed = st.checkbox("I reviewed these actions and approve recording this plan.", key=f"confirm_plan_{st.session_state.get('incident_id')}")
            if st.button("Record approved remediation plan", key=f"record_plan_{st.session_state.get('incident_id')}", disabled=not (selected_actions and confirmed)):
                save_approved_actions(st.session_state.get("incident_id"), selected_actions, approver)
                st.success(f"Recorded {len(selected_actions)} approved action(s). No action was executed.")

        with st.expander("🧠 Search Hindsight for similar past incidents"):
            if st.button("Recall related memories"):
                question = f"Have we seen an incident like {result.get('category')}? Root cause: {result.get('root_cause')}"
                memories, message = memory_recall(question)
                st.session_state["recalled_memories"] = memories
                st.session_state["recall_message"] = message
            if "recall_message" in st.session_state:
                st.caption(st.session_state["recall_message"])
                if st.session_state.get("recalled_memories"):
                    for memory in st.session_state["recalled_memories"]:
                        st.write("• " + str(memory))
                elif st.session_state.get("recalled_memories") == []:
                    st.info("No related memories found yet. Save a verified resolution to build memory.")
        with st.expander("Save the confirmed resolution"):
            resolution = st.text_area("What actually fixed this incident?")
            if st.button("Save verified resolution"):
                if not resolution.strip():
                    st.warning("Enter the confirmed fix first.")
                else:
                    con = database()
                    con.execute(
                        "UPDATE incidents SET resolution=?, verified=1 WHERE id=?",
                        (resolution.strip(), st.session_state.get("incident_id"))
                    )
                    con.commit()
                    con.close()
                    ok, memory_message = memory_retain(
                        f"Verified IncidentIQ incident. Category: {result.get('category')}. "
                        f"Root cause hypothesis: {result.get('root_cause')}. "
                        f"Fingerprint: {result.get('fingerprint')}. "
                        f"Confirmed resolution: {resolution.strip()}"
                    )
                    if ok:
                        st.success("Verified resolution saved locally and retained in Hindsight.")
                    else:
                        st.warning(memory_message)

with history:
    st.subheader("Past incidents and verified fixes")
    con = database()
    rows = con.execute(
        "SELECT id,created_at,filename,severity,category,summary,root_cause,resolution,verified,fingerprint "
        "FROM incidents ORDER BY id DESC"
    ).fetchall()
    con.close()
    if rows:
        frame = pd.DataFrame(rows, columns=[
            "ID", "Created", "File", "Severity", "Category", "Summary",
            "Root cause", "Verified resolution", "Verified", "Fingerprint"
        ])
        total, critical, verified = st.columns(3)
        total.metric("Total investigations", len(frame))
        critical.metric("Critical incidents", int((frame["Severity"] == "Critical").sum()))
        verified.metric("Verified fixes", int((frame["Verified"] == 1).sum()))

        st.subheader("📊 Incident intelligence")
        chart_left, chart_right = st.columns(2)
        severity_counts = frame["Severity"].fillna("Unknown").value_counts()
        chart_left.markdown("**Incidents by severity**")
        chart_left.bar_chart(severity_counts)
        category_counts = frame["Category"].fillna("Unclassified").value_counts()
        chart_right.markdown("**Incidents by failure category**")
        chart_right.bar_chart(category_counts)
        st.subheader("Incident trends")
        trend = frame.copy()
        trend["Day"] = pd.to_datetime(trend["Created"], errors="coerce").dt.date
        daily = trend.groupby("Day").size().sort_index()
        if not daily.empty:
            st.line_chart(daily)
        recurring = frame.groupby("Fingerprint", dropna=True).size().sort_values(ascending=False)
        repeated = recurring[recurring > 1]
        st.caption(f"{len(repeated)} recurring fingerprint group(s) detected. Fingerprints group similar normalized log text; they do not establish identical root causes.")
        st.dataframe(frame.drop(columns=["Fingerprint"]), use_container_width=True, hide_index=True)

        st.subheader("🔗 Cross-incident correlation")
        st.caption("Finds repeated failure categories and exact normalized log fingerprints across saved investigations. These are leads for human review, not proof of a shared cause.")
        correlation_records = [
            {"id": row[0], "created_at": row[1], "severity": row[3],
             "category": row[4], "summary": row[5], "fingerprint": row[9]}
            for row in rows
        ]
        correlation = correlate_incidents(correlation_records)
        corr_a, corr_b = st.columns(2)
        corr_a.metric("Incidents compared", correlation["incidents_analyzed"])
        corr_b.metric("Repeated signature groups", len(correlation["fingerprint_groups"]))
        if correlation["category_groups"]:
            st.markdown("**Recurring failure categories**")
            for group in correlation["category_groups"]:
                with st.expander(f'{group["category"]} · {group["count"]} incidents'):
                    st.write("Incident IDs: " + ", ".join(f'#{item}' for item in group["incident_ids"]))
                    st.write("Observed severities: " + ", ".join(group["severities"]))
                    for summary in group["summaries"]:
                        st.write("• " + summary)
        else:
            st.info("No repeated failure categories yet. Analyze multiple incidents to build correlations.")
        if correlation["fingerprint_groups"]:
            st.markdown("**Exact recurring log signatures**")
            for group in correlation["fingerprint_groups"]:
                st.write(f'Fingerprint {group["fingerprint"]}: {group["count"]} investigations — IDs ' +
                         ", ".join(f'#{item}' for item in group["incident_ids"]))
        if correlation.get("root_cause_groups"):
            st.markdown("**Repeated root-cause hypotheses**")
            for group in correlation["root_cause_groups"]:
                with st.expander(str(group["count"]) + " investigations · " + group["root_cause"]):
                    st.write("Incident IDs: " + ", ".join("#" + str(item) for item in group["incident_ids"]))
                    st.write("Categories: " + ", ".join(group["categories"]))
                    st.write("Severities: " + ", ".join(group["severities"]))
                    st.caption("Matching descriptions are a review lead, not proof of a shared cause.")
        else:
            st.info("No repeated root-cause descriptions yet. Investigate more incidents to build this signal.")
        search = st.text_input("Search incident history")
        if search:
            for row in rows:
                if search.lower() in " ".join(str(value or "") for value in row).lower():
                    st.write(f"Incident #{row[0]} — {row[3]} — {row[4]}")
                    st.write(row[5])
                    if row[7]:
                        st.success("Verified fix: " + row[7])
    else:
        st.info("No incidents saved yet. Analyze a log to create the first record.")

    st.divider()
    st.subheader("Remediation approval audit trail")
    con = database()
    approvals = con.execute(
        "SELECT incident_id,action,approved_at,approver FROM action_approvals ORDER BY id DESC"
    ).fetchall()
    con.close()
    if approvals:
        audit_frame = pd.DataFrame(approvals, columns=["Incident ID", "Approved action", "Approved at", "Approver"])
        st.dataframe(audit_frame, use_container_width=True, hide_index=True)
    else:
        st.info("No remediation plans have been approved yet.")

with about:
    st.write("IncidentIQ combines log parsing, Gemini-assisted reasoning, and persistent SQLite incident history.")
    st.info("AI-generated root causes are hypotheses, not confirmed facts. Validate recommendations before applying them.")
    st.write("Hindsight provides long-term incident recall; SQLite maintains the local incident record.")
    st.write("Each investigation receives a stable fingerprint to help group recurring log signatures.")
    st.write("Investigation reports can be exported as JSON for review and audit trails.")
    st.write("Operators can review and approve remediation plans; approvals are logged, but actions are never executed automatically.")
    st.write("Never commit API keys, passwords, tokens, or sensitive production logs.")
