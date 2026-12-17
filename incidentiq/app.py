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
        summary TEXT, root_cause TEXT, resolution TEXT, verified INTEGER DEFAULT 0
    )""")
    con.commit()
    return con

def analyze_rules(log_text):
    pattern = re.compile(r"\b(error|exception|failed|failure|critical|fatal|traceback|panic|timeout)\b", re.I)
    evidence = [line.strip() for line in log_text.splitlines() if pattern.search(line)]
    text = "\n".join(evidence).lower()
    categories = [
        (["database", "sql", "connection refused", "connection pool"], "Database / storage", "The application may be unable to connect to its database.", "Check database health, credentials, network access, connection limits, and pool settings."),
        (["out of memory", "memoryerror", "oom", "heap"], "Memory exhaustion", "The process may have exceeded its available memory.", "Inspect memory usage, leaks, container limits, and large in-memory operations."),
        (["permission denied", "access denied", "unauthorized", "forbidden"], "Permissions / authentication", "The service may lack required permissions or valid credentials.", "Verify service identity, file permissions, roles, tokens, and secret configuration."),
        (["timeout", "timed out", "dns", "network", "connection reset"], "Network / timeout", "A dependency may be unreachable or responding too slowly.", "Check DNS, connectivity, upstream health, timeout values, and retry behavior."),
        (["modulenotfounderror", "no module named", "importerror"], "Missing dependency", "A required package may be missing from the runtime.", "Install pinned dependencies and verify the active Python environment."),
        (["syntaxerror", "typeerror", "keyerror", "indexerror", "nullpointer"], "Application code", "The logs contain a likely application-level exception.", "Inspect the stack trace and validate inputs, types, keys, and null handling.")
    ]
    for words, category, cause, fix in categories:
        if any(word in text for word in words):
            severity = "Critical" if any(word in text for word in ["critical", "fatal", "panic", "crash"]) else "High"
            return {"severity": severity, "category": category, "root_cause": cause,
                    "recommendations": [fix], "evidence": evidence[:12],
                    "error_count": len(evidence),
                    "summary": f"Detected {len(evidence)} error-indicator lines. Likely area: {category}."}
    severity = "Critical" if any(word in text for word in ["critical", "fatal", "panic", "crash"]) else ("High" if evidence else "Low")
    return {"severity": severity, "category": "Unclassified incident" if evidence else "No clear incident",
            "root_cause": "Available evidence is insufficient to identify a specific failure mechanism.",
            "recommendations": ["Inspect the complete stack trace and surrounding events.",
                "Compare timestamps with recent deployments and dependency health.",
                "Review CPU, memory, network, and service metrics around the incident."],
            "evidence": evidence[:12], "error_count": len(evidence),
            "summary": f"Found {len(evidence)} potential error lines. More context is needed."}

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
        result["error_count"] = fallback["error_count"]
        return result, "Gemini AI analysis completed."
    except Exception as exc:
        return fallback, f"Gemini unavailable; rule-based analysis shown. Details: {exc}"

def hindsight_client():
    if Hindsight is None:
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
        return None, "Hindsight is not reachable. Start its Docker container to enable long-term memory."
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
        return False, "Hindsight is not reachable; this resolution remains saved in local SQLite."
    try:
        client.retain(bank_id=config("HINDSIGHT_BANK_ID", "incidentiq-memory"), content=content)
        return True, "Verified resolution retained in Hindsight."
    except Exception as exc:
        return False, f"Local save succeeded, but Hindsight retain failed: {exc}"

def save_incident(filename, result):
    con = database()
    con.execute(
        "INSERT INTO incidents(created_at,filename,severity,category,summary,root_cause) VALUES(?,?,?,?,?,?)",
        (datetime.now().isoformat(timespec="seconds"), filename, result.get("severity"),
         result.get("category"), result.get("summary"), result.get("root_cause"))
    )
    con.commit()
    con.close()

st.title("🛡️ IncidentIQ")
st.caption("AI-powered incident investigation · Evidence-based root cause analysis · Reusable incident knowledge")
investigate, history, about = st.tabs(["🔎 Investigate", "🧠 Incident Memory", "ℹ️ About"])

with investigate:
    upload = st.file_uploader("Upload application logs", type=["log", "txt", "csv"])
    pasted = st.text_area("Or paste log content", height=180, placeholder="Paste application logs here...")
    if st.button("Analyze incident", type="primary", use_container_width=True):
        content = pasted.strip()
        filename = "Pasted logs"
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
                save_incident(filename, result)
                st.session_state["incident_result"] = result
                st.session_state["incident_status"] = status
            st.success(status)

    if "incident_result" in st.session_state:
        result = st.session_state["incident_result"]
        one, two, three = st.columns(3)
        one.metric("Severity", result.get("severity", "Unknown"))
        two.metric("Error indicators", result.get("error_count", 0))
        three.metric("Category", result.get("category", "Unknown"))
        st.subheader("Incident summary")
        st.write(result.get("summary", ""))
        st.subheader("Likely root cause")
        st.write(result.get("root_cause", ""))
        st.subheader("Evidence from logs")
        for line in result.get("evidence", []):
            st.code(str(line))
        st.subheader("Recommended actions")
        for item in result.get("recommendations", []):
            st.markdown("- " + str(item))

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
                        "UPDATE incidents SET resolution=?, verified=1 WHERE id=(SELECT MAX(id) FROM incidents)",
                        (resolution.strip(),)
                    )
                    con.commit()
                    con.close()
                    ok, memory_message = memory_retain(
                        f"Verified IncidentIQ incident. Category: {result.get('category')}. "
                        f"Root cause hypothesis: {result.get('root_cause')}. "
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
        "SELECT id,created_at,filename,severity,category,summary,root_cause,resolution,verified "
        "FROM incidents ORDER BY id DESC"
    ).fetchall()
    con.close()
    if rows:
        frame = pd.DataFrame(rows, columns=[
            "ID", "Created", "File", "Severity", "Category", "Summary",
            "Root cause", "Verified resolution", "Verified"
        ])
        st.dataframe(frame, use_container_width=True, hide_index=True)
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

with about:
    st.write("IncidentIQ combines log parsing, Gemini-assisted reasoning, and persistent SQLite incident history.")
    st.info("AI-generated root causes are hypotheses, not confirmed facts. Validate recommendations before applying them.")
    st.write("Hindsight long-term memory integration is an optional next configuration step.")
    st.write("Never commit API keys, passwords, tokens, or sensitive production logs.")
