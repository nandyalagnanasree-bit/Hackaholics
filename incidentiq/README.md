# IncidentIQ — AI Incident Response Agent

IncidentIQ investigates application logs, highlights evidence, estimates severity, suggests likely root causes, and stores verified fixes for future reuse.

## Features
- Upload `.log`, `.txt`, and `.csv` files or paste logs.
- Rule-based analysis works without an AI key.
- Optional Google Gemini analysis.
- Severity, likely cause, supporting log lines, and recommended actions.
- Local SQLite incident history and verified-resolution tracking.

## Run on Windows
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
```

Copy `.streamlit/secrets.toml.example` to `.streamlit/secrets.toml`, add your own Gemini API key, then run:
```powershell
streamlit run app.py
```

## Configuration
The secrets example documents the supported environment variables. Never commit your real secrets file.

## Demo
Use `sample.log` to demonstrate a database connection failure, timeout, and critical crash.

## Important
AI-generated root causes are hypotheses. Validate recommendations before applying them. Do not upload passwords, API keys, or sensitive production logs.
