import hashlib
import re
from datetime import datetime


def analyze_rules(log_text):
    """Rank incident categories using observable log signals, not a first-match shortcut."""
    pattern = re.compile(r"\b(error|exception|failed|failure|critical|fatal|traceback|panic|timeout)\b", re.I)
    evidence = [line.strip() for line in log_text.splitlines() if pattern.search(line)]
    text = log_text.lower()
    categories = [
        (["brute force", "brute-force", "credential stuffing", "suspicious login", "suspicious authentication", "unauthorized access", "account compromise", "compromised account", "session hijack", "multiple failed login", "authentication rate limit"], "Cybersecurity", "The logs show suspicious authentication or access activity that may indicate an attempted account compromise.", "Preserve relevant authentication logs, review affected accounts and active sessions, enforce rate limits and MFA, and follow your organization's incident-response process. Do not assume compromise without validating account activity."),
        (["database", "sql", "connection refused", "connection pool"], "Database / storage", "The application may be unable to connect to its database.", "Check database health, credentials, network access, connection limits, and pool settings."),
        (["out of memory", "memoryerror", "oom", "heap"], "Memory exhaustion", "The process may have exceeded its available memory.", "Inspect memory usage, leaks, container limits, and large in-memory operations."),
        (["permission denied", "access denied", "unauthorized", "forbidden"], "Permissions / authentication", "The service may lack required permissions or valid credentials.", "Verify service identity, file permissions, roles, tokens, and secret configuration."),
        (["timeout", "timed out", "dns", "network", "connection reset"], "Network / timeout", "A dependency may be unreachable or responding too slowly.", "Check DNS, connectivity, upstream health, timeout values, and retry behavior."),
        (["modulenotfounderror", "no module named", "importerror"], "Missing dependency", "A required package may be missing from the runtime.", "Install pinned dependencies and verify the active Python environment."),
        (["syntaxerror", "typeerror", "keyerror", "indexerror", "nullpointer"], "Application code", "The logs contain a likely application-level exception.", "Inspect the stack trace and validate inputs, types, keys, and null handling.")
    ]

    ranked = []
    for words, category, cause, fix in categories:
        matched = [word for word in words if word in text]
        if matched:
            ranked.append({
                "score": len(matched),
                "category": category,
                "root_cause": cause,
                "recommendation": fix,
                "matched_signals": matched
            })
    ranked.sort(key=lambda item: item["score"], reverse=True)

    severe = any(word in text for word in ["critical", "fatal", "panic", "crash"])
    severity = "Critical" if severe else ("High" if evidence else "Low")
    if ranked:
        primary = ranked[0]
        confidence = min(0.95, 0.55 + 0.10 * (primary["score"] - 1))
        if len(ranked) > 1 and ranked[1]["score"] == primary["score"]:
            confidence = max(0.40, confidence - 0.15)
        alternatives = [
            {"category": item["category"], "matched_signals": item["matched_signals"]}
            for item in ranked[1:3]
        ]
        return {
            "severity": severity,
            "category": primary["category"],
            "root_cause": primary["root_cause"],
            "recommendations": [primary["recommendation"]],
            "evidence": evidence[:12],
            "error_count": len(evidence),
            "summary": f"Detected {len(evidence)} error-indicator lines. Strongest signal: {primary['category']}.",
            "confidence": round(confidence, 2),
            "matched_signals": primary["matched_signals"],
            "alternative_hypotheses": alternatives
        }

    return {
        "severity": severity,
        "category": "Unclassified incident" if evidence else "No clear incident",
        "root_cause": "Available evidence is insufficient to identify a specific failure mechanism.",
        "recommendations": [
            "Inspect the complete stack trace and surrounding events.",
            "Compare timestamps with recent deployments and dependency health.",
            "Review CPU, memory, network, and service metrics around the incident."
        ],
        "evidence": evidence[:12],
        "error_count": len(evidence),
        "summary": f"Found {len(evidence)} potential error lines. More context is needed.",
        "confidence": 0.20 if evidence else 0.0,
        "matched_signals": [],
        "alternative_hypotheses": []
    }


def incident_fingerprint(log_text):
    """Stable SHA-256 fingerprint to group recurring log signatures."""
    normalized = []
    for line in log_text.splitlines():
        line = re.sub(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}", "<TIMESTAMP>", line)
        line = re.sub(r"\b\d+\b", "<N>", line)
        normalized.append(line.strip().lower())
    signature = "\\n".join(line for line in normalized if line)
    return hashlib.sha256(signature.encode("utf-8")).hexdigest()[:16]



def build_timeline(log_text):
    """Extract a readable, chronological event timeline from timestamped or plain logs."""
    timestamp_pattern = re.compile(
        r"(?P<stamp>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    )
    # Accept both real line breaks and escaped newline sequences from pasted/exported logs.
    log_text = str(log_text or "").replace("\\n", "\n")
    events = []
    for index, line in enumerate(log_text.splitlines(), start=1):
        clean = line.strip()
        if not clean or clean.startswith("# INCIDENTIQ SIMULATION") or clean.startswith("# Generated at"):
            continue
        match = timestamp_pattern.search(clean)
        stamp_text = match.group("stamp") if match else None
        parsed = None
        if stamp_text:
            try:
                parsed = datetime.fromisoformat(stamp_text.replace("Z", "+00:00"))
            except ValueError:
                parsed = None
        upper = clean.upper()
        if re.search(r"\b(CRITICAL|FATAL|PANIC)\b", upper):
            level = "Critical"
        elif re.search(r"\b(ERROR|EXCEPTION|FAILED|FAILURE|TIMEOUT)\b", upper):
            level = "Error"
        elif re.search(r"\b(WARN|WARNING)\b", upper):
            level = "Warning"
        else:
            level = "Info"
        message = clean
        if match:
            message = (clean[:match.start()] + clean[match.end():]).strip(" -|")
        events.append({
            "timestamp": parsed,
            "time_label": stamp_text or f"Log order {index}",
            "level": level,
            "event": message or clean,
            "line_number": index,
        })
    if any(event["timestamp"] is not None for event in events):
        events.sort(key=lambda event: (event["timestamp"] is None, event["timestamp"] or datetime.max))
    return events
