import hashlib
import re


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


def incident_fingerprint(log_text):
    """Stable SHA-256 fingerprint to group recurring log signatures."""
    normalized = []
    for line in log_text.splitlines():
        line = re.sub(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}", "<TIMESTAMP>", line)
        line = re.sub(r"\b\d+\b", "<N>", line)
        normalized.append(line.strip().lower())
    signature = "\n".join(line for line in normalized if line)
    return hashlib.sha256(signature.encode("utf-8")).hexdigest()[:16]
