"""Explainable, evidence-linked root-cause signal correlation for IncidentIQ."""
import re
from category_utils import normalize_category

CAUSE_RULES = {
    "Cybersecurity": [
        (("brute force", "brute-force", "credential stuffing", "multiple failed login", "authentication rate limit"), "Possible brute-force or credential-stuffing activity", "The logs contain repeated authentication failures or rate-limit signals; validate source and account patterns."),
        (("suspicious session", "unexpected session", "session hijack", "unauthorized access", "account compromise", "compromised account"), "Suspicious account or session activity", "The logs contain an account/session anomaly; verify session ownership, access history, and identity-provider records."),
    ],
    "Database / storage": [
        (("database unavailable", "database down", "connection refused", "could not connect", "connection pool exhausted"), "Database connectivity or availability failure", "The log contains a direct database connectivity or availability signal."),
        (("disk full", "storage full", "no space left"), "Storage capacity exhaustion", "The log contains a direct storage-capacity signal."),
    ],
    "Memory exhaustion": [
        (("out of memory", "oomkilled", "memoryerror", "heap space"), "Memory exhaustion in the affected process", "The log contains a direct memory-exhaustion signal."),
    ],
    "Permissions / authentication": [
        (("permission denied", "access denied", "unauthorized", "forbidden", "authentication failed", "invalid token"), "Access or authentication rejection", "The log contains a direct access-control or authentication failure."),
    ],
    "Network / timeout": [
        (("name or service not known", "dns resolution failed", "connection reset", "network unreachable", "no route to host"), "Network or name-resolution failure", "The log contains a direct network-path failure."),
        (("upstream timeout", "request timed out", "gateway timeout"), "Upstream dependency timeout", "The log contains a timeout signal; the upstream cause may require telemetry."),
    ],
    "Missing dependency": [
        (("modulenotfounderror", "no module named", "importerror"), "Required runtime dependency is missing", "The log contains a direct import or missing-module failure."),
    ],
    "Application code": [
        (("syntaxerror", "typeerror", "keyerror", "indexerror", "nullpointerexception"), "Application code exception", "The log contains a direct application exception signal."),
    ],
}

SYMPTOM_TERMS = ("retry", "retrying", "request failed", "service unavailable", "cascading", "downstream", "operation aborted")


def analyze_root_cause(log_text, category=None):
    """Identify the earliest matching causal clue; never claim proof from logs alone."""
    lines = [line.strip() for line in str(log_text or "").splitlines() if line.strip()]
    canonical = normalize_category(category)
    candidates = []
    rule_groups = [canonical] if canonical in CAUSE_RULES else list(CAUSE_RULES)
    for index, line in enumerate(lines):
        lowered = line.lower()
        for group in rule_groups:
            for phrases, label, explanation in CAUSE_RULES[group]:
                matched = next((phrase for phrase in phrases if phrase in lowered), None)
                if matched:
                    candidates.append({
                        "line_number": index + 1,
                        "line": line,
                        "category": group,
                        "matched_signal": matched,
                        "candidate": label,
                        "explanation": explanation,
                    })
                    break
    if not candidates:
        return {
            "status": "Insufficient evidence",
            "candidate": "No direct root-cause signal identified",
            "category": canonical or "Unclassified",
            "evidence": [],
            "downstream_symptoms": [],
            "confidence": "Low",
            "explanation": "No configured direct-cause pattern matched. Review surrounding logs and service telemetry.",
            "notice": "This is a rule-based hypothesis, not proof of causation.",
        }

    first = candidates[0]
    symptoms = [
        {"line_number": index + 1, "line": line}
        for index, line in enumerate(lines)
        if any(term in line.lower() for term in SYMPTOM_TERMS)
        and index + 1 != first["line_number"]
    ]
    confidence = "Moderate" if len(candidates) == 1 else "Higher signal strength"
    return {
        "status": "Candidate identified",
        "candidate": first["candidate"],
        "category": first["category"],
        "evidence": [{"line_number": first["line_number"], "line": first["line"], "signal": first["matched_signal"]}],
        "additional_cause_signals": [
            {"line_number": item["line_number"], "line": item["line"], "signal": item["matched_signal"], "candidate": item["candidate"]}
            for item in candidates[1:4]
        ],
        "downstream_symptoms": symptoms[:5],
        "confidence": confidence,
        "explanation": first["explanation"] + " It appears first among the configured matching signals in the supplied log order.",
        "notice": "This is a rule-based hypothesis, not proof of causation. Confirm with timestamps, traces, and service metrics.",
    }
