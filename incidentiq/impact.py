"""Explainable, rule-based service impact estimation for IncidentIQ.

This maps explicit log clues and incident categories to possible downstream
services. It is a demo aid, not live infrastructure discovery.
"""

from category_utils import normalize_category

SERVICE_MAP = {
    "Cybersecurity": {
        "primary": ["Identity and access management"],
        "potential": ["Authentication service", "User sessions", "API access layer", "Affected user accounts"],
        "signals": ["brute force", "credential stuffing", "suspicious login", "unauthorized access", "account compromise", "session", "authentication", "access denied"],
        "reason": "Suspicious authentication or session activity may affect account access. Confirm affected identities and sessions using authoritative security telemetry.",
    },
    "Database / storage": {
        "primary": ["Database"],
        "potential": ["API service", "Checkout service", "Reporting service", "Background workers"],
        "signals": ["database", "sql", "connection pool", "postgres", "mysql", "storage"],
        "reason": "Database connectivity or storage may affect services that read or write persistent data.",
    },
    "Memory exhaustion": {
        "primary": ["Affected application process"],
        "potential": ["API service", "Background workers", "Job processing"],
        "signals": ["memory", "oom", "heap", "worker", "crash"],
        "reason": "A process under memory pressure may fail requests or stop processing queued work.",
    },
    "Permissions / authentication": {
        "primary": ["Identity / access layer"],
        "potential": ["API service", "Reporting service", "Object storage", "User-facing workflows"],
        "signals": ["permission", "unauthorized", "forbidden", "access denied", "token", "credential"],
        "reason": "Invalid credentials or insufficient permissions may block dependent operations.",
    },
    "Network / timeout": {
        "primary": ["Network path or upstream dependency"],
        "potential": ["API service", "Payment workflow", "External integrations", "User-facing requests"],
        "signals": ["timeout", "dns", "network", "connection reset", "upstream"],
        "reason": "A slow or unreachable dependency may delay or fail requests that rely on it.",
    },
    "Missing dependency": {
        "primary": ["Application runtime"],
        "potential": ["Application startup", "API service", "Background workers"],
        "signals": ["modulenotfounderror", "no module named", "importerror", "dependency"],
        "reason": "A missing package can prevent the affected application component from starting.",
    },
    "Application code": {
        "primary": ["Affected application component"],
        "potential": ["API service", "User-facing workflow", "Background workers"],
        "signals": ["syntaxerror", "typeerror", "keyerror", "indexerror", "nullpointer"],
        "reason": "An application exception may disrupt the component handling the failing code path.",
    },
}


def estimate_blast_radius(category, log_text):
    """Return a transparent possible-impact estimate from category and log clues."""
    category = normalize_category(category)
    text = str(log_text or "").lower()
    mapping = SERVICE_MAP.get(category)
    if not mapping:
        return {
            "level": "Unknown",
            "primary_services": ["Unclassified component"],
            "potential_services": ["Requires operator investigation"],
            "matched_signals": [],
            "reason": "The incident category is not mapped. Inspect service ownership and dependency telemetry.",
            "notice": "No live topology was queried; this is not a measured outage radius.",
        }

    matched = [signal for signal in mapping["signals"] if signal in text]
    if len(matched) >= 4:
        level = "Elevated"
    elif matched:
        level = "Moderate"
    else:
        level = "Tentative"
    return {
        "level": level,
        "primary_services": list(mapping["primary"]),
        "potential_services": list(mapping["potential"]),
        "matched_signals": matched,
        "reason": mapping["reason"],
        "notice": "Possible impact inferred from log text and a demo service map; verify against your actual architecture.",
    }
