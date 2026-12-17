"""Normalize AI and heuristic incident labels to canonical IncidentIQ categories."""
import re

ALIASES = {
    "Cybersecurity": ("cybersecurity", "brute force", "brute-force", "credential stuffing", "suspicious login", "suspicious authentication", "unauthorized access", "account compromise", "compromised account", "session hijack", "security incident"),
    "Database / storage": ("database", "db", "sql", "postgres", "postgresql", "mysql", "storage", "connection pool"),
    "Memory exhaustion": ("memory", "oom", "out of memory", "heap", "memory leak"),
    "Permissions / authentication": ("permission", "authentication", "auth", "unauthorized", "forbidden", "access denied", "credential", "token"),
    "Network / timeout": ("network", "timeout", "dns", "upstream", "connection reset", "connectivity"),
    "Missing dependency": ("missing dependency", "dependency", "modulenotfounderror", "no module named", "importerror", "package missing"),
    "Application code": ("application code", "syntaxerror", "typeerror", "keyerror", "indexerror", "nullpointer", "exception"),
}

def normalize_category(category):
    raw = str(category or "").strip().lower()
    if not raw:
        return None
    for canonical, aliases in ALIASES.items():
        if raw == canonical.lower() or any(alias in raw for alias in aliases):
            return canonical
    compact = re.sub(r"[^a-z0-9]+", "", raw)
    for canonical in ALIASES:
        if compact == re.sub(r"[^a-z0-9]+", "", canonical.lower()):
            return canonical
    return None
