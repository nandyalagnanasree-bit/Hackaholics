"""Illustrative dependency-chain mapping for IncidentIQ.

The graph is a demo topology, not discovered production infrastructure.
"""
from category_utils import normalize_category

DEPENDENCY_MAP = {
    "Cybersecurity": {
        "root": "Identity and access management",
        "chains": [
            ["Identity and access management", "Authentication service", "User session"],
            ["Identity and access management", "API access layer", "Protected application resources"],
            ["Identity and access management", "Account security controls", "Affected user account"],
        ],
    },
    "Database / storage": {
        "root": "Database",
        "chains": [
            ["Database", "Checkout API", "Checkout workflow", "Customer order"],
            ["Database", "Reporting API", "Reports dashboard"],
            ["Database", "Background workers", "Order notifications"],
        ],
    },
    "Memory exhaustion": {
        "root": "Application worker",
        "chains": [
            ["Application worker", "Job queue", "Background processing"],
            ["Application worker", "API service", "User requests"],
        ],
    },
    "Permissions / authentication": {
        "root": "Identity / access layer",
        "chains": [
            ["Identity / access layer", "Reporting API", "Reports dashboard"],
            ["Identity / access layer", "Object storage", "File downloads"],
            ["Identity / access layer", "Application API", "Authenticated user actions"],
        ],
    },
    "Network / timeout": {
        "root": "Network / upstream dependency",
        "chains": [
            ["Payment provider", "Payment API", "Checkout workflow", "Customer order"],
            ["External service", "Integration worker", "Scheduled sync"],
        ],
    },
    "Missing dependency": {
        "root": "Application runtime",
        "chains": [
            ["Application runtime", "API service startup", "User requests"],
            ["Application runtime", "Background worker startup", "Queued jobs"],
        ],
    },
    "Application code": {
        "root": "Application component",
        "chains": [
            ["Application component", "API endpoint", "User workflow"],
            ["Application component", "Background task", "Queued jobs"],
        ],
    },
}


def trace_dependency_chain(category):
    """Return illustrative chains and unique downstream nodes for a category."""
    mapping = DEPENDENCY_MAP.get(normalize_category(category))
    if not mapping:
        return {
            "root": "Unknown component",
            "chains": [],
            "downstream": [],
            "notice": "No dependency template matches this category. Supply a verified service topology.",
        }
    chains = [list(chain) for chain in mapping["chains"]]
    downstream = []
    for chain in chains:
        for service in chain[1:]:
            if service not in downstream:
                downstream.append(service)
    return {
        "root": mapping["root"],
        "chains": chains,
        "downstream": downstream,
        "notice": "Illustrative dependency paths only. Confirm service relationships against your real architecture and telemetry.",
    }
