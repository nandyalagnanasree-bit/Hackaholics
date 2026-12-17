"""Transparent incident priority and demo SLA risk scoring.

Default response targets are illustrative and must be configured to match an
organization's actual incident policy.
"""

SEVERITY_POINTS = {"Critical": 60, "High": 40, "Medium": 20, "Low": 5}
IMPACT_POINTS = {"Elevated": 25, "Moderate": 15, "Tentative": 5, "Unknown": 0}
SLA_TARGET_MINUTES = {"Critical": 15, "High": 60, "Medium": 240, "Low": 1440}


def score_priority(severity, impact_level="Unknown", recurrence_count=1, age_minutes=0):
    """Return a bounded priority score, response target, and illustrative SLA state."""
    severity_key = str(severity or "Low").strip().title()
    impact_key = str(impact_level or "Unknown").strip().title()
    severity_points = SEVERITY_POINTS.get(severity_key, 5)
    impact_points = IMPACT_POINTS.get(impact_key, 0)
    try:
        repeats = max(1, int(recurrence_count))
    except (TypeError, ValueError):
        repeats = 1
    try:
        age = max(0.0, float(age_minutes))
    except (TypeError, ValueError):
        age = 0.0

    recurrence_points = min(15, (repeats - 1) * 5)
    score = min(100, severity_points + impact_points + recurrence_points)
    if score >= 80:
        priority = "P1 - Critical"
    elif score >= 55:
        priority = "P2 - High"
    elif score >= 30:
        priority = "P3 - Medium"
    else:
        priority = "P4 - Low"

    target = SLA_TARGET_MINUTES.get(severity_key, 1440)
    if age >= target:
        sla_status = "Breached"
    elif age >= target * 0.75:
        sla_status = "At risk"
    else:
        sla_status = "Within target"

    return {
        "score": score,
        "priority": priority,
        "sla_target_minutes": target,
        "age_minutes": round(age, 1),
        "sla_status": sla_status,
        "components": {
            "severity_points": severity_points,
            "impact_points": impact_points,
            "recurrence_points": recurrence_points,
        },
        "notice": "Priority is a transparent heuristic. SLA targets are demo defaults, not an organization's contractual policy.",
    }
