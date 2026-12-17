"""Heuristic cross-incident correlation for IncidentIQ.

Correlations are investigation leads, not proof of a shared root cause.
"""


def correlate_incidents(records):
    """Group incidents sharing a category and identify exact fingerprint repeats."""
    by_category = {}
    by_fingerprint = {}

    for record in records:
        category = str(record.get("category") or "Unclassified")
        by_category.setdefault(category, []).append(record)
        fingerprint = record.get("fingerprint")
        if fingerprint:
            by_fingerprint.setdefault(str(fingerprint), []).append(record)

    category_groups = []
    for category, items in by_category.items():
        if len(items) >= 2:
            category_groups.append({
                "category": category,
                "count": len(items),
                "incident_ids": [item.get("id") for item in items],
                "severities": sorted({str(item.get("severity") or "Unknown") for item in items}),
                "summaries": [str(item.get("summary") or "") for item in items[:3]],
            })

    fingerprint_groups = []
    for fingerprint, items in by_fingerprint.items():
        if len(items) >= 2:
            fingerprint_groups.append({
                "fingerprint": fingerprint,
                "count": len(items),
                "incident_ids": [item.get("id") for item in items],
                "category": str(items[0].get("category") or "Unclassified"),
            })

    category_groups.sort(key=lambda group: (-group["count"], group["category"]))
    fingerprint_groups.sort(key=lambda group: -group["count"])
    return {
        "category_groups": category_groups,
        "fingerprint_groups": fingerprint_groups,
        "incidents_analyzed": len(records),
    }
