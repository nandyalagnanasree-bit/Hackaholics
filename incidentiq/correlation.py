"""Heuristic cross-incident correlation for IncidentIQ."""

def correlate_incidents(records):
    """Group repeated categories, fingerprints, and root-cause descriptions."""
    by_category, by_fingerprint, by_root = {}, {}, {}
    for record in records:
        category = str(record.get("category") or "Unclassified")
        by_category.setdefault(category, []).append(record)
        fingerprint = record.get("fingerprint")
        if fingerprint:
            by_fingerprint.setdefault(str(fingerprint), []).append(record)
        root = " ".join(str(record.get("root_cause") or "").lower().split())
        if root and root not in ("no direct root-cause signal identified", "available evidence is insufficient to identify a specific failure mechanism."):
            by_root.setdefault(root, []).append(record)
    category_groups = []
    for category, items in by_category.items():
        if len(items) > 1:
            category_groups.append({"category": category, "count": len(items), "incident_ids": [x.get("id") for x in items], "severities": sorted({str(x.get("severity") or "Unknown") for x in items}), "summaries": [str(x.get("summary") or "") for x in items[:3]]})
    fingerprint_groups = []
    for fingerprint, items in by_fingerprint.items():
        if len(items) > 1:
            fingerprint_groups.append({"fingerprint": fingerprint, "count": len(items), "incident_ids": [x.get("id") for x in items], "category": str(items[0].get("category") or "Unclassified")})
    root_cause_groups = []
    for root, items in by_root.items():
        if len(items) > 1:
            root_cause_groups.append({"root_cause": str(items[0].get("root_cause") or root), "count": len(items), "incident_ids": [x.get("id") for x in items], "categories": sorted({str(x.get("category") or "Unclassified") for x in items}), "severities": sorted({str(x.get("severity") or "Unknown") for x in items})})
    category_groups.sort(key=lambda x: (-x["count"], x["category"]))
    fingerprint_groups.sort(key=lambda x: -x["count"])
    root_cause_groups.sort(key=lambda x: (-x["count"], x["root_cause"]))
    return {"category_groups": category_groups, "fingerprint_groups": fingerprint_groups, "root_cause_groups": root_cause_groups, "incidents_analyzed": len(records)}