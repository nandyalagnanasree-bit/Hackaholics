"""Validate AI-generated incident analysis against the supplied log evidence."""
from category_utils import normalize_category

ALLOWED_SEVERITIES = {"Critical", "High", "Medium", "Low"}


def sanitize_ai_result(ai_result, fallback, log_text):
    """Constrain AI output shape and keep evidence strictly tied to input logs."""
    if not isinstance(ai_result, dict):
        return fallback

    result = dict(fallback)
    category = normalize_category(ai_result.get("category"))
    if category:
        result["category"] = category

    severity = str(ai_result.get("severity", "")).strip().title()
    if severity in ALLOWED_SEVERITIES:
        result["severity"] = severity

    for field in ("summary", "root_cause"):
        value = ai_result.get(field)
        if isinstance(value, str) and value.strip():
            result[field] = value.strip()[:2000]

    source_lines = {line.strip() for line in str(log_text or "").splitlines() if line.strip()}
    proposed_evidence = ai_result.get("evidence", [])
    if isinstance(proposed_evidence, str):
        proposed_evidence = [proposed_evidence]
    if isinstance(proposed_evidence, list):
        verified = []
        for line in proposed_evidence:
            if isinstance(line, str) and line.strip() in source_lines and line.strip() not in verified:
                verified.append(line.strip())
        if verified:
            result["evidence"] = verified[:12]

    recommendations = ai_result.get("recommendations", [])
    if isinstance(recommendations, str):
        recommendations = [recommendations]
    if isinstance(recommendations, list):
        cleaned = [item.strip()[:500] for item in recommendations
                   if isinstance(item, str) and item.strip()]
        if cleaned:
            result["recommendations"] = cleaned[:8]

    confidence = ai_result.get("confidence")
    if isinstance(confidence, (int, float)) and not isinstance(confidence, bool):
        result["confidence"] = max(0.0, min(1.0, float(confidence)))
    elif isinstance(confidence, str) and confidence.strip().lower() in {"low", "medium", "high"}:
        result["confidence"] = confidence.strip().title()

    result["error_count"] = fallback.get("error_count", 0)
    result["matched_signals"] = fallback.get("matched_signals", [])
    result["alternative_hypotheses"] = fallback.get("alternative_hypotheses", [])
    return result
