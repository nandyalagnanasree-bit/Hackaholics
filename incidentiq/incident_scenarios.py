"""Safe synthetic incident scenarios for demos; no real systems are contacted."""

from datetime import datetime, timezone

SCENARIOS = {
    "Database connection-pool exhaustion": [
        "INFO api-gateway request accepted request_id=req-1042",
        "ERROR database connection pool exhausted active=50 max=50",
        "ERROR database connection refused host=db.internal port=5432",
        "CRITICAL checkout service failed to acquire database connection",
        "ERROR request timeout after 30000ms route=/checkout",
        "CRITICAL service health check failed component=database",
    ],
    "Memory pressure and application crash": [
        "INFO worker started queue=thumbnail-jobs",
        "ERROR memory usage above threshold used_mb=3900 limit_mb=4096",
        "ERROR MemoryError while processing image batch",
        "CRITICAL worker process crash reason=out of memory",
        "ERROR job failed retry_count=3",
        "CRITICAL worker health check failed",
    ],
    "Authentication and permission failure": [
        "INFO report service started",
        "ERROR unauthorized request service=report-api",
        "ERROR permission denied reading object storage bucket=reports",
        "ERROR access denied principal=report-worker",
        "CRITICAL report generation failed",
        "ERROR request failed status=403",
    ],
    "Upstream network timeout": [
        "INFO payment service request started",
        "ERROR upstream connection timeout dependency=payment-provider",
        "ERROR connection reset while calling payment-provider",
        "ERROR request timed out after 30000ms",
        "CRITICAL payment workflow failed",
        "ERROR retry limit reached",
    ],
}


def build_scenario(name):
    """Return a timestamped synthetic log sample with a clear demo marker."""
    if name not in SCENARIOS:
        raise ValueError(f"Unknown scenario: {name}")
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [f"# INCIDENTIQ SIMULATION ONLY — {name}", f"# Generated at {stamp} (UTC)"]
    lines.extend(f"{stamp} {line}" for line in SCENARIOS[name])
    return "\n".join(lines)
