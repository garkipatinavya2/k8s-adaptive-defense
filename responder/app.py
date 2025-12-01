"""
Responder service for Kubernetes runtime alerts.

- Receives Falco / Falcosidekick alerts via HTTP POST (/falco-alert).
- Classifies events into severity levels.
- Recommends simple response actions.
- Maintains in-memory counters and recent events.
- Performs lightweight correlation + risk scoring.
- Exposes /stats and /recent for quick inspection.

File location: responder/app.py
"""

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from typing import Dict, Any, Deque, List
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path
import logging
import logging.handlers
import json
import time

# ----------------------------
# FastAPI app
# ----------------------------

app = FastAPI(title="K8s Runtime Responder", version="0.2.0")

# ----------------------------
# Logging setup (file + console)
# ----------------------------

BASE_DIR = Path(__file__).resolve().parent.parent
LOG_DIR = BASE_DIR / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

LOG_FILE = LOG_DIR / "responder-events.log"

logger = logging.getLogger("responder")
logger.setLevel(logging.INFO)

if not logger.handlers:
    # console
    ch = logging.StreamHandler()
    ch.setLevel(logging.INFO)
    fmt = logging.Formatter(
        "[%(asctime)s] [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    ch.setFormatter(fmt)

    # rotating file
    fh = logging.handlers.RotatingFileHandler(
        LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
    )
    fh.setFormatter(fmt)
    fh.setLevel(logging.INFO)

    logger.addHandler(ch)
    logger.addHandler(fh)

logger.info("Responder initialized, logging to %s", LOG_FILE)

# ----------------------------
# In-memory state
# ----------------------------

# Counters per rule|priority (for /stats and summaries)
event_counters: Counter = Counter()

# Recent events for simple correlation (Step 14)
# Each item: {
#   "received_at_unix": float,
#   "rule": str,
#   "priority": str,
#   "severity": str,
#   "hostname": str,
#   "container_id": str | None,
#   "risk_score": int,
# }
recent_events: Deque[Dict[str, Any]] = deque(maxlen=200)

# How far back to look when correlating (seconds)
CORRELATION_WINDOW_SECONDS = 180  # 3 minutes


# ----------------------------
# Helper functions
# ----------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def classify_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """
    Take a raw Falco event (as sent by Falcosidekick) and derive:
    - severity level
    - recommended action
    - short summary message
    """
    rule = event.get("rule", "UNKNOWN_RULE")
    priority = str(event.get("priority", "UNKNOWN"))
    output = event.get("output", "")
    hostname = event.get("hostname", "unknown-host")
    tags = event.get("tags") or []

    priority_upper = priority.upper()

    if priority_upper in ("EMERGENCY", "ALERT", "CRITICAL"):
        severity = "high"
    elif priority_upper in ("ERROR", "WARNING"):
        severity = "medium"
    else:
        severity = "low"

    # Simple recommended actions (good for screenshots & report)
    if rule == "Suspicious Shell Execution":
        recommended_action = (
            "Investigate interactive shell usage. "
            "Confirm if this is an expected admin session; if not, "
            "consider isolating the workload."
        )
    elif rule == "Terminal shell in container":
        recommended_action = (
            "Review who accessed the container shell and why. "
            "Harden access controls and limit direct shell usage."
        )
    elif rule == "Drop and execute new binary in container":
        recommended_action = (
            "Potential persistence or privilege escalation attempt. "
            "Recommend immediate investigation, workload isolation, "
            "and image integrity checks."
        )
    else:
        recommended_action = (
            "Review event in SIEM/logs and decide if it is benign or malicious. "
            "Consider adding this pattern to allow/deny lists."
        )

    summary = {
        "rule": rule,
        "priority": priority,
        "severity": severity,
        "hostname": hostname,
        "tags": tags,
        "short_output": output[:220] + ("..." if len(output) > 220 else ""),
        "recommended_action": recommended_action,
    }

    return summary


def extract_container_id(event: Dict[str, Any]) -> str | None:
    fields = event.get("output_fields") or {}
    return (
        fields.get("container.id")
        or fields.get("container_id")
        or fields.get("container.name")
    )


def correlate_event(
    raw_event: Dict[str, Any], summary: Dict[str, Any], received_at_unix: float
) -> Dict[str, Any]:
    """
    Very lightweight correlation / risk scoring (Step 14).

    - Look at recent events for the same container within a small time window.
    - If we see combinations like:
        * "Terminal shell in container"
        * followed by "Drop and execute new binary in container"
      we bump the risk score and add a correlation explanation.
    """

    container_id = extract_container_id(raw_event)
    rule = summary["rule"]
    severity = summary["severity"]

    # Find recent events for same container
    related: List[Dict[str, Any]] = []
    if container_id:
        for ev in recent_events:
            if (
                ev.get("container_id") == container_id
                and received_at_unix - ev["received_at_unix"]
                <= CORRELATION_WINDOW_SECONDS
            ):
                related.append(ev)

    correlations: List[str] = []

    # correlation 1: shell + new binary in same container
    if rule == "Drop and execute new binary in container":
        if any(ev["rule"] == "Terminal shell in container" for ev in related):
            correlations.append(
                "Shell followed by new binary execution in same container "
                "within 3 minutes (possible intrusion chain)."
            )
    if rule == "Terminal shell in container":
        if any(
            ev["rule"] == "Drop and execute new binary in container"
            for ev in related
        ):
            correlations.append(
                "New binary + shell activity in same container within 3 minutes."
            )

    # base risk by severity
    base_risk = {"high": 80, "medium": 50, "low": 20}.get(severity, 30)
    # small bump for repeated activity
    base_risk += min(len(related) * 5, 20)
    # bump if correlations found
    if correlations:
        base_risk += 15

    risk_score = max(0, min(base_risk, 100))

    correlation_info = {
        "container_id": container_id,
        "related_event_count": len(related),
        "correlations": correlations,
        "risk_score": risk_score,
    }
    return correlation_info


# ----------------------------
# API Routes
# ----------------------------

@app.get("/health")
async def health_check() -> Dict[str, str]:
    """
    Kubernetes liveness/readiness probe.
    """
    return {"status": "ok", "timestamp": _now_iso()}


@app.get("/")
async def root() -> Dict[str, Any]:
    return {
        "service": "K8s Runtime Responder",
        "version": "0.2.0",
        "description": "Falco/Falcosidekick responder with basic correlation.",
        "endpoints": ["/", "/health", "/falco-alert", "/stats", "/recent"],
    }


@app.post("/falco-alert")
async def receive_falco_alert(request: Request) -> JSONResponse:
    """
    Endpoint called by Falcosidekick (Webhook output).
    Expects a Falco event JSON payload.
    """
    raw_event = await request.json()
    received_at_unix = time.time()

    # 1) Log raw event
    logger.info("=== Received Falco event ===")
    try:
        logger.info(json.dumps(raw_event, indent=2))
    except Exception:
        logger.info("%s", raw_event)

    # 2) Classification
    summary = classify_event(raw_event)
    rule = summary["rule"]
    priority = summary["priority"]

    # 3) Counters
    key = f"{rule}|{priority}"
    event_counters[key] += 1
    summary["count_for_rule_and_priority"] = event_counters[key]
    summary["received_at_unix"] = received_at_unix

    # 4) Correlation + risk scoring (Step 14)
    correlation_info = correlate_event(raw_event, summary, received_at_unix)

    # 5) Store in recent_events for future correlation
    recent_events.append(
        {
            "received_at_unix": received_at_unix,
            "rule": summary["rule"],
            "priority": summary["priority"],
            "severity": summary["severity"],
            "hostname": summary["hostname"],
            "container_id": correlation_info["container_id"],
            "risk_score": correlation_info["risk_score"],
        }
    )

    # 6) Log summary + correlation
    logger.info("=== Event summary ===")
    logger.info(json.dumps(summary, indent=2))
    logger.info("=== Correlation analysis ===")
    logger.info(json.dumps(correlation_info, indent=2))

    # 7) HTTP response
    return JSONResponse(
        status_code=200,
        content={
            "status": "ok",
            "message": "Falco event processed",
            "summary": summary,
            "correlation": correlation_info,
        },
    )


@app.get("/stats")
async def stats() -> Dict[str, Any]:
    """
    Simple in-memory statistics about received Falco events.
    Note: resets when the pod restarts.
    """
    total_events = sum(event_counters.values())
    by_rule_and_priority = [
        {"rule_priority": key, "count": count}
        for key, count in event_counters.items()
    ]

    return {
        "total_events": total_events,
        "by_rule_and_priority": by_rule_and_priority,
    }


@app.get("/recent")
async def recent(limit: int = 20) -> Dict[str, Any]:
    """
    Return the most recent N events with risk scores (for quick inspection).
    """
    # newest first
    items = list(reversed(list(recent_events)))[:limit]
    return {
        "count": len(items),
        "events": items,
    }


# ----------------------------
# Local testing entry (optional)
# ----------------------------

if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app:app", host="0.0.0.0", port=8080, reload=True)
