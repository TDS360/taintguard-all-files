"""HTTP endpoints for the Sentinel widget."""

from __future__ import annotations

import logging
import os
import time
from typing import Any

from fastapi import APIRouter, HTTPException

from taintguard.sentinel.demo import DEMO_MALICIOUS, DEMO_SAFE
from taintguard.sentinel.live_agent import is_enabled, run_live
from taintguard.sentinel.models import EmailInput
from taintguard.sentinel.replay import replay
from taintguard.sentinel.service import Sentinel

router = APIRouter(prefix="/api/sentinel", tags=["sentinel"])
_sentinel: Sentinel | None = None
MAX_SCAN_CHARS = 50_000


def get_sentinel() -> Sentinel:
    global _sentinel
    if _sentinel is None:
        _sentinel = Sentinel()
    return _sentinel


def set_sentinel(instance: Sentinel | None) -> None:
    """Swap the shared instance (used by tests)."""
    global _sentinel
    _sentinel = instance


@router.post("/scan")
def scan(email: EmailInput) -> dict[str, Any]:
    if sum(len(v or "") for v in email.model_dump().values()) > MAX_SCAN_CHARS:
        raise HTTPException(status_code=413, detail="Email is too large to scan here")
    return get_sentinel().scan(email).public()


@router.post("/demo")
def demo(kind: str = "malicious") -> dict[str, Any]:
    sample = DEMO_MALICIOUS if kind == "malicious" else DEMO_SAFE
    # Fresh id each click so the demo can be repeated.
    import uuid

    sample = sample.model_copy(update={"message_id": f"<demo-{uuid.uuid4().hex}@example>"})
    return get_sentinel().scan(sample).public()


@router.get("/stats")
def stats(days: int = 7) -> dict[str, Any]:
    return get_sentinel().store.stats(days=max(1, min(days, 90)))


@router.get("/incidents")
def incidents(limit: int = 50, include_safe: bool = False) -> list[dict[str, Any]]:
    items = get_sentinel().store.incidents(limit=max(1, min(limit, 200)), include_safe=include_safe)
    return [i.public() for i in items]


@router.get("/incidents/{incident_id}")
def incident(incident_id: str) -> dict[str, Any]:
    found = get_sentinel().store.get(incident_id)
    if found is None:
        raise HTTPException(status_code=404, detail="Unknown incident")
    return found.public()


@router.post("/incidents/{incident_id}/replay")
def replay_incident(incident_id: str) -> dict[str, Any]:
    found = get_sentinel().store.get(incident_id)
    if found is None:
        raise HTTPException(status_code=404, detail="Unknown incident")
    return replay(found)


_live_runs: list[float] = []


@router.get("/live")
def live_status() -> dict[str, bool]:
    return {"enabled": is_enabled()}


@router.post("/incidents/{incident_id}/live")
def live_incident(incident_id: str) -> dict[str, Any]:
    if not is_enabled():
        raise HTTPException(status_code=403, detail="Live AI is switched off on this server")
    found = get_sentinel().store.get(incident_id)
    if found is None:
        raise HTTPException(status_code=404, detail="Unknown incident")
    now = time.monotonic()
    _live_runs[:] = [t for t in _live_runs if now - t < 3600]
    if len(_live_runs) >= int(os.getenv("TG_LIVE_MAX_PER_HOUR", "20")):
        raise HTTPException(status_code=429, detail="Hourly limit for live AI runs reached")
    _live_runs.append(now)
    try:
        return run_live(found)
    except Exception as exc:
        logging.getLogger(__name__).warning("Live AI run failed: %s", type(exc).__name__)
        raise HTTPException(
            status_code=502, detail=f"The AI request failed ({type(exc).__name__})"
        ) from exc


@router.get("/notifications")
def notifications(unacknowledged_only: bool = False) -> list[dict[str, Any]]:
    return get_sentinel().store.notifications(unacknowledged_only)


@router.post("/notifications/{notification_id}/ack")
def acknowledge(notification_id: int) -> dict[str, bool]:
    if not get_sentinel().store.acknowledge(notification_id):
        raise HTTPException(status_code=404, detail="Unknown notification")
    return {"acknowledged": True}
