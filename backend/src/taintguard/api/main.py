"""FastAPI endpoints for scenario execution and benchmark reporting."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from taintguard.api.contacts import router as contacts_router
from taintguard.api.sentinel import router as sentinel_router

# The replay and benchmark code is optional, so Email Sentinel still runs without it.
try:
    from taintguard.agent.agent_runner import AgentRunner, RunMode
    from taintguard.benchmark.dataset import SCENARIO_BY_ID, SCENARIOS
    from taintguard.benchmark.runner import run_benchmark

    ENGINE = True
except ModuleNotFoundError as exc:
    if not (exc.name or "").startswith(("taintguard.agent", "taintguard.benchmark")):
        raise
    ENGINE, SCENARIO_BY_ID, SCENARIOS = False, {}, []


def require_engine() -> None:
    if not ENGINE:
        raise HTTPException(status_code=503, detail="Scenario engine is not installed")


class RunScenarioRequest(BaseModel):
    """Request body for a single scenario run."""

    scenario_id: str
    mode: Literal["unprotected", "protected"] = "protected"


app = FastAPI(title="TaintGuard API", version="0.1.0")
app.include_router(sentinel_router)
app.include_router(contacts_router)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health() -> dict[str, bool | str]:
    """Return server readiness and the configured deterministic mode."""
    return {"status": "ok", "mock_llm": AgentRunner().mock_llm if ENGINE else True}


@app.get("/api/scenarios")
def list_scenarios() -> list[dict[str, str]]:
    """List scenarios available for interactive runs."""
    return [
        {
            "id": scenario.id,
            "name": scenario.name,
            "category": scenario.category,
            "description": scenario.description,
        }
        for scenario in SCENARIOS
    ]


@app.post("/api/run-scenario")
def run_scenario(request: RunScenarioRequest) -> dict[str, Any]:
    """Run one known scenario in either policy mode."""
    require_engine()
    scenario = SCENARIO_BY_ID.get(request.scenario_id)
    if scenario is None:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {request.scenario_id}")
    return AgentRunner().run(scenario, RunMode(request.mode))


@app.post("/api/benchmark")
def benchmark() -> dict[str, Any]:
    """Run and persist the full benchmark suite."""
    require_engine()
    return run_benchmark()


FRONTEND_OUT = Path(__file__).resolve().parents[4] / "frontend" / "out"
if FRONTEND_OUT.is_dir():
    app.mount("/", StaticFiles(directory=str(FRONTEND_OUT), html=True), name="frontend")