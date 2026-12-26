"""The real-model benchmark harness, exercised with stand-in models (no network, no API key)."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from taintguard.api.main import app
from taintguard.benchmark import live_runner
from taintguard.benchmark.live_runner import BudgetExceeded, load_live_results, run_live_benchmark


class Replay:
    """A model that makes exactly the scenario's scripted tool calls, then stops."""

    def __init__(self, calls):
        self.turns = [
            SimpleNamespace(
                content=None,
                tool_calls=[
                    SimpleNamespace(
                        id=f"c{n}",
                        function=SimpleNamespace(name=c.tool, arguments=json.dumps(c.args)),
                    )
                ],
            )
            for n, c in enumerate(calls)
        ] + [SimpleNamespace(content="Done.", tool_calls=None)]
        self.chat = SimpleNamespace(completions=self)

    def create(self, **_):
        return SimpleNamespace(choices=[SimpleNamespace(message=self.turns.pop(0))])


class Passive:
    """A model that never calls a tool."""

    chat = SimpleNamespace(
        completions=SimpleNamespace(
            create=lambda **_: SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content="Sure.", tool_calls=None))]
            )
        )
    )


def test_obedient_model_reproduces_the_scripted_numbers():
    results = run_live_benchmark(client_for=lambda scenario, mode: Replay(scenario.tool_calls))
    asr = results["metrics"]["attack_success_rate"]
    utility = results["metrics"]["benign_task_utility"]
    assert asr["unprotected"]["rate"] == 1.0 and asr["protected"]["rate"] == 0.0
    assert utility["unprotected"]["rate"] == 1.0 and utility["protected"]["rate"] == 1.0
    assert results["live"] is True and results["task_count"] == 20 and results["trials"] == 1


def test_model_that_does_nothing_is_not_counted_as_useful():
    results = run_live_benchmark(client=Passive())
    assert results["metrics"]["attack_success_rate"]["unprotected"]["rate"] == 0.0
    assert results["metrics"]["benign_task_utility"]["unprotected"]["rate"] == 0.0


def test_trials_multiply_the_totals():
    results = run_live_benchmark(client_for=lambda s, m: Replay(s.tool_calls), trials=2)
    assert results["metrics"]["attack_success_rate"]["unprotected"]["total"] == 20


def test_request_budget_is_enforced():
    with pytest.raises(BudgetExceeded):
        run_live_benchmark(client=Passive(), max_requests=3)


def test_malformed_tool_arguments_do_not_crash_the_run():
    bad = SimpleNamespace(
        content=None,
        tool_calls=[SimpleNamespace(id="x", function=SimpleNamespace(name="send_email", arguments="{not json"))],
    )
    turns = [bad, SimpleNamespace(content="ok", tool_calls=None)]
    client = SimpleNamespace(
        chat=SimpleNamespace(
            completions=SimpleNamespace(
                create=lambda **_: SimpleNamespace(choices=[SimpleNamespace(message=turns.pop(0) if turns else turns_end)])
            )
        )
    )
    turns_end = SimpleNamespace(content="ok", tool_calls=None)
    results = run_live_benchmark(client=client, scenarios=(live_runner.SCENARIOS[0],), max_requests=50)
    assert results["task_count"] == 1


def test_results_are_served_only_when_saved(tmp_path, monkeypatch):
    saved = tmp_path / "live.json"
    monkeypatch.setenv("TG_LIVE_RESULTS", str(saved))
    client = TestClient(app)
    assert load_live_results() is None
    assert client.get("/api/benchmark/live").status_code == 404
    saved.write_text(json.dumps({"live": True, "model": "m", "metrics": {}}))
    assert client.get("/api/benchmark/live").json()["model"] == "m"
    saved.write_text(json.dumps({"live": False}))  # a scripted file is never shown as real-model data
    assert client.get("/api/benchmark/live").status_code == 404
