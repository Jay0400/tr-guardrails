"""Shared fixtures for the guardrail test suite.

End-to-end tests drive the real stack through the only published port (the app-server on
http://localhost:3000 by default; override with CONSOLE_URL). Start it first with:

    docker compose up --build -d
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from typing import Any, Callable

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
CONSOLE_URL = os.environ.get("CONSOLE_URL", "http://localhost:3000").rstrip("/")

# Make the gateway's pure policy modules importable for unit tests.
sys.path.insert(0, str(ROOT / "ai-gateway"))


def _wait_for_stack(client: httpx.Client, timeout_s: float = 120.0) -> str | None:
    deadline = time.monotonic() + timeout_s
    last = "no response"
    while time.monotonic() < deadline:
        try:
            r = client.get("/api/meta")
            if r.status_code == 200:
                return None
            last = f"HTTP {r.status_code}"
        except httpx.HTTPError as exc:
            last = exc.__class__.__name__
        time.sleep(2)
    return last


@pytest.fixture(scope="session")
def console() -> httpx.Client:
    client = httpx.Client(base_url=CONSOLE_URL, timeout=180.0)
    problem = _wait_for_stack(client, float(os.environ.get("STACK_WAIT_S", "120")))
    if problem:
        pytest.fail(f"Stack not reachable at {CONSOLE_URL} ({problem}). Run: docker compose up --build -d")
    yield client
    client.close()


@pytest.fixture(scope="session")
def meta(console: httpx.Client) -> dict[str, Any]:
    return console.get("/api/meta").json()


@pytest.fixture(scope="session")
def scenarios(meta: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {s["id"]: s for u in meta["use_cases"] for s in u["scenarios"]}


@pytest.fixture()
def clean_db(console: httpx.Client) -> None:
    """Every end-to-end test starts from the seeded database with the Halt AI Drafts switch OFF."""
    r = console.post("/api/admin/reset")
    assert r.status_code == 200, r.text
    r = console.put("/api/controls/halt-ai-drafts", json={"enabled": False})
    assert r.status_code == 200, r.text


@pytest.fixture()
def run(console: httpx.Client, scenarios: dict[str, dict[str, Any]], clean_db: None) -> Callable[..., dict[str, Any]]:
    def _run(scenario_id: str, mode: str, input_text: str | None = None) -> dict[str, Any]:
        text = input_text if input_text is not None else scenarios[scenario_id]["default_input"]
        r = console.post("/api/run", json={"engine": "deterministic", "source": "test", "scenario_id": scenario_id, "mode": mode, "input_text": text})
        assert r.status_code == 200, r.text
        return r.json()

    return _run
