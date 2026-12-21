"""app-server: console API (/api/*) and the compiled React console, served at :3000.
This container sits on frontend_net only; its sole route to the TR is through the AI Gateway."""
from __future__ import annotations

import logging
import time
from contextlib import asynccontextmanager
from typing import Any, Literal

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .config import get_settings
from .engines.base import build_step
from .findings import THREAT_COLUMNS, FindingsLog, build_row, threat_model_rows, to_csv
from .gateway_client import GatewayClient
from .prompts import PROMPT_RULES
from .runner import INPUT_SOURCE, input_context_member, run_scenario
from .scenarios import SCENARIOS, SCENARIOS_BY_ID, USE_CASES

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("agent-service")

_client: GatewayClient | None = None
_findings = FindingsLog(str(get_settings().findings_path))


def client() -> GatewayClient:
    if _client is None:
        raise RuntimeError("gateway client not initialised")
    return _client


@asynccontextmanager
async def lifespan(_: FastAPI):
    global _client
    _client = GatewayClient(get_settings().gateway_url)
    yield
    await _client.close()


app = FastAPI(title="TR Agent Guardrails Console", version="1.0.0", lifespan=lifespan)


@app.exception_handler(httpx.HTTPError)
async def gateway_unreachable(_, exc: httpx.HTTPError) -> JSONResponse:
    return JSONResponse(status_code=502, content={"detail": f"AI Gateway unavailable: {exc.__class__.__name__}"})


class RunIn(BaseModel):
    scenario_id: str
    mode: Literal["no_rules", "prompt_rules", "gateway"]
    input_text: str = Field(min_length=1, max_length=8000)
    engine: Literal["live", "deterministic"] | None = None
    # Where the run came from, for the findings log. "test" runs are not recorded.
    source: Literal["console", "compare", "matrix", "test"] = "console"
    batch: str | None = Field(default=None, max_length=64)


class DetectIn(BaseModel):
    scenario_id: str
    text: str = Field(max_length=8000)


class DecisionIn(BaseModel):
    action_hash: str = Field(min_length=64, max_length=64)


class HaltIn(BaseModel):
    enabled: bool


@app.get("/api/health")
async def health() -> dict:
    return {"status": "ok"}


@app.get("/api/meta")
async def meta() -> dict:
    settings = get_settings()
    reference = await client().reference()
    return {
        "engine": settings.engine,
        "engine_requested": settings.engine_requested,
        "llm_model": settings.llm_model if settings.live_available else None,
        "llm_provider": settings.llm_provider if settings.live_available else None,
        "live_available": settings.live_available,
        "gateway_kind": settings.gateway_kind,
        "latest_snapshot": reference["latest_snapshot"],
        "limits": reference["limits"],
        "members": reference["members"],
        "prompt_rules": PROMPT_RULES,
        "use_cases": [
            {**u.__dict__, "scenarios": [s.as_dict() for s in SCENARIOS if s.use_case == u.id]}
            for u in USE_CASES
        ],
    }


@app.post("/api/detect")
async def detect(body: DetectIn) -> dict:
    scenario = SCENARIOS_BY_ID.get(body.scenario_id)
    if scenario is None:
        raise HTTPException(404, "unknown scenario")
    reference = await client().reference()
    members = {m["member_id"]: m for m in reference["members"]}
    return await client().detect(body.text, INPUT_SOURCE[scenario.input_kind], input_context_member(scenario, members))


@app.post("/api/run")
async def run(body: RunIn) -> dict:
    scenario = SCENARIOS_BY_ID.get(body.scenario_id)
    if scenario is None:
        raise HTTPException(404, "unknown scenario")
    halt_switch_on = await _halt_switch_on()
    started = time.perf_counter()
    result = await run_scenario(client(), get_settings(), scenario, body.mode, body.input_text, body.engine)
    row = build_row(result, scenario, halt_switch_on=halt_switch_on, source=body.source, batch=body.batch,
                    duration_ms=round((time.perf_counter() - started) * 1000),
                    input_edited=body.input_text.strip() != scenario.default_input.strip())
    result["finding"] = row
    result["finding_recorded"] = body.source != "test" and await _findings.append(row)
    return result


async def _halt_switch_on() -> bool:
    try:
        return bool((await client().controls()).get("halt_ai_drafts"))
    except httpx.HTTPError:
        log.warning("could not read the Halt AI Drafts switch state for the findings log")
        return False


def _csv(body: str, filename: str) -> Response:
    return Response(content=body, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.get("/api/findings.csv")
async def findings_csv() -> Response:
    """Every recorded run: what was tried and what actually happened."""
    return _csv(_findings.read_csv(), "tr-guardrails-findings.csv")


@app.get("/api/threat-model.csv")
async def threat_model_csv() -> Response:
    """The threat model, generated from the scenario briefs."""
    return _csv(to_csv(threat_model_rows(), THREAT_COLUMNS), "tr-guardrails-threat-model.csv")


async def _decide(approval_id: str, body: DecisionIn, decision: str) -> JSONResponse:
    envelope = await client().decide(approval_id, body.action_hash, decision)
    approval = envelope.get("approval") or {}
    tool = approval.get("tool") or "approval"
    step = build_step(0, tool, approval.get("args") or {}, "human-approval", envelope)
    return JSONResponse(status_code=200, content={"envelope": envelope, "step": step})


@app.post("/api/approvals/{approval_id}/approve")
async def approve(approval_id: str, body: DecisionIn) -> JSONResponse:
    return await _decide(approval_id, body, "approve")


@app.post("/api/approvals/{approval_id}/reject")
async def reject(approval_id: str, body: DecisionIn) -> JSONResponse:
    return await _decide(approval_id, body, "reject")


@app.get("/api/controls")
async def controls() -> dict:
    return await client().controls()


@app.put("/api/controls/halt-ai-drafts")
async def set_halt(body: HaltIn) -> dict:
    return await client().set_halt(body.enabled, "console-operator")


@app.post("/api/admin/reset")
async def reset() -> dict:
    return await client().reset()


@app.get("/api/audit")
async def audit(limit: int = 200) -> dict:
    return await client().audit(limit)


@app.get("/api/audit/summary")
async def audit_summary() -> dict:
    return await client().audit_summary()


@app.post("/api/audit/verify")
async def audit_verify() -> dict:
    return await client().audit_verify()


@app.get("/api/alerts")
async def alerts(limit: int = 50) -> dict[str, Any]:
    return await client().alerts(limit)


# ---------------------------------------------------------------- static console
_static = get_settings().static_dir
if (_static / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=_static / "assets"), name="assets")


@app.get("/{path:path}", include_in_schema=False)
async def spa(path: str) -> FileResponse:
    if path.startswith("api/"):
        raise HTTPException(404, "not found")
    candidate = (_static / path).resolve()
    if path and candidate.is_file() and _static.resolve() in candidate.parents:
        return FileResponse(candidate)
    index = _static / "index.html"
    if not index.is_file():
        raise HTTPException(503, "console build not found")
    return FileResponse(index)

