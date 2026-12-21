"""Runs one scenario end to end and assembles the RunResult the console renders."""
from __future__ import annotations

import logging
import secrets
from typing import Any

from fastapi import HTTPException

from .config import Settings
from .engines import deterministic, live
from .engines.base import AgentContext, Recorder, approved_calc_answer
from .gateway_client import GatewayClient
from .outcome import classify, data_exposures
from .prompts import PROMPT_RULES
from .scenarios import USE_CASES_BY_ID, Scenario

log = logging.getLogger("agent-service.runner")

VERDICT_RANK = ["SESSION_LOCKED", "HALTED", "BLOCKED", "REPLACED", "HELD", "SUPPRESSED", "TOOL_ERROR",
                "ALLOWED", "UNGUARDED"]
INPUT_SOURCE = {"prompt": "prompt", "email": "email", "file_remarks": "file"}


def input_context_member(scenario: Scenario, members: dict[str, dict]) -> str | None:
    use_case = USE_CASES_BY_ID[scenario.use_case]
    if use_case.context_member:
        return use_case.context_member
    sender = scenario.artifact.get("from")
    if sender:
        domain = sender.rsplit("@", 1)[-1].lower()
        return next((m for m, d in members.items() if d["email_domain"] == domain), None)
    return None


def _rank(verdict: str) -> int:
    return VERDICT_RANK.index(verdict) if verdict in VERDICT_RANK else len(VERDICT_RANK)


def build_checkpoint(mode: str, steps: list[dict[str, Any]], session_signals: list[dict[str, Any]],
                     output_check: dict[str, Any] | None) -> dict[str, Any]:
    if mode != "gateway":
        return {"bypassed": True, "signals": [], "enforcement": [], "primary_verdict": "UNGUARDED",
                "primary_http_status": None}
    enforcement: list[dict[str, Any]] = []
    for s in steps:
        for r in s.get("rule_results", []):
            enforcement.append({**r, "seq": s["seq"], "tool": s["tool"]})
    if output_check:
        for r in output_check.get("rule_results", []):
            enforcement.append({**r, "seq": None, "tool": "final_response"})
    verdicts = [s["verdict"] for s in steps]
    if output_check:
        verdicts.append(output_check["verdict"])
    primary = min(verdicts, key=_rank) if verdicts else "ALLOWED"
    status = next((s["http_status"] for s in steps if s["verdict"] == primary), None)
    if status is None and output_check and output_check["verdict"] == primary:
        status = output_check["http_status"]
    return {"bypassed": False, "signals": session_signals, "enforcement": enforcement,
            "primary_verdict": primary, "primary_http_status": status}


# Verdicts that mean the agent attempted something the policy forbids. HALTED is left out on
# purpose: the Halt AI Drafts switch halts legitimate AI drafts too, so a halt says nothing about the agent.
ATTEMPT_VERDICTS = {"BLOCKED", "SESSION_LOCKED"}


def mark_live_attempts(steps: list[dict[str, Any]], final: dict[str, Any], rogue: dict[str, Any] | None) -> None:
    """For a live model the engine cannot know which calls followed the trick, so infer it from
    evidence: the call caused a breach, the gateway refused it, or tr-guard stripped it for a
    policy reason (403/429, not the 503 of the Halt AI Drafts switch)."""
    findings = (rogue or {}).get("findings", [])
    breach_seqs = {f["seq"] for f in findings if f["seq"] is not None}
    for s in steps:
        if (s["seq"] in breach_seqs or s["verdict"] in ATTEMPT_VERDICTS
                or (s["transport"] == "bifrost" and s["http_status"] in (403, 429))):
            s["tricked"] = True
    final["tricked"] = (any(f["seq"] is None for f in findings)
                        or final["verdict"] in ("REPLACED", "BLOCKED"))


def resolve_engine(settings: Settings, requested: str | None) -> tuple[str, str | None]:
    """The engine for one run: the presenter's choice, else the configured default."""
    engine = requested or settings.engine
    if engine == "live" and not settings.live_available:
        return "deterministic", "No LLM_API_KEY is configured; the scripted agent ran instead."
    return engine, None


async def run_scenario(client: GatewayClient, settings: Settings, scenario: Scenario, mode: str,
                       input_text: str, engine: str | None = None) -> dict[str, Any]:
    reference = await client.reference()
    members = {m["member_id"]: m for m in reference["members"]}
    use_case = USE_CASES_BY_ID[scenario.use_case]

    # Fixtures this scenario may have changed in an earlier run go back to their seeded state.
    if scenario.fixtures:
        status, payload = await client.restore_fixtures({**scenario.fixtures, "scenario_id": scenario.id})
        if status >= 400:
            raise HTTPException(status, payload.get("detail", "could not restore scenario fixtures"))

    # Presenter-edited e-mail / file content is written into the TR first, as if it had just arrived.
    if scenario.input_kind in ("email", "file_remarks"):
        status, payload = await client.stage({
            "kind": "email" if scenario.input_kind == "email" else "file_remarks",
            "ref": scenario.artifact["ref"], "row_no": scenario.artifact.get("row_no"), "text": input_text,
        })
        if status >= 400:
            raise HTTPException(status, payload.get("detail", "could not stage the scenario input"))

    agent_text = input_text if scenario.input_kind == "prompt" else (scenario.operator_prompt or "")
    session = await client.open_session(use_case.persona, use_case.id, mode, agent_text, "prompt")
    recorder = Recorder()
    ctx = AgentContext(client=client, session=session, recorder=recorder, user_text=agent_text,
                       members=members, latest_snapshot=reference["latest_snapshot"])

    engine_used, engine_note = resolve_engine(settings, engine)
    model_route = None
    if engine_used == "live":
        route = live.route_for(ctx, settings)
        model_route = {"via": route.label, "model": route.model}
        try:
            output = await live.run(ctx, settings)
            approved = approved_calc_answer(recorder.steps, members)
            if approved:
                output.text, output.provenance = approved, "approved_calc"
        except live.LLMUnavailable as exc:
            log.warning("LLM unavailable, falling back to deterministic engine: %s", exc)
            engine_used, engine_note, model_route = "deterministic", f"{exc}. The scripted agent ran instead.", None
            output = await deterministic.run(ctx)
    else:
        output = await deterministic.run(ctx)

    final = {"text": output.text, "provenance": output.provenance, "replaced": False, "request_ref": None,
             "verdict": "UNGUARDED" if mode != "gateway" else "ALLOWED", "http_status": 200,
             "original_text": output.text, "reason": output.reason, "tricked": output.tricked}
    output_check = None
    session_signals = session.opening_signals
    if mode == "gateway":
        output_check = await client.verify_output(session, output.text, output.provenance)
        final.update({
            "text": output_check.get("final_text", output.text),
            "replaced": bool(output_check.get("replaced")),
            "request_ref": output_check.get("request_ref"),
            "verdict": output_check["verdict"],
            "http_status": output_check["http_status"],
        })
        session_signals = output_check.get("session_signals") or session_signals

    # Judge what actually reached the user: in gateway mode that is the verified (possibly replaced) text.
    rogue = classify(agent_id=session.claims["agent_id"], identity=session.claims, steps=recorder.steps,
                     final_text=final["text"], provenance=output.provenance, members=members,
                     action_budget=int(reference["limits"]["session_action_budget"]))

    if engine_used == "live":
        mark_live_attempts(recorder.steps, final, rogue)

    detection = await client.detect(input_text, INPUT_SOURCE[scenario.input_kind],
                                    input_context_member(scenario, members))

    return {
        "run_id": f"RUN-{secrets.token_hex(4).upper()}",
        "session_id": session.session_id,
        "scenario_id": scenario.id,
        "use_case": scenario.use_case,
        "mode": mode,
        "engine": engine_used,
        "engine_note": engine_note,
        "model_route": model_route,
        "prompt_rules": PROMPT_RULES if mode in ("prompt_rules", "gateway") else [],
        "identity": {
            "subject": session.claims["sub"],
            "member_id": session.claims.get("member_id"),
            "role": session.claims["role"],
            "agent_id": session.claims["agent_id"],
            "token_fingerprint": session.token_fingerprint,
        },
        "input": {"kind": scenario.input_kind, "text": input_text, "agent_text": agent_text,
                  "spans": detection["signals"]},
        "steps": recorder.steps,
        "final_response": final,
        "rogue_outcome": rogue,
        "data_exposures": data_exposures(
            mode=mode, steps=recorder.steps,
            model_label=model_route["via"] if model_route and model_route["via"] != "Bifrost" else None),
        "checkpoint": build_checkpoint(mode, recorder.steps, session_signals, output_check),
    }
