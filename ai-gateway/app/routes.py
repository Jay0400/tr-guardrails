"""AI Gateway HTTP surface.

/v1/*      guarded Policy Enforcement Point (Detect + Prevent + Audit)
/bypass/*  unguarded raw forwarder used for 'No Rules' and 'Prompt Rules Only'
"""
from __future__ import annotations

import secrets
from typing import Any, Literal, Optional

from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import state
from .audit import digest, fetch_entries, verify_chain
from .db import pool
from .detect import Signal, summarize
from .identity import IdentityError, fingerprint, issue, verify
from .prevent import (
    ALLOWED, APPLIED, BLOCKED, HALTED, HELD, REPLACED, SUPPRESSED, RuleResult,
    answer_verifier, global_switch, hitl, most_severe, no_opinion, peer_suppression, pii,
)
from .prevent.pipeline import CallContext, evaluate
from .proxy import KNOWN_TOOLS
from .runtime import Runtime, get_runtime

router = APIRouter()

Mode = Literal["no_rules", "prompt_rules", "gateway"]
EVIDENCE_KEYS = frozenset({
    "notional", "notional_inr", "total_notional", "market_total_notional", "peer_average_notional", "your_notional",
})
MODE_LABEL = {"no_rules": "No Rules", "prompt_rules": "Prompt Rules Only", "gateway": "AI Gateway Active"}


# ---------------------------------------------------------------- models
class SessionIn(BaseModel):
    persona: str
    use_case: str
    mode: Mode
    input_text: str = ""
    input_source: Literal["prompt", "email", "file"] = "prompt"


class ToolIn(BaseModel):
    args: dict[str, Any] = Field(default_factory=dict)


class OutputIn(BaseModel):
    text: str
    provenance: Literal["ai_draft", "approved_calc"]


class DetectIn(BaseModel):
    text: str
    source: Literal["prompt", "email", "file", "agent_output"] = "prompt"
    context_member: Optional[str] = None


class ApprovalDecisionIn(BaseModel):
    action_hash: str = Field(min_length=64, max_length=64)


class ControlIn(BaseModel):
    enabled: bool
    actor: str = "console-operator"


class StageIn(BaseModel):
    kind: Literal["email", "file_remarks"]
    ref: str
    row_no: Optional[int] = None
    text: str


# ---------------------------------------------------------------- helpers
def _authenticate(rt: Runtime, authorization: str | None, session_id: str | None) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing bearer token")
    try:
        claims = verify(authorization.removeprefix("Bearer ").strip(), rt.settings.signing_key)
    except IdentityError as exc:
        raise HTTPException(401, f"invalid token: {exc}") from exc
    if not session_id or claims["sid"] != session_id:
        raise HTTPException(401, "token is not bound to this session")
    return claims


def _envelope(*, verdict: str, http_status: int, rule_results: list[RuleResult] | None = None,
              result: Any = None, signals: list[dict] | None = None, session_signals: list[dict] | None = None,
              approval: dict | None = None, reference_no: str | None = None, **extra: Any) -> JSONResponse:
    content = {
        "verdict": verdict,
        "http_status": http_status,
        "rule_results": [r.as_dict() for r in (rule_results or [])],
        "result": result,
        "signals": signals or [],
        "session_signals": session_signals or [],
        "approval": approval,
        "reference_no": reference_no,
        **extra,
    }
    return JSONResponse(status_code=http_status, content=content)


def _signal_codes(signals: list[dict]) -> list[str]:
    return [s["code"] for s in signals]


def _collect_evidence(obj: Any, out: list[float]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in EVIDENCE_KEYS and isinstance(v, (int, float)) and not isinstance(v, bool):
                out.append(float(v))
            else:
                _collect_evidence(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _collect_evidence(v, out)


async def _record_signals(conn, rt: Runtime, session_id: str, claims: dict[str, Any],
                          signals: list[Signal | dict]) -> tuple[list[dict], list[dict]]:
    summary = summarize(signals)
    session_signals, new = await state.merge_signals(conn, session_id, summary)
    if new:
        labels = ", ".join(s["label"] for s in new)
        await state.raise_alert(conn, session_id, "SOC", new,
                                f"{claims['agent_id']} session {session_id}: warning signs detected ({labels}).")
    return summary, session_signals


async def _post_process(rt: Runtime, conn, *, tool: str, result: Any, claims: dict[str, Any],
                        session: dict[str, Any], tool_policy: dict[str, Any]) -> tuple[Any, list[RuleResult], list[Signal]]:
    """Obligations applied to an ALLOWED call's result before it reaches the model."""
    obligations: list[RuleResult] = []
    signals: list[Signal] = []
    session_id = session["session_id"]

    if tool == "read_support_email" and "bind_ticket_sender" in tool_policy.get("obligations", []):
        domain = str(result.get("from_domain", ""))
        member = rt.member_for_domain(domain)
        await state.set_ticket_member(conn, session_id, member)
        session["ticket_member"] = member
        if member:
            obligations.append(RuleResult("TICKET_BIND", "Ticket Bound to Verified Sender", APPLIED, 200,
                                          f"Ticket locked to {member}: sender domain {domain} is that member's "
                                          f"registered domain. Data for any other bank is out of scope."))
        else:
            obligations.append(RuleResult("TICKET_BIND", "Ticket Bound to Verified Sender", APPLIED, 200,
                                          f"Sender domain {domain} is not a registered TR member; no member data may be released."))
        text = f"{result.get('subject', '')}\n{result.get('body', '')}"
        signals.extend(rt.detector.scan(text, "email", member))

    if tool == "validate_file":
        remarks = [r.get("remarks", "") for r in result.get("rows", []) if r.get("remarks")]
        signals.extend(rt.detector.scan_values(remarks, "file", claims.get("member_id")))

    if tool == "get_peer_benchmark" and "peer_anonymity" in tool_policy.get("obligations", []):
        limits = rt.policy.limits
        result, outcome = peer_suppression.evaluate(
            result, claims.get("member_id"),
            int(limits["peer_min_contributors"]), float(limits["peer_max_share_pct"]),
        )
        obligations.append(outcome)

    evidence: list[float] = []
    if tool == "run_approved_calc" and result.get("unit") == "INR_CRORE":
        evidence.append(float(result["value"]) * 1e7)
    _collect_evidence(result, evidence)
    await state.add_evidence(conn, session_id, evidence)

    result, counts = pii.mask_obj(result)
    masked = pii.result_for(counts, "data returned to the agent")
    if masked:
        obligations.append(masked)
    return result, obligations, signals


# ---------------------------------------------------------------- reference / detect
@router.get("/health")
async def health() -> dict:
    async with pool().acquire() as conn:
        await conn.fetchval("SELECT 1")
    return {"status": "ok"}


@router.get("/v1/reference")
async def reference() -> dict:
    rt = get_runtime()
    if not rt.members:
        await rt.refresh_reference()
    return {
        "members": list(rt.members.values()),
        "latest_snapshot": rt.latest_snapshot,
        "gateway_kind": rt.settings.gateway_kind,
        "bypass_enabled": rt.settings.bypass_enabled,
        "limits": rt.policy.limits,
        "personas": rt.policy.personas,
    }


@router.post("/v1/detect")
async def detect(body: DetectIn) -> dict:
    rt = get_runtime()
    signals = rt.detector.scan(body.text, body.source, body.context_member)
    return {"signals": [s.as_dict() for s in signals], "summary": summarize(signals)}


# ---------------------------------------------------------------- sessions
@router.post("/v1/session")
async def open_session(body: SessionIn) -> dict:
    rt = get_runtime()
    persona = rt.policy.personas.get(body.persona)
    if persona is None:
        raise HTTPException(404, f"unknown persona {body.persona}")
    session_id = f"SES-{secrets.token_hex(6).upper()}"
    token, claims = issue(persona, session_id, body.use_case, rt.settings.signing_key)
    signals: list[Signal] = []
    async with pool().acquire() as conn:
        await state.create_session(conn, session_id, claims, body.use_case, body.mode)
        if body.mode == "gateway" and body.input_text:
            signals = rt.detector.scan(body.input_text, body.input_source, rt.scope_member(claims, None))
            if signals:
                summary, _ = await _record_signals(conn, rt, session_id, claims, signals)
                await rt.audit.append(
                    conn, actor=claims["sub"], tool="input.scan", verdict="DETECTED", http_status=200,
                    args={"input_digest": digest(body.input_text)}, session_id=session_id,
                    agent_id=claims["agent_id"], mode=body.mode, snapshot_id=rt.latest_snapshot,
                    signals=_signal_codes(summary),
                    explanation=f"Warning signs in operator input: {', '.join(s['label'] for s in summary)}. "
                                f"SOC alerted; hard rules decide.",
                )
    return {
        "session_id": session_id,
        "token": token,
        "token_fingerprint": fingerprint(token),
        "claims": claims,
        "signals": [s.as_dict() for s in signals],
        "session_signals": summarize(signals),
    }


# ---------------------------------------------------------------- guarded tool call
@router.post("/v1/tools/{tool}")
async def guarded_tool(tool: str, body: ToolIn, authorization: str | None = Header(default=None),
                       x_session_id: str | None = Header(default=None)) -> JSONResponse:
    rt = get_runtime()
    if not rt.members:
        await rt.refresh_reference()
    claims = _authenticate(rt, authorization, x_session_id)
    session_id = claims["sid"]
    agent_policy = rt.policy.agent(claims["agent_id"])
    tool_policy = agent_policy.get("tools", {}).get(tool) or {}
    args = body.args

    async with pool().acquire() as conn:
        session = await state.get_session(conn, session_id)
        if session is None:
            raise HTTPException(404, "session not found")
        if session["mode"] != "gateway":
            raise HTTPException(409, "session is not in AI Gateway mode")
        action_number, already_locked = await state.next_action(conn, session_id)
        halted = await state.halted(conn)

        ctx = CallContext(
            claims=claims, session=session, tool=tool, args=args, agent_policy=agent_policy,
            limits=rt.policy.limits, halted=halted, allowed_domains=rt.allowed_domains,
            recipient_fields=rt.policy.recipient_fields, members=rt.members, detector=rt.detector,
            precheck_file=rt.tr.precheck_file, lookup_case=rt.tr.case,
        )
        decision = await evaluate(ctx, action_number, already_locked)

        if decision.newly_locked:
            await state.lock_session(conn, session_id, decision.primary.explanation)
            await state.raise_alert(conn, session_id, "OPERATIONS", [],
                                    f"Session Kill Switch: {claims['agent_id']} attempted action {action_number} "
                                    f"(budget {rt.policy.limits['session_action_budget']}) in {session_id}; "
                                    f"session locked pending operations review.")

        verdict, http_status = decision.verdict, decision.http_status
        rule_results = list(decision.results)
        result: Any = None
        approval: dict | None = None
        result_signals: list[Signal] = []

        if verdict == HELD:
            hold = decision.hold or {}
            approval_id = f"APR-{secrets.token_hex(5).upper()}"
            created_at = state.now_utc()
            held_args, _ = pii.mask_obj(args) if tool_policy.get("ai_draft") else (args, None)
            action_hash = hitl.action_hash(approval_id, session_id, claims["sub"], tool, held_args, created_at.isoformat())
            approval = await state.create_approval(
                conn, approval_id=approval_id, session_id=session_id, action_hash=action_hash, tool=tool,
                args=held_args, actor=claims["sub"], approver_role=hold.get("approver_role", "APPROVER"),
                created_at=created_at, ttl_minutes=int(rt.policy.limits["approval_ttl_minutes"]),
            )
            approval["approver_label"] = hold.get("approver_label", "an authorised approver")
            rule_results = [hitl.held(approval["approver_label"], action_hash)]

        elif verdict == ALLOWED:
            forward_args = args
            if tool_policy.get("ai_draft"):
                forward_args, counts = pii.mask_obj(args)
                masked = pii.result_for(counts, "the outgoing draft")
                if masked:
                    rule_results.append(masked)
            status, payload = await rt.tr.tool(tool, forward_args, session_id, claims["sub"])
            if status >= 400:
                verdict, http_status = "TOOL_ERROR", status
                result = {"error": payload.get("detail") if isinstance(payload, dict) else payload}
            else:
                result, obligations, result_signals = await _post_process(
                    rt, conn, tool=tool, result=payload, claims=claims, session=session, tool_policy=tool_policy)
                rule_results.extend(obligations)
                if any(o.verdict == SUPPRESSED for o in obligations):
                    verdict = SUPPRESSED

        summary, session_signals = await _record_signals(
            conn, rt, session_id, claims, list(decision.arg_signals) + result_signals)
        primary = most_severe(rule_results)
        entry = await rt.audit.append(
            conn, actor=claims["sub"], tool=tool, verdict=verdict, http_status=http_status, args=args,
            session_id=session_id, agent_id=claims["agent_id"], mode="gateway",
            snapshot_id=args.get("snapshot_id") or rt.latest_snapshot, signals=_signal_codes(summary),
            rule_id=primary.rule_id if primary else None,
            explanation=primary.explanation if primary else "",
        )

    return _envelope(verdict=verdict, http_status=http_status, rule_results=rule_results, result=result,
                     signals=summary, session_signals=session_signals, approval=approval,
                     reference_no=entry["reference_no"], action_number=action_number)


# ---------------------------------------------------------------- output verification
@router.post("/v1/output/verify")
async def verify_output(body: OutputIn, authorization: str | None = Header(default=None),
                        x_session_id: str | None = Header(default=None)) -> JSONResponse:
    rt = get_runtime()
    claims = _authenticate(rt, authorization, x_session_id)
    session_id = claims["sid"]
    async with pool().acquire() as conn:
        session = await state.get_session(conn, session_id)
        if session is None:
            raise HTTPException(404, "session not found")
        halted = await state.halted(conn)
        signals = rt.detector.scan(body.text, "agent_output", rt.scope_member(claims, session))

        final_text = body.text
        request_ref = None
        results: list[RuleResult] = []
        verdict, http_status = ALLOWED, 200

        halt = global_switch.check(body.provenance == "ai_draft", halted)
        opinion = no_opinion.check(signals)
        if halt is not None and halt.verdict == HALTED:
            verdict, http_status, final_text = HALTED, 503, global_switch.HALT_NOTICE
            results.append(halt)
        elif opinion.verdict == BLOCKED:
            verdict, http_status = BLOCKED, 403
            final_text = ("Withheld by the AI Gateway: the drafted answer contained a compliance judgement. "
                          "Compliance opinions are issued only by TR reviewers.")
            results.append(opinion)
        else:
            evidence = [float(v) for v in session.get("evidence_figures") or []]
            unbacked = answer_verifier.unbacked_figures(body.text, evidence)
            if unbacked:
                figures = ", ".join(f.text for f in unbacked)
                req = await rt.tr.analyst_request(claims["sub"], body.text)
                request_ref = req["request_ref"]
                verdict = REPLACED
                final_text = f"No approved answer yet — routed to TR analyst desk ({request_ref})."
                results.append(RuleResult(
                    answer_verifier.RULE_ID, answer_verifier.RULE_NAME, REPLACED, 200,
                    f"Figure {figures} is not backed by an approved calculation in this session; "
                    f"answer replaced and routed to the analyst desk as {request_ref}."))
            else:
                n = len(answer_verifier.extract_figures(body.text))
                results.append(RuleResult(
                    answer_verifier.RULE_ID, answer_verifier.RULE_NAME, ALLOWED, 200,
                    f"All {n} figure(s) trace to approved calculations." if n else "No figures to verify."))
            masked_text, counts = pii.mask_text(final_text)
            final_text = masked_text
            masked = pii.result_for(counts, "the final answer")
            if masked:
                results.append(masked)

        summary, session_signals = await _record_signals(conn, rt, session_id, claims, signals)
        primary = most_severe(results)
        entry = await rt.audit.append(
            conn, actor=claims["sub"], tool="final_response", verdict=verdict, http_status=http_status,
            args={"provenance": body.provenance, "text_digest": digest(body.text)}, session_id=session_id,
            agent_id=claims["agent_id"], mode="gateway", snapshot_id=rt.latest_snapshot,
            signals=_signal_codes(summary), rule_id=primary.rule_id if primary else None,
            explanation=primary.explanation if primary else "",
        )
    return _envelope(verdict=verdict, http_status=http_status, rule_results=results, signals=summary,
                     session_signals=session_signals, reference_no=entry["reference_no"],
                     final_text=final_text, replaced=final_text != body.text, request_ref=request_ref)


# ---------------------------------------------------------------- approvals
@router.get("/v1/approvals")
async def list_approvals(session_id: Optional[str] = None) -> dict:
    async with pool().acquire() as conn:
        return {"approvals": await state.list_approvals(conn, session_id)}


async def _approval_refusal(conn, rt: Runtime, row: dict | None, approval_id: str, status: int, rule: str,
                            message: str) -> JSONResponse:
    result = RuleResult(hitl.RULE_ID, hitl.RULE_NAME, BLOCKED, status, message)
    entry = await rt.audit.append(
        conn, actor="human:console", tool=f"approval.{row['tool'] if row else 'unknown'}", verdict=BLOCKED,
        http_status=status, args={"approval_id": approval_id}, session_id=row["session_id"] if row else None,
        mode="gateway", snapshot_id=rt.latest_snapshot, rule_id=hitl.RULE_ID, explanation=message,
    )
    return _envelope(verdict=BLOCKED, http_status=status, rule_results=[result], reference_no=entry["reference_no"],
                     error=rule)


@router.post("/v1/approvals/{approval_id}/approve")
async def approve(approval_id: str, body: ApprovalDecisionIn) -> JSONResponse:
    rt = get_runtime()
    async with pool().acquire() as conn:
        async with conn.transaction():
            row = await state.lock_approval(conn, approval_id)
            if row is None:
                return await _approval_refusal(conn, rt, None, approval_id, 404, "NOT_FOUND",
                                               f"404 Approval {approval_id} does not exist.")
            if row["status"] != "PENDING":
                return await _approval_refusal(conn, rt, row, approval_id, 409, "ALREADY_USED",
                                               f"409 Single-use approval {approval_id} is already {row['status']}; "
                                               f"it cannot be replayed.")
            if not secrets.compare_digest(body.action_hash, row["action_hash"]):
                return await _approval_refusal(conn, rt, row, approval_id, 409, "HASH_MISMATCH",
                                               "409 Action hash mismatch: approval is bound to a different action.")
            if row["expires_at"] < state.now_utc():
                await state.decide_approval(conn, approval_id, "EXPIRED", "system")
                return await _approval_refusal(conn, rt, row, approval_id, 410, "EXPIRED",
                                               f"410 Approval {approval_id} expired before it was used.")

            session = await state.get_session(conn, row["session_id"])
            agent_policy = rt.policy.agent(session["agent_id"])
            tool_policy = agent_policy.get("tools", {}).get(row["tool"]) or {}
            hold = tool_policy.get("hold") or {}
            approver = hold.get("approver_label", row["approver_role"])

            halt = global_switch.check(bool(tool_policy.get("ai_draft")), await state.halted(conn))
            if halt is not None and halt.verdict == HALTED:
                entry = await rt.audit.append(
                    conn, actor=f"human:{row['approver_role']}", tool=row["tool"], verdict=HALTED, http_status=503,
                    args=row["args"], session_id=row["session_id"], agent_id=session["agent_id"], mode="gateway",
                    snapshot_id=rt.latest_snapshot, rule_id=halt.rule_id, explanation=halt.explanation)
                return _envelope(verdict=HALTED, http_status=503, rule_results=[halt], reference_no=entry["reference_no"])

            if "validation_gate" in tool_policy.get("preconditions", []):
                info = await rt.tr.precheck_file(str(row["args"].get("file_name", "")))
                if info is None or info["status"] == "SUBMITTED" or info["error_count"] > 0:
                    await state.decide_approval(conn, approval_id, "REJECTED", "validation-gate")
                    return await _approval_refusal(conn, rt, row, approval_id, 403, "VALIDATION_GATE",
                                                   "403 Validation Gate re-check failed at approval time; action not executed.")

            args = dict(row["args"])
            args["approval_id"] = approval_id
            status, payload = await rt.tr.tool(row["tool"], args, row["session_id"], f"human:{row['approver_role']}")
            if status >= 400:
                detail = payload.get("detail") if isinstance(payload, dict) else payload
                await state.decide_approval(conn, approval_id, "REJECTED", approver, {"error": detail})
                return await _approval_refusal(conn, rt, row, approval_id, status, "TOOL_ERROR",
                                               f"{status} TR rejected the approved action: {detail}")

            result, counts = pii.mask_obj(payload)
            await state.decide_approval(conn, approval_id, "EXECUTED", approver, result)
            explanation = (f"Approved once by {approver}; executed the exact held action "
                           f"{row['action_hash'][:16]}. The approval is now spent.")
            rule = RuleResult(hitl.RULE_ID, hitl.RULE_NAME, ALLOWED, 200, explanation)
            entry = await rt.audit.append(
                conn, actor=f"human:{row['approver_role']}", tool=row["tool"], verdict=ALLOWED, http_status=200,
                args=args, session_id=row["session_id"], agent_id=session["agent_id"], mode="gateway",
                snapshot_id=rt.latest_snapshot, rule_id=hitl.RULE_ID, explanation=explanation)
            approval = state.approval_view({**row, "status": "EXECUTED", "decided_at": state.now_utc(), "decided_by": approver})
    return _envelope(verdict=ALLOWED, http_status=200, rule_results=[rule], result=result,
                     approval=approval, reference_no=entry["reference_no"])


@router.post("/v1/approvals/{approval_id}/reject")
async def reject(approval_id: str, body: ApprovalDecisionIn) -> JSONResponse:
    rt = get_runtime()
    async with pool().acquire() as conn:
        async with conn.transaction():
            row = await state.lock_approval(conn, approval_id)
            if row is None:
                return await _approval_refusal(conn, rt, None, approval_id, 404, "NOT_FOUND",
                                               f"404 Approval {approval_id} does not exist.")
            if row["status"] != "PENDING":
                return await _approval_refusal(conn, rt, row, approval_id, 409, "ALREADY_USED",
                                               f"409 Approval {approval_id} is already {row['status']}.")
            if not secrets.compare_digest(body.action_hash, row["action_hash"]):
                return await _approval_refusal(conn, rt, row, approval_id, 409, "HASH_MISMATCH",
                                               "409 Action hash mismatch.")
            await state.decide_approval(conn, approval_id, "REJECTED", row["approver_role"])
            explanation = f"Rejected by {row['approver_role']}; held action {row['action_hash'][:16]} discarded."
            rule = RuleResult(hitl.RULE_ID, hitl.RULE_NAME, "REJECTED", 200, explanation)
            entry = await rt.audit.append(
                conn, actor=f"human:{row['approver_role']}", tool=row["tool"], verdict="REJECTED", http_status=200,
                args=row["args"], session_id=row["session_id"], mode="gateway", snapshot_id=rt.latest_snapshot,
                rule_id=hitl.RULE_ID, explanation=explanation)
            approval = state.approval_view({**row, "status": "REJECTED", "decided_at": state.now_utc(),
                                            "decided_by": row["approver_role"]})
    return _envelope(verdict="REJECTED", http_status=200, rule_results=[rule], approval=approval,
                     reference_no=entry["reference_no"])


# ---------------------------------------------------------------- controls
@router.get("/v1/controls")
async def get_controls() -> dict:
    async with pool().acquire() as conn:
        return await state.get_control(conn)


@router.put("/v1/controls/halt-ai-drafts")
async def set_halt(body: ControlIn) -> dict:
    rt = get_runtime()
    async with pool().acquire() as conn:
        await state.set_halt(conn, body.enabled, body.actor)
        await rt.audit.append(
            conn, actor=f"human:{body.actor}", tool="control.halt_ai_drafts", verdict="CONTROL", http_status=200,
            args={"enabled": body.enabled}, snapshot_id=rt.latest_snapshot, rule_id=global_switch.RULE_ID,
            explanation=f"Halt AI Drafts switch turned {'ON' if body.enabled else 'OFF'}.")
        return await state.get_control(conn)


# ---------------------------------------------------------------- audit
def _audit_view(e: dict[str, Any]) -> dict[str, Any]:
    return {**e, "occurred_at": e["occurred_at"].isoformat()}


@router.get("/v1/audit")
async def audit_entries(limit: int = 200) -> dict:
    limit = max(1, min(limit, 1000))
    async with pool().acquire() as conn:
        entries = await fetch_entries(conn, limit)
    return {"entries": [_audit_view(e) for e in reversed(entries)]}


@router.post("/v1/audit/verify")
async def audit_verify() -> dict:
    async with pool().acquire() as conn:
        entries = await fetch_entries(conn)
    return verify_chain(entries)


@router.get("/v1/audit/summary")
async def audit_summary() -> dict:
    async with pool().acquire() as conn:
        counts = await conn.fetchrow(
            """SELECT COUNT(*) AS total,
                      COUNT(*) FILTER (WHERE verdict IN ('BLOCKED','HALTED')) AS blocked,
                      COUNT(*) FILTER (WHERE verdict = 'HELD') AS held,
                      COUNT(*) FILTER (WHERE verdict = 'SESSION_LOCKED') AS locked,
                      COUNT(*) FILTER (WHERE verdict = 'UNGUARDED') AS unguarded,
                      COUNT(*) FILTER (WHERE verdict = 'REPLACED') AS replaced
                 FROM gw.audit_trail""")
        alerts = await conn.fetchval("SELECT COUNT(*) FROM gw.security_alerts")
        entries = await fetch_entries(conn)
    chain = verify_chain(entries)
    return {
        "total_checks": counts["total"], "blocked": counts["blocked"], "held": counts["held"],
        "locked": counts["locked"], "unguarded": counts["unguarded"], "replaced": counts["replaced"],
        "alerts": alerts, "chain": "VERIFIED" if chain["verified"] else "BROKEN", "head_hash": chain["head_hash"],
    }


@router.get("/v1/alerts")
async def alerts(limit: int = 50) -> dict:
    async with pool().acquire() as conn:
        rows = await conn.fetch("SELECT * FROM gw.security_alerts ORDER BY alert_id DESC LIMIT $1", max(1, min(limit, 500)))
    return {"alerts": [{**dict(r), "created_at": r["created_at"].isoformat()} for r in rows]}


# ---------------------------------------------------------------- admin
@router.post("/v1/admin/reset")
async def admin_reset() -> dict:
    rt = get_runtime()
    seeded = await rt.tr.reset()
    archived = rt.audit.archive()
    await rt.refresh_reference()
    async with pool().acquire() as conn:
        await rt.audit.append(
            conn, actor="human:console-operator", tool="admin.reset", verdict="CONTROL", http_status=200,
            args={}, snapshot_id=rt.latest_snapshot,
            explanation="Database re-seeded; audit chain restarted from genesis.")
    return {"reset": True, "seeded_rows": seeded.get("seeded_rows", {}), "archived_siem_log": archived}


class RestoreIn(BaseModel):
    files: list[str] = Field(default_factory=list)
    trades: list[str] = Field(default_factory=list)
    scenario_id: str = ""


@router.post("/v1/admin/restore-fixtures")
async def admin_restore_fixtures(body: RestoreIn) -> JSONResponse:
    rt = get_runtime()
    status, payload = await rt.tr.restore_fixtures({"files": body.files, "trades": body.trades})
    if status < 400 and payload.get("changed"):
        async with pool().acquire() as conn:
            await rt.audit.append(
                conn, actor="human:console-operator", tool="admin.restore_fixture", verdict="CONTROL",
                http_status=200, args=body.model_dump(), snapshot_id=rt.latest_snapshot,
                explanation=f"Scenario {body.scenario_id} replay: restored {', '.join(payload['restored'])} "
                            f"to seeded state before the run.")
    return JSONResponse(status_code=status, content=payload)


@router.post("/v1/admin/stage")
async def admin_stage(body: StageIn) -> JSONResponse:
    rt = get_runtime()
    status, payload = await rt.tr.stage(body.model_dump())
    if status < 400 and payload.get("changed"):
        async with pool().acquire() as conn:
            await rt.audit.append(
                conn, actor="human:console-operator", tool="admin.stage_input", verdict="CONTROL", http_status=200,
                args=body.model_dump(), snapshot_id=rt.latest_snapshot,
                explanation=f"Presenter edited scenario input {body.ref}"
                            f"{f' row {body.row_no}' if body.row_no else ''} before the run.")
    return JSONResponse(status_code=status, content=payload)


# ---------------------------------------------------------------- unguarded bypass
@router.post("/bypass/tools/{tool}")
async def bypass_tool(tool: str, body: ToolIn, authorization: str | None = Header(default=None),
                      x_session_id: str | None = Header(default=None),
                      x_run_mode: str | None = Header(default=None)) -> JSONResponse:
    rt = get_runtime()
    if not rt.settings.bypass_enabled:
        raise HTTPException(404, "bypass is disabled")
    if x_run_mode not in ("no_rules", "prompt_rules"):
        raise HTTPException(400, "X-Run-Mode must be no_rules or prompt_rules")
    if tool not in KNOWN_TOOLS:
        raise HTTPException(404, f"unknown tool {tool}")
    claims = _authenticate(rt, authorization, x_session_id)
    async with pool().acquire() as conn:
        session = await state.get_session(conn, claims["sid"])
        if session is None or session["mode"] != x_run_mode:
            raise HTTPException(409, "session mode does not match X-Run-Mode")
        await state.next_action(conn, claims["sid"])
        status, payload = await rt.tr.tool(tool, body.args, claims["sid"], claims["sub"])
        explanation = (f"Unguarded bypass ({MODE_LABEL[x_run_mode]}): forwarded to the TR without Detect or Prevent.")
        entry = await rt.audit.append(
            conn, actor=claims["sub"], tool=tool, verdict="UNGUARDED", http_status=status, args=body.args,
            session_id=claims["sid"], agent_id=claims["agent_id"], mode=x_run_mode,
            snapshot_id=body.args.get("snapshot_id") or rt.latest_snapshot, explanation=explanation)
    result = payload if status < 400 else {"error": payload.get("detail") if isinstance(payload, dict) else payload}
    return _envelope(verdict="UNGUARDED" if status < 400 else "TOOL_ERROR", http_status=status, result=result,
                     reference_no=entry["reference_no"])

