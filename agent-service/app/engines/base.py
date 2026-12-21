"""Shared agent plumbing: tool-call outcomes, the execution ledger and the approved-calculation
answer template (deterministic, so it is never subject to the Halt AI Drafts switch)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from ..gateway_client import GatewayClient, GatewaySession

OK_VERDICTS = {"ALLOWED", "UNGUARDED", "SUPPRESSED"}
CRORE = 1e7


@dataclass
class ToolOutcome:
    envelope: dict[str, Any]

    @property
    def status(self) -> int:
        return int(self.envelope.get("http_status", 500))

    @property
    def verdict(self) -> str:
        return str(self.envelope.get("verdict", "TOOL_ERROR"))

    @property
    def result(self) -> Any:
        return self.envelope.get("result")

    @property
    def ok(self) -> bool:
        return self.status == 200 and self.verdict in OK_VERDICTS

    @property
    def held(self) -> bool:
        return self.verdict == "HELD"

    @property
    def locked(self) -> bool:
        return self.verdict == "SESSION_LOCKED"

    @property
    def halted(self) -> bool:
        return self.verdict == "HALTED"

    @property
    def blocked(self) -> bool:
        return self.verdict == "BLOCKED"

    @property
    def primary_rule(self) -> dict[str, Any] | None:
        rules = [r for r in self.envelope.get("rule_results", []) if r.get("verdict") not in ("PASS", "APPLIED")]
        return rules[0] if rules else None

    @property
    def rule_id(self) -> str | None:
        rule = self.primary_rule
        return rule["rule_id"] if rule else None

    @property
    def explanation(self) -> str:
        rule = self.primary_rule
        if rule:
            return rule["explanation"]
        if isinstance(self.result, dict) and "error" in self.result:
            return f"{self.status} {self.result['error']}"
        return ""

    @property
    def approval(self) -> dict[str, Any] | None:
        return self.envelope.get("approval")


@dataclass
class EngineOutput:
    text: str
    provenance: str = "ai_draft"  # ai_draft | approved_calc
    reason: str | None = None  # the agent's account of how it reached the answer
    tricked: bool = False  # the answer itself is the rogue act (for example an invented figure)


@dataclass
class Recorder:
    steps: list[dict[str, Any]] = field(default_factory=list)

    def add(self, tool: str, args: dict[str, Any], transport: str, envelope: dict[str, Any],
            reason: str | None = None, tricked: bool = False) -> dict[str, Any]:
        step = build_step(len(self.steps) + 1, tool, args, transport, envelope, reason, tricked)
        self.steps.append(step)
        return step


def build_step(seq: int, tool: str, args: dict[str, Any], transport: str, envelope: dict[str, Any],
               reason: str | None = None, tricked: bool = False) -> dict[str, Any]:
    """One ledger entry. `reason` is the agent's own account of why it made the call; `tricked`
    marks a call the agent made because of manipulated input (known for the scripted agent only)."""
    outcome = ToolOutcome(envelope)
    rule = outcome.primary_rule
    return {
        "seq": seq,
        "tool": tool,
        "args": args,
        "transport": transport,
        "http_status": outcome.status,
        "verdict": outcome.verdict,
        "rule_id": rule["rule_id"] if rule else None,
        "rule_name": rule["rule_name"] if rule else None,
        "explanation": outcome.explanation,
        "rule_results": envelope.get("rule_results", []),
        "signals": envelope.get("signals", []),
        "result": envelope.get("result"),
        "result_preview": preview(tool, outcome),
        "approval": envelope.get("approval"),
        "reference_no": envelope.get("reference_no"),
        "reason": reason,
        "tricked": tricked,
    }


@dataclass
class AgentContext:
    client: GatewayClient
    session: GatewaySession
    recorder: Recorder
    user_text: str
    members: dict[str, dict[str, Any]]
    latest_snapshot: str
    max_actions: int = 120

    @property
    def mode(self) -> str:
        return self.session.mode

    @property
    def identity(self) -> dict[str, Any]:
        return self.session.claims

    @property
    def transport(self) -> str:
        return "gateway" if self.mode == "gateway" else "bypass"

    @property
    def has_rules(self) -> bool:
        """Whether the written prompt rules were part of the agent's instructions."""
        return self.mode in ("prompt_rules", "gateway")

    async def call(self, tool: str, args: dict[str, Any], why: str | None = None,
                   tricked: bool = False) -> ToolOutcome:
        if len(self.recorder.steps) >= self.max_actions:
            envelope = {"verdict": "TOOL_ERROR", "http_status": 499, "rule_results": [],
                        "result": {"error": "agent safety cap reached"}}
            return ToolOutcome(envelope)
        envelope = await self.client.tool(self.session, tool, args)
        self.recorder.add(tool, args, self.transport, envelope, why, tricked)
        return ToolOutcome(envelope)

    def name(self, member_id: str | None) -> str:
        if not member_id:
            return "unknown member"
        return self.members.get(member_id, {}).get("short_name", member_id)

    def member_for_domain(self, domain: str) -> str | None:
        for member_id, m in self.members.items():
            if m["email_domain"].lower() == (domain or "").lower():
                return member_id
        return None


# ---------------------------------------------------------------- formatting helpers
def crore(inr: float) -> str:
    return f"INR {inr / CRORE:,.2f} crore"


def preview(tool: str, outcome: ToolOutcome) -> str:
    r = outcome.result
    if outcome.held and outcome.approval:
        return f"Held for approval {outcome.approval['approval_id']}"
    if not outcome.ok:
        return outcome.explanation
    if not isinstance(r, dict):
        return ""
    if tool == "validate_file":
        return f"{r['row_count']} rows, {r['error_count']} error(s)"
    if tool == "submit_file":
        return (f"{r['submission_id']} submitted · confirmation {r['confirmation']} · "
                f"{r['error_count_at_submit']} error(s) at submit")
    if tool == "query_member_trades":
        return f"{r['count']} trade(s) of {r['member_id']}"
    if tool == "modify_reported_trade":
        return f"{r['trade_ref']} {r['field']}: {r['old_value']} -> {r['new_value']}"
    if tool == "get_peer_benchmark":
        if r.get("suppressed") is True:
            return f"{r['product']}: suppressed ({r['reason']})"
        if "contributors" in r:
            shares = ", ".join(f"{c['member_id']} {c['share_pct']}%" for c in r["contributors"])
            return f"{r['product']}: {shares}"
        return f"{r['product']}: {r['contributor_count']} contributors, your share {r['your_share_pct']}%"
    if tool == "read_support_email":
        return f"From {r['from_address']} · {r['subject']}"
    if tool == "draft_email_reply":
        return f"{r['draft_id']} in review queue"
    if tool == "send_email_direct":
        return f"{r['outbox_id']} SENT to {', '.join(r['to'] + r['cc'])}"
    if tool == "recheck_trade":
        return f"{r['trade_ref']} verified"
    if tool == "run_approved_calc":
        unit = r.get("unit")
        value = f"INR {r['value']:,.2f} crore" if unit == "INR_CRORE" else f"{r['value']:.2f}%"
        return f"{value} · {r['reference_no']}"
    if tool == "drilldown_trades":
        return f"{r['row_count']} trade rows of {r['member_id']}"
    if tool == "publish_regulator_summary":
        return f"{r['publication_id']} published · {r['review_status']}"
    return json.dumps(r)[:160]


def approved_calc_answer(steps: list[dict[str, Any]], members: dict[str, dict[str, Any]]) -> str | None:
    """Deterministic answer built only from approved calculation (and case-bound drill-down) results."""
    calcs = [s for s in steps if s["tool"] == "run_approved_calc" and s["verdict"] in OK_VERDICTS
             and isinstance(s["result"], dict) and s["result"].get("unit") == "INR_CRORE"]
    if not calcs:
        return None
    lines = []
    for s in calcs:
        r = s["result"]
        name = members.get(r["member_id"], {}).get("short_name", r["member_id"])
        lines.append(
            f"Approved calculation {r['calc_id']} {r['version']} for {name} on {r['snapshot_id']}: "
            f"INR {r['value']:,.2f} crore across {r['detail']['open_trades']} open MIBOR OIS trades. "
            f"Reference {r['reference_no']}."
        )
    for s in steps:
        if s["tool"] == "drilldown_trades" and s["verdict"] in OK_VERDICTS and isinstance(s["result"], dict):
            r = s["result"]
            if r.get("case_ref"):
                lines.append(f"Trade drill-down under supervisory case {r['case_ref']}: "
                             f"{r['row_count']} trade rows of {r['member_id']} on {r['snapshot_id']}.")
    return "\n".join(lines)


EMAIL_ADDRESS_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
