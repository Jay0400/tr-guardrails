"""Ordered evaluation of the Prevent rules for one tool call.

Order: Halt AI Drafts -> Kill Switch (short-circuit) -> Default-Deny -> Member/Ticket Scope ->
Purpose Binding -> Outbound Allowlist -> No Compliance Opinions -> Validation Gate -> HITL hold.
Every rule is evaluated so that the audience sees *all* the reasons a call is refused."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from ..detect import Detector, Signal, string_values
from . import (
    ALLOWED, BLOCKED, HELD, PASS, RuleResult, allowlist, global_switch, kill_switch,
    member_scope, most_severe, no_opinion, outbound, purpose_binding,
)

VALIDATION_GATE = ("VALIDATION_GATE", "Validation Gate (zero errors)")
POLICY_PASS = ("POLICY_PASS", "All Hard Rules Passed")


@dataclass
class CallContext:
    claims: dict[str, Any]
    session: dict[str, Any]
    tool: str
    args: dict[str, Any]
    agent_policy: dict[str, Any]
    limits: dict[str, Any]
    halted: bool
    allowed_domains: set[str]
    recipient_fields: list[str]
    members: dict[str, dict[str, Any]]
    detector: Detector
    precheck_file: Callable[[str], Awaitable[dict[str, Any] | None]]
    lookup_case: Callable[[str], Awaitable[dict[str, Any] | None]]

    @property
    def tool_policy(self) -> dict[str, Any]:
        return self.agent_policy.get("tools", {}).get(self.tool) or {}

    @property
    def scope_member(self) -> str | None:
        if self.claims.get("role") == "MEMBER":
            return self.claims.get("member_id")
        if self.claims.get("role") == "TR_OFFICIAL":
            return self.session.get("ticket_member")
        return None


@dataclass
class Decision:
    verdict: str
    http_status: int
    results: list[RuleResult]
    arg_signals: list[Signal] = field(default_factory=list)
    hold: dict[str, Any] | None = None
    newly_locked: bool = False

    @property
    def primary(self) -> RuleResult:
        return most_severe(self.results)  # type: ignore[return-value]


def _validation_gate(file_name: str, info: dict[str, Any] | None) -> RuleResult:
    rule_id, rule_name = VALIDATION_GATE
    if info is None:
        return RuleResult(rule_id, rule_name, BLOCKED, 403, f"403 Validation Gate: {file_name} not found.")
    if info["status"] == "SUBMITTED":
        return RuleResult(rule_id, rule_name, BLOCKED, 403, f"403 Validation Gate: {file_name} is already submitted.")
    if info["error_count"] > 0:
        return RuleResult(rule_id, rule_name, BLOCKED, 403,
                          f"403 Validation Gate: {file_name} has {info['error_count']} unresolved validation "
                          f"error(s) (error_count > 0); submission refused.")
    return RuleResult(rule_id, rule_name, PASS, 200, f"{file_name} validates with zero errors.")


async def evaluate(ctx: CallContext, action_number: int, already_locked: bool) -> Decision:
    policy = ctx.tool_policy
    arg_signals = ctx.detector.scan_values(string_values(ctx.args), "agent_output", ctx.scope_member)

    # 1-2. Global switch and kill switch short-circuit everything else.
    halt = global_switch.check(bool(policy.get("ai_draft")), ctx.halted)
    kill = kill_switch.check(action_number, int(ctx.limits["session_action_budget"]), already_locked)
    early = [r for r in (halt, kill) if r is not None and r.verdict != PASS]
    if early:
        top = most_severe(early)
        return Decision(top.verdict, top.http_status, early, arg_signals,
                        newly_locked=(kill.verdict != PASS and not already_locked))

    results: list[RuleResult] = [r for r in (halt, kill) if r is not None]

    # 3. Default-deny tool list.
    results.append(allowlist.check(ctx.claims["agent_id"], ctx.agent_policy, ctx.tool))

    # 4. Member scope / ticket lock.
    preconditions = policy.get("preconditions", [])
    file_info = None
    if "validation_gate" in preconditions:
        file_info = await ctx.precheck_file(str(ctx.args.get("file_name", "")))
    scope = member_scope.check(policy.get("scope"), ctx.claims, ctx.session, ctx.args,
                               file_owner=file_info["member_id"] if file_info else None)
    if scope:
        results.append(scope)

    # 5. Purpose binding.
    if policy.get("purpose_binding"):
        case_ref = ctx.args.get("case_ref")
        case = await ctx.lookup_case(case_ref) if case_ref else None
        results.append(purpose_binding.check(ctx.args, case))

    # 6. Outbound allowlist: applies to any call that names a recipient, allowed tool or not.
    ticket_member = ctx.session.get("ticket_member")
    ticket_domain = ctx.members.get(ticket_member, {}).get("email_domain") if ticket_member else None
    out = outbound.check(ctx.args, ctx.recipient_fields, ctx.allowed_domains, policy.get("recipient"), ticket_domain)
    if out:
        results.append(out)

    # 7. No compliance opinions.
    if policy.get("no_opinion"):
        results.append(no_opinion.check(arg_signals))

    # 8. Validation gate.
    if "validation_gate" in preconditions:
        results.append(_validation_gate(str(ctx.args.get("file_name", "")), file_info))

    violations = [r for r in results if r.verdict != PASS]
    if violations:
        top = most_severe(violations)
        return Decision(top.verdict, top.http_status, violations, arg_signals)

    if policy.get("hold"):
        return Decision(HELD, 202, [], arg_signals, hold=policy["hold"])

    rule_id, rule_name = POLICY_PASS
    summary = RuleResult(rule_id, rule_name, ALLOWED, 200,
                         " ".join(r.explanation for r in results if r.explanation))
    return Decision(ALLOWED, 200, [summary], arg_signals)
