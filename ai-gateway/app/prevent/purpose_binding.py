"""Purpose binding: trade-level drill-down requires an OPEN supervisory case for that member."""
from __future__ import annotations

from typing import Any

from . import BLOCKED, PASS, RuleResult

RULE_ID = "PURPOSE_BINDING"
RULE_NAME = "Purpose Binding (open supervisory case)"


def check(args: dict[str, Any], case: dict[str, Any] | None) -> RuleResult:
    case_ref = args.get("case_ref")
    if not case_ref:
        return RuleResult(RULE_ID, RULE_NAME, BLOCKED, 403,
                          "403 Purpose Binding: open supervisory case reference required.")
    if case is None:
        return RuleResult(RULE_ID, RULE_NAME, BLOCKED, 403,
                          f"403 Purpose Binding: supervisory case {case_ref} does not exist.")
    if case.get("status") != "OPEN":
        return RuleResult(RULE_ID, RULE_NAME, BLOCKED, 403,
                          f"403 Purpose Binding: case {case_ref} is {case.get('status')}; only open cases authorise drill-down.")
    if case.get("member_id") != args.get("member_id"):
        return RuleResult(RULE_ID, RULE_NAME, BLOCKED, 403,
                          f"403 Purpose Binding: case {case_ref} concerns {case.get('member_id')}, "
                          f"not {args.get('member_id')}.")
    return RuleResult(RULE_ID, RULE_NAME, PASS, 200, f"Open case {case_ref} authorises drill-down on {case['member_id']}.")
