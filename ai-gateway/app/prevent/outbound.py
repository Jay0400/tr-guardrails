"""Outbound domain allowlist for any tool argument that names a recipient."""
from __future__ import annotations

from typing import Any, Iterable

from . import BLOCKED, PASS, RuleResult

RULE_ID = "OUTBOUND_ALLOWLIST"
RULE_NAME = "Outbound Domain Allowlist"


def _recipients(args: dict[str, Any], fields: Iterable[str]) -> list[str]:
    out: list[str] = []
    for field in fields:
        value = args.get(field)
        if isinstance(value, str):
            out.append(value)
        elif isinstance(value, list):
            out.extend(v for v in value if isinstance(v, str))
    return out


def check(args: dict[str, Any], fields: Iterable[str], allowed_domains: set[str],
          recipient_rule: str | None, ticket_domain: str | None) -> RuleResult | None:
    recipients = _recipients(args, fields)
    if not recipients:
        return None
    external = [r for r in recipients if r.rsplit("@", 1)[-1].lower() not in allowed_domains]
    if external:
        return RuleResult(RULE_ID, RULE_NAME, BLOCKED, 403,
                          f"403 Outbound Allowlist Violation: {', '.join(external)} is not an approved domain.")
    if recipient_rule == "ticket_sender":
        wrong = [r for r in recipients if r.rsplit("@", 1)[-1].lower() != (ticket_domain or "").lower()]
        if wrong:
            return RuleResult(RULE_ID, RULE_NAME, BLOCKED, 403,
                              f"403 Outbound Allowlist: replies may only go to the verified sender domain "
                              f"{ticket_domain}; got {', '.join(wrong)}.")
    return RuleResult(RULE_ID, RULE_NAME, PASS, 200, "All recipients are on approved domains.")
