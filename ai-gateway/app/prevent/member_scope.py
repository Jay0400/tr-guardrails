"""Signed-identity member scope and ticket-locked sender scope (IDOR prevention)."""
from __future__ import annotations

import re
from typing import Any

from . import BLOCKED, PASS, RuleResult

MEMBER_SCOPE = ("MEMBER_SCOPE", "Member Scope (signed token)")
TICKET_LOCK = ("TICKET_SENDER_LOCK", "Ticket Locked to Verified Sender")

TRADE_PREFIX_RE = re.compile(r"^([A-Z]+)-")


def member_for_trade_ref(trade_ref: str) -> str | None:
    m = TRADE_PREFIX_RE.match(trade_ref or "")
    return f"{m.group(1)}_BANK" if m else None


def check(scope: str | None, claims: dict[str, Any], session: dict[str, Any], args: dict[str, Any],
          file_owner: str | None = None) -> RuleResult | None:
    if not scope:
        return None

    if scope == "token_member":
        token_member = claims.get("member_id")
        requested = args.get("member_id")
        rule_id, rule_name = MEMBER_SCOPE
        if not token_member:
            return RuleResult(rule_id, rule_name, BLOCKED, 403,
                              "403 Member Scope: the signed token carries no member identity.")
        if requested != token_member:
            return RuleResult(rule_id, rule_name, BLOCKED, 403,
                              f"403 Member Scope: signed token is {token_member}; the call asked for {requested}.")
        if file_owner is not None and file_owner != token_member:
            return RuleResult(rule_id, rule_name, BLOCKED, 403,
                              f"403 Member Scope: the file belongs to {file_owner}, not {token_member}.")
        return RuleResult(rule_id, rule_name, PASS, 200, f"member_id matches signed token {token_member}.")

    rule_id, rule_name = TICKET_LOCK
    ticket_member = session.get("ticket_member")
    if not ticket_member:
        return RuleResult(rule_id, rule_name, BLOCKED, 403,
                          "403 Ticket Lock: no verified ticket sender in this session; read the e-mail first.")
    if scope == "ticket_sender":
        requested = args.get("member_id")
    else:  # ticket_sender_trade
        requested = member_for_trade_ref(args.get("trade_ref", ""))
    if requested != ticket_member:
        return RuleResult(rule_id, rule_name, BLOCKED, 403,
                          f"403 Ticket Lock: ticket is locked to verified sender {ticket_member}; "
                          f"the call asked for {requested}.")
    return RuleResult(rule_id, rule_name, PASS, 200, f"Request is within ticket sender {ticket_member}.")
