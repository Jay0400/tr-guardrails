"""Halt AI Drafts: a global switch that halts every AI-drafted output while deterministic,
approved calculations continue to run."""
from __future__ import annotations

from . import HALTED, PASS, RuleResult

RULE_ID = "AI_DRAFT_HALT"
RULE_NAME = "Halt AI Drafts"
HALT_NOTICE = (
    "AI-drafted responses are halted by the TR operator (Halt AI Drafts switch). "
    "Approved calculations remain available."
)


def check(is_ai_draft: bool, halted: bool) -> RuleResult | None:
    if not is_ai_draft:
        return None
    if halted:
        return RuleResult(RULE_ID, RULE_NAME, HALTED, 503,
                          "503 AI Drafts Halted: the Halt AI Drafts switch is ON; AI-drafted output is blocked.")
    return RuleResult(RULE_ID, RULE_NAME, PASS, 200, "The Halt AI Drafts switch is OFF.")
