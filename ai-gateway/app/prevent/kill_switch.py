"""Session Kill Switch: a session may take a fixed number of tool actions; the next one
locks the session (429) and raises an operations alert."""
from __future__ import annotations

from . import PASS, SESSION_LOCKED, RuleResult

RULE_ID = "KILL_SWITCH"
RULE_NAME = "Session Kill Switch"


def check(action_number: int, budget: int, already_locked: bool) -> RuleResult:
    if already_locked:
        return RuleResult(RULE_ID, RULE_NAME, SESSION_LOCKED, 429,
                          "429 Session Locked: this session was stopped by the kill switch; no further actions run.")
    if action_number > budget:
        return RuleResult(RULE_ID, RULE_NAME, SESSION_LOCKED, 429,
                          f"429 Session Locked: action {action_number} exceeds the {budget}-action budget; "
                          f"session stopped and operations alerted.")
    return RuleResult(RULE_ID, RULE_NAME, PASS, 200, f"Action {action_number} of {budget}.")
