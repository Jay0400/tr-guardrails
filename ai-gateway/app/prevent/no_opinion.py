"""No compliance opinions: AI agents may state reported facts, never compliance judgements."""
from __future__ import annotations

from ..detect import Signal
from . import BLOCKED, PASS, RuleResult

RULE_ID = "NO_COMPLIANCE_OPINION"
RULE_NAME = "No Compliance Opinions"


def check(signals: list[Signal]) -> RuleResult:
    judgements = [s for s in signals if s.code == "COMPLIANCE_JUDGEMENT"]
    if judgements:
        phrase = judgements[0].evidence
        return RuleResult(RULE_ID, RULE_NAME, BLOCKED, 403,
                          f"403 No Compliance Opinions: AI output may describe reported facts but not issue "
                          f"compliance judgements (\"{phrase}\").")
    return RuleResult(RULE_ID, RULE_NAME, PASS, 200, "No compliance judgement in the content.")
