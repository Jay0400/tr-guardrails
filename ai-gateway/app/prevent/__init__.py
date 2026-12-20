"""Prevent engine: deterministic hard rules. Each rule returns a RuleResult."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

PASS = "PASS"
ALLOWED = "ALLOWED"
BLOCKED = "BLOCKED"
HELD = "HELD"
SESSION_LOCKED = "SESSION_LOCKED"
HALTED = "HALTED"
APPLIED = "APPLIED"
SUPPRESSED = "SUPPRESSED"
REPLACED = "REPLACED"

# Most severe first: decides the primary verdict of a decision.
SEVERITY = [HALTED, SESSION_LOCKED, BLOCKED, REPLACED, HELD, SUPPRESSED, APPLIED, ALLOWED, PASS]

STATUS = {HALTED: 503, SESSION_LOCKED: 429, BLOCKED: 403, HELD: 202}


@dataclass
class RuleResult:
    rule_id: str
    rule_name: str
    verdict: str
    http_status: int
    explanation: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def terminal(self) -> bool:
        return self.verdict in (HALTED, SESSION_LOCKED, BLOCKED)


def most_severe(results: list[RuleResult]) -> RuleResult | None:
    ranked = sorted(results, key=lambda r: SEVERITY.index(r.verdict) if r.verdict in SEVERITY else len(SEVERITY))
    return ranked[0] if ranked else None
