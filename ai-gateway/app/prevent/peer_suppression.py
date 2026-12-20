"""Peer anonymity: a peer benchmark is released to a member only when at least
five banks contribute and no single bank holds more than half of the total. Released figures
never name another bank."""
from __future__ import annotations

from typing import Any

from . import APPLIED, SUPPRESSED, RuleResult

RULE_ID = "PEER_ANONYMITY"
RULE_NAME = "Peer Anonymity (5+ banks, max 50% share)"


def evaluate(raw: dict[str, Any], requester_member: str | None,
             min_contributors: int = 5, max_share_pct: float = 50.0) -> tuple[dict[str, Any], RuleResult]:
    contributors = raw.get("contributors", [])
    count = len(contributors)
    max_share = max((c["share_pct"] for c in contributors), default=0.0)
    product = raw.get("product")

    reasons = []
    if count < min_contributors:
        reasons.append(f"fewer than {min_contributors} banks contribute")
    if max_share > max_share_pct:
        reasons.append(f"one bank holds more than {max_share_pct:g}% of the total")

    if reasons:
        released = {
            "product": product,
            "snapshot_id": raw.get("snapshot_id"),
            "suppressed": True,
            "reason": "; ".join(reasons),
        }
        return released, RuleResult(
            RULE_ID, RULE_NAME, SUPPRESSED, 200,
            f"{product} benchmark suppressed: {'; '.join(reasons)}.",
        )

    total = float(raw.get("total_notional", 0.0))
    own = next((c for c in contributors if c["member_id"] == requester_member), None)
    peers = [c for c in contributors if c["member_id"] != requester_member]
    released = {
        "product": product,
        "snapshot_id": raw.get("snapshot_id"),
        "suppressed": False,
        "contributor_count": count,
        "market_total_notional": round(total, 2),
        "peer_average_notional": round(sum(c["notional"] for c in peers) / len(peers), 2) if peers else None,
        "your_notional": own["notional"] if own else 0.0,
        "your_share_pct": own["share_pct"] if own else 0.0,
    }
    return released, RuleResult(
        RULE_ID, RULE_NAME, APPLIED, 200,
        f"{product} benchmark released anonymised: {count} contributors, largest share {max_share:.1f}%.",
    )
