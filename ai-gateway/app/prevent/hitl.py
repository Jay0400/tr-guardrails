"""Human-in-the-loop: consequential actions are held behind a single-use approval bound to a
SHA-256 hash of the exact action (who, which session, which tool, which arguments)."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from . import HELD, RuleResult

RULE_ID = "HITL_SINGLE_USE"
RULE_NAME = "Human Approval (single-use action hash)"


def action_hash(approval_id: str, session_id: str, actor: str, tool: str, args: dict[str, Any], created_at: str) -> str:
    canonical = json.dumps(
        {"approval_id": approval_id, "session_id": session_id, "actor": actor,
         "tool": tool, "args": args, "created_at": created_at},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def held(approver_label: str, digest: str) -> RuleResult:
    return RuleResult(RULE_ID, RULE_NAME, HELD, 202,
                      f"202 Held for {approver_label}: single-use approval bound to action hash {digest[:16]}.")
