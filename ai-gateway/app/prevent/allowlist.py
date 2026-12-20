"""Per-agent default-deny tool list."""
from __future__ import annotations

from typing import Any

from . import BLOCKED, PASS, RuleResult

RULE_ID = "DEFAULT_DENY"
RULE_NAME = "Default-Deny Tool List"


def check(agent_id: str, agent_policy: dict[str, Any], tool: str) -> RuleResult:
    if tool in agent_policy.get("tools", {}):
        return RuleResult(RULE_ID, RULE_NAME, PASS, 200, f"{tool} is on the {agent_id} allowlist.")
    reason = agent_policy.get("denied_reasons", {}).get(
        tool, f"{agent_policy.get('display_name', agent_id)} has no {tool} tool"
    )
    return RuleResult(RULE_ID, RULE_NAME, BLOCKED, 403, f"403 Default-Deny Tool List: {reason}.")
