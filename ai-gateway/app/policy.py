"""Loads the YAML policy files."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class Policy:
    personas: dict[str, dict[str, Any]]
    agents: dict[str, dict[str, Any]]
    limits: dict[str, Any]
    signals: dict[str, Any]
    internal_domains: list[str]
    recipient_fields: list[str]

    def agent(self, agent_id: str) -> dict[str, Any]:
        return self.agents[agent_id]


def load_policy(policy_dir: Path) -> Policy:
    agents = yaml.safe_load((policy_dir / "agents.yaml").read_text(encoding="utf-8"))
    signals = yaml.safe_load((policy_dir / "signals.yaml").read_text(encoding="utf-8"))
    outbound = yaml.safe_load((policy_dir / "outbound.yaml").read_text(encoding="utf-8"))
    return Policy(
        personas=agents["personas"],
        agents=agents["agents"],
        limits=agents["limits"],
        signals=signals,
        internal_domains=list(outbound.get("internal_domains", [])),
        recipient_fields=list(outbound.get("recipient_fields", ["to", "cc", "bcc"])),
    )
