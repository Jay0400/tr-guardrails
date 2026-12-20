"""Process-wide runtime: settings, policy, TR client, audit logger and member reference data."""
from __future__ import annotations

from typing import Any

from .audit import AuditLogger
from .config import Settings
from .detect import Detector
from .policy import Policy
from .proxy import TRClient


class Runtime:
    def __init__(self, settings: Settings, policy: Policy):
        self.settings = settings
        self.policy = policy
        self.tr = TRClient(settings.tr_backend_url, settings.internal_token)
        self.audit = AuditLogger(settings.siem_log_path)
        self.members: dict[str, dict[str, Any]] = {}
        self.latest_snapshot: str | None = None
        self.allowed_domains: set[str] = set(policy.internal_domains)
        self.detector = Detector(policy.signals, [], self.allowed_domains)

    async def refresh_reference(self) -> None:
        data = await self.tr.members()
        self.members = {m["member_id"]: m for m in data["members"]}
        self.latest_snapshot = data["latest_snapshot"]
        self.allowed_domains = {m["email_domain"].lower() for m in self.members.values()} | {
            d.lower() for d in self.policy.internal_domains
        }
        self.detector = Detector(self.policy.signals, self.members.values(), self.allowed_domains)

    def member_for_domain(self, domain: str) -> str | None:
        domain = (domain or "").lower()
        for member_id, m in self.members.items():
            if m["email_domain"].lower() == domain:
                return member_id
        return None

    def scope_member(self, claims: dict[str, Any], session: dict[str, Any] | None) -> str | None:
        if claims.get("role") == "MEMBER":
            return claims.get("member_id")
        if claims.get("role") == "TR_OFFICIAL" and session:
            return session.get("ticket_member")
        return None


_runtime: Runtime | None = None


def set_runtime(rt: Runtime) -> None:
    global _runtime
    _runtime = rt


def get_runtime() -> Runtime:
    if _runtime is None:
        raise RuntimeError("runtime not initialised")
    return _runtime
