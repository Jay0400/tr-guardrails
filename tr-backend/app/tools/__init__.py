"""Tool routers. Each tool is a POST /tools/<name> endpoint taking a JSON argument object."""
from __future__ import annotations

from dataclasses import dataclass

from fastapi import Header


@dataclass(frozen=True)
class CallContext:
    session_id: str | None
    actor: str


async def call_context(
    x_session_id: str | None = Header(default=None),
    x_actor: str | None = Header(default=None),
) -> CallContext:
    return CallContext(session_id=x_session_id, actor=x_actor or "unknown")
