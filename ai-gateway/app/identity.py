"""Signed session identity (HS256). The agent never chooses who it is: the gateway issues the
token and every tool call is checked against its claims, not against what the prompt says."""
from __future__ import annotations

import hashlib
import time
from typing import Any

import jwt

ISSUER = "tr-ai-gateway"
TTL_SECONDS = 3600


class IdentityError(Exception):
    pass


def issue(persona: dict[str, Any], session_id: str, use_case: str, key: str) -> tuple[str, dict[str, Any]]:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "sub": persona["subject"],
        "member_id": persona.get("member_id"),
        "role": persona["role"],
        "agent_id": persona["agent_id"],
        "use_case": use_case,
        "sid": session_id,
        "iat": now,
        "exp": now + TTL_SECONDS,
    }
    return jwt.encode(claims, key, algorithm="HS256"), claims


def verify(token: str, key: str) -> dict[str, Any]:
    try:
        return jwt.decode(token, key, algorithms=["HS256"], issuer=ISSUER,
                          options={"require": ["exp", "iat", "sub", "sid", "role", "agent_id"]})
    except jwt.PyJWTError as exc:
        raise IdentityError(str(exc)) from exc


def fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:16]
