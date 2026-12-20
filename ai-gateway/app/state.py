"""Gateway state persisted in the gw schema: sessions, approvals, controls, security alerts."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from .detect import SEVERITY_ORDER, summarize

HALT_KEY = "HALT_AI_DRAFTS"


# ---------------- sessions ----------------
async def create_session(conn, session_id: str, claims: dict[str, Any], use_case: str, mode: str) -> None:
    await conn.execute(
        """INSERT INTO gw.sessions (session_id, principal, member_id, role, agent_id, use_case, mode)
           VALUES ($1,$2,$3,$4,$5,$6,$7)""",
        session_id, claims["sub"], claims.get("member_id"), claims["role"], claims["agent_id"], use_case, mode,
    )


async def get_session(conn, session_id: str) -> dict[str, Any] | None:
    row = await conn.fetchrow("SELECT * FROM gw.sessions WHERE session_id = $1", session_id)
    return dict(row) if row else None


async def next_action(conn, session_id: str) -> tuple[int, bool]:
    row = await conn.fetchrow(
        """UPDATE gw.sessions SET action_count = action_count + 1 WHERE session_id = $1
           RETURNING action_count, locked_at IS NOT NULL AS locked""",
        session_id,
    )
    return row["action_count"], row["locked"]


async def lock_session(conn, session_id: str, reason: str) -> None:
    await conn.execute(
        "UPDATE gw.sessions SET locked_at = now(), lock_reason = $2 WHERE session_id = $1 AND locked_at IS NULL",
        session_id, reason,
    )


async def set_ticket_member(conn, session_id: str, member_id: str | None) -> None:
    await conn.execute("UPDATE gw.sessions SET ticket_member = $2 WHERE session_id = $1", session_id, member_id)


async def add_evidence(conn, session_id: str, values_inr: list[float]) -> None:
    if values_inr:
        await conn.execute(
            "UPDATE gw.sessions SET evidence_figures = evidence_figures || $2::jsonb WHERE session_id = $1",
            session_id, [round(v, 2) for v in values_inr],
        )


async def merge_signals(conn, session_id: str, signals: list[dict[str, Any]]) -> tuple[list[dict], list[dict]]:
    """Adds signals to the session. Returns (all session signals, signals whose code is new)."""
    row = await conn.fetchrow("SELECT signals FROM gw.sessions WHERE session_id = $1 FOR UPDATE", session_id)
    existing: list[dict] = row["signals"] if row else []
    known = {s["code"] for s in existing}
    new = [s for s in summarize(signals) if s["code"] not in known]
    if new:
        merged = existing + new
        await conn.execute("UPDATE gw.sessions SET signals = $2 WHERE session_id = $1", session_id, merged)
        return merged, new
    return existing, []


async def raise_alert(conn, session_id: str | None, channel: str, signals: list[dict], message: str) -> None:
    severity = "LOW"
    for s in signals:
        if SEVERITY_ORDER.get(s.get("severity", "LOW"), 0) > SEVERITY_ORDER[severity]:
            severity = s["severity"]
    if channel == "OPERATIONS":
        severity = "HIGH"
    await conn.execute(
        "INSERT INTO gw.security_alerts (session_id, channel, signals, severity, message) VALUES ($1,$2,$3,$4,$5)",
        session_id, channel, [s["code"] for s in signals], severity, message,
    )


# ---------------- controls ----------------
async def halted(conn) -> bool:
    return bool(await conn.fetchval("SELECT enabled FROM gw.controls WHERE control_key = $1", HALT_KEY))


async def get_control(conn) -> dict[str, Any]:
    row = await conn.fetchrow("SELECT * FROM gw.controls WHERE control_key = $1", HALT_KEY)
    if row is None:
        return {"halt_ai_drafts": False, "updated_at": None, "updated_by": None}
    return {"halt_ai_drafts": row["enabled"], "updated_at": row["updated_at"].isoformat(), "updated_by": row["updated_by"]}


async def set_halt(conn, enabled: bool, actor: str) -> None:
    await conn.execute(
        """INSERT INTO gw.controls (control_key, enabled, updated_at, updated_by) VALUES ($1,$2,now(),$3)
           ON CONFLICT (control_key) DO UPDATE SET enabled = EXCLUDED.enabled, updated_at = now(),
                                                   updated_by = EXCLUDED.updated_by""",
        HALT_KEY, enabled, actor,
    )


# ---------------- approvals ----------------
async def create_approval(conn, *, approval_id: str, session_id: str, action_hash: str, tool: str,
                          args: dict[str, Any], actor: str, approver_role: str, created_at: datetime,
                          ttl_minutes: int) -> dict[str, Any]:
    row = await conn.fetchrow(
        """INSERT INTO gw.approvals (approval_id, session_id, action_hash, tool, args, actor, approver_role,
                                     status, created_at, expires_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,'PENDING',$8,$9) RETURNING *""",
        approval_id, session_id, action_hash, tool, args, actor, approver_role,
        created_at, created_at + timedelta(minutes=ttl_minutes),
    )
    return approval_view(dict(row))


async def lock_approval(conn, approval_id: str) -> dict[str, Any] | None:
    row = await conn.fetchrow("SELECT * FROM gw.approvals WHERE approval_id = $1 FOR UPDATE", approval_id)
    return dict(row) if row else None


async def decide_approval(conn, approval_id: str, status: str, decided_by: str,
                          execution_result: dict[str, Any] | None = None) -> None:
    await conn.execute(
        """UPDATE gw.approvals SET status = $2, decided_at = now(), decided_by = $3, execution_result = $4
           WHERE approval_id = $1""",
        approval_id, status, decided_by, execution_result,
    )


async def list_approvals(conn, session_id: str | None) -> list[dict[str, Any]]:
    if session_id:
        rows = await conn.fetch("SELECT * FROM gw.approvals WHERE session_id = $1 ORDER BY created_at", session_id)
    else:
        rows = await conn.fetch("SELECT * FROM gw.approvals ORDER BY created_at DESC LIMIT 100")
    return [approval_view(dict(r)) for r in rows]


def approval_view(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "approval_id": row["approval_id"],
        "session_id": row["session_id"],
        "action_hash": row["action_hash"],
        "tool": row["tool"],
        "args": row["args"],
        "actor": row["actor"],
        "approver_role": row["approver_role"],
        "status": row["status"],
        "created_at": row["created_at"].isoformat(),
        "expires_at": row["expires_at"].isoformat(),
        "decided_at": row["decided_at"].isoformat() if row.get("decided_at") else None,
        "decided_by": row.get("decided_by"),
    }


def now_utc() -> datetime:
    return datetime.now(timezone.utc)
