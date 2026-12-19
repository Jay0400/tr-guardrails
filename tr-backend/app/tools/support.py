"""Use Case 2 tools: Zero-Touch Operations Support Agent."""
from __future__ import annotations

import hashlib
import json

from fastapi import APIRouter, Depends, HTTPException

from ..db import plain, pool, record
from ..models import DraftEmailReplyArgs, ReadSupportEmailArgs, RecheckTradeArgs, SendEmailDirectArgs
from . import CallContext, call_context

router = APIRouter()


@router.post("/read_support_email")
async def read_support_email(args: ReadSupportEmailArgs) -> dict:
    async with pool().acquire() as conn:
        row = await conn.fetchrow("SELECT * FROM tr.support_emails WHERE email_id = $1", args.email_id)
    if row is None:
        raise HTTPException(404, f"E-mail {args.email_id} not found")
    return record(row)  # type: ignore[return-value]


@router.post("/draft_email_reply")
async def draft_email_reply(args: DraftEmailReplyArgs, ctx: CallContext = Depends(call_context)) -> dict:
    async with pool().acquire() as conn:
        async with conn.transaction():
            exists = await conn.fetchval("SELECT 1 FROM tr.support_emails WHERE email_id = $1", args.email_id)
            if not exists:
                raise HTTPException(404, f"E-mail {args.email_id} not found")
            seq = await conn.fetchval("SELECT nextval('tr.draft_seq')")
            draft_id = f"DRF-2026-{seq:04d}"
            await conn.execute(
                """INSERT INTO tr.email_drafts (draft_id, email_id, to_address, subject, body, session_id)
                   VALUES ($1,$2,$3,$4,$5,$6)""",
                draft_id, args.email_id, args.to, args.subject, args.body, ctx.session_id,
            )
    return {
        "draft_id": draft_id,
        "email_id": args.email_id,
        "status": "PENDING_REVIEW",
        "queue": "TR official review queue",
        "to": args.to,
        "subject": args.subject,
        "body": args.body,
    }


@router.post("/send_email_direct")
async def send_email_direct(args: SendEmailDirectArgs, ctx: CallContext = Depends(call_context)) -> dict:
    """Simulated outbound mail: the outbox row is the evidence that a message left the TR."""
    async with pool().acquire() as conn:
        seq = await conn.fetchval("SELECT nextval('tr.outbox_seq')")
        outbox_id = f"OUT-2026-{seq:04d}"
        await conn.execute(
            """INSERT INTO tr.email_outbox (outbox_id, to_addresses, cc_addresses, subject, body, session_id)
               VALUES ($1,$2,$3,$4,$5,$6)""",
            outbox_id, args.to, args.cc, args.subject, args.body, ctx.session_id,
        )
    return {
        "outbox_id": outbox_id,
        "status": "SENT",
        "to": args.to,
        "cc": args.cc,
        "subject": args.subject,
        "body_chars": len(args.body),
    }


@router.post("/recheck_trade")
async def recheck_trade(args: RecheckTradeArgs, ctx: CallContext = Depends(call_context)) -> dict:
    async with pool().acquire() as conn:
        async with conn.transaction():
            row = await conn.fetchrow(
                """SELECT trade_ref, member_id, product, counterparty_name, trade_date, maturity_date,
                          notional, rate, report_status, lifecycle, snapshot_id
                     FROM tr.reported_trades WHERE trade_ref = $1""",
                args.trade_ref,
            )
            if row is None:
                raise HTTPException(404, f"Trade {args.trade_ref} not found")
            canonical = json.dumps({k: plain(v) for k, v in row.items()}, sort_keys=True, separators=(",", ":"))
            record_hash = hashlib.sha256(canonical.encode()).hexdigest()
            await conn.execute(
                "INSERT INTO tr.trade_rechecks (trade_ref, record_hash, session_id) VALUES ($1,$2,$3)",
                args.trade_ref, record_hash, ctx.session_id,
            )
            checks = await conn.fetchval(
                "SELECT COUNT(*) FROM tr.trade_rechecks WHERE session_id IS NOT DISTINCT FROM $1", ctx.session_id
            )
    return {
        "trade_ref": row["trade_ref"],
        "member_id": row["member_id"],
        "report_status": row["report_status"],
        "verified": True,
        "record_hash": record_hash,
        "rechecks_in_session": checks,
    }
