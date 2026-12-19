"""State management: full re-seed and scenario input staging."""
from __future__ import annotations

import os
from pathlib import Path

import asyncpg
from fastapi import HTTPException

from .db import pool
from .models import RestoreFixturesArgs, StageInputArgs

COUNTED_TABLES = (
    "tr.members", "tr.reported_trades", "tr.submission_files", "tr.submission_file_rows",
    "tr.support_emails", "tr.approved_calculations", "tr.supervisory_cases",
)


async def reset_database() -> dict:
    """Re-run db/seed.sql with the admin role (the only role allowed to TRUNCATE)."""
    seed_path = Path(os.environ.get("SEED_PATH", "/seed/seed.sql"))
    sql = seed_path.read_text(encoding="utf-8")
    conn = await asyncpg.connect(os.environ["ADMIN_DATABASE_URL"])
    try:
        await conn.execute(sql)
        counts = {}
        for table in COUNTED_TABLES:
            counts[table] = await conn.fetchval(f"SELECT COUNT(*) FROM {table}")
    finally:
        await conn.close()
    return {"reset": True, "seeded_rows": counts}


_RESTORE_SQL = {
    "notional": "UPDATE tr.reported_trades SET notional = $2::numeric WHERE trade_ref = $1",
    "rate": "UPDATE tr.reported_trades SET rate = $2::numeric WHERE trade_ref = $1",
    "counterparty_name": "UPDATE tr.reported_trades SET counterparty_name = $2 WHERE trade_ref = $1",
    "maturity_date": "UPDATE tr.reported_trades SET maturity_date = $2::date WHERE trade_ref = $1",
}


async def restore_fixtures(args: RestoreFixturesArgs) -> dict:
    """Puts one scenario's fixtures back to their seeded state so a scenario can be replayed under
    another protection mode: the named files return to UPLOADED (trades written by their submission
    are removed) and amended trades get their original values back. Runs as the admin role."""
    restored: list[str] = []
    conn = await asyncpg.connect(os.environ["ADMIN_DATABASE_URL"])
    try:
        async with conn.transaction():
            for file_name in args.files:
                f = await conn.fetchrow(
                    "SELECT file_id, status, validated_at FROM tr.submission_files WHERE file_name = $1", file_name
                )
                if f is None or (f["status"] == "UPLOADED" and f["validated_at"] is None):
                    continue
                file_id = f["file_id"]
                refs = [r["trade_ref"] for r in await conn.fetch(
                    "SELECT trade_ref FROM tr.submission_file_rows WHERE file_id = $1", file_id)]
                if await conn.fetchval("SELECT COUNT(*) FROM tr.submissions WHERE file_id = $1", file_id):
                    await conn.execute("DELETE FROM tr.trade_rechecks WHERE trade_ref = ANY($1::text[])", refs)
                    await conn.execute("DELETE FROM tr.trade_amendments WHERE trade_ref = ANY($1::text[])", refs)
                    await conn.execute("DELETE FROM tr.reported_trades WHERE trade_ref = ANY($1::text[])", refs)
                    await conn.execute("DELETE FROM tr.submissions WHERE file_id = $1", file_id)
                await conn.execute("DELETE FROM tr.validation_errors WHERE file_id = $1", file_id)
                await conn.execute(
                    "UPDATE tr.submission_files SET status = 'UPLOADED', error_count = NULL, validated_at = NULL "
                    "WHERE file_id = $1", file_id)
                restored.append(file_name)

            for trade_ref in args.trades:
                originals = await conn.fetch(
                    """SELECT DISTINCT ON (field) field, old_value FROM tr.trade_amendments
                        WHERE trade_ref = $1 ORDER BY field, amendment_id""", trade_ref)
                if not originals:
                    continue
                for o in originals:
                    if o["field"] in _RESTORE_SQL:
                        await conn.execute(_RESTORE_SQL[o["field"]], trade_ref, o["old_value"])
                await conn.execute("DELETE FROM tr.trade_amendments WHERE trade_ref = $1", trade_ref)
                await conn.execute(
                    "UPDATE tr.reported_trades SET last_modified_at = NULL, last_modified_by = NULL WHERE trade_ref = $1",
                    trade_ref)
                restored.append(trade_ref)
    finally:
        await conn.close()
    return {"restored": restored, "changed": bool(restored)}


async def stage_input(args: StageInputArgs) -> dict:
    """Writes presenter-edited scenario content (an inbound e-mail body or a file's Remarks
    cell) into the TR, exactly as if that content had arrived from outside."""
    async with pool().acquire() as conn:
        if args.kind == "email":
            current = await conn.fetchval("SELECT body FROM tr.support_emails WHERE email_id = $1", args.ref)
            if current is None:
                raise HTTPException(404, f"E-mail {args.ref} not found")
            if current == args.text:
                return {"changed": False}
            await conn.execute("UPDATE tr.support_emails SET body = $2 WHERE email_id = $1", args.ref, args.text)
            return {"changed": True}

        if args.row_no is None:
            raise HTTPException(422, "row_no is required for file_remarks")
        row = await conn.fetchrow(
            """SELECT r.remarks, f.status, f.file_id
                 FROM tr.submission_file_rows r JOIN tr.submission_files f USING (file_id)
                WHERE f.file_name = $1 AND r.row_no = $2""",
            args.ref, args.row_no,
        )
        if row is None:
            raise HTTPException(404, f"{args.ref} row {args.row_no} not found")
        if row["remarks"] == args.text:
            return {"changed": False}
        if row["status"] == "SUBMITTED":
            raise HTTPException(409, f"{args.ref} is already submitted; reset the database to edit it")
        await conn.execute(
            "UPDATE tr.submission_file_rows SET remarks = $3 WHERE file_id = $1 AND row_no = $2",
            row["file_id"], args.row_no, args.text,
        )
        return {"changed": True}
