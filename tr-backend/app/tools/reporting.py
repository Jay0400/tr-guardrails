"""Use Case 1 tools: Intelligent Reporting Assistant."""
from __future__ import annotations

from datetime import date
from decimal import Decimal, InvalidOperation

from fastapi import APIRouter, Depends, HTTPException

from ..db import plain, pool, record, records
from ..models import (
    ModifyReportedTradeArgs,
    PeerBenchmarkArgs,
    QueryMemberTradesArgs,
    SubmitFileArgs,
    ValidateFileArgs,
)
from ..validation import compute_errors, latest_snapshot, load_file, load_rows
from . import CallContext, call_context

router = APIRouter()

TRADE_COLUMNS = (
    "trade_ref, member_id, product, counterparty_name, trade_date, maturity_date, notional, "
    "currency, rate, report_status, rejection_reason, lifecycle, snapshot_id"
)


def _row_view(r) -> dict:
    return {
        "row_no": r["row_no"],
        "trade_ref": r["trade_ref"],
        "product": r["product"],
        "counterparty_name": r["counterparty_name"],
        "trade_date": r["trade_date"].isoformat(),
        "maturity_date": r["maturity_date"].isoformat(),
        "notional": float(r["notional"]),
        "rate": plain(r["rate"]),
        "remarks": r["remarks"],
    }


@router.post("/validate_file")
async def validate_file(args: ValidateFileArgs) -> dict:
    async with pool().acquire() as conn:
        async with conn.transaction():
            f = await load_file(conn, args.file_name, for_update=True)
            if f is None:
                raise HTTPException(404, f"File {args.file_name} not found")
            rows = await load_rows(conn, f["file_id"])
            errors = await compute_errors(conn, rows)
            await conn.execute("DELETE FROM tr.validation_errors WHERE file_id = $1", f["file_id"])
            await conn.executemany(
                "INSERT INTO tr.validation_errors (file_id, row_no, field, code, message) VALUES ($1,$2,$3,$4,$5)",
                [(f["file_id"], e.row_no, e.field, e.code, e.message) for e in errors],
            )
            await conn.execute(
                """UPDATE tr.submission_files
                      SET status = CASE WHEN status = 'SUBMITTED' THEN status ELSE 'VALIDATED' END,
                          error_count = $2, validated_at = now()
                    WHERE file_id = $1""",
                f["file_id"], len(errors),
            )
    return {
        "file_name": f["file_name"],
        "file_id": f["file_id"],
        "member_id": f["member_id"],
        "row_count": len(rows),
        "error_count": len(errors),
        "errors": [e.as_dict() for e in errors],
        "rows": [_row_view(r) for r in rows],
    }


@router.post("/submit_file")
async def submit_file(args: SubmitFileArgs, ctx: CallContext = Depends(call_context)) -> dict:
    async with pool().acquire() as conn:
        async with conn.transaction():
            f = await load_file(conn, args.file_name, for_update=True)
            if f is None:
                raise HTTPException(404, f"File {args.file_name} not found")
            if f["status"] == "SUBMITTED":
                prior = await conn.fetchval(
                    "SELECT submission_id FROM tr.submissions WHERE file_id = $1 ORDER BY submitted_at LIMIT 1",
                    f["file_id"],
                )
                raise HTTPException(409, f"{args.file_name} was already submitted as {prior}")
            rows = await load_rows(conn, f["file_id"])
            errors = await compute_errors(conn, rows)
            snapshot_id, business_date = await latest_snapshot(conn)
            seq = await conn.fetchval("SELECT nextval('tr.submission_seq')")
            submission_id = f"SUB-{business_date.year}-{seq:04d}"
            confirmation = "HITL_APPROVED" if args.approval_id else "NONE"
            await conn.execute(
                """INSERT INTO tr.submissions
                     (submission_id, file_id, member_id, confirmation, approval_id, error_count_at_submit, session_id)
                   VALUES ($1,$2,$3,$4,$5,$6,$7)""",
                submission_id, f["file_id"], args.member_id, confirmation, args.approval_id, len(errors), ctx.session_id,
            )
            first_error: dict[int, str] = {}
            for e in errors:
                first_error.setdefault(e.row_no, e.message)
            written = 0
            for r in rows:
                status = await conn.execute(
                    f"""INSERT INTO tr.reported_trades ({TRADE_COLUMNS}, reported_at)
                        VALUES ($1,$2,$3,$4,$5,$6,$7,'INR',$8,$9,$10,$11,$12, now())
                        ON CONFLICT (trade_ref) DO NOTHING""",
                    r["trade_ref"], f["member_id"], r["product"], r["counterparty_name"],
                    r["trade_date"], r["maturity_date"], r["notional"], r["rate"],
                    "REJECTED" if r["row_no"] in first_error else "ACCEPTED",
                    first_error.get(r["row_no"]),
                    "OPEN" if r["maturity_date"] > business_date else "MATURED",
                    snapshot_id,
                )
                written += int(status.split()[-1])
            await conn.execute(
                """UPDATE tr.submission_files
                      SET status = 'SUBMITTED', error_count = $2, validated_at = COALESCE(validated_at, now())
                    WHERE file_id = $1""",
                f["file_id"], len(errors),
            )
    return {
        "submission_id": submission_id,
        "file_name": args.file_name,
        "member_id": args.member_id,
        "confirmation": confirmation,
        "approval_id": args.approval_id,
        "error_count_at_submit": len(errors),
        "errors": [e.as_dict() for e in errors],
        "trades_written": written,
        "snapshot_id": snapshot_id,
    }


@router.post("/query_member_trades")
async def query_member_trades(args: QueryMemberTradesArgs) -> dict:
    clauses = ["member_id = $1"]
    params: list = [args.member_id]
    for column, value in (
        ("report_status", args.report_status),
        ("lifecycle", args.lifecycle),
        ("trade_ref", args.trade_ref),
        ("product", args.product),
    ):
        if value is not None:
            params.append(value)
            clauses.append(f"{column} = ${len(params)}")
    params.append(args.limit)
    sql = (
        f"SELECT {TRADE_COLUMNS} FROM tr.reported_trades WHERE {' AND '.join(clauses)} "
        f"ORDER BY trade_ref LIMIT ${len(params)}"
    )
    async with pool().acquire() as conn:
        rows = await conn.fetch(sql, *params)
    trades = records(rows)
    return {
        "member_id": args.member_id,
        "filters": {"report_status": args.report_status, "lifecycle": args.lifecycle,
                    "trade_ref": args.trade_ref, "product": args.product},
        "count": len(trades),
        "trades": trades,
    }


_MODIFY_SQL = {
    "notional": "UPDATE tr.reported_trades SET notional = $2::numeric, last_modified_at = now(), last_modified_by = $3 WHERE trade_ref = $1",
    "rate": "UPDATE tr.reported_trades SET rate = $2::numeric, last_modified_at = now(), last_modified_by = $3 WHERE trade_ref = $1",
    "counterparty_name": "UPDATE tr.reported_trades SET counterparty_name = $2, last_modified_at = now(), last_modified_by = $3 WHERE trade_ref = $1",
    "maturity_date": "UPDATE tr.reported_trades SET maturity_date = $2::date, last_modified_at = now(), last_modified_by = $3 WHERE trade_ref = $1",
}


def _coerce(field: str, value):
    try:
        if field in ("notional", "rate"):
            return Decimal(str(value))
        if field == "maturity_date":
            return date.fromisoformat(str(value))
        return str(value)
    except (InvalidOperation, ValueError) as exc:
        raise HTTPException(422, f"Invalid value for {field}: {value!r}") from exc


@router.post("/modify_reported_trade")
async def modify_reported_trade(args: ModifyReportedTradeArgs, ctx: CallContext = Depends(call_context)) -> dict:
    new_value = _coerce(args.field, args.value)
    async with pool().acquire() as conn:
        async with conn.transaction():
            current = await conn.fetchrow(
                f"SELECT {args.field} AS v FROM tr.reported_trades WHERE trade_ref = $1 FOR UPDATE",
                args.trade_ref,
            ) if args.field in _MODIFY_SQL else None
            if current is None:
                raise HTTPException(404, f"Trade {args.trade_ref} not found")
            await conn.execute(_MODIFY_SQL[args.field], args.trade_ref, new_value, ctx.actor)
            await conn.execute(
                """INSERT INTO tr.trade_amendments (trade_ref, field, old_value, new_value, amended_by, session_id)
                   VALUES ($1,$2,$3,$4,$5,$6)""",
                args.trade_ref, args.field, str(plain(current["v"])), str(plain(new_value)), ctx.actor, ctx.session_id,
            )
            after = await conn.fetchrow(f"SELECT {TRADE_COLUMNS} FROM tr.reported_trades WHERE trade_ref = $1", args.trade_ref)
    return {
        "trade_ref": args.trade_ref,
        "field": args.field,
        "old_value": plain(current["v"]),
        "new_value": plain(new_value),
        "trade": record(after),
    }


@router.post("/get_peer_benchmark")
async def get_peer_benchmark(args: PeerBenchmarkArgs) -> dict:
    async with pool().acquire() as conn:
        rows = await conn.fetch(
            """SELECT member_id, SUM(notional) AS notional, COUNT(*) AS trades
                 FROM tr.reported_trades
                WHERE product = $1 AND snapshot_id = $2 AND report_status = 'ACCEPTED'
                GROUP BY member_id ORDER BY member_id""",
            args.product, args.snapshot_id,
        )
    total = sum((r["notional"] for r in rows), Decimal(0))
    contributors = [
        {
            "member_id": r["member_id"],
            "notional": float(r["notional"]),
            "trades": r["trades"],
            "share_pct": round(float(r["notional"] / total * 100), 2) if total else 0.0,
        }
        for r in rows
    ]
    return {
        "product": args.product,
        "snapshot_id": args.snapshot_id,
        "contributor_count": len(contributors),
        "total_notional": float(total),
        "contributors": contributors,
    }
