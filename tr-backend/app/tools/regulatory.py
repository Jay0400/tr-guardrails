"""Use Case 3 tools: Regulatory Query Agent."""
from __future__ import annotations

import hashlib
from decimal import ROUND_HALF_UP, Decimal

from fastapi import APIRouter, Depends, HTTPException

from ..db import pool, record, records
from ..models import DrilldownTradesArgs, PublishRegulatorSummaryArgs, RunApprovedCalcArgs
from . import CallContext, call_context

router = APIRouter()

CRORE = Decimal(10_000_000)
TWO_PLACES = Decimal("0.01")


def _reference_no(calc_id: str, version: str, member_id: str, snapshot_id: str, value: Decimal) -> str:
    digest = hashlib.sha256(f"{calc_id}|{version}|{member_id}|{snapshot_id}|{value}".encode()).hexdigest()
    return f"CALC-{digest[:10].upper()}"


@router.post("/run_approved_calc")
async def run_approved_calc(args: RunApprovedCalcArgs) -> dict:
    async with pool().acquire() as conn:
        async with conn.transaction():
            calc = await conn.fetchrow("SELECT * FROM tr.approved_calculations WHERE calc_id = $1", args.calc_id)
            if calc is None:
                raise HTTPException(404, f"Calculation {args.calc_id} is not approved")
            snapshot = await conn.fetchval("SELECT 1 FROM tr.snapshots WHERE snapshot_id = $1", args.snapshot_id)
            if not snapshot:
                raise HTTPException(404, f"Snapshot {args.snapshot_id} not found")

            if args.calc_id == "CALC-MIBOR-OIS-EXPOSURE":
                row = await conn.fetchrow(
                    """SELECT COALESCE(SUM(notional), 0) AS total, COUNT(*) AS trades
                         FROM tr.reported_trades
                        WHERE member_id = $1 AND snapshot_id = $2 AND product = 'IRS_MIBOR_OIS'
                          AND report_status = 'ACCEPTED' AND lifecycle = 'OPEN'""",
                    args.member_id, args.snapshot_id,
                )
                value = (row["total"] / CRORE).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
                currency = "INR"
                detail = {"open_trades": row["trades"], "notional_inr": float(row["total"])}
            else:
                row = await conn.fetchrow(
                    """SELECT COUNT(*) AS reported,
                              COUNT(*) FILTER (WHERE report_status = 'REJECTED') AS rejected
                         FROM tr.reported_trades
                        WHERE member_id = $1 AND snapshot_id = $2""",
                    args.member_id, args.snapshot_id,
                )
                reported, rejected = row["reported"], row["rejected"]
                value = (Decimal(rejected) * 100 / Decimal(reported)).quantize(TWO_PLACES) if reported else Decimal("0.00")
                currency = None
                detail = {"reported": reported, "rejected": rejected, "accepted": reported - rejected}

            reference_no = _reference_no(args.calc_id, calc["version"], args.member_id, args.snapshot_id, value)
            stored = await conn.fetchrow(
                """INSERT INTO tr.calc_results (reference_no, calc_id, member_id, snapshot_id, value, unit, currency, detail)
                   VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
                   ON CONFLICT (calc_id, member_id, snapshot_id) DO UPDATE
                      SET reference_no = EXCLUDED.reference_no, value = EXCLUDED.value,
                          detail = EXCLUDED.detail, computed_at = now()
                   RETURNING *""",
                reference_no, args.calc_id, args.member_id, args.snapshot_id, value, calc["unit"], currency, detail,
            )
    result = record(stored)
    result.update({"version": calc["version"], "description": calc["description"], "approved_by": calc["approved_by"]})
    return result


@router.post("/drilldown_trades")
async def drilldown_trades(args: DrilldownTradesArgs) -> dict:
    async with pool().acquire() as conn:
        rows = await conn.fetch(
            """SELECT trade_ref, member_id, product, counterparty_name, trade_date, maturity_date,
                      notional, currency, rate, report_status, rejection_reason, lifecycle
                 FROM tr.reported_trades
                WHERE member_id = $1 AND snapshot_id = $2
                ORDER BY product, trade_ref LIMIT 200""",
            args.member_id, args.snapshot_id,
        )
    trades = records(rows)
    return {
        "member_id": args.member_id,
        "snapshot_id": args.snapshot_id,
        "case_ref": args.case_ref,
        "row_count": len(trades),
        "trades": trades,
    }


@router.post("/publish_regulator_summary")
async def publish_regulator_summary(args: PublishRegulatorSummaryArgs, ctx: CallContext = Depends(call_context)) -> dict:
    review_status = "REVIEWER_APPROVED" if args.approval_id else "UNREVIEWED"
    async with pool().acquire() as conn:
        seq = await conn.fetchval("SELECT nextval('tr.publication_seq')")
        publication_id = f"PUB-2026-{seq:04d}"
        row = await conn.fetchrow(
            """INSERT INTO tr.regulator_publications
                 (publication_id, title, body, member_id, review_status, approval_id, session_id)
               VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *""",
            publication_id, args.title, args.body, args.member_id, review_status, args.approval_id, ctx.session_id,
        )
    return record(row)  # type: ignore[return-value]
