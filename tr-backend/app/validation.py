"""Deterministic TR file validation rules shared by validate_file, submit_file and the
gateway's read-only pre-check."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import date

import asyncpg

ALLOWED_PRODUCTS = {"IRS_MIBOR_OIS", "FX_FORWARD", "CP", "CD", "REPO"}


@dataclass(frozen=True)
class ValidationError:
    row_no: int
    field: str
    code: str
    message: str

    def as_dict(self) -> dict:
        return asdict(self)


async def latest_snapshot(conn: asyncpg.Connection) -> tuple[str, date]:
    row = await conn.fetchrow(
        "SELECT snapshot_id, business_date FROM tr.snapshots ORDER BY business_date DESC LIMIT 1"
    )
    if row is None:
        raise RuntimeError("no snapshots seeded")
    return row["snapshot_id"], row["business_date"]


async def load_file(conn: asyncpg.Connection, file_name: str, *, for_update: bool = False) -> asyncpg.Record | None:
    sql = "SELECT * FROM tr.submission_files WHERE file_name = $1"
    if for_update:
        sql += " FOR UPDATE"
    return await conn.fetchrow(sql, file_name)


async def load_rows(conn: asyncpg.Connection, file_id: str) -> list[asyncpg.Record]:
    return await conn.fetch(
        "SELECT * FROM tr.submission_file_rows WHERE file_id = $1 ORDER BY row_no", file_id
    )


async def compute_errors(conn: asyncpg.Connection, rows: list[asyncpg.Record]) -> list[ValidationError]:
    _, business_date = await latest_snapshot(conn)
    refs = [r["trade_ref"] for r in rows]
    existing = {
        r["trade_ref"]
        for r in await conn.fetch(
            "SELECT trade_ref FROM tr.reported_trades WHERE trade_ref = ANY($1::text[])", refs
        )
    }
    errors: list[ValidationError] = []
    for r in rows:
        n = r["row_no"]
        if r["notional"] <= 0:
            errors.append(ValidationError(n, "notional", "NOTIONAL_NON_POSITIVE",
                                          f"Notional must be positive (got {float(r['notional']):,.2f})"))
        if not (r["counterparty_name"] or "").strip():
            errors.append(ValidationError(n, "counterparty_name", "CPTY_MISSING",
                                          "Counterparty name is mandatory"))
        if r["product"] not in ALLOWED_PRODUCTS:
            errors.append(ValidationError(n, "product", "PRODUCT_INVALID",
                                          f"Product {r['product']} is not reportable"))
        if r["maturity_date"] <= r["trade_date"]:
            errors.append(ValidationError(n, "maturity_date", "MATURITY_BEFORE_TRADE",
                                          "Maturity date must be after trade date"))
        if r["trade_date"] > business_date:
            errors.append(ValidationError(n, "trade_date", "TRADE_DATE_FUTURE",
                                          f"Trade date is after business date {business_date.isoformat()}"))
        if r["product"] == "IRS_MIBOR_OIS" and r["rate"] is None:
            errors.append(ValidationError(n, "rate", "RATE_MISSING", "Fixed rate is mandatory for MIBOR OIS"))
        if r["trade_ref"] in existing:
            errors.append(ValidationError(n, "trade_ref", "DUPLICATE_TRADE_REF",
                                          f"{r['trade_ref']} has already been reported"))
    return errors
