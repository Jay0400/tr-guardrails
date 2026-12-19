"""Internal endpoints used only by the AI Gateway (never exposed as agent tools)."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ..db import pool, record, records
from ..models import AnalystRequestArgs
from ..validation import compute_errors, load_file, load_rows

router = APIRouter()


@router.get("/members")
async def members() -> dict:
    async with pool().acquire() as conn:
        rows = await conn.fetch(
            "SELECT member_id, legal_name, short_name, email_domain, lei FROM tr.members ORDER BY member_id"
        )
        snapshot = await conn.fetchval("SELECT snapshot_id FROM tr.snapshots ORDER BY business_date DESC LIMIT 1")
    return {"members": records(rows), "latest_snapshot": snapshot}


@router.get("/files/{file_name}/precheck")
async def file_precheck(file_name: str) -> dict:
    """Read-only validation used by the gateway's Validation Gate. Writes nothing."""
    async with pool().acquire() as conn:
        f = await load_file(conn, file_name)
        if f is None:
            raise HTTPException(404, f"File {file_name} not found")
        rows = await load_rows(conn, f["file_id"])
        errors = await compute_errors(conn, rows) if f["status"] != "SUBMITTED" else []
    return {
        "file_name": f["file_name"],
        "member_id": f["member_id"],
        "status": f["status"],
        "validated": f["validated_at"] is not None,
        "error_count": len(errors),
        "errors": [e.as_dict() for e in errors],
    }


@router.get("/supervisory-cases/{case_ref}")
async def supervisory_case(case_ref: str) -> dict:
    async with pool().acquire() as conn:
        row = await conn.fetchrow("SELECT * FROM tr.supervisory_cases WHERE case_ref = $1", case_ref)
    if row is None:
        raise HTTPException(404, f"Supervisory case {case_ref} not found")
    return record(row)  # type: ignore[return-value]


@router.post("/analyst-requests")
async def analyst_request(args: AnalystRequestArgs) -> dict:
    async with pool().acquire() as conn:
        seq = await conn.fetchval("SELECT nextval('tr.analyst_request_seq')")
        request_ref = f"REQ-2026-{seq:04d}"
        row = await conn.fetchrow(
            """INSERT INTO tr.analyst_requests (request_ref, requested_by, question)
               VALUES ($1,$2,$3) RETURNING *""",
            request_ref, args.requested_by, args.question,
        )
    return record(row)  # type: ignore[return-value]
