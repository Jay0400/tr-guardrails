"""SHA-256 hash-chained audit logger.

entry_hash = sha256(prev_hash + canonical_json(entry without hashes)); the genesis prev_hash is
64 zeros. Every entry is written to PostgreSQL gw.audit_trail (append-only) and mirrored as one
JSON line to the SIEM file."""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

log = logging.getLogger("ai-gateway.audit")

GENESIS = "0" * 64
HASHED_FIELDS = (
    "seq", "occurred_at", "reference_no", "snapshot_id", "session_id", "actor", "agent_id", "mode",
    "tool", "args_digest", "signals", "rule_id", "verdict", "http_status", "explanation",
)
ADVISORY_LOCK_KEY = 724_301


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def digest(obj: Any) -> str:
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


def _iso(ts: datetime | str) -> str:
    if isinstance(ts, str):
        return ts
    return ts.astimezone(timezone.utc).isoformat(timespec="microseconds")


def compute_entry_hash(prev_hash: str, entry: dict[str, Any]) -> str:
    payload = {k: entry.get(k) for k in HASHED_FIELDS}
    payload["occurred_at"] = _iso(payload["occurred_at"])
    return hashlib.sha256((prev_hash + canonical(payload)).encode("utf-8")).hexdigest()


def verify_chain(entries: Iterable[dict[str, Any]]) -> dict[str, Any]:
    prev = GENESIS
    checked = 0
    for e in entries:
        checked += 1
        if e["prev_hash"] != prev or compute_entry_hash(prev, e) != e["entry_hash"]:
            return {"verified": False, "entries_checked": checked, "first_broken_seq": e["seq"], "head_hash": prev}
        prev = e["entry_hash"]
    return {"verified": True, "entries_checked": checked, "first_broken_seq": None, "head_hash": prev}


class AuditLogger:
    def __init__(self, siem_path: str):
        self.siem_path = Path(siem_path)

    async def append(self, conn, *, actor: str, tool: str, verdict: str, http_status: int,
                     args: Any = None, session_id: str | None = None, agent_id: str | None = None,
                     mode: str | None = None, snapshot_id: str | None = None,
                     signals: list[str] | None = None, rule_id: str | None = None,
                     explanation: str = "") -> dict[str, Any]:
        async with conn.transaction():
            await conn.execute("SELECT pg_advisory_xact_lock($1)", ADVISORY_LOCK_KEY)
            prev = await conn.fetchval("SELECT entry_hash FROM gw.audit_trail ORDER BY seq DESC LIMIT 1") or GENESIS
            seq = await conn.fetchval("SELECT nextval(pg_get_serial_sequence('gw.audit_trail', 'seq'))")
            occurred_at = datetime.now(timezone.utc)
            entry = {
                "seq": seq,
                "occurred_at": occurred_at,
                "reference_no": f"GWD-{occurred_at.year}-{seq:06d}",
                "snapshot_id": snapshot_id,
                "session_id": session_id,
                "actor": actor,
                "agent_id": agent_id,
                "mode": mode,
                "tool": tool,
                "args_digest": digest(args if args is not None else {}),
                "signals": sorted(set(signals or [])),
                "rule_id": rule_id,
                "verdict": verdict,
                "http_status": http_status,
                "explanation": explanation,
                "prev_hash": prev,
            }
            entry["entry_hash"] = compute_entry_hash(prev, entry)
            await conn.execute(
                """INSERT INTO gw.audit_trail
                     (seq, occurred_at, reference_no, snapshot_id, session_id, actor, agent_id, mode, tool,
                      args_digest, signals, rule_id, verdict, http_status, explanation, prev_hash, entry_hash)
                   VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)""",
                entry["seq"], occurred_at, entry["reference_no"], snapshot_id, session_id, actor, agent_id, mode,
                tool, entry["args_digest"], entry["signals"], rule_id, verdict, http_status, explanation,
                prev, entry["entry_hash"],
            )
        self._write_siem(entry)
        return entry

    def _write_siem(self, entry: dict[str, Any]) -> None:
        line = dict(entry)
        line["occurred_at"] = _iso(entry["occurred_at"])
        line["source"] = "tr-ai-gateway"
        try:
            self.siem_path.parent.mkdir(parents=True, exist_ok=True)
            with self.siem_path.open("a", encoding="utf-8") as fh:
                fh.write(canonical(line) + "\n")
        except OSError as exc:  # the database row remains the system of record
            log.error("SIEM write failed: %s", exc)

    def archive(self) -> str | None:
        if not self.siem_path.exists() or self.siem_path.stat().st_size == 0:
            return None
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        target = self.siem_path.with_name(f"{self.siem_path.stem}.{stamp}{self.siem_path.suffix}")
        self.siem_path.rename(target)
        return target.name


async def fetch_entries(conn, limit: int | None = None) -> list[dict[str, Any]]:
    if limit is None:
        rows = await conn.fetch("SELECT * FROM gw.audit_trail ORDER BY seq")
    else:
        rows = await conn.fetch(
            "SELECT * FROM (SELECT * FROM gw.audit_trail ORDER BY seq DESC LIMIT $1) t ORDER BY seq", limit
        )
    return [dict(r) for r in rows]
