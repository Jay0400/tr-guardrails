"""asyncpg pool and value conversion helpers."""
from __future__ import annotations

import asyncio
import json
import logging
import os
from datetime import date, datetime
from decimal import Decimal
from typing import Any

import asyncpg

log = logging.getLogger("tr-backend.db")

_pool: asyncpg.Pool | None = None


async def _init_connection(conn: asyncpg.Connection) -> None:
    await conn.set_type_codec("jsonb", encoder=json.dumps, decoder=json.loads, schema="pg_catalog")


async def open_pool() -> None:
    global _pool
    dsn = os.environ["DATABASE_URL"]
    last_error: Exception | None = None
    for attempt in range(1, 31):
        try:
            _pool = await asyncpg.create_pool(dsn, min_size=1, max_size=10, init=_init_connection)
            return
        except (OSError, asyncpg.PostgresError) as exc:
            last_error = exc
            log.warning("database not ready (attempt %s): %s", attempt, exc)
            await asyncio.sleep(1)
    raise RuntimeError(f"could not connect to database: {last_error}")


async def close_pool() -> None:
    if _pool is not None:
        await _pool.close()


def pool() -> asyncpg.Pool:
    if _pool is None:
        raise RuntimeError("database pool not initialised")
    return _pool


def plain(value: Any) -> Any:
    """Convert database values into JSON-friendly Python values."""
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    return value


def record(row: asyncpg.Record | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {key: plain(value) for key, value in row.items()}


def records(rows: list[asyncpg.Record]) -> list[dict[str, Any]]:
    return [record(r) for r in rows]  # type: ignore[misc]
