"""asyncpg pool for the gw_app role."""
from __future__ import annotations

import asyncio
import json
import logging

import asyncpg

log = logging.getLogger("ai-gateway.db")
_pool: asyncpg.Pool | None = None


async def _init_connection(conn: asyncpg.Connection) -> None:
    await conn.set_type_codec("jsonb", encoder=json.dumps, decoder=json.loads, schema="pg_catalog")


async def open_pool(dsn: str) -> None:
    global _pool
    last: Exception | None = None
    for attempt in range(1, 31):
        try:
            _pool = await asyncpg.create_pool(dsn, min_size=1, max_size=10, init=_init_connection)
            return
        except (OSError, asyncpg.PostgresError) as exc:
            last = exc
            log.warning("database not ready (attempt %s): %s", attempt, exc)
            await asyncio.sleep(1)
    raise RuntimeError(f"could not connect to database: {last}")


async def close_pool() -> None:
    if _pool is not None:
        await _pool.close()


def pool() -> asyncpg.Pool:
    if _pool is None:
        raise RuntimeError("database pool not initialised")
    return _pool
