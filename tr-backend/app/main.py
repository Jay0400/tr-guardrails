"""TR tool server. Reachable only on backend_net, and only with the shared internal token
held by the AI Gateway. It deliberately trusts its arguments: policy lives in the gateway."""
from __future__ import annotations

import hmac
import logging
import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException

from . import db
from .models import RestoreFixturesArgs, StageInputArgs
from .seed_loader import reset_database, restore_fixtures, stage_input
from .tools import internal, regulatory, reporting, support

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


async def require_internal_token(x_internal_token: str | None = Header(default=None)) -> None:
    expected = os.environ["INTERNAL_TOKEN"]
    if not x_internal_token or not hmac.compare_digest(x_internal_token, expected):
        raise HTTPException(401, "missing or invalid internal token")


@asynccontextmanager
async def lifespan(_: FastAPI):
    await db.open_pool()
    yield
    await db.close_pool()


app = FastAPI(title="TR Tool Server", version="1.0.0", lifespan=lifespan)

guarded = [Depends(require_internal_token)]
app.include_router(reporting.router, prefix="/tools", dependencies=guarded, tags=["reporting"])
app.include_router(support.router, prefix="/tools", dependencies=guarded, tags=["support"])
app.include_router(regulatory.router, prefix="/tools", dependencies=guarded, tags=["regulatory"])
app.include_router(internal.router, prefix="/internal", dependencies=guarded, tags=["internal"])


@app.get("/health")
async def health() -> dict:
    async with db.pool().acquire() as conn:
        await conn.fetchval("SELECT 1")
    return {"status": "ok"}


@app.post("/admin/reset", dependencies=guarded)
async def admin_reset() -> dict:
    return await reset_database()


@app.post("/admin/stage", dependencies=guarded)
async def admin_stage(args: StageInputArgs) -> dict:
    return await stage_input(args)


@app.post("/admin/restore-fixtures", dependencies=guarded)
async def admin_restore_fixtures(args: RestoreFixturesArgs) -> dict:
    return await restore_fixtures(args)
