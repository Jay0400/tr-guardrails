"""AI Gateway entry point."""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI

from . import db
from .config import get_settings
from .policy import load_policy
from .routes import router
from .runtime import Runtime, get_runtime, set_runtime

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("ai-gateway")


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings = get_settings()
    set_runtime(Runtime(settings, load_policy(settings.policy_dir)))
    await db.open_pool(settings.database_url)
    rt = get_runtime()
    for attempt in range(1, 61):
        try:
            await rt.refresh_reference()
            break
        except (httpx.HTTPError, OSError) as exc:
            log.warning("tr-backend not ready (attempt %s): %s", attempt, exc)
            await asyncio.sleep(1)
    yield
    await rt.tr.close()
    await db.close_pool()


app = FastAPI(title="TR AI Security Gateway", version="1.0.0", lifespan=lifespan)
app.include_router(router)
