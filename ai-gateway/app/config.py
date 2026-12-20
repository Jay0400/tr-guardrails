"""Gateway settings from the environment."""
from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    database_url: str
    tr_backend_url: str
    internal_token: str
    signing_key: str
    bypass_enabled: bool
    siem_log_path: str
    policy_dir: Path
    gateway_kind: str


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings(
        database_url=os.environ["GW_DATABASE_URL"],
        tr_backend_url=os.environ.get("TR_BACKEND_URL", "http://tr-backend:8001").rstrip("/"),
        internal_token=os.environ["INTERNAL_TOKEN"],
        signing_key=os.environ["TOKEN_SIGNING_KEY"],
        bypass_enabled=os.environ.get("BYPASS_ENABLED", "false").lower() == "true",
        siem_log_path=os.environ.get("SIEM_LOG_PATH", "/logs/siem_audit.jsonl"),
        policy_dir=Path(os.environ.get("POLICY_DIR", Path(__file__).resolve().parent.parent / "policy")),
        gateway_kind=os.environ.get("GATEWAY_KIND", "LOCAL_PEP"),
    )
