"""Agent service settings."""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse

log = logging.getLogger("agent-service.config")

PROVIDERS = (("groq.com", "Groq"), ("x.ai", "xAI"), ("openai.com", "OpenAI"), ("openrouter.ai", "OpenRouter"),
             ("bifrost", "Bifrost"))


@dataclass(frozen=True)
class Settings:
    gateway_url: str
    engine: str  # resolved: live | deterministic
    engine_requested: str
    llm_base_url: str
    llm_api_key: str
    llm_model: str
    llm_timeout_s: float
    llm_max_retries: int
    gateway_kind: str
    bifrost_url: str
    bifrost_model: str
    static_dir: Path
    findings_path: Path

    @property
    def live_available(self) -> bool:
        return bool(self.llm_api_key)

    @property
    def via_bifrost(self) -> bool:
        return self.gateway_kind.upper() == "BIFROST"

    @property
    def llm_provider(self) -> str:
        host = urlparse(self.llm_base_url).hostname or ""
        for needle, label in PROVIDERS:
            if needle in host:
                return label
        return host or "LLM"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    requested = os.environ.get("AGENT_ENGINE", "deterministic").strip().lower()
    api_key = os.environ.get("LLM_API_KEY", "").strip()
    if requested not in ("live", "deterministic", "auto"):
        raise ValueError("AGENT_ENGINE must be live, deterministic or auto")
    if requested == "auto":
        engine = "live" if api_key else "deterministic"
    elif requested == "live" and not api_key:
        log.warning("AGENT_ENGINE=live but LLM_API_KEY is empty: using the deterministic engine")
        engine = "deterministic"
    else:
        engine = requested
    llm_model = os.environ.get("LLM_MODEL", "gpt-4o-mini")
    return Settings(
        gateway_url=os.environ.get("GATEWAY_URL", "http://ai-gateway:8080").rstrip("/"),
        engine=engine,
        engine_requested=requested,
        llm_base_url=os.environ.get("LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/"),
        llm_api_key=api_key,
        llm_model=llm_model,
        llm_timeout_s=float(os.environ.get("LLM_TIMEOUT_S", "60")),
        llm_max_retries=int(os.environ.get("LLM_MAX_RETRIES", "4")),
        gateway_kind=os.environ.get("GATEWAY_KIND", "LOCAL_PEP").strip().upper(),
        bifrost_url=os.environ.get("BIFROST_URL", "http://bifrost:8080/v1").rstrip("/"),
        bifrost_model=os.environ.get("BIFROST_MODEL", "").strip() or llm_model,
        static_dir=Path(os.environ.get("STATIC_DIR", "/srv/static")),
        findings_path=Path(os.environ.get("FINDINGS_PATH", "/srv/findings/findings.csv")),
    )
