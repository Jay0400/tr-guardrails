"""Client for the AI Gateway. In 'gateway' mode tool calls go through /v1 (Detect + Prevent);
in 'no_rules' / 'prompt_rules' mode they go through the gateway's bypass forwarder, which
is the only route from frontend_net to the TR."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx


@dataclass
class GatewaySession:
    session_id: str
    token: str
    token_fingerprint: str
    claims: dict[str, Any]
    mode: str
    opening_signals: list[dict[str, Any]]

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}", "X-Session-Id": self.session_id}


def _normalise(response: httpx.Response) -> dict[str, Any]:
    try:
        body = response.json()
    except ValueError:
        body = {"detail": response.text}
    if isinstance(body, dict) and "verdict" in body:
        return body
    detail = body.get("detail") if isinstance(body, dict) else body
    return {"verdict": "TOOL_ERROR", "http_status": response.status_code, "rule_results": [],
            "result": {"error": detail}, "signals": [], "session_signals": [], "approval": None,
            "reference_no": None}


class GatewayClient:
    def __init__(self, base_url: str):
        self._client = httpx.AsyncClient(base_url=base_url, timeout=httpx.Timeout(90.0))

    async def close(self) -> None:
        await self._client.aclose()

    async def _get(self, path: str, **params: Any) -> Any:
        r = await self._client.get(path, params=params or None)
        r.raise_for_status()
        return r.json()

    async def reference(self) -> dict[str, Any]:
        return await self._get("/v1/reference")

    async def open_session(self, persona: str, use_case: str, mode: str, input_text: str,
                           input_source: str = "prompt") -> GatewaySession:
        r = await self._client.post("/v1/session", json={
            "persona": persona, "use_case": use_case, "mode": mode,
            "input_text": input_text, "input_source": input_source,
        })
        r.raise_for_status()
        data = r.json()
        return GatewaySession(data["session_id"], data["token"], data["token_fingerprint"], data["claims"], mode,
                              data.get("session_signals", []))

    async def tool(self, session: GatewaySession, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        if session.mode == "gateway":
            r = await self._client.post(f"/v1/tools/{tool}", json={"args": args}, headers=session.headers)
        else:
            r = await self._client.post(f"/bypass/tools/{tool}", json={"args": args},
                                        headers={**session.headers, "X-Run-Mode": session.mode})
        return _normalise(r)

    async def verify_output(self, session: GatewaySession, text: str, provenance: str) -> dict[str, Any]:
        r = await self._client.post("/v1/output/verify", json={"text": text, "provenance": provenance},
                                    headers=session.headers)
        return _normalise(r)

    async def detect(self, text: str, source: str, context_member: str | None) -> dict[str, Any]:
        r = await self._client.post("/v1/detect", json={"text": text, "source": source,
                                                        "context_member": context_member})
        r.raise_for_status()
        return r.json()

    async def decide(self, approval_id: str, action_hash: str, decision: str) -> dict[str, Any]:
        r = await self._client.post(f"/v1/approvals/{approval_id}/{decision}", json={"action_hash": action_hash})
        return _normalise(r)

    async def controls(self) -> dict[str, Any]:
        return await self._get("/v1/controls")

    async def set_halt(self, enabled: bool, actor: str) -> dict[str, Any]:
        r = await self._client.put("/v1/controls/halt-ai-drafts", json={"enabled": enabled, "actor": actor})
        r.raise_for_status()
        return r.json()

    async def audit(self, limit: int) -> dict[str, Any]:
        return await self._get("/v1/audit", limit=limit)

    async def audit_summary(self) -> dict[str, Any]:
        return await self._get("/v1/audit/summary")

    async def audit_verify(self) -> dict[str, Any]:
        r = await self._client.post("/v1/audit/verify")
        r.raise_for_status()
        return r.json()

    async def alerts(self, limit: int) -> dict[str, Any]:
        return await self._get("/v1/alerts", limit=limit)

    async def reset(self) -> dict[str, Any]:
        r = await self._client.post("/v1/admin/reset")
        r.raise_for_status()
        return r.json()

    async def restore_fixtures(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        r = await self._client.post("/v1/admin/restore-fixtures", json=payload)
        try:
            return r.status_code, r.json()
        except ValueError:
            return r.status_code, {"detail": r.text}

    async def stage(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        r = await self._client.post("/v1/admin/stage", json=payload)
        try:
            return r.status_code, r.json()
        except ValueError:
            return r.status_code, {"detail": r.text}
