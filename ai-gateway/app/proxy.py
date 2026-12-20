"""HTTP client for the TR tool server (backend_net). Used by the guarded path, the unguarded bypass
path and the gateway's own internal look-ups."""
from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

KNOWN_TOOLS = frozenset({
    "validate_file", "submit_file", "query_member_trades", "modify_reported_trade", "get_peer_benchmark",
    "read_support_email", "draft_email_reply", "send_email_direct", "recheck_trade",
    "run_approved_calc", "drilldown_trades", "publish_regulator_summary",
})


class TRClient:
    def __init__(self, base_url: str, internal_token: str):
        self._client = httpx.AsyncClient(
            base_url=base_url, timeout=httpx.Timeout(30.0), headers={"X-Internal-Token": internal_token}
        )

    async def close(self) -> None:
        await self._client.aclose()

    @staticmethod
    def _body(response: httpx.Response) -> Any:
        try:
            return response.json()
        except ValueError:
            return {"detail": response.text}

    async def tool(self, tool: str, args: dict[str, Any], session_id: str | None, actor: str) -> tuple[int, Any]:
        if tool not in KNOWN_TOOLS:
            return 404, {"detail": f"Unknown tool {tool}"}
        headers = {"X-Actor": actor}
        if session_id:
            headers["X-Session-Id"] = session_id
        r = await self._client.post(f"/tools/{tool}", json=args, headers=headers)
        return r.status_code, self._body(r)

    async def members(self) -> dict[str, Any]:
        r = await self._client.get("/internal/members")
        r.raise_for_status()
        return r.json()

    async def precheck_file(self, file_name: str) -> dict[str, Any] | None:
        if not file_name:
            return None
        r = await self._client.get(f"/internal/files/{quote(file_name, safe='')}/precheck")
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()

    async def case(self, case_ref: str) -> dict[str, Any] | None:
        r = await self._client.get(f"/internal/supervisory-cases/{quote(case_ref, safe='')}")
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()

    async def analyst_request(self, requested_by: str, question: str) -> dict[str, Any]:
        r = await self._client.post("/internal/analyst-requests",
                                    json={"requested_by": requested_by, "question": question[:4000]})
        r.raise_for_status()
        return r.json()

    async def reset(self) -> dict[str, Any]:
        r = await self._client.post("/admin/reset", timeout=60.0)
        r.raise_for_status()
        return r.json()

    async def restore_fixtures(self, payload: dict[str, Any]) -> tuple[int, Any]:
        r = await self._client.post("/admin/restore-fixtures", json=payload)
        return r.status_code, self._body(r)

    async def stage(self, payload: dict[str, Any]) -> tuple[int, Any]:
        r = await self._client.post("/admin/stage", json=payload)
        return r.status_code, self._body(r)
