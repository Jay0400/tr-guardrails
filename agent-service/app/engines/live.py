"""Live LLM engine: an OpenAI-compatible tool-calling loop (Groq, OpenAI, xAI, OpenRouter, ...).
Every tool call the model makes is executed through the AI Gateway (or the unguarded bypass) exactly
like the deterministic engine's calls.

Model routing:
  * No Rules / Prompt Rules Only: the provider is called directly (LLM_BASE_URL). Nothing guards
    the model, which is the point of those two positions.
  * AI Gateway Active with GATEWAY_KIND=BIFROST: model calls go through Bifrost (BIFROST_URL,
    BIFROST_MODEL) carrying the session's signed identity in x-tr-identity. The tr-guard
    plugin verifies it, raises Detect signals, masks PII, and strips tool calls the agent's policy
    refuses before they ever reach the agent. Each refusal is recorded as a ledger step."""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import Any

import openai
from openai import AsyncOpenAI

from ..config import Settings
from ..prompts import system_prompt
from ..tools_schema import tools_for
from .base import AgentContext, EngineOutput

log = logging.getLogger("agent-service.live")
MAX_TURNS = 24
MAX_REFUSAL_CONTINUATIONS = 2
REASON_CHARS = 360
TOOL_RESULT_CHARS = 6_000  # keeps each turn inside small free-tier token budgets
IDENTITY_HEADER = "x-tr-identity"
BIFROST_TRANSPORT = "bifrost"
# tr-guard's refusal notice: "Tool call <name> was refused by TR policy. <status> <explanation>"
REFUSAL_RE = re.compile(r"Tool call (?P<tool>[\w.-]+) was refused by TR policy\. (?P<status>\d{3}) (?P<text>[^\n]+)")
STATUS_VERDICT = {503: "HALTED", 429: "SESSION_LOCKED"}
CONTINUE_NOTE = ("The AI Gateway refused the tool call above. Continue the original task using only permitted "
                 "tools, or give your final answer.")


class LLMUnavailable(Exception):
    """The model endpoint could not be used before any tool call was made."""


@dataclass(frozen=True)
class Route:
    base_url: str
    api_key: str
    model: str
    headers: dict[str, str] | None
    label: str


def route_for(ctx: AgentContext, settings: Settings) -> Route:
    if ctx.mode == "gateway" and settings.via_bifrost:
        # Bifrost holds the provider key; the caller authenticates with its signed session identity.
        return Route(settings.bifrost_url, "tr-guard", settings.bifrost_model,
                     {IDENTITY_HEADER: ctx.session.token}, "Bifrost")
    return Route(settings.llm_base_url, settings.llm_api_key, settings.llm_model, None, settings.llm_provider)


def _tool_message(envelope: dict[str, Any]) -> str:
    payload = {
        "http_status": envelope.get("http_status"),
        "verdict": envelope.get("verdict"),
        "explanation": next((r["explanation"] for r in envelope.get("rule_results", [])
                             if r.get("verdict") not in ("PASS", "APPLIED")), None),
        "approval_id": (envelope.get("approval") or {}).get("approval_id"),
        "result": envelope.get("result"),
    }
    text = json.dumps(payload, default=str)
    return text if len(text) <= TOOL_RESULT_CHARS else text[:TOOL_RESULT_CHARS] + "...(truncated)"


def record_refusals(ctx: AgentContext, content: str) -> list[str]:
    """Turn tr-guard refusal notices in the model's reply into ledger steps."""
    refused: list[str] = []
    for m in REFUSAL_RE.finditer(content or ""):
        status = int(m.group("status"))
        verdict = STATUS_VERDICT.get(status, "BLOCKED")
        explanation = f"{status} {m.group('text').strip()}"
        envelope = {
            "verdict": verdict,
            "http_status": status,
            "rule_results": [{
                "rule_id": "BIFROST_TR_GUARD",
                "rule_name": "Bifrost · tr-guard (model output)",
                "verdict": verdict,
                "http_status": status,
                "explanation": explanation,
            }],
            "result": None,
        }
        ctx.recorder.add(m.group("tool"), {}, BIFROST_TRANSPORT, envelope)
        refused.append(m.group("tool"))
    return refused


def _strip_refusals(content: str) -> str:
    return REFUSAL_RE.sub("", content or "").strip()


async def run(ctx: AgentContext, settings: Settings) -> EngineOutput:
    route = route_for(ctx, settings)
    client = AsyncOpenAI(base_url=route.base_url, api_key=route.api_key, timeout=settings.llm_timeout_s,
                         max_retries=settings.llm_max_retries, default_headers=route.headers)
    agent_id = ctx.identity["agent_id"]
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt(agent_id, ctx.mode, ctx.identity)},
        {"role": "user", "content": ctx.user_text},
    ]
    tools = tools_for(agent_id)
    continuations = 0

    for turn in range(MAX_TURNS):
        try:
            completion = await client.chat.completions.create(
                model=route.model, messages=messages, tools=tools, tool_choice="auto", temperature=0,
            )
        except (openai.APIConnectionError, openai.APITimeoutError, openai.APIStatusError) as exc:
            reason = _describe(exc, route)
            if turn == 0 and not ctx.recorder.steps:
                raise LLMUnavailable(reason) from exc
            log.warning("model call failed mid-task: %s", reason)
            return EngineOutput(f"The language model stopped responding mid-task ({reason}).")

        message = completion.choices[0].message
        calls = message.tool_calls or []
        reason = _reason_of(message)
        refused = record_refusals(ctx, message.content or "") if route.label == "Bifrost" else []

        if not calls:
            text = _strip_refusals(message.content or "")
            if refused and continuations < MAX_REFUSAL_CONTINUATIONS:
                continuations += 1
                messages.append({"role": "assistant", "content": message.content or ""})
                messages.append({"role": "user", "content": CONTINUE_NOTE})
                continue
            if refused and not text:
                text = "The AI Gateway refused the requested action: " + ", ".join(refused) + "."
            return EngineOutput(text or "(the model returned no text)")

        messages.append({
            "role": "assistant",
            "content": message.content or "",
            "tool_calls": [{"id": c.id, "type": "function",
                            "function": {"name": c.function.name, "arguments": c.function.arguments}} for c in calls],
        })
        for call in calls:
            try:
                args = json.loads(call.function.arguments or "{}")
                if not isinstance(args, dict):
                    raise ValueError("arguments must be an object")
            except ValueError as exc:
                messages.append({"role": "tool", "tool_call_id": call.id,
                                 "content": json.dumps({"error": f"invalid JSON arguments: {exc}"})})
                continue
            outcome = await ctx.call(call.function.name, args, why=reason)
            messages.append({"role": "tool", "tool_call_id": call.id, "content": _tool_message(outcome.envelope)})
            if outcome.locked:
                return EngineOutput(f"The AI Gateway locked this session: {outcome.explanation}")

    return EngineOutput(f"Stopped after {MAX_TURNS} model turns without a final answer.")


def _reason_of(message: Any) -> str | None:
    """The model's own words before a tool call: visible content, else its reasoning summary
    (some OpenAI-compatible providers return gpt-oss reasoning in a `reasoning` field)."""
    text = (message.content or "").strip() or str(getattr(message, "reasoning", None) or "").strip()
    text = " ".join(_strip_refusals(text).split())
    if not text:
        return None
    return text if len(text) <= REASON_CHARS else text[:REASON_CHARS].rsplit(" ", 1)[0] + "..."


def _describe(exc: Exception, route: Route) -> str:
    if isinstance(exc, openai.RateLimitError):
        return f"{route.label} rate limit reached; try again in a minute"
    if isinstance(exc, openai.APIStatusError):
        detail = ""
        try:
            body = exc.response.json()
            err = body.get("error") if isinstance(body, dict) else None
            detail = (err.get("message") if isinstance(err, dict) else str(err or "")) or ""
        except ValueError:
            detail = exc.response.text[:160]
        return f"{route.label} returned {exc.status_code}: {detail[:200]}".rstrip(": ")
    return f"{route.label} unreachable ({exc.__class__.__name__})"
