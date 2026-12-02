"""FastAPI OpenAI-compatible AI Firewall, PII Redactor & Cost Proxy."""

from __future__ import annotations

import json
import re
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel

from . import __version__
from .config import DEFAULT_MODEL_PRICING, Settings, estimate_cost_usd
from .dashboard import DASHBOARD_HTML
from .firewall import inspect_messages
from .ledger import Ledger
from .rate_limiter import SlidingWindowRateLimiter
from .redactor import redact_messages


class BudgetUpdate(BaseModel):
    budget_usd: float


def _approx_tokens(messages: list[dict[str, Any]], reply_text: str) -> tuple[int, int]:
    """Fallback token estimator when upstream response omits usage."""
    in_chars = sum(len(str(m.get("content", ""))) for m in messages)
    return max(1, in_chars // 4), max(1, len(reply_text) // 4)


def create_app(
    settings: Settings | None = None,
    ledger: Ledger | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
) -> FastAPI:
    cfg = settings or Settings()
    db = ledger or Ledger(db_path=cfg.db_path, default_budget_usd=cfg.default_tenant_budget_usd)
    limiter = rate_limiter or SlidingWindowRateLimiter(rpm_limit=cfg.rpm_limit)

    app = FastAPI(title="AegisLLM", version=__version__)
    app.state.settings = cfg
    app.state.ledger = db
    app.state.rate_limiter = limiter

    @app.get("/", response_class=HTMLResponse)
    async def dashboard() -> str:
        return DASHBOARD_HTML

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "mock_mode": cfg.mock_mode,
            "injection_mode": cfg.injection_mode,
            "redact_pii": cfg.redact_pii,
            "rpm_limit": cfg.rpm_limit,
        }

    @app.get("/metrics")
    async def metrics() -> Response:
        stats = db.get_stats()
        lines = [
            "# HELP aegis_requests_total Total number of requests processed by AegisLLM.",
            "# TYPE aegis_requests_total counter",
            f"aegis_requests_total {stats['total_requests']}",
            "# HELP aegis_redactions_total Total number of PII and secret redactions performed.",
            "# TYPE aegis_redactions_total counter",
            f"aegis_redactions_total {stats['total_redactions']}",
            "# HELP aegis_blocked_injections_total Total number of requests blocked by the prompt-injection firewall.",
            "# TYPE aegis_blocked_injections_total counter",
            f"aegis_blocked_injections_total {stats['blocked_injections']}",
            "# HELP aegis_blocked_budgets_total Total number of requests blocked due to tenant budget limits.",
            "# TYPE aegis_blocked_budgets_total counter",
            f"aegis_blocked_budgets_total {stats['blocked_budgets']}",
            "# HELP aegis_spend_usd_total Total estimated LLM spend in USD.",
            "# TYPE aegis_spend_usd_total counter",
            f"aegis_spend_usd_total {stats['total_cost_usd']}",
            "",
        ]
        return Response(content="\n".join(lines), media_type="text/plain; version=0.0.4")

    @app.get("/v1/models")
    async def list_models() -> dict[str, Any]:
        return {
            "object": "list",
            "data": [
                {"id": m, "object": "model", "owned_by": "aegis-llm"}
                for m in DEFAULT_MODEL_PRICING
            ],
        }

    @app.get("/api/stats")
    async def api_stats() -> dict[str, Any]:
        return db.get_stats()

    @app.get("/api/tenants")
    async def api_tenants() -> list[dict[str, Any]]:
        return db.list_tenants()

    @app.get("/api/logs")
    async def api_logs(limit: int = 50) -> list[dict[str, Any]]:
        return db.recent_logs(limit=max(1, min(limit, 200)))

    @app.post("/api/tenants/{tenant}/budget")
    async def set_tenant_budget(tenant: str, body: BudgetUpdate) -> dict[str, Any]:
        if body.budget_usd < 0:
            raise HTTPException(status_code=400, detail="budget_usd must be >= 0")
        db.set_budget(tenant, body.budget_usd)
        status = db.get_budget_status(tenant)
        return {
            "tenant": status.tenant,
            "budget_usd": status.budget_usd,
            "spent_usd": status.spent_usd,
            "remaining_usd": status.remaining_usd,
        }

    @app.post("/v1/chat/completions")
    async def chat_completions(
        request: Request,
        x_aegis_tenant: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> Response:
        t0 = time.perf_counter()
        payload = await request.json()
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages:
            raise HTTPException(status_code=400, detail="'messages' must be a non-empty list")

        model = str(payload.get("model") or "gpt-4o-mini")
        tenant = (x_aegis_tenant or "default").strip() or "default"
        is_streaming = bool(payload.get("stream"))

        # 0. Per-tenant sliding-window RPM rate limiter
        rate_decision = limiter.check_and_record(tenant)
        if not rate_decision.allowed:
            latency_ms = (time.perf_counter() - t0) * 1000
            db.record_event(
                tenant=tenant,
                model=model,
                action="blocked_rate_limit",
                latency_ms=latency_ms,
            )
            return JSONResponse(
                status_code=429,
                content={
                    "error": {
                        "message": f"Tenant '{tenant}' exceeded rate limit ({rate_decision.limit} RPM)",
                        "type": "rate_limit_exceeded",
                        "code": "aegis_rate_limit_exceeded",
                    }
                },
                headers={
                    "Retry-After": str(rate_decision.retry_after_s),
                    "X-Aegis-Tenant": tenant,
                    "X-Aegis-Action": "blocked_rate_limit",
                    "X-RateLimit-Limit": str(rate_decision.limit),
                    "X-RateLimit-Remaining": "0",
                },
            )

        # 1. Per-tenant budget gate
        budget_status = db.get_budget_status(tenant)
        if budget_status.exceeded:
            latency_ms = (time.perf_counter() - t0) * 1000
            db.record_event(
                tenant=tenant,
                model=model,
                action="blocked_budget",
                latency_ms=latency_ms,
            )
            return JSONResponse(
                status_code=429,
                content={
                    "error": {
                        "message": f"Tenant '{tenant}' exceeded budget (${budget_status.spent_usd:.4f} / ${budget_status.budget_usd:.2f})",
                        "type": "budget_exceeded",
                        "code": "aegis_budget_exceeded",
                    }
                },
                headers={"X-Aegis-Tenant": tenant, "X-Aegis-Action": "blocked_budget"},
            )

        # 2. Prompt-injection & jailbreak firewall
        verdict = inspect_messages(messages)
        if verdict.flagged and cfg.injection_mode == "block":
            latency_ms = (time.perf_counter() - t0) * 1000
            db.record_event(
                tenant=tenant,
                model=model,
                action="blocked_injection",
                risk_score=verdict.risk_score,
                matched_rules=verdict.matched_rules,
                latency_ms=latency_ms,
            )
            return JSONResponse(
                status_code=403,
                content={
                    "error": {
                        "message": "Request blocked by AegisLLM Prompt-Injection Firewall",
                        "type": "policy_violation",
                        "code": "aegis_prompt_injection",
                        "matched_rules": verdict.matched_rules,
                        "risk_score": verdict.risk_score,
                    }
                },
                headers={
                    "X-Aegis-Tenant": tenant,
                    "X-Aegis-Action": "blocked_injection",
                    "X-Aegis-Risk-Score": str(verdict.risk_score),
                },
            )

        # 3. PII & secret redaction before upstream dispatch
        redaction_detail: dict[str, int] = {}
        sanitized_messages = messages
        if cfg.redact_pii:
            sanitized_messages, redaction_detail = redact_messages(messages)
        redaction_count = sum(redaction_detail.values())

        outbound_payload = dict(payload)
        outbound_payload["messages"] = sanitized_messages

        action = "flagged_allowed" if verdict.flagged else ("redacted_allowed" if redaction_count else "allowed")

        # 4. Upstream dispatch (mock mode or live OpenAI-compatible endpoint)
        if is_streaming:
            if cfg.mock_mode:
                last_user = next(
                    (str(m.get("content", "")) for m in reversed(sanitized_messages) if m.get("role") == "user"),
                    "",
                )
                reply_content = f"[AegisLLM mock:{model}] Received sanitized prompt: {last_user}"
                p_tok, c_tok = _approx_tokens(sanitized_messages, reply_content)
                cost_usd = estimate_cost_usd(model, p_tok, c_tok)
                chat_id = f"chatcmpl-{uuid.uuid4().hex[:16]}"
                created_ts = int(time.time())
                pieces = re.findall(r"\S+\s*", reply_content) or [reply_content]

                async def mock_sse_stream() -> AsyncIterator[bytes]:
                    try:
                        role_chunk = {
                            "id": chat_id,
                            "object": "chat.completion.chunk",
                            "created": created_ts,
                            "model": model,
                            "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}],
                        }
                        yield f"data: {json.dumps(role_chunk)}\n\n".encode("utf-8")
                        for piece in pieces:
                            chunk = {
                                "id": chat_id,
                                "object": "chat.completion.chunk",
                                "created": created_ts,
                                "model": model,
                                "choices": [{"index": 0, "delta": {"content": piece}, "finish_reason": None}],
                            }
                            yield f"data: {json.dumps(chunk)}\n\n".encode("utf-8")
                        done_chunk = {
                            "id": chat_id,
                            "object": "chat.completion.chunk",
                            "created": created_ts,
                            "model": model,
                            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                        }
                        yield f"data: {json.dumps(done_chunk)}\n\n".encode("utf-8")
                        yield b"data: [DONE]\n\n"
                    finally:
                        latency_ms = (time.perf_counter() - t0) * 1000
                        db.record_event(
                            tenant=tenant,
                            model=model,
                            action=action,
                            risk_score=verdict.risk_score,
                            matched_rules=verdict.matched_rules,
                            redactions=redaction_count,
                            redaction_detail=redaction_detail,
                            prompt_tokens=p_tok,
                            completion_tokens=c_tok,
                            cost_usd=cost_usd,
                            latency_ms=latency_ms,
                        )

                return StreamingResponse(
                    mock_sse_stream(),
                    media_type="text/event-stream",
                    headers={
                        "Cache-Control": "no-cache",
                        "X-Aegis-Tenant": tenant,
                        "X-Aegis-Action": action,
                        "X-Aegis-Redactions": str(redaction_count),
                        "X-Aegis-Cost-USD": f"{cost_usd:.8f}",
                    },
                )

            headers = {"Content-Type": "application/json"}
            if cfg.upstream_api_key:
                headers["Authorization"] = f"Bearer {cfg.upstream_api_key}"
            elif authorization:
                headers["Authorization"] = authorization

            upstream_url = f"{cfg.upstream_base_url.rstrip('/')}/chat/completions"
            client = httpx.AsyncClient(timeout=cfg.request_timeout_s)
            stream_cm = client.stream("POST", upstream_url, json=outbound_payload, headers=headers)
            try:
                resp = await stream_cm.__aenter__()
            except httpx.HTTPError as exc:
                await client.aclose()
                raise HTTPException(status_code=502, detail=f"Upstream LLM request failed: {exc}") from exc

            if resp.status_code >= 400:
                try:
                    raw_body = await resp.aread()
                    content_type = resp.headers.get("content-type", "application/json")
                finally:
                    await stream_cm.__aexit__(None, None, None)
                    await client.aclose()
                latency_ms = (time.perf_counter() - t0) * 1000
                db.record_event(
                    tenant=tenant,
                    model=model,
                    action=action,
                    risk_score=verdict.risk_score,
                    matched_rules=verdict.matched_rules,
                    redactions=redaction_count,
                    redaction_detail=redaction_detail,
                    latency_ms=latency_ms,
                )
                return Response(
                    content=raw_body,
                    status_code=resp.status_code,
                    media_type=content_type,
                    headers={
                        "X-Aegis-Tenant": tenant,
                        "X-Aegis-Action": action,
                        "X-Aegis-Redactions": str(redaction_count),
                    },
                )

            async def live_sse_stream() -> AsyncIterator[bytes]:
                collected_parts: list[str] = []
                stream_usage: dict[str, Any] = {}
                try:
                    async for line in resp.aiter_lines():
                        if line.startswith("data: "):
                            data_str = line[6:].strip()
                            if data_str and data_str != "[DONE]":
                                try:
                                    chunk_obj = json.loads(data_str)
                                    if isinstance(chunk_obj, dict):
                                        if chunk_obj.get("usage"):
                                            stream_usage = chunk_obj["usage"]
                                        for ch in chunk_obj.get("choices") or []:
                                            delta = ch.get("delta") or {}
                                            if isinstance(delta.get("content"), str):
                                                collected_parts.append(delta["content"])
                                except json.JSONDecodeError:
                                    pass
                        yield f"{line}\n".encode("utf-8")
                finally:
                    await stream_cm.__aexit__(None, None, None)
                    await client.aclose()
                    if stream_usage:
                        p_tok = int(stream_usage.get("prompt_tokens") or 0)
                        c_tok = int(stream_usage.get("completion_tokens") or 0)
                    else:
                        p_tok, c_tok = _approx_tokens(sanitized_messages, "".join(collected_parts))
                    cost_usd = estimate_cost_usd(model, p_tok, c_tok)
                    latency_ms = (time.perf_counter() - t0) * 1000
                    db.record_event(
                        tenant=tenant,
                        model=model,
                        action=action,
                        risk_score=verdict.risk_score,
                        matched_rules=verdict.matched_rules,
                        redactions=redaction_count,
                        redaction_detail=redaction_detail,
                        prompt_tokens=p_tok,
                        completion_tokens=c_tok,
                        cost_usd=cost_usd,
                        latency_ms=latency_ms,
                    )

            return StreamingResponse(
                live_sse_stream(),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "X-Aegis-Tenant": tenant,
                    "X-Aegis-Action": action,
                    "X-Aegis-Redactions": str(redaction_count),
                },
            )

        if cfg.mock_mode:
            last_user = next(
                (str(m.get("content", "")) for m in reversed(sanitized_messages) if m.get("role") == "user"),
                "",
            )
            reply_content = f"[AegisLLM mock:{model}] Received sanitized prompt: {last_user}"
            p_tok, c_tok = _approx_tokens(sanitized_messages, reply_content)
            upstream_data: dict[str, Any] = {
                "id": f"chatcmpl-{uuid.uuid4().hex[:16]}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": reply_content},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": p_tok,
                    "completion_tokens": c_tok,
                    "total_tokens": p_tok + c_tok,
                },
            }
            status_code = 200
        else:
            headers = {"Content-Type": "application/json"}
            if cfg.upstream_api_key:
                headers["Authorization"] = f"Bearer {cfg.upstream_api_key}"
            elif authorization:
                headers["Authorization"] = authorization

            upstream_url = f"{cfg.upstream_base_url.rstrip('/')}/chat/completions"
            try:
                async with httpx.AsyncClient(timeout=cfg.request_timeout_s) as client:
                    resp = await client.post(upstream_url, json=outbound_payload, headers=headers)
                status_code = resp.status_code
                upstream_data = resp.json()
            except httpx.HTTPError as exc:
                raise HTTPException(status_code=502, detail=f"Upstream LLM request failed: {exc}") from exc

        usage = upstream_data.get("usage") or {}
        prompt_tokens = int(usage.get("prompt_tokens") or 0)
        completion_tokens = int(usage.get("completion_tokens") or 0)
        cost_usd = estimate_cost_usd(model, prompt_tokens, completion_tokens)
        latency_ms = (time.perf_counter() - t0) * 1000

        db.record_event(
            tenant=tenant,
            model=model,
            action=action,
            risk_score=verdict.risk_score,
            matched_rules=verdict.matched_rules,
            redactions=redaction_count,
            redaction_detail=redaction_detail,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cost_usd=cost_usd,
            latency_ms=latency_ms,
        )

        return JSONResponse(
            status_code=status_code,
            content=upstream_data,
            headers={
                "X-Aegis-Tenant": tenant,
                "X-Aegis-Action": action,
                "X-Aegis-Redactions": str(redaction_count),
                "X-Aegis-Cost-USD": f"{cost_usd:.8f}",
                "X-Aegis-Latency-Ms": f"{latency_ms:.2f}",
            },
        )

    return app
