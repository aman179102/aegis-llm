"""FastAPI OpenAI-compatible AI Firewall, PII Redactor & Cost Proxy."""

from __future__ import annotations

import time
import uuid
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from . import __version__
from .config import DEFAULT_MODEL_PRICING, Settings, estimate_cost_usd
from .dashboard import DASHBOARD_HTML
from .firewall import inspect_messages
from .ledger import Ledger
from .redactor import redact_messages


class BudgetUpdate(BaseModel):
    budget_usd: float


def _approx_tokens(messages: list[dict[str, Any]], reply_text: str) -> tuple[int, int]:
    """Fallback token estimator when upstream response omits usage."""
    in_chars = sum(len(str(m.get("content", ""))) for m in messages)
    return max(1, in_chars // 4), max(1, len(reply_text) // 4)


def create_app(settings: Settings | None = None, ledger: Ledger | None = None) -> FastAPI:
    cfg = settings or Settings()
    db = ledger or Ledger(db_path=cfg.db_path, default_budget_usd=cfg.default_tenant_budget_usd)

    app = FastAPI(title="AegisLLM", version=__version__)
    app.state.settings = cfg
    app.state.ledger = db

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
        }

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
    ) -> JSONResponse:
        t0 = time.perf_counter()
        payload = await request.json()
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages:
            raise HTTPException(status_code=400, detail="'messages' must be a non-empty list")

        model = str(payload.get("model") or "gpt-4o-mini")
        tenant = (x_aegis_tenant or "default").strip() or "default"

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

        # 4. Upstream dispatch (mock mode or live OpenAI-compatible endpoint)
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
        action = "flagged_allowed" if verdict.flagged else ("redacted_allowed" if redaction_count else "allowed")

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
