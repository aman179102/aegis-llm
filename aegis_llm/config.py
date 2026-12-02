"""Configuration, pricing tables, and tenant policy defaults for AegisLLM."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


# USD per 1M tokens: (input_usd_per_1m, output_usd_per_1m)
DEFAULT_MODEL_PRICING: dict[str, tuple[float, float]] = {
    "gpt-4o": (2.50, 10.00),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4.1": (2.00, 8.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "gemini-2.5-flash": (0.15, 0.60),
    "gemini-2.5-pro": (1.25, 10.00),
    "claude-3-7-sonnet": (3.00, 15.00),
    "llama-3.3-70b": (0.59, 0.79),
    "aegis-mock": (0.15, 0.60),
}
FALLBACK_PRICING: tuple[float, float] = (1.00, 3.00)


def estimate_cost_usd(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    """Calculate estimated USD cost for a completion from token counts."""
    normalized = model.lower().strip()
    in_price, out_price = FALLBACK_PRICING
    for key, prices in DEFAULT_MODEL_PRICING.items():
        if key in normalized:
            in_price, out_price = prices
            break
    cost = (prompt_tokens / 1_000_000.0) * in_price + (completion_tokens / 1_000_000.0) * out_price
    return round(cost, 8)


@dataclass
class Settings:
    """Runtime settings loaded from environment variables or overrides."""

    upstream_base_url: str = field(
        default_factory=lambda: os.getenv("AEGIS_UPSTREAM_URL", "https://api.openai.com/v1")
    )
    upstream_api_key: str = field(
        default_factory=lambda: os.getenv("AEGIS_UPSTREAM_API_KEY", "")
    )
    mock_mode: bool = field(
        default_factory=lambda: os.getenv("AEGIS_MOCK_MODE", "0").lower() in ("1", "true", "yes")
    )
    db_path: str = field(
        default_factory=lambda: os.getenv("AEGIS_DB_PATH", "aegis_ledger.db")
    )
    injection_mode: str = field(
        default_factory=lambda: os.getenv("AEGIS_INJECTION_MODE", "block").lower()
    )
    redact_pii: bool = field(
        default_factory=lambda: os.getenv("AEGIS_REDACT_PII", "1").lower() in ("1", "true", "yes")
    )
    default_tenant_budget_usd: float = field(
        default_factory=lambda: float(os.getenv("AEGIS_DEFAULT_BUDGET_USD", "25.0"))
    )
    request_timeout_s: float = field(
        default_factory=lambda: float(os.getenv("AEGIS_TIMEOUT_S", "60.0"))
    )
    rpm_limit: int = field(
        default_factory=lambda: int(os.getenv("AEGIS_RPM_LIMIT", "60"))
    )
