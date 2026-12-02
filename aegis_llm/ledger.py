"""SQLite-backed audit log and per-tenant spend ledger."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass


@dataclass
class TenantBudgetStatus:
    tenant: str
    spent_usd: float
    budget_usd: float

    @property
    def remaining_usd(self) -> float:
        return max(0.0, round(self.budget_usd - self.spent_usd, 8))

    @property
    def exceeded(self) -> bool:
        return self.budget_usd > 0 and self.spent_usd >= self.budget_usd


class Ledger:
    """Thread-safe SQLite store for request audit trails and tenant budgets."""

    def __init__(self, db_path: str = "aegis_ledger.db", default_budget_usd: float = 25.0) -> None:
        self.db_path = db_path
        self.default_budget_usd = default_budget_usd
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS tenant_budgets (
                    tenant TEXT PRIMARY KEY,
                    budget_usd REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    tenant TEXT NOT NULL,
                    model TEXT NOT NULL,
                    action TEXT NOT NULL,
                    risk_score INTEGER NOT NULL DEFAULT 0,
                    matched_rules TEXT NOT NULL DEFAULT '[]',
                    redactions INTEGER NOT NULL DEFAULT 0,
                    redaction_detail TEXT NOT NULL DEFAULT '{}',
                    prompt_tokens INTEGER NOT NULL DEFAULT 0,
                    completion_tokens INTEGER NOT NULL DEFAULT 0,
                    cost_usd REAL NOT NULL DEFAULT 0.0,
                    latency_ms REAL NOT NULL DEFAULT 0.0
                );
                """
            )
            self._conn.commit()

    def set_budget(self, tenant: str, budget_usd: float) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO tenant_budgets (tenant, budget_usd) VALUES (?, ?)
                ON CONFLICT(tenant) DO UPDATE SET budget_usd = excluded.budget_usd
                """,
                (tenant, budget_usd),
            )
            self._conn.commit()

    def get_budget_status(self, tenant: str) -> TenantBudgetStatus:
        with self._lock:
            row = self._conn.execute(
                "SELECT budget_usd FROM tenant_budgets WHERE tenant = ?", (tenant,)
            ).fetchone()
            budget = float(row["budget_usd"]) if row else self.default_budget_usd
            spent_row = self._conn.execute(
                "SELECT COALESCE(SUM(cost_usd), 0.0) AS spent FROM audit_logs WHERE tenant = ?",
                (tenant,),
            ).fetchone()
            spent = float(spent_row["spent"]) if spent_row else 0.0
            return TenantBudgetStatus(tenant=tenant, spent_usd=round(spent, 8), budget_usd=budget)

    def record_event(
        self,
        *,
        tenant: str,
        model: str,
        action: str,
        risk_score: int = 0,
        matched_rules: list[str] | None = None,
        redactions: int = 0,
        redaction_detail: dict[str, int] | None = None,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        cost_usd: float = 0.0,
        latency_ms: float = 0.0,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_logs (
                    created_at, tenant, model, action, risk_score, matched_rules,
                    redactions, redaction_detail, prompt_tokens, completion_tokens,
                    cost_usd, latency_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    tenant,
                    model,
                    action,
                    risk_score,
                    json.dumps(matched_rules or []),
                    redactions,
                    json.dumps(redaction_detail or {}),
                    prompt_tokens,
                    completion_tokens,
                    cost_usd,
                    round(latency_ms, 2),
                ),
            )
            self._conn.commit()

    def get_stats(self) -> dict:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total_requests,
                    COALESCE(SUM(CASE WHEN action = 'blocked_injection' THEN 1 ELSE 0 END), 0) AS blocked_injections,
                    COALESCE(SUM(CASE WHEN action = 'blocked_budget' THEN 1 ELSE 0 END), 0) AS blocked_budgets,
                    COALESCE(SUM(redactions), 0) AS total_redactions,
                    COALESCE(SUM(prompt_tokens + completion_tokens), 0) AS total_tokens,
                    COALESCE(SUM(cost_usd), 0.0) AS total_cost_usd
                FROM audit_logs
                """
            ).fetchone()
            return {
                "total_requests": int(row["total_requests"]),
                "blocked_injections": int(row["blocked_injections"]),
                "blocked_budgets": int(row["blocked_budgets"]),
                "total_redactions": int(row["total_redactions"]),
                "total_tokens": int(row["total_tokens"]),
                "total_cost_usd": round(float(row["total_cost_usd"]), 6),
            }

    def list_tenants(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT
                    t.tenant,
                    COALESCE(b.budget_usd, ?) AS budget_usd,
                    COALESCE(SUM(a.cost_usd), 0.0) AS spent_usd,
                    COUNT(a.id) AS request_count
                FROM (
                    SELECT DISTINCT tenant FROM audit_logs
                    UNION
                    SELECT tenant FROM tenant_budgets
                ) t
                LEFT JOIN tenant_budgets b ON b.tenant = t.tenant
                LEFT JOIN audit_logs a ON a.tenant = t.tenant
                GROUP BY t.tenant
                ORDER BY spent_usd DESC
                """,
                (self.default_budget_usd,),
            ).fetchall()
            return [
                {
                    "tenant": r["tenant"],
                    "budget_usd": float(r["budget_usd"]),
                    "spent_usd": round(float(r["spent_usd"]), 6),
                    "request_count": int(r["request_count"]),
                }
                for r in rows
            ]

    def recent_logs(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "created_at": r["created_at"],
                    "tenant": r["tenant"],
                    "model": r["model"],
                    "action": r["action"],
                    "risk_score": r["risk_score"],
                    "matched_rules": json.loads(r["matched_rules"]),
                    "redactions": r["redactions"],
                    "redaction_detail": json.loads(r["redaction_detail"]),
                    "prompt_tokens": r["prompt_tokens"],
                    "completion_tokens": r["completion_tokens"],
                    "cost_usd": r["cost_usd"],
                    "latency_ms": r["latency_ms"],
                }
                for r in rows
            ]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
