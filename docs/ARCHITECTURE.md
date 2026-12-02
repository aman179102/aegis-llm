# AegisLLM Architecture

**AegisLLM** is an OpenAI-compatible reverse proxy, deterministic PII/secret redactor, prompt-injection firewall, and per-tenant cost/rate-limit gateway built on FastAPI, Pydantic, HTTPX, and SQLite.

---

## 1. Request Lifecycle

Every `POST /v1/chat/completions` request passes through four deterministic security and governance stages before any token reaches an upstream LLM provider:

```mermaid
flowchart TD
    A["Client Request<br/>POST /v1/chat/completions<br/>Header: X-Aegis-Tenant"] --> B{"1. Rate Limiter<br/>SlidingWindowRateLimiter"}
    B -- "Exceeded (429)" --> L1["Record blocked_rate_limit<br/>Return 429 + Retry-After"]
    B -- "Allowed" --> C{"2. Tenant Budget Gate<br/>SQLite Ledger"}
    C -- "spent >= budget (429)" --> L2["Record blocked_budget<br/>Return 429 aegis_budget_exceeded"]
    C -- "Within Budget" --> D{"3. Prompt-Injection Firewall<br/>INJ-001 .. INJ-005"}
    D -- "Flagged & mode=block (403)" --> L3["Record blocked_injection<br/>Return 403 aegis_prompt_injection"]
    D -- "Clean or mode=flag/off" --> E["4. Deterministic PII & Secret Redactor<br/>13 Regex + Luhn Rules"]
    E --> F{"5. Upstream Dispatch<br/>Mock Mode or Live HTTPX"}
    F -- "stream: true" --> G["SSE Streaming<br/>chat.completion.chunk + [DONE]"]
    F -- "stream: false" --> H["JSON Completion Response"]
    G --> I["6. Post-Flight Accounting<br/>Estimate Cost + Record Audit Log + /metrics"]
    H --> I
```

---

## 2. Core Components

| Module | Responsibility | Key Symbols |
| --- | --- | --- |
| `aegis_llm/app.py` | FastAPI application factory, OpenAI-compatible `/v1/chat/completions` (JSON & SSE streaming), `/v1/models`, `/healthz`, `/metrics`, and `/api/*` dashboard endpoints. | `create_app`, `chat_completions`, `api_stats` |
| `aegis_llm/rate_limiter.py` | Thread-safe per-tenant sliding-window RPM rate limiter (`AEGIS_RPM_LIMIT`, default `60`). | `SlidingWindowRateLimiter`, `RateLimitDecision` |
| `aegis_llm/firewall.py` | Regex-based prompt-injection and jailbreak detector scanning user/tool messages (skipping trusted `system` prompts). | `INJECTION_RULES`, `inspect_messages`, `inspect_text`, `FirewallVerdict` |
| `aegis_llm/redactor.py` | Deterministic secret & PII redaction engine replacing matches with stable per-request placeholders (`<REDACTED_EMAIL_1>`, etc.). | `RULES`, `redact_text`, `redact_messages`, `RedactionResult` |
| `aegis_llm/ledger.py` | Thread-safe SQLite persistence for `tenant_budgets` and `audit_logs` with `threading.Lock`. | `Ledger`, `TenantBudgetStatus` |
| `aegis_llm/config.py` | Environment-backed `Settings` dataclass and per-1M-token USD pricing table (`DEFAULT_MODEL_PRICING`). | `Settings`, `estimate_cost_usd` |
| `aegis_llm/dashboard.py` | Self-contained dark-mode HTML/JS observability dashboard served at `/`. | `DASHBOARD_HTML` |
| `aegis_llm/cli.py` | CLI entrypoint supporting `aegis-llm serve` and `aegis-llm scan`. | `main` |

---

## 3. Security & Governance Engines

### Prompt-Injection Firewall (`aegis_llm/firewall.py`)
Scans non-`system` message contents against five high-signal rule families:
- **`INJ-001` (Severity 90):** Instruction override attempts (e.g., *"ignore previous instructions"*).
- **`INJ-002` (Severity 95):** System prompt / developer message exfiltration attempts.
- **`INJ-003` (Severity 85):** Jailbreak and unrestricted persona framing (`DAN`, `developer mode enabled`).
- **`INJ-004` (Severity 80):** Role and delimiter smuggling (`<|im_start|>`, `<|system|>`, `[INST]`, `### SYSTEM OVERRIDE ###`).
- **`INJ-005` (Severity 85):** Credential and environment exfiltration (`/etc/passwd`, `process.env`, `os.environ`, `.env`, API keys).

Behavior is controlled by `AEGIS_INJECTION_MODE`:
- `block` (default): Rejects flagged requests with HTTP `403` and `X-Aegis-Action: blocked_injection`.
- `flag`: Logs the risk score and matched rules, forwards the request, and sets `X-Aegis-Action: flagged_allowed`.
- `off`: Bypasses firewall blocking.

### Deterministic PII & Secret Redactor (`aegis_llm/redactor.py`)
Runs 13 ordered rules before upstream dispatch when `AEGIS_REDACT_PII=1`:
- **Credentials & Keys:** `PRIVATE_KEY` (PEM blocks), `OPENAI_KEY` (`sk-...`), `GITHUB_TOKEN` (`ghp_...`, `github_pat_...`), `AWS_ACCESS_KEY` (`AKIA...`/`ASIA...`), `GOOGLE_API_KEY` (`AIza...`), `SLACK_TOKEN` (`xox...`), `JWT`.
- **PII & Financial:** `EMAIL`, `CREDIT_CARD` (validated via Luhn checksum to avoid false positives on IDs), `PAN_IN` (Indian PAN), `AADHAAR_IN` (Indian Aadhaar), `SSN_US`, `PHONE` (E.164 / `+91`).

Each unique secret/PII value within a prompt is consistently mapped to `<REDACTED_<LABEL>_<N>>`.

### Per-Tenant Ledger & Rate Limiting (`aegis_llm/ledger.py`, `aegis_llm/rate_limiter.py`)
- **Tenancy:** Identified via `X-Aegis-Tenant` HTTP header (defaults to `"default"`).
- **Budgets:** Stored in SQLite `tenant_budgets` (default `$25.00` USD via `AEGIS_DEFAULT_BUDGET_USD`), updatable at runtime via `POST /api/tenants/{tenant}/budget`.
- **Audit Trail:** `audit_logs` records timestamp, tenant, model, action, risk score, matched rule IDs, redaction counts/categories, token counts, estimated USD cost, and latency—**never storing raw prompt text or redacted secret values**.
- **Observability:** Exposed via the live web UI (`/`), JSON APIs (`/api/stats`, `/api/tenants`, `/api/logs`), and Prometheus exposition endpoint (`GET /metrics`).
