# AegisLLM — Enterprise Security, Compliance & ROI One-Pager

**Prepared for:** CISOs, VP of Engineering, Platform & AI Security Teams  
**Project:** AegisLLM (`v0.1.0`, MIT License) — [GitHub](https://github.com/aman179102/aegis-llm) · [Author Portfolio (`@aman179102`)](https://aman179102.netlify.app/)

---

## Executive Summary

Enterprise teams adopting generative AI face a recurring triad of production risks: **outbound data leakage** (PII and credentials pasted into prompts), **prompt-injection attacks** (instruction hijacking and data exfiltration), and **uncontrolled token spend** across internal teams and customer tenants.

**AegisLLM** is a self-hosted, OpenAI-compatible security proxy and CLI gateway that sits inside your own infrastructure. By changing a single `base_url` in existing OpenAI SDKs, organizations gain deterministic PII/secret redaction, prompt-injection enforcement, per-tenant USD budget caps, and an auditable request ledger—without routing sensitive traffic through a third-party SaaS intermediary.

---

## Core Security & Governance Capabilities

### 1. Pre-Egress PII & Secret Redaction
All outbound user and tool messages (both plain text and structured multimodal text parts) are sanitized **before** leaving your network:
- **Cloud & Developer Secrets:** PEM `PRIVATE_KEY` blocks, `OPENAI_KEY`, `GITHUB_TOKEN`, `AWS_ACCESS_KEY`, `GOOGLE_API_KEY`, `SLACK_TOKEN`, and `JWT` tokens.
- **Regulated PII & Financial Identifiers:** `EMAIL`, `PHONE` (international & `+91`), `SSN_US`, `PAN_IN` (Indian PAN), `AADHAAR_IN` (Indian Aadhaar), and `CREDIT_CARD` (verified via **Luhn checksum** to eliminate false positives on non-card numeric IDs).
- **Deterministic Placeholders:** Sensitive values are replaced with indexed tokens (e.g., `<REDACTED_OPENAI_KEY_1>`) and logged by category count without storing raw secrets in the audit summary.

### 2. Prompt-Injection & Jailbreak Firewall
Inbound non-system messages are inspected against deterministic security rules (`INJ-001` through `INJ-005`):
- **Instruction Override (`INJ-001`, severity 90):** Blocks attempts to ignore or override system policies.
- **System Prompt Exfiltration (`INJ-002`, severity 95):** Blocks attempts to dump hidden/developer instructions.
- **Jailbreak Framing (`INJ-003`, severity 85):** Detects unrestricted/DAN persona framing.
- **Delimiter Smuggling (`INJ-004`, severity 80):** Catches injected role tokens (`<|im_start|>`, `<|system|>`, `[INST]`, `### SYSTEM OVERRIDE ###`).
- **Credential/Env Exfiltration (`INJ-005`, severity 85):** Blocks prompts targeting `/etc/passwd`, `.env`, `process.env`, `os.environ`, or API secrets.
- **Flexible Rollout Modes:** Run in `block` (returns HTTP `403`), `flag` (audit-only), or `off` via `AEGIS_INJECTION_MODE`.

### 3. Per-Tenant Cost Control & Attribution
- **Hard Spend Caps:** Every request is attributed to an `X-Aegis-Tenant` header and checked against its configured USD budget in a persistent SQLite ledger (`aegis_ledger.db`) before upstream dispatch. Exceeded tenants receive HTTP `429` (`aegis_budget_exceeded`).
- **Multi-Provider Pricing Catalog:** Built-in token cost estimation across `gpt-4o`, `gpt-4o-mini`, `gpt-4.1`, `gpt-4.1-mini`, `gemini-2.5-flash`, `gemini-2.5-pro`, `claude-3-7-sonnet`, and `llama-3.3-70b` (plus configurable fallback pricing).
- **Dynamic Budget Management:** Update tenant caps at runtime via `POST /api/tenants/{tenant}/budget`.

### 4. Auditability & Live Observability
- **Structured Audit Trail:** Every request logs timestamp, tenant, model, action (`allowed`, `redacted_allowed`, `flagged_allowed`, `blocked_injection`, `blocked_budget`), risk score, matched rules, redaction counts/categories, token counts, estimated USD cost, and latency.
- **Response Telemetry Headers:** Downstream services receive `X-Aegis-Tenant`, `X-Aegis-Action`, `X-Aegis-Redactions`, `X-Aegis-Cost-USD`, and `X-Aegis-Latency-Ms`.
- **Self-Contained Dashboard & APIs:** Real-time web UI at `/` backed by `/api/stats`, `/api/tenants`, `/api/logs`, and `/healthz`.

---

## Compliance & Risk Alignment

| Control Area | How AegisLLM Supports Your Program |
| --- | --- |
| **Data Minimization (GDPR / DPDP / CCPA)** | Strips emails, phone numbers, SSNs, PAN, Aadhaar, and Luhn-valid card numbers before prompts reach external model providers. |
| **Secret Hygiene (SOC 2 / ISO 27001)** | Prevents accidental egress of AWS, OpenAI, GitHub, Google, Slack, JWT, and PEM private keys to third-party inference logs. |
| **Access & Abuse Prevention** | Enforces deterministic injection blocking (`403`) and per-tenant spend circuit breakers (`429`) with full audit logging. |
| **Data Sovereignty** | Runs 100% self-hosted inside your VPC or Docker environment (`docker compose up --build`); no external telemetry or SaaS dependency. |

---

## Deployment & Engineering ROI

- **Drop-In Adoption (Minutes, Not Quarters):** Works with any OpenAI-compatible client targeting OpenAI, Gemini, Groq, Together, Ollama, or vLLM via a single `base_url` change.
- **Minimal Infrastructure Footprint:** Built on Python 3.11+, FastAPI, Uvicorn, httpx, Pydantic, and SQLite. No GPU nodes, Redis clusters, or external databases required.
- **Zero-Key Validation & CI Integration:** Validate policies locally with `aegis-llm serve --mock` and scan prompts in CI pipelines using `aegis-llm scan "<text>"` (exits with code `2` on injection detection).
- **Open-Source Licensing:** MIT-licensed with zero per-seat or per-token gateway fees.

---

## Next Steps for Evaluation

1. **Local Sandbox (5 mins):**
   ```bash
   pip install -e .
   aegis-llm serve --mock --port 8080
   ```
   Open `http://127.0.0.1:8080/` to inspect the live dashboard.
2. **Containerized Pilot:** Run `docker compose up --build` and point a staging service's `base_url` to the proxy.
3. **Contact:** Aman Kumar (`@aman179102`) — [aman179102.netlify.app](https://aman179102.netlify.app/)
