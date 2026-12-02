# Compliance & Audit Mapping — AegisLLM

This document maps AegisLLM's technical controls in `aegis_llm/` to **GDPR**, **India's Digital Personal Data Protection Act (DPDP Act, 2023)**, and **SOC 2 Trust Services Criteria**.

> **Disclaimer**: This mapping describes technical controls implemented by AegisLLM and does not constitute legal advice. Organizations remain responsible for data processing agreements (DPAs) and organizational governance.

---

## 1. Data Minimization & Privacy-by-Design Architecture

AegisLLM enforces **zero-raw-PII persistence** in its SQLite audit ledger (`aegis_llm/ledger.py`):
- Outbound prompts are sanitized in-memory by `redact_messages()` (`aegis_llm/redactor.py`) before upstream dispatch.
- The `audit_logs` table records **metadata only**: `created_at`, `tenant`, `model`, `action`, `risk_score`, `matched_rules`, `redactions` (integer count), `redaction_detail` (JSON map of category counts such as `{"AADHAAR_IN": 1, "EMAIL": 2}`), `prompt_tokens`, `completion_tokens`, `cost_usd`, and `latency_ms`.
- Raw user prompts, LLM completions, and redacted secret values are **never** written to `audit_logs`.

---

## 2. GDPR (EU General Data Protection Regulation) Mapping

| GDPR Article | Requirement | AegisLLM Control |
| --- | --- | --- |
| **Art. 5(1)(c) — Data Minimisation** | Limit personal data shared with third-party processors (LLM APIs) to what is necessary | `AEGIS_REDACT_PII=1` strips emails, phone numbers, credit cards (Luhn-verified), JWTs, and national IDs into `<REDACTED_*>` tokens before upstream API calls. |
| **Art. 25 — Data Protection by Design & Default** | Technical safeguards enabled by default | `Settings.redact_pii` defaults to `True` (`AEGIS_REDACT_PII=1`); `Settings.injection_mode` defaults to `"block"`. |
| **Art. 32 — Security of Processing** | Prevent unauthorized disclosure & ensure confidentiality/resilience | Prompt-injection firewall (`INJ-001`–`INJ-005`) blocks exfiltration attempts (`INJ-005`); thread-safe SQLite ledger avoids storing raw personal data. |
| **Art. 30 — Records of Processing** | Maintain audit trail of processing activities | `audit_logs` records timestamped, per-tenant request metadata, policy actions (`allowed`, `redacted_allowed`, `blocked_injection`, `blocked_budget`), and token usage. |

---

## 3. India DPDP Act (2023) Mapping

| DPDP Provision | Requirement | AegisLLM Control |
| --- | --- | --- |
| **Sec. 6 & 8 — Purpose Limitation & Reasonable Security Safeguards** | Protect personal data of Data Principals against unauthorized processing or breach | Dedicated Indian PII rules (`AADHAAR_IN` for 12-digit UIDAI numbers starting `2–9`, `PAN_IN` for `[A-Z]{5}[0-9]{4}[A-Z]`, and `+91` `PHONE` numbers) redact sensitive identifiers before cross-border LLM API transmission. |
| **Sec. 8(5) — Breach Prevention** | Prevent accidental leakage of personal data to external sub-processors | Redaction executes synchronously prior to `httpx.AsyncClient.post()` in `app.py`; `audit_logs` never stores raw Aadhaar/PAN values. |
| **Sec. 8(7) — Storage Limitation / Erasure** | Do not retain personal data longer than necessary | Because AegisLLM never persists raw prompts or PII in `aegis_ledger.db`, there is no residual personal data in the proxy's audit store requiring erasure workflows. |

---

## 4. SOC 2 Trust Services Criteria Mapping

| SOC 2 Criteria | Control Objective | AegisLLM Control |
| --- | --- | --- |
| **CC6.1 / CC6.6 — Logical Access & Boundary Protection** | Restrict unauthorized actions and protect system boundaries | `firewall.py` blocks instruction overrides (`INJ-001`), system prompt leaks (`INJ-002`), jailbreaks (`INJ-003`), delimiter smuggling (`INJ-004`), and secret exfiltration (`INJ-005`) with HTTP 403. |
| **CC6.7 — Transmission Confidentiality** | Prevent unauthorized exposure of secrets/PII in outbound transmissions | `redactor.py` strips `PRIVATE_KEY`, `AWS_ACCESS_KEY`, `GITHUB_TOKEN`, `OPENAI_KEY`, `GOOGLE_API_KEY`, `SLACK_TOKEN`, `JWT`, `CREDIT_CARD`, `SSN_US`, `PAN_IN`, `AADHAAR_IN`, `EMAIL`, and `PHONE`. |
| **CC7.2 — System Monitoring & Anomaly Detection** | Monitor system components for security events and anomalies | `GET /api/stats`, `GET /api/logs`, `GET /api/tenants`, and Prometheus `GET /metrics` expose real-time counts of blocked injections, budget blocks, redactions, and spend. |
| **CC7.3 — Security Incident Evaluation** | Evaluate and log security policy violations | Every blocked or flagged request writes a structured event to `audit_logs` with `risk_score`, `matched_rules`, `tenant`, and `latency_ms`, plus `X-Aegis-Action` response headers. |
| **A1.2 — Availability & Resource Protection** | Protect against resource exhaustion and runaway costs | Per-tenant USD budget enforcement (`tenant_budgets`, HTTP 429 `blocked_budget`) and per-tenant sliding-window RPM rate limiting prevent single-tenant DoS or billing spikes. |
