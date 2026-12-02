# LinkedIn Launch Posts — AegisLLM

---

## Post 1: Engineering Architecture Angle

I just open-sourced **AegisLLM** — a lightweight, OpenAI-compatible AI firewall, real-time PII/secret redactor, and per-tenant cost control proxy built in Python.

Most teams adopting LLMs don't want to route sensitive prompts through yet another closed-source SaaS proxy, and they don't want to deploy Postgres + Redis + heavy ML models just to stop an API key from leaking to an upstream model.

So I built a single-service gateway (`FastAPI` + `httpx` + `SQLite`) that drops in front of OpenAI, Gemini, Groq, Together, Ollama, or vLLM with a one-line `base_url` change:

1. **Per-Tenant Budget Gate (`429`)** — Tracks token usage and estimated USD spend per `X-Aegis-Tenant` header in a thread-safe SQLite ledger.
2. **Prompt-Injection Firewall (`403`)** — Inspects user/tool messages (`block` | `flag` | `off`) for instruction overrides, system-prompt exfiltration, jailbreaks, delimiter smuggling, and credential dumping.
3. **Deterministic PII & Secret Redaction** — Strips PEM private keys, OpenAI/AWS/GitHub/Google/Slack keys, JWTs, emails, phone numbers, US SSNs, Indian PAN/Aadhaar, and Luhn-validated credit cards *before* prompts leave your network.
4. **Live Observability Dashboard** — Built-in UI at `/` with real-time spend bars, redaction counts, and audit logs.

Try it locally in 30 seconds with zero API keys using `--mock` mode:
`pip install -e . && aegis-llm serve --mock --port 8080`

Repo: https://github.com/aman179102/aegis-llm
Portfolio: https://aman179102.netlify.app/

#Python #OpenSource #AISecurity #LLMOps #FastAPI #DevSecOps

---

## Post 2: Enterprise Security & Cost Control Angle

If your engineering teams are calling LLM APIs in production, you probably have three blind spots right now:

1. **Secrets & PII in prompts:** Developers and end users routinely paste API keys, JWTs, customer emails, credit cards, and national IDs into LLM inputs.
2. **Prompt injection:** Untrusted user or tool inputs can hijack system instructions or attempt to exfiltrate system prompts and environment secrets.
3. **Runaway token bills:** Without per-team or per-customer USD caps, one noisy workflow or retry loop can drain an entire API budget.

To solve this without sending your data to an external SaaS intermediary, we built **AegisLLM** (MIT-licensed):

- **Zero-trust outbound sanitization:** Redacts 13 categories of secrets and PII (including Luhn-checked credit cards, AWS/GitHub/OpenAI keys, SSNs, and Indian PAN/Aadhaar) *inside your own VPC* before any prompt leaves your network.
- **Configurable firewall:** Blocks or flags prompt-injection patterns (`403`) while logging risk scores and matched rules to a persistent audit trail.
- **Hard tenant budgets:** Enforces per-tenant USD caps (`429`) with real-time visibility via `/api/stats`, `/api/tenants`, `/api/logs`, and a live web dashboard.
- **Zero-key testing & CI scanning:** Includes a `--mock` proxy mode and an `aegis-llm scan` CLI command for automated checks.

Drop it in front of OpenAI, Gemini, Groq, Ollama, or vLLM in minutes.

Explore AegisLLM: https://github.com/aman179102/aegis-llm
More about my work: https://aman179102.netlify.app/

#CyberSecurity #EnterpriseAI #CISO #AIGovernance #DataPrivacy #OpenSource
