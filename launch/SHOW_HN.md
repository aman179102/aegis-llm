# Show HN Submission — AegisLLM

## Title
Show HN: AegisLLM – Open-source OpenAI-compatible firewall, PII redactor & tenant cost proxy

## URL
https://github.com/aman179102/aegis-llm

---

## First Comment (Post immediately after submitting)

Hey HN! I built **AegisLLM** ([GitHub](https://github.com/aman179102/aegis-llm) · [Portfolio](https://aman179102.netlify.app/)) — a lightweight, MIT-licensed OpenAI-compatible reverse proxy and CLI security gateway in Python.

### Why I built this
Every engineering team I've talked to hits the same three walls when moving LLM integrations from prototype to production:

1. **Developers & users paste secrets and PII into prompts** (API keys, JWTs, PEM private keys, emails, credit cards, SSNs, Indian PAN/Aadhaar numbers) and it all goes straight to third-party inference APIs.
2. **Prompt injections and jailbreaks** (instruction overrides, system-prompt exfiltration, delimiter smuggling like `<|im_start|>`, credential dumping) hit the model unfiltered.
3. **Runaway token spend** — one buggy retry loop or noisy internal team/customer burns through an API key's budget with zero per-tenant attribution.

Existing enterprise AI gateways are either closed-source SaaS proxies (which means sending your unredacted prompts to *another* third party) or heavy platforms requiring Postgres, Redis, and ML model weights just to get started.

### How AegisLLM works
You drop AegisLLM in front of OpenAI, Gemini (OpenAI-compat), Groq, Together, Ollama, or vLLM by changing a single `base_url` in your OpenAI SDK:

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8080/v1",
    api_key="any-placeholder-if-server-holds-key",
    default_headers={"X-Aegis-Tenant": "payments-team"},
)
```

Every `POST /v1/chat/completions` request runs through a deterministic 4-stage pipeline:

1. **Per-Tenant Budget Gate** — Checks `X-Aegis-Tenant` against a persistent SQLite spend ledger (`aegis_ledger.db`). Returns HTTP `429` (`aegis_budget_exceeded`) if the tenant's USD cap is reached.
2. **Prompt-Injection Firewall** — Scans non-system messages against deterministic rules (`INJ-001`–`INJ-005`) covering instruction overrides, system-prompt exfiltration, jailbreak framing, delimiter smuggling, and credential/env dumping. Configurable via `AEGIS_INJECTION_MODE=block|flag|off` (returns `403` in `block` mode).
3. **Real-Time PII & Secret Redaction** — Strips 13 categories *before* prompts leave your network: PEM private keys, OpenAI/AWS/GitHub/Google/Slack keys, JWTs, emails, phone numbers, US SSNs, Indian PAN & Aadhaar, and Luhn-validated credit cards (so random 16-digit IDs don't trigger false positives). Replaces them with indexed placeholders like `<REDACTED_OPENAI_KEY_1>`.
4. **Upstream Dispatch + Audit Trail** — Forwards sanitized prompts upstream (or runs in `--mock` mode with zero API keys), computes estimated USD cost from token usage, logs the event to SQLite, and exposes a live dark-mode observability dashboard at `/`.

### Try it in 30 seconds (zero API keys needed)

```bash
pip install -e .
aegis-llm serve --mock --port 8080
```

There's also a CLI scanner (`aegis-llm scan "..."`) that outputs JSON and exits with code `2` if an injection is flagged, which makes it handy for CI/CD checks.

### Stack & Design Trade-offs
- **Stack**: Python 3.11+, FastAPI, Uvicorn, httpx, Pydantic, and stdlib `sqlite3` / `re`. No heavy NLP/ML dependencies.
- **Trade-offs**: Redaction and injection detection are deterministic regex + checksum (Luhn) rules rather than an LLM-as-a-judge or NER model. That keeps latency predictable and deployment dependency-free, at the cost of not catching novel semantic jailbreaks or unstructured PII that doesn't match patterns.

Would love feedback from folks running LLM proxies in production — especially on additional secret/PII patterns, streaming (`stream=True`) support, or multi-node ledger backends!
