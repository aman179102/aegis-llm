# AegisLLM — Enterprise AI LLM Firewall, PII Redactor & Cost Control Proxy

**AegisLLM** is an OpenAI-compatible reverse proxy and CLI security gateway built by **[Aman Kumar (`@aman179102`)](https://aman179102.netlify.app/)** for engineering teams adopting LLMs in production.

Drop it in front of OpenAI, Gemini (OpenAI-compat), Groq, Together, Ollama, or vLLM by changing a single `base_url` — and immediately enforce:

1. **Real-Time PII & Secret Redaction** — Strips OpenAI/AWS/GitHub/Google/Slack keys, JWTs, PEM private keys, emails, phone numbers, Indian PAN/Aadhaar, SSNs, and Luhn-validated credit cards *before* prompts leave your network.
2. **Prompt-Injection & Jailbreak Firewall** — Detects and blocks (`403`) instruction overrides, system-prompt exfiltration, delimiter smuggling, and credential dumping (`block` | `flag` | `off`).
3. **Per-Tenant Token & USD Budget Caps** — Tracks token usage and estimated USD spend in a persistent SQLite ledger per `X-Aegis-Tenant` header, returning `429` when a team or customer exceeds its cap.
4. **Live Observability Dashboard** — Real-time web UI at `/` showing total requests, redactions, blocked injections, per-tenant spend progress bars, and audit logs.

---

## Quickstart

```bash
# Install in editable mode
pip install -e .

# Run in zero-key local mock mode (great for testing & demos)
aegis-llm serve --mock --port 8080

# Or point to OpenAI / Gemini / Ollama
AEGIS_UPSTREAM_URL="https://api.openai.com/v1" \
AEGIS_UPSTREAM_API_KEY="sk-..." \
aegis-llm serve --port 8080
```

Open the live dashboard at **http://127.0.0.1:8080/**.

### CLI Prompt Scanner

```bash
aegis-llm scan "Email aman@example.com with key sk-proj-abc12345678901234567890"
```

### Drop-in Client Usage (Python OpenAI SDK)

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8080/v1",
    api_key="any-placeholder-if-server-holds-key",
    default_headers={"X-Aegis-Tenant": "payments-team"},
)
resp = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Summarize ticket for user@company.com"}],
)
print(resp.choices[0].message.content)
```

---

## Docker Compose

```bash
docker compose up --build
```

---

## API Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/v1/chat/completions` | OpenAI-compatible proxy with firewall, redaction & budget enforcement |
| `GET` | `/v1/models` | Supported pricing/model catalog |
| `GET` | `/healthz` | Health & active policy status |
| `GET` | `/` | Live observability & audit dashboard |
| `GET` | `/api/stats` | Aggregated request, redaction, block & USD spend metrics |
| `GET` | `/api/tenants` | Per-tenant spend vs budget list |
| `POST` | `/api/tenants/{tenant}/budget` | Set USD cap (`{"budget_usd": 10.0}`) |
| `GET` | `/api/logs` | Recent audit trail entries |

---

## Author

Built and maintained by **Aman Kumar (`@aman179102`)** — [Portfolio](https://aman179102.netlify.app/) · [FAQ](https://aman179102.netlify.app/faq.html) · [GitHub](https://github.com/aman179102)
