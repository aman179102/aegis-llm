# Security Policy — AegisLLM

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` (main) | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in AegisLLM (such as a PII redaction bypass, prompt-injection firewall evasion, tenant isolation flaw, or credential exposure), please report it responsibly:

1. **Do not** open a public GitHub issue with exploit details.
2. Email the security maintainers at **security@aegis-llm.local** (or use GitHub Private Vulnerability Reporting on the repository) with:
   - Affected component (`redactor.py`, `firewall.py`, `ledger.py`, `app.py`, etc.)
   - Minimal reproduction payload and expected vs. actual behavior
   - Impact assessment (e.g., PII leakage, budget bypass, denial of service)
3. We acknowledge reports within **48 hours** and aim to provide a fix or mitigation guidance within **7 business days** for critical/high issues.

---

## Threat Model

AegisLLM operates as an outbound security proxy between internal applications/agents and external OpenAI-compatible LLM providers.

### Trust Boundaries
1. **Trusted**: `system` role messages configured by the application (`firewall.inspect_messages` intentionally skips `role == "system"`).
2. **Untrusted**: `user`, `assistant`, and `tool` messages, including multimodal text parts (`type == "text"`), as well as HTTP headers (`X-Aegis-Tenant`).
3. **External / Semi-Trusted**: Upstream LLM providers (`AEGIS_UPSTREAM_URL`), which must never receive raw PII or secrets when `AEGIS_REDACT_PII=1`.

### Mitigated Threats
| Threat | Control | Implementation |
| --- | --- | --- |
| **Prompt Injection / Jailbreak** | Deterministic regex firewall (`INJ-001`–`INJ-005`) | `aegis_llm/firewall.py` (`block` returns HTTP 403; `audit` logs `flagged_allowed`) |
| **Role / Delimiter Smuggling** | Detects `<\|im_start\|>`, `<\|system\|>`, `[INST]`, `### SYSTEM OVERRIDE ###` | `INJ-004` in `aegis_llm/firewall.py` |
| **Credential & Environment Exfiltration** | Detects attempts to dump `/etc/passwd`, `process.env`, `os.environ`, `.env`, API keys | `INJ-005` in `aegis_llm/firewall.py` |
| **Outbound PII & Secret Leakage** | Pre-dispatch deterministic redaction | `aegis_llm/redactor.py` |
| **LLM Cost Exhaustion / Abuse** | Per-tenant USD budget gate (HTTP 429) & sliding-window RPM limiting | `aegis_llm/ledger.py`, `aegis_llm/rate_limiter.py` |
| **Audit Log PII Contamination** | Audit logs store only redaction counts & category breakdown (`redaction_detail`), never raw prompt text or matched secrets | `aegis_llm/ledger.py` |

### Known Limitations & Out-of-Scope Vectors
- **Encoded / Obfuscated Payloads**: The v1 deterministic regex firewall does not decode Base64, ROT13, hex, or Unicode homoglyph smuggling. Applications requiring semantic/encoded inspection should layer an ML classifier or pre-decode untrusted tool outputs.
- **Image / Non-Text Multimodal Parts**: Redaction and firewall inspection scan `content` strings and `{"type": "text", "text": ...}` parts. Embedded text inside `image_url` payloads is not OCR-scanned.
- **Tenant Header Spoofing**: `X-Aegis-Tenant` is trusted as provided by the caller; in production, deploy AegisLLM behind an authenticating API gateway that injects/verifies tenant identity.

---

## Redaction Guarantees

When `AEGIS_REDACT_PII=1` (default), `aegis_llm/redactor.py` applies ordered, deterministic regex substitution **before** any payload is sent to the upstream LLM or recorded in mock responses:

1. **Cryptographic & Cloud Secrets**:
   - `PRIVATE_KEY`: PEM blocks (`-----BEGIN ... PRIVATE KEY-----` to `-----END ... PRIVATE KEY-----`)
   - `OPENAI_KEY`: `sk-...`, `sk-proj-...`, `sk-svcacct-...`, `sk-admin-...`
   - `GITHUB_TOKEN`: `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, and `github_pat_`
   - `AWS_ACCESS_KEY`: `AKIA...` and `ASIA...` (20-char IAM access key IDs)
   - `GOOGLE_API_KEY`: `AIza...` (39-char Google API keys)
   - `SLACK_TOKEN`: `xox[baprs]-...`
   - `JWT`: 3-segment `eyJ...` JSON Web Tokens
2. **Financial & National Identity PII**:
   - `CREDIT_CARD`: 13–19 digit sequences validated with **Luhn checksum** (`_luhn_valid`) to prevent false positives on order/trace IDs
   - `PAN_IN`: Indian Permanent Account Number (`[A-Z]{5}[0-9]{4}[A-Z]`)
   - `AADHAAR_IN`: 12-digit Indian Aadhaar numbers starting with `2–9` (space, hyphen, or compact)
   - `SSN_US`: US Social Security Numbers (`\d{3}-\d{2}-\d{4}`)
   - `EMAIL` & `PHONE` (including `+91` Indian mobile and international E.164-like formats)
3. **Deterministic Placeholders**: Identical sensitive values within a message receive the same placeholder (`<REDACTED_LABEL_1>`) to preserve conversational coherence without exposing raw values.
