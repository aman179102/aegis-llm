"""Deterministic PII and secret redaction engine for outbound LLM prompts."""

from __future__ import annotations

import re
from dataclasses import dataclass, field


def _luhn_valid(digits: str) -> bool:
    """Validate credit card numbers via Luhn checksum to minimize false positives."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


@dataclass(frozen=True)
class RedactionRule:
    label: str
    pattern: re.Pattern[str]
    validator: str | None = None


RULES: tuple[RedactionRule, ...] = (
    RedactionRule(
        "PRIVATE_KEY",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    ),
    RedactionRule(
        "OPENAI_KEY",
        re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    RedactionRule(
        "GITHUB_TOKEN",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    ),
    RedactionRule(
        "AWS_ACCESS_KEY",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    RedactionRule(
        "GOOGLE_API_KEY",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    RedactionRule(
        "SLACK_TOKEN",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    ),
    RedactionRule(
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    RedactionRule(
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    RedactionRule(
        "CREDIT_CARD",
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        validator="luhn",
    ),
    RedactionRule(
        "PAN_IN",
        re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    ),
    RedactionRule(
        "AADHAAR_IN",
        re.compile(r"(?<![\d-])[2-9][0-9]{3}[-\s]?[0-9]{4}[-\s]?[0-9]{4}(?![\d-])"),
    ),
    RedactionRule(
        "SSN_US",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    ),
    RedactionRule(
        "PHONE",
        re.compile(r"(?<!\w)(?:\+91[-\s]?[6-9]\d{9}|\+\d{1,3}[-\s]?\(?\d{2,4}\)?[-\s]?\d{3,4}[-\s]?\d{4})\b"),
    ),
)


@dataclass
class RedactionResult:
    text: str
    counts: dict[str, int] = field(default_factory=dict)
    placeholders: dict[str, str] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.counts.values())


def redact_text(text: str) -> RedactionResult:
    """Redact secrets and PII from a string, returning sanitized text and counts."""
    if not text:
        return RedactionResult(text=text)

    counts: dict[str, int] = {}
    placeholders: dict[str, str] = {}
    value_to_token: dict[str, str] = {}
    sanitized = text

    for rule in RULES:
        def _replace(match: re.Match[str], _rule: RedactionRule = rule) -> str:
            raw = match.group(0)
            if _rule.validator == "luhn":
                digits = re.sub(r"[^0-9]", "", raw)
                if not _luhn_valid(digits):
                    return raw
            if raw in value_to_token:
                return value_to_token[raw]
            idx = counts.get(_rule.label, 0) + 1
            counts[_rule.label] = idx
            token = f"<REDACTED_{_rule.label}_{idx}>"
            value_to_token[raw] = token
            placeholders[token] = raw
            return token

        sanitized = rule.pattern.sub(_replace, sanitized)

    return RedactionResult(text=sanitized, counts=counts, placeholders=placeholders)


def redact_messages(messages: list[dict]) -> tuple[list[dict], dict[str, int]]:
    """Deep-sanitize OpenAI chat messages (string or list-of-parts content)."""
    total_counts: dict[str, int] = {}
    cleaned: list[dict] = []

    for msg in messages:
        new_msg = dict(msg)
        content = msg.get("content")
        if isinstance(content, str):
            res = redact_text(content)
            new_msg["content"] = res.text
            for k, v in res.counts.items():
                total_counts[k] = total_counts.get(k, 0) + v
        elif isinstance(content, list):
            new_parts = []
            for part in content:
                if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str):
                    res = redact_text(part["text"])
                    new_part = dict(part)
                    new_part["text"] = res.text
                    new_parts.append(new_part)
                    for k, v in res.counts.items():
                        total_counts[k] = total_counts.get(k, 0) + v
                else:
                    new_parts.append(part)
            new_msg["content"] = new_parts
        cleaned.append(new_msg)

    return cleaned, total_counts
