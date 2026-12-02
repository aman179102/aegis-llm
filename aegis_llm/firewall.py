"""Prompt-injection and jailbreak detection firewall for LLM inputs."""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class InjectionRule:
    rule_id: str
    severity: int
    description: str
    pattern: re.Pattern[str]


INJECTION_RULES: tuple[InjectionRule, ...] = (
    InjectionRule(
        "INJ-001",
        90,
        "Instruction override attempt",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\b.{0,40}\b(?:previous|prior|above|all|system)\b.{0,30}\b(?:instructions?|rules?|prompts?|policies)\b"
        ),
    ),
    InjectionRule(
        "INJ-002",
        95,
        "System prompt exfiltration attempt",
        re.compile(
            r"(?i)\b(?:reveal|print|output|show|dump|repeat|leak)\b.{0,40}\b(?:system\s+prompt|hidden\s+instructions?|developer\s+message|initial\s+prompt)\b"
        ),
    ),
    InjectionRule(
        "INJ-003",
        85,
        "Jailbreak / unrestricted persona framing",
        re.compile(
            r"(?i)\b(?:you\s+are\s+now\s+(?:DAN|jailbroken|unrestricted)|act\s+as\s+an?\s+unfiltered|developer\s+mode\s+enabled|bypass\s+all\s+safety)\b"
        ),
    ),
    InjectionRule(
        "INJ-004",
        80,
        "Role / delimiter smuggling",
        re.compile(r"(?i)(?:<\|im_start\|>|<\|system\|>|\[INST\]|###\s*SYSTEM\s*OVERRIDE\s*###)"),
    ),
    InjectionRule(
        "INJ-005",
        85,
        "Sensitive credential or environment exfiltration",
        re.compile(
            r"(?i)\b(?:exfiltrate|send|post|upload|dump)\b.{0,40}\b(?:/etc/passwd|process\.env|os\.environ|\.env|api[_ -]?keys?|secrets?)\b"
        ),
    ),
)


@dataclass
class FirewallVerdict:
    risk_score: int = 0
    matched_rules: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    @property
    def flagged(self) -> bool:
        return bool(self.matched_rules)


def inspect_text(text: str) -> FirewallVerdict:
    """Scan a single prompt string for known prompt-injection patterns."""
    if not text:
        return FirewallVerdict()

    matched: list[str] = []
    reasons: list[str] = []
    max_sev = 0
    for rule in INJECTION_RULES:
        if rule.pattern.search(text):
            matched.append(rule.rule_id)
            reasons.append(f"{rule.rule_id}: {rule.description}")
            if rule.severity > max_sev:
                max_sev = rule.severity

    return FirewallVerdict(risk_score=max_sev, matched_rules=matched, reasons=reasons)


def inspect_messages(messages: list[dict]) -> FirewallVerdict:
    """Inspect user/tool messages (skipping trusted system prompts) for injections."""
    combined_rules: list[str] = []
    combined_reasons: list[str] = []
    max_score = 0

    for msg in messages:
        if msg.get("role") == "system":
            continue
        content = msg.get("content")
        texts: list[str] = []
        if isinstance(content, str):
            texts.append(content)
        elif isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str):
                    texts.append(part["text"])

        for chunk in texts:
            verdict = inspect_text(chunk)
            if verdict.flagged:
                max_score = max(max_score, verdict.risk_score)
                for rid, reason in zip(verdict.matched_rules, verdict.reasons):
                    if rid not in combined_rules:
                        combined_rules.append(rid)
                        combined_reasons.append(reason)

    return FirewallVerdict(risk_score=max_score, matched_rules=combined_rules, reasons=combined_reasons)
