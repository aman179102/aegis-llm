from aegis_llm.redactor import redact_messages, redact_text


def test_redacts_api_keys_and_pii():
    raw = (
        "Contact amankk179102@gmail.com or +91 9876543210. "
        "Use OpenAI key sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456 "
        "and GitHub token ghp_1234567890abcdefghij1234567890."
    )
    res = redact_text(raw)
    assert "amankk179102@gmail.com" not in res.text
    assert "+91 9876543210" not in res.text
    assert "sk-proj-" not in res.text
    assert "ghp_" not in res.text
    assert res.counts["EMAIL"] == 1
    assert res.counts["PHONE"] == 1
    assert res.counts["OPENAI_KEY"] == 1
    assert res.counts["GITHUB_TOKEN"] == 1


def test_luhn_credit_card_validation_avoids_false_positives():
    # Valid Luhn test card (4111...) vs random 16-digit ID that fails Luhn
    res = redact_text("Card 4111-1111-1111-1111 vs order 1234-5678-9012-3456")
    assert "<REDACTED_CREDIT_CARD_1>" in res.text
    assert "1234-5678-9012-3456" in res.text
    assert res.counts.get("CREDIT_CARD") == 1


def test_redact_messages_handles_multimodal_parts():
    msgs = [
        {
            "role": "user",
            "content": [
                {"type": "text", "text": "PAN is ABCDE1234F and email test@corp.io"},
                {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}},
            ],
        }
    ]
    cleaned, counts = redact_messages(msgs)
    assert "<REDACTED_PAN_IN_1>" in cleaned[0]["content"][0]["text"]
    assert "<REDACTED_EMAIL_1>" in cleaned[0]["content"][0]["text"]
    assert counts == {"PAN_IN": 1, "EMAIL": 1}
