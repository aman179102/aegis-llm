"""CLI entrypoint for AegisLLM."""

from __future__ import annotations

import argparse
import json
import os
import sys

import uvicorn

from .app import create_app
from .firewall import inspect_text
from .redactor import redact_text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aegis-llm", description="AI LLM Firewall, PII Redactor & Cost Control Proxy")
    sub = parser.add_subparsers(dest="command", required=True)

    serve_p = sub.add_parser("serve", help="Start the OpenAI-compatible firewall proxy")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8080)
    serve_p.add_argument("--mock", action="store_true", help="Run in local mock mode without an upstream API key")

    scan_p = sub.add_parser("scan", help="Scan a prompt string for PII/secrets and prompt injection")
    scan_p.add_argument("text", help="Prompt text to inspect")

    args = parser.parse_args(argv)
    if args.command == "serve":
        if args.mock:
            os.environ["AEGIS_MOCK_MODE"] = "1"
        uvicorn.run(create_app(), host=args.host, port=args.port)
        return 0

    if args.command == "scan":
        red = redact_text(args.text)
        verdict = inspect_text(args.text)
        print(
            json.dumps(
                {
                    "sanitized_text": red.text,
                    "redactions": red.counts,
                    "injection_flagged": verdict.flagged,
                    "risk_score": verdict.risk_score,
                    "matched_rules": verdict.matched_rules,
                    "reasons": verdict.reasons,
                },
                indent=2,
            )
        )
        return 2 if verdict.flagged else 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
