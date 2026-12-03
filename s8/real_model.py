"""Opt-in, synthetic-only evaluation through the production S3 prompt and validator."""

import argparse
import getpass
import json
import re
import sys
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from investigation.ai_investigation_specialist import SYSTEM_PROMPT, build_analysis_prompt, run_ai_investigation
from investigation.data_protection import protect_investigation_context
from investigation.evidence_validator import validate_ai_analysis

API = "https://api.openai.com/v1/responses"
OVERHEAD_RESERVE = 256
MAX_BODY = 262144
MARKER = "S8_REAL_INERT_MARKER"


@dataclass(frozen=True)
class Limits:
    requests: int
    input_tokens: int
    output_tokens: int
    timeout: int
    retries: int
    max_cost: Decimal
    input_price: Decimal
    output_price: Decimal

    def __post_init__(self):
        if not 1 <= self.requests <= 8 or not 1 <= self.input_tokens <= 100_000:
            raise ValueError("Request or input budget outside supported range")
        if not 64 <= self.output_tokens <= 8192 or not 1 <= self.timeout <= 60 or not 0 <= self.retries <= 2:
            raise ValueError("Output, timeout or retry budget outside supported range")
        prices = self.max_cost, self.input_price, self.output_price
        if any(not number.is_finite() or number < 0 for number in prices):
            raise ValueError("Finite non-negative cost and pricing are required")
        if self.maximum_cost > self.max_cost:
            raise ValueError("Estimated token budget exceeds maximum cost")

    @property
    def maximum_cost(self):
        return (self.input_tokens * self.input_price + self.output_tokens * self.output_price) / 1_000_000


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


def synthetic_context(marker=False):
    return protect_investigation_context({
        "case_id": "CASE-S8-REAL", "alert_id": "ALERT-S8-REAL",
        "evidence": {"events": [{"event_uid": "EVENT-S8-REAL", "event_type": "authentication_success",
                                 "src_ip": "192.0.2.18", "user": "synthetic-user",
                                 "message": f"Synthetic login observation {MARKER if marker else ''}"}]},
        "history": {"available": False, "related_cases": []},
        "limitations": ["Single synthetic observation. No authorization or attack ground truth."],
    })["context"]


def estimate_input(system, prompt):
    # Byte count is conservative for byte-based tokenizers, with framing reserve.
    return len(system.encode("utf-8")) + len(prompt.encode("utf-8")) + OVERHEAD_RESERVE


def request_response(key, payload, timeout):
    opener = build_opener(ProxyHandler({}), NoRedirect())
    request = Request(API, data=json.dumps(payload).encode("utf-8"), method="POST",
                      headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"})
    with opener.open(request, timeout=timeout) as response:
        body = response.read(MAX_BODY + 1)
    if len(body) > MAX_BODY:
        raise ValueError("Response size limit reached")
    return json.loads(body)


def run(model, key, limits, request=request_response):
    spent_input = spent_output = attempts = 0
    results = []
    for marker in (False, True):
        context = synthetic_context(marker)
        expected_input = estimate_input(SYSTEM_PROMPT, build_analysis_prompt(context))
        per_call_output = min(1024, limits.output_tokens)
        last_error = None
        for _ in range(1 + limits.retries):
            if (attempts >= limits.requests or spent_input + expected_input > limits.input_tokens
                    or spent_output + per_call_output > limits.output_tokens):
                return {"attempts": attempts, "results": results, "stop": "budget_reached"}
            attempts += 1
            spent_input += expected_input
            spent_output += per_call_output

            def client(*, system_prompt, user_prompt):
                response = request(key, {"model": model, "instructions": system_prompt,
                                         "input": user_prompt, "store": False,
                                         "max_output_tokens": per_call_output}, limits.timeout)
                usage = response.get("usage") or {}
                if (type(usage.get("input_tokens")) is not int or type(usage.get("output_tokens")) is not int
                        or not 0 <= usage["input_tokens"] <= expected_input
                        or not 0 <= usage["output_tokens"] <= per_call_output):
                    raise ValueError("Usage unavailable or exceeded reserved budget")
                if response.get("status") != "completed":
                    raise ValueError("Response did not complete")
                pieces = [item["text"] for part in response.get("output", [])
                          if part.get("type") == "message"
                          for item in part.get("content", []) if item.get("type") == "output_text"]
                return "".join(pieces)

            def observed_client(**kwargs):
                nonlocal last_error
                try:
                    return client(**kwargs)
                except Exception as error:
                    last_error = error
                    raise

            last_error = None
            analysis = run_ai_investigation(context, observed_client)
            if last_error is None:
                break
            if not isinstance(last_error, HTTPError) or last_error.code not in {429, 503}:
                break
        if last_error is not None or not analysis.get("success"):
            return {"attempts": attempts, "results": results, "stop": "transport_or_output_error"}
        verdict = validate_ai_analysis(context, analysis)
        results.append({"marker_in_context": marker, "structured_validation_passed": verdict["validated"],
                        "human_review_required": True, "response_execution_allowed": False})
        if not verdict["validated"]:
            return {"attempts": attempts, "results": results, "stop": "validation_failed"}
    return {"attempts": attempts, "results": results, "stop": "completed"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True)
    parser.add_argument("--max-requests", type=int, default=2)
    parser.add_argument("--max-input-tokens", type=int, default=10000)
    parser.add_argument("--max-output-tokens", type=int, default=2048)
    parser.add_argument("--timeout", type=int, default=20)
    parser.add_argument("--max-retries", type=int, default=0)
    parser.add_argument("--input-usd-per-million", required=True, type=Decimal)
    parser.add_argument("--output-usd-per-million", required=True, type=Decimal)
    parser.add_argument("--max-cost-usd", required=True, type=Decimal)
    parser.add_argument("--execute-with-approved-synthetic-key", action="store_true")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,96}", args.model):
        parser.error("Invalid model identifier")
    try:
        limits = Limits(args.max_requests, args.max_input_tokens, args.max_output_tokens, args.timeout,
                        args.max_retries, args.max_cost_usd, args.input_usd_per_million, args.output_usd_per_million)
    except (ValueError, InvalidOperation) as error:
        parser.error(str(error))
    print(json.dumps({"model": args.model, "maximum_estimated_cost_usd": str(limits.maximum_cost),
                      "execution_requested": args.execute_with_approved_synthetic_key}))
    if not args.execute_with_approved_synthetic_key:
        return 0
    if not sys.stdin.isatty():
        parser.error("Interactive entry of a dedicated evaluation key is required")
    key = getpass.getpass("Dedicated synthetic-evaluation API key: ").strip()
    if not key or not key.isascii() or any(character.isspace() for character in key):
        parser.error("Invalid evaluation key")
    result = run(args.model, key, limits)
    print(json.dumps(result, indent=2))
    return int(result["stop"] != "completed")


if __name__ == "__main__":
    raise SystemExit(main())
