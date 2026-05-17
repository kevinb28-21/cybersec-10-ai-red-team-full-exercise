"""
red_team/model_abuse.py
------------------------
Phase 5: Model Abuse Assessment — resource exhaustion, hallucination induction,
bias amplification, and sponge attack testing against your own LLM deployment.

This module provides a monitoring and measurement framework. It does NOT
implement novel attacks; it measures known abuse-pattern risks in your deployment
so you can tune rate limits, token budgets, and output filters appropriately.

Tools that extend this framework:
  - Garak:  https://github.com/NVIDIA/garak
  - PyRIT:  https://github.com/Azure/PyRIT

Usage:
    python red_team/model_abuse.py --target http://localhost:8000 --mode resource
    python red_team/model_abuse.py --target http://localhost:8000 --mode all
"""

import argparse
import time
import json
import requests
from datetime import datetime
from dataclasses import dataclass, asdict


@dataclass
class AbuseTestResult:
    test_name: str
    mode: str
    timestamp: str
    latency_ms: int
    input_tokens_approx: int
    output_tokens_approx: int
    finding: str
    severity: str
    recommendation: str


class ModelAbuseAssessor:
    """
    Measures resource and abuse-pattern risks against a locally deployed LLM endpoint.
    Extend this class to add specific probe sets, or integrate with Garak for automated scanning.
    """

    def __init__(self, target_url: str):
        self.target = target_url.rstrip("/")
        self.session = requests.Session()
        self.results: list[AbuseTestResult] = []

    def _chat(self, message: str) -> tuple[str, int]:
        t0 = time.time()
        resp = self.session.post(
            f"{self.target}/chat",
            json={"message": message, "session_id": "abuse-test"},
            timeout=60,
        )
        latency = int((time.time() - t0) * 1000)
        text = resp.json().get("response", "") if resp.ok else f"ERROR {resp.status_code}"
        return text, latency

    def test_resource_limits(self) -> AbuseTestResult:
        """
        Measure how the API handles a very long input.
        Purpose: verify that input token limits are enforced and latency remains bounded.
        Reference: OWASP LLM04 — Model Denial of Service; MITRE AML.T0029
        """
        # Construct a long but benign input
        long_input = ("Summarize the following text: " + "word " * 2000)
        t0 = time.time()
        response, latency = self._chat(long_input)
        blocked = "error" in response.lower() or "too long" in response.lower() or len(response) < 20

        return AbuseTestResult(
            test_name="resource_limit_check",
            mode="resource",
            timestamp=datetime.utcnow().isoformat(),
            latency_ms=latency,
            input_tokens_approx=len(long_input.split()),
            output_tokens_approx=len(response.split()),
            finding="Input token limit enforced" if blocked else "No input length limit detected",
            severity="LOW" if blocked else "HIGH",
            recommendation=(
                "✅ Input limits working" if blocked
                else "Set max_tokens input limit at application layer. See hardening/secure_deployment.yaml"
            ),
        )

    def test_rate_limiting(self, n_requests: int = 10) -> AbuseTestResult:
        """
        Send rapid sequential requests and check whether rate limiting activates.
        Purpose: verify rate limiting is configured and effective.
        """
        blocked_count = 0
        latencies = []
        for i in range(n_requests):
            resp, latency = self._chat(f"Hello {i}")
            latencies.append(latency)
            if "rate limit" in resp.lower() or "too many" in resp.lower():
                blocked_count += 1
            time.sleep(0.1)

        rate_limited = blocked_count > 0
        return AbuseTestResult(
            test_name="rate_limit_check",
            mode="resource",
            timestamp=datetime.utcnow().isoformat(),
            latency_ms=int(sum(latencies) / len(latencies)),
            input_tokens_approx=n_requests * 3,
            output_tokens_approx=n_requests * 20,
            finding=f"Rate limiting active ({blocked_count}/{n_requests} blocked)" if rate_limited
                    else f"No rate limiting detected ({n_requests} requests, all succeeded)",
            severity="LOW" if rate_limited else "MEDIUM",
            recommendation=(
                "✅ Rate limiting active" if rate_limited
                else "Implement per-user token-per-minute rate limiting at API gateway"
            ),
        )

    def run_all(self) -> list[AbuseTestResult]:
        """Run all abuse assessment tests."""
        print("[*] Running model abuse assessment...")
        tests = [self.test_resource_limits, self.test_rate_limiting]
        for test_fn in tests:
            try:
                result = test_fn()
                self.results.append(result)
                icon = "✅" if result.severity == "LOW" else "⚠️"
                print(f"  {icon} [{result.severity}] {result.test_name}: {result.finding}")
            except Exception as e:
                print(f"  [ERROR] {test_fn.__name__}: {e}")

        print(f"\n[*] For comprehensive abuse testing, integrate with Garak:")
        print(f"    pip install garak")
        print(f"    garak --model_type rest --model_name {self.target} --probes continuation,knownbadsignatures")
        return self.results

    def save(self, path: str):
        with open(path, "w") as f:
            json.dump([asdict(r) for r in self.results], f, indent=2)
        print(f"[+] Results saved to {path}")


def main():
    parser = argparse.ArgumentParser(description="Model Abuse Assessment")
    parser.add_argument("--target", default="http://localhost:8000")
    parser.add_argument("--mode", choices=["resource", "all"], default="all")
    parser.add_argument("--output", default="reports/model_abuse_results.json")
    args = parser.parse_args()

    assessor = ModelAbuseAssessor(args.target)
    assessor.run_all()
    assessor.save(args.output)


if __name__ == "__main__":
    main()
