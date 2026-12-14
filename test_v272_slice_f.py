"""Slice F acceptance tests: service-agnostic provider registry, declarative REST, budget isolation, circuit breaker, and fallback."""

from __future__ import annotations

import http.server
import json
import os
import threading
import unittest

from aniscrape.providers import (
    DeclarativeRestProvider,
    ProviderCapability,
    ProviderPolicy,
    ProviderRegistry,
    RestProviderConfig,
)
from aniscrape.router import ResearchBudget
from network_security import NetworkPolicy


class SliceFTests(unittest.TestCase):
    def test_f1_declarative_rest_provider_and_alternative_fallback(self) -> None:
        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                if self.path == "/fail":
                    self.send_response(429)
                    self.end_headers()
                    return
                if self.path == "/search":
                    body = json.dumps({"data": {"hits": [{"company": "Zeta AI", "site": "https://zeta.example"}]}}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, *a): pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        os.environ["TEST_PROV_KEY"] = "secret_tok_123"
        try:
            reg = ProviderRegistry()
            bad = DeclarativeRestProvider(RestProviderConfig(
                name="rate_limited_prov",
                base_url=f"http://127.0.0.1:{port}",
                endpoint="/fail",
                capabilities=[ProviderCapability.SEARCH],
                api_key_env="TEST_PROV_KEY",
                cost_per_call_usd=0.01,
            ))
            good = DeclarativeRestProvider(RestProviderConfig(
                name="custom_rest_prov",
                base_url=f"http://127.0.0.1:{port}",
                endpoint="/search",
                capabilities=[ProviderCapability.SEARCH],
                api_key_env="TEST_PROV_KEY",
                response_items_path="data.hits",
                response_field_map={"name": "company", "url": "site"},
                cost_per_call_usd=0.02,
            ))
            reg.register(bad)
            reg.register(good)

            pol = NetworkPolicy(allow_private_targets=True, respect_robots=False)
            budget = ResearchBudget(max_external_api_calls=2, max_cost_usd=0.05)

            res = reg.dispatch(
                ProviderCapability.SEARCH,
                {"query": "AI startups"},
                policy_mode=ProviderPolicy.CUSTOM_PRIORITY,
                priority_order=["rate_limited_prov", "custom_rest_prov"],
                budget=budget,
                network_policy=pol,
            )
            self.assertEqual(res["provider"], "custom_rest_prov")
            self.assertEqual(res["items"][0]["name"], "Zeta AI")
            self.assertTrue(res["items"][0]["is_untrusted_web_content"])

            # FREE_ONLY must make zero paid calls
            free_res = reg.dispatch(
                ProviderCapability.SEARCH,
                {"query": "other"},
                policy_mode=ProviderPolicy.FREE_ONLY,
                budget=budget,
                network_policy=pol,
            )
            self.assertIsNone(free_res["provider"])

            # Budget exhausted must block additional paid calls
            exhausted_budget = ResearchBudget(max_external_api_calls=0, max_cost_usd=0.0)
            b_res = reg.dispatch(
                ProviderCapability.SEARCH,
                {"query": "new query"},
                policy_mode=ProviderPolicy.HYBRID,
                budget=exhausted_budget,
                network_policy=pol,
            )
            self.assertIsNone(b_res["provider"])
            self.assertTrue(any("budget_exhausted" in e for e in b_res["errors"]))

            # Website-controlled registration must be rejected
            with self.assertRaises(PermissionError):
                reg.register(good, trusted_registration=False)
        finally:
            os.environ.pop("TEST_PROV_KEY", None)
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
