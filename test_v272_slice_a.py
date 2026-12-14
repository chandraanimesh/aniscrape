"""Slice A acceptance tests: ExecutionRouter, ResearchBudget, InFlightRequestDeduplicator, backends, and 100/1000-page benchmarks."""

from __future__ import annotations

import asyncio
import http.server
import threading
import time
import unittest

from aniscrape.extraction_backend import PythonExtractionBackend, get_extraction_backend
from aniscrape.net_backend import (
    GoNetworkingBackend,
    PythonAsyncNetworkBackend,
    detect_backend_capabilities,
    get_network_backend,
)
from aniscrape.router import (
    BudgetExhaustedError,
    EscalationStage,
    ExecutionProfile,
    ExecutionRouter,
    InFlightRequestDeduplicator,
    ResearchBudget,
    resolve_execution_profile,
)
from network_security import NetworkPolicy, UnsafeTargetError


class SliceATests(unittest.TestCase):
    def test_a1_execution_profiles_and_progressive_escalation(self) -> None:
        calls = []

        def h_http(ctx):
            calls.append("http")
            return {"items": []}

        def h_deep(ctx):
            calls.append("deep")
            return {"items": [{"name": "Acme"}]}

        def h_browser(ctx):
            calls.append("browser")
            return {"items": [{"name": "Acme"}, {"name": "Beta"}]}

        router = ExecutionRouter({
            EscalationStage.NATIVE_HTTP: h_http,
            EscalationStage.DEEP_DETERMINISTIC: h_deep,
            EscalationStage.DYNAMIC_BROWSER: h_browser,
        })

        # BALANCED stops at DEEP_DETERMINISTIC once sufficient
        out = router.execute(
            profile=ExecutionProfile.BALANCED,
            sufficiency_check=lambda r: bool(r and len(r.get("items", [])) >= 1),
        )
        self.assertTrue(out["sufficient"])
        self.assertEqual(calls, ["http", "deep"])
        self.assertEqual(out["resolved_profile"], "BALANCED")

        # AUTO escalates to DEEP when dynamic signals are present
        calls.clear()
        out2 = router.execute(
            profile=ExecutionProfile.AUTO,
            has_dynamic_signals=True,
            sufficiency_check=lambda r: bool(r and len(r.get("items", [])) >= 2),
        )
        self.assertTrue(out2["sufficient"])
        self.assertEqual(calls, ["http", "deep", "browser"])
        self.assertEqual(out2["resolved_profile"], "DEEP")

    def test_a2_shared_research_budget_enforcement(self) -> None:
        b = ResearchBudget(
            max_requests=2,
            max_pages=2,
            max_browser_actions=1,
            max_research_hops=1,
            max_llm_tokens=100,
            max_external_api_calls=1,
            max_cost_usd=0.05,
        )
        b.consume_request()
        b.consume_request()
        with self.assertRaises(BudgetExhaustedError):
            b.consume_request()

        b.consume_browser_action()
        with self.assertRaises(BudgetExhaustedError):
            b.consume_browser_action()

        b.consume_llm_tokens(80)
        with self.assertRaises(BudgetExhaustedError):
            b.consume_llm_tokens(30)

        res_id = b.reserve_external_call(0.03)
        self.assertTrue(res_id.startswith("res_"))
        self.assertFalse(b.can_afford_external(0.03))
        b.settle_external_call(0.03, 0.02)
        snap = b.snapshot()
        self.assertEqual(snap["used_requests"], 2)
        self.assertAlmostEqual(snap["used_cost_usd"], 0.02, places=4)

    def test_a3_inflight_request_deduplicator(self) -> None:
        dedup = InFlightRequestDeduplicator()
        counter = {"n": 0}

        async def _work():
            counter["n"] += 1
            await asyncio.sleep(0.03)
            return {"ok": True, "n": counter["n"]}

        async def _run():
            return await asyncio.gather(*(dedup.run("https://example.com/a", _work) for _ in range(5)))

        results = asyncio.run(_run())
        self.assertEqual(counter["n"], 1)
        self.assertEqual(len(results), 5)
        self.assertEqual(dedup.stats["coalesced"], 4)

    def test_a4_backend_capability_detection_and_safe_fallback(self) -> None:
        caps = detect_backend_capabilities()
        self.assertTrue(caps["extraction"]["python"])
        self.assertTrue(caps["networking"]["python_async"])
        # Available native backends select themselves; unknown backends degrade safely to Python
        expected_ext = "rust_native" if caps["extraction"]["rust_native"] else "python"
        expected_net = "go_worker" if caps["networking"]["go_worker"] else "python_async"
        self.assertEqual(get_extraction_backend("rust_native").name, expected_ext)
        self.assertEqual(get_network_backend("go_worker").name, expected_net)
        self.assertEqual(get_extraction_backend("__nonexistent__").name, "python")
        self.assertEqual(get_network_backend("__nonexistent__").name, "python_async")
        self.assertFalse(GoNetworkingBackend(binary_path="__nonexistent__").is_available())

    def test_a5_extended_extraction_methods_and_1000_page_benchmark(self) -> None:
        b = PythonExtractionBackend()
        html = (
            '<html><head><title>Test Co</title></head><body>'
            '<h1>Acme Robotics Inc</h1><p>Building industrial robots in Pune.</p>'
            '<a href="/about">About Us</a><a href="https://partner.example/x">Partner</a>'
            '</body></html>'
        )
        links = b.extract_links(html, "https://acmerobotics.example/")
        self.assertEqual(len(links), 2)
        fp1 = b.content_fingerprint("  Hello   World  ")
        fp2 = b.content_fingerprint("hello world")
        self.assertEqual(fp1, fp2)
        cands = b.extract_entity_candidates("Acme Robotics Inc partnered with Beta Systems.")
        self.assertTrue(any("Acme Robotics" in c for c in cands))
        deduped = b.batch_match_and_dedupe([
            {"domain": "acme.com", "name": "Acme"},
            {"domain": "ACME.COM", "name": "Acme Inc"},
            {"domain": "beta.com", "name": "Beta"},
        ])
        self.assertEqual(len(deduped), 2)

        # Controlled 1,000-page CPU extraction benchmark
        t0 = time.perf_counter()
        for _ in range(1000):
            b.extract_links(html, "https://acmerobotics.example/")
            b.content_fingerprint(html)
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 5.0)

    def test_a6_networking_ssrf_and_100_page_benchmark(self) -> None:
        backend = PythonAsyncNetworkBackend()

        # SSRF blocked by default
        async def _ssrf():
            return await backend.fetch_many(["http://127.0.0.1:80/secret"], policy=NetworkPolicy())

        res_ssrf = asyncio.run(_ssrf())
        self.assertFalse(res_ssrf[0]["ok"])
        self.assertIn("UnsafeTargetError", res_ssrf[0]["error"])

        # Controlled 100-page local benchmark
        body = b"<html><title>Bench</title><p>OK</p></html>"

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            pol = NetworkPolicy(allow_private_targets=True, respect_robots=False)
            urls = [f"http://127.0.0.1:{port}/p{i}" for i in range(100)]
            t0 = time.perf_counter()
            res = asyncio.run(backend.fetch_many(urls, policy=pol))
            dt = time.perf_counter() - t0
            self.assertEqual(sum(1 for r in res if r.get("ok")), 100)
            self.assertLess(dt, 5.0)
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()
