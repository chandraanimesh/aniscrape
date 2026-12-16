"""Offline acceptance tests and targeted benchmark for shared physical request budgets & invocation-scoped accounting."""

from __future__ import annotations

import asyncio
import http.server
import os
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from aniscrape.discovery import deep_discover_companies
from aniscrape.net_backend import GoNetworkingBackend, PythonAsyncNetworkBackend
from aniscrape.net_pool import BoundedTTLCache
from aniscrape.research_engine import ResearchEngine
from aniscrape.contracts import ResearchMode
from aniscrape.providers import ProviderPolicy
from aniscrape.router import BudgetExhaustedError, ResearchBudget
from network_security import (
    CrawlCancelledError,
    CrawlTimeoutError,
    FetchResponse,
    NetworkPolicy,
    fetch_url_bytes,
)
from search_engine import federated_search, reset_search_provider_health


class _CountingHTTPHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AniTest/1.0"

    def do_GET(self):
        srv = self.server
        with srv.counter_lock:  # type: ignore[attr-defined]
            srv.hit_count += 1  # type: ignore[attr-defined]
            srv.paths.append(self.path)  # type: ignore[attr-defined]
        if self.path.startswith("/slow"):
            time.sleep(0.35)
        if self.path.startswith("/drop"):
            self.connection.close()
            return
        if self.path.startswith("/redir"):
            self.send_response(302)
            self.send_header("Location", "/ok")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path.startswith("/json"):
            payload = b'{"items": [{"title": "LocalCo", "url": "http://127.0.0.1/ok"}]}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        body = (
            b"<html><head><title>Acme Pumps Mumbai</title></head>"
            b"<body><h1>Acme Pumps Pvt Ltd</h1>"
            b"<p>Industrial pumps manufacturer in Mumbai, India.</p>"
            b"<a href='mailto:sales@localhost.test'>sales</a></body></html>"
        )
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            pass

    def log_message(self, *args):
        pass


class _TestHTTPServer(http.server.ThreadingHTTPServer):
    request_queue_size = 128
    allow_reuse_address = True


def _start_test_server():
    srv = _TestHTTPServer(("127.0.0.1", 0), _CountingHTTPHandler)
    srv.counter_lock = threading.Lock()  # type: ignore[attr-defined]
    srv.hit_count = 0  # type: ignore[attr-defined]
    srv.paths = []  # type: ignore[attr-defined]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1]


class PhysicalRequestBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_search_provider_health()

    def test_1_concurrent_budget_race_enforces_exact_wire_cap(self) -> None:
        srv, port = _start_test_server()
        try:
            budget = ResearchBudget(max_requests=5, max_elapsed_seconds=30.0)
            pol = NetworkPolicy(
                allow_private_targets=True,
                respect_robots=False,
                max_retries=0,
                request_budget=budget,
            )
            ok_count = 0
            rej_count = 0
            lock = threading.Lock()

            def _hit(idx: int) -> None:
                nonlocal ok_count, rej_count
                try:
                    resp = fetch_url_bytes(f"http://127.0.0.1:{port}/p{idx}", policy=pol)
                    if resp.status_code == 200:
                        with lock:
                            ok_count += 1
                except BudgetExhaustedError:
                    with lock:
                        rej_count += 1

            with ThreadPoolExecutor(max_workers=20) as pool:
                list(pool.map(_hit, range(20)))

            self.assertEqual(srv.hit_count, 5)
            self.assertEqual(ok_count, 5)
            self.assertEqual(rej_count, 15)
            snap = budget.snapshot()
            pstats = pol.stats()
            self.assertEqual(snap["actual_requests"], 5)
            self.assertEqual(snap["reserved_requests"], 0)
            self.assertEqual(snap["rejected_requests"], 15)
            self.assertEqual(snap["uncertain_requests"], 0)
            self.assertEqual(snap["used_requests"], 5)
            self.assertEqual(pstats["actual_requests"], 5)
            self.assertEqual(pstats["rejected_requests"], 15)
            self.assertEqual(pstats["reserved_requests"], 0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_2_zero_allowance_blocks_before_dispatch(self) -> None:
        srv, port = _start_test_server()
        try:
            budget = ResearchBudget(max_requests=0)
            pol = NetworkPolicy(allow_private_targets=True, respect_robots=False, request_budget=budget)
            with self.assertRaises(BudgetExhaustedError):
                fetch_url_bytes(f"http://127.0.0.1:{port}/z", policy=pol)
            self.assertEqual(srv.hit_count, 0)
            self.assertEqual(budget.snapshot()["rejected_requests"], 1)
            self.assertEqual(budget.snapshot()["actual_requests"], 0)

            res_search = federated_search("industrial pumps mumbai", budget=ResearchBudget(max_requests=0))
            self.assertEqual(res_search, [])

            res_disc = deep_discover_companies(
                industry="industrial pumps",
                geography="Mumbai",
                max_results=3,
                budget=ResearchBudget(max_requests=0),
                allow_paid_providers=False,
            )
            self.assertEqual(res_disc["candidates"], [])
            self.assertEqual(res_disc["status"], "failed")
            self.assertEqual(res_disc["accounting"]["actual_requests"], 0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_3_retries_uncertain_vs_actual_and_cache_hits(self) -> None:
        srv, port = _start_test_server()
        try:
            # Timeout failure on attempt 1 -> classified as uncertain; retry 2 blocked by max_requests=1
            b1 = ResearchBudget(max_requests=1)
            p1 = NetworkPolicy(
                allow_private_targets=True,
                respect_robots=False,
                read_timeout=0.08,
                max_retries=2,
                request_budget=b1,
            )
            with self.assertRaises(BudgetExhaustedError):
                fetch_url_bytes(f"http://127.0.0.1:{port}/slow", policy=p1)
            self.assertEqual(srv.hit_count, 1)
            s1 = b1.snapshot()
            self.assertEqual(s1["uncertain_requests"], 1)
            self.assertEqual(s1["actual_requests"], 0)
            self.assertEqual(s1["rejected_requests"], 1)
            self.assertEqual(s1["reserved_requests"], 0)

            # Retry allowed with max_requests=2, transport fails once then succeeds, plus cache hit consumes 0
            calls = {"n": 0}

            def _flaky_transport(url, *, policy=None, **kw):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise CrawlTimeoutError("simulated flake")
                return FetchResponse(
                    body=b"ok",
                    final_url=url,
                    status_code=200,
                    headers={},
                    content_type="text/html",
                    content_hash="h1",
                    pinned_ip="127.0.0.1",
                )

            cache = BoundedTTLCache(max_entries=16, ttl_seconds=60.0)
            b2 = ResearchBudget(max_requests=2)
            p2 = NetworkPolicy(
                allow_private_targets=True,
                respect_robots=False,
                max_requests=2,
                request_budget=b2,
                response_cache=cache,
                transport=_flaky_transport,
            )
            with self.assertRaises(CrawlTimeoutError):
                fetch_url_bytes("https://example.test/a", policy=p2)
            r_ok = fetch_url_bytes("https://example.test/a", policy=p2)
            self.assertEqual(r_ok.status_code, 200)
            # Manual cache populate + cached read consumes 0 physical slots
            cache.set("https://example.test/cached", r_ok)
            r_cached = fetch_url_bytes("https://example.test/cached", policy=p2)
            self.assertTrue(r_cached.from_cache)
            s2 = p2.stats()
            self.assertEqual(s2["uncertain_requests"], 1)
            self.assertEqual(s2["actual_requests"], 1)
            self.assertEqual(s2["cache_hits"], 1)
            self.assertEqual(s2["requests_made"], 2)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_4_nested_fallback_partial_preservation_and_early_stop(self) -> None:
        # 4a. federated_search stops fallbacks immediately when budget exhausts after 1 engine and preserves partial hits
        dispatch_log = []

        def _mock_transport(url, *, policy=None, **kw):
            dispatch_log.append(url)
            if "bing.com/search" in url:
                html = (
                    '<html><body><h2><a href="https://alpha-pumps.example/">'
                    'Alpha Pumps Mumbai</a></h2>'
                    '<p class="b_algoSlug">Industrial pumps Mumbai</p></body></html>'
                ).encode("utf-8")
                return FetchResponse(
                    body=html, final_url=url, status_code=200, headers={}, content_type="text/html"
                )
            return FetchResponse(
                body=b"<html></html>", final_url=url, status_code=200, headers={}, content_type="text/html"
            )

        b_fed = ResearchBudget(max_requests=1)
        p_fed = NetworkPolicy(allow_private_targets=True, respect_robots=False, transport=_mock_transport, request_budget=b_fed)
        hits = federated_search("industrial pumps mumbai", max_results=5, pages=1, policy=p_fed, allow_paid_providers=False)
        self.assertEqual(len(dispatch_log), 1)
        self.assertEqual(len(hits), 1)
        self.assertEqual(b_fed.snapshot()["actual_requests"], 1)
        self.assertGreaterEqual(b_fed.snapshot()["rejected_requests"], 1)

        # 4b. deep_discover_companies shares budget with child verify policies and stops when verified target reached
        srv, port = _start_test_server()
        try:
            def _fake_search(q, max_results=8, pages=1, policy=None, allow_paid_providers=True, **kw):
                if policy is not None:
                    policy.reserve_request(1)
                    policy.settle_request(1, outcome="actual")
                return [
                    {
                        "title": "Acme Pumps Pvt Ltd | Industrial Pumps Mumbai",
                        "url": f"http://acme-pumps.example:{port}/",
                        "snippet": "Industrial pumps manufacturer in Mumbai India.",
                        "engine": "Bing",
                    },
                    {
                        "title": "Beta Pumps Pvt Ltd | Industrial Pumps Mumbai",
                        "url": f"http://beta-pumps.example:{port}/",
                        "snippet": "Industrial pumps supplier in Mumbai India.",
                        "engine": "Bing",
                    },
                    {
                        "title": "Gamma Pumps Pvt Ltd | Industrial Pumps Mumbai",
                        "url": f"http://gamma-pumps.example:{port}/",
                        "snippet": "Industrial pumps company in Mumbai India.",
                        "engine": "Bing",
                    },
                ]

            shared_budget = ResearchBudget(max_requests=2)
            base_pol = NetworkPolicy(
                allow_private_targets=True,
                respect_robots=False,
                dns_resolver=lambda h, p: ["127.0.0.1"],
            )
            with (
                patch("aniscrape.discovery.federated_search", side_effect=_fake_search),
                patch("aniscrape.discovery.query_public_registries", return_value=[]),
            ):
                out = deep_discover_companies(
                    industry="industrial pumps",
                    geography="Mumbai",
                    max_results=3,
                    use_directories=False,
                    use_registries=True,
                    verify_websites=True,
                    policy=base_pol,
                    budget=shared_budget,
                    allow_paid_providers=False,
                )
            # 1 search request + 1 verification request = max 2 requests; 1 verified candidate preserved partially!
            self.assertLessEqual(shared_budget.snapshot()["actual_requests"], 2)
            self.assertEqual(srv.hit_count, 1)
            self.assertTrue(out["budget_exhausted"])
            self.assertEqual(out["status"], "partial")
            self.assertGreaterEqual(len(out["candidates"]), 1)

            # Verify ResearchEngine passes eff_budget down to deep_discover_companies too
            srv.hit_count = 0
            eng = ResearchEngine(
                policy=NetworkPolicy(
                    allow_private_targets=True,
                    respect_robots=False,
                    dns_resolver=lambda h, p: ["127.0.0.1"],
                ),
                enable_research_cache=False,
            )
            b_eng = ResearchBudget(max_requests=2)
            with (
                patch("aniscrape.discovery.federated_search", side_effect=_fake_search),
                patch("aniscrape.discovery.query_public_registries", return_value=[]),
                patch("aniscrape.discovery._city_scoped_directory_urls", return_value=[]),
            ):
                job_res = eng.run(
                    ResearchMode.COMPANY_DISCOVERY,
                    "industrial pumps Mumbai",
                    max_results=3,
                    budget=b_eng,
                    provider_policy=ProviderPolicy.FREE_ONLY,
                )
            self.assertEqual(job_res.custom_extractions["budget"]["actual_requests"], 2)
            self.assertEqual(job_res.custom_extractions["budget"]["used_requests"], 2)
            self.assertEqual(srv.hit_count, 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_5_deadline_and_cancellation_propagation_across_child_and_backends(self) -> None:
        ev = threading.Event()
        ev.set()
        b = ResearchBudget(max_requests=5)
        parent = NetworkPolicy(allow_private_targets=True, respect_robots=False, cancel_event=ev, request_budget=b)
        child = parent.child(read_timeout=1.0)
        with self.assertRaises(CrawlCancelledError):
            fetch_url_bytes("https://example.test/", policy=child)
        with self.assertRaises(CrawlCancelledError):
            asyncio.run(PythonAsyncNetworkBackend().fetch_many(["https://example.test/"], policy=child))
        go_b = GoNetworkingBackend()
        if go_b.is_available():
            with self.assertRaises(CrawlCancelledError):
                asyncio.run(go_b.fetch_many(["https://example.test/"], policy=child))
        self.assertEqual(b.snapshot()["used_requests"], 0)
        self.assertEqual(b.snapshot()["reserved_requests"], 0)

        expired = NetworkPolicy(allow_private_targets=True, deadline_monotonic=time.monotonic() - 1.0, request_budget=b)
        with self.assertRaises(CrawlTimeoutError):
            fetch_url_bytes("https://example.test/", policy=expired)

    def test_6_python_and_go_backend_budget_parity(self) -> None:
        go_b = GoNetworkingBackend()
        self.assertTrue(go_b.is_available(), "Expected compiled aniscrape-net.exe for Python/Go parity check")
        srv, port = _start_test_server()
        try:
            urls = [f"http://127.0.0.1:{port}/p{i}" for i in range(9)] + ["http://169.254.169.254/latest"]
            outcomes = {}
            for name, backend in (("python_async", PythonAsyncNetworkBackend()), ("go_worker", go_b)):
                with srv.counter_lock:
                    srv.hit_count = 0
                b = ResearchBudget(max_requests=4)
                pol = NetworkPolicy(allow_private_targets=True, respect_robots=False, request_budget=b)
                # Note: SSRF check blocks 169.254.169.254 ONLY when allow_private_targets=False; wait - link-local 169.254 is blocked only when allow_private=False!
                # Let's include an invalid scheme http://localhost.localdomain/ssrf? No, non-http scheme `ftp://example.com` is always blocked regardless of allow_private_targets!
                mix_urls = [f"http://127.0.0.1:{port}/p{i}" for i in range(9)] + ["ftp://127.0.0.1/invalid"]
                res = asyncio.run(backend.fetch_many(mix_urls, policy=pol, include_body=True))
                snap = b.snapshot()
                ok_n = sum(1 for r in res if r.get("ok"))
                rej_n = sum(1 for r in res if r.get("budget_rejected"))
                outcomes[name] = {
                    "hits": srv.hit_count,
                    "ok_n": ok_n,
                    "rej_n": rej_n,
                    "actual": snap["actual_requests"],
                    "rejected": snap["rejected_requests"],
                    "reserved": snap["reserved_requests"],
                }
            self.assertEqual(outcomes["python_async"], outcomes["go_worker"])
            self.assertEqual(outcomes["python_async"]["hits"], 4)
            self.assertEqual(outcomes["python_async"]["ok_n"], 4)
            self.assertEqual(outcomes["python_async"]["rej_n"], 5)
            self.assertEqual(outcomes["python_async"]["reserved"], 0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_7_independent_invocation_scoped_accounting(self) -> None:
        def _fake_bing(q, max_results=10, policy=None, page=1):
            from search_engine import _run_provider
            def _inner():
                if policy is not None:
                    policy.reserve_request(1)
                    policy.settle_request(1, outcome="actual")
                return [{"title": f"Co {q}", "url": f"https://co-{page}.example/", "snippet": "Mumbai pumps", "engine": "Bing"}]
            return _run_provider("bing_html", _inner, policy=policy, paid=False)

        b1 = ResearchBudget(max_requests=5)
        b2 = ResearchBudget(max_requests=5)
        p1 = NetworkPolicy(request_budget=b1, allow_private_targets=True)
        p2 = NetworkPolicy(request_budget=b2, allow_private_targets=True)

        with (
            patch("search_engine.search_bing", side_effect=_fake_bing),
            patch("search_engine.search_duckduckgo", return_value=[]),
            patch("search_engine.search_bing_news_rss", return_value=[]),
            patch("search_engine.search_hn_algolia", return_value=[]),
            patch("search_engine.search_google_news_rss", return_value=[]),
            patch("aniscrape.discovery.query_public_registries", return_value=[]),
        ):
            def _run_one(pol, bud, tag):
                return deep_discover_companies(
                    industry="pumps",
                    geography="Mumbai",
                    max_results=1,
                    use_directories=False,
                    use_registries=False,
                    verify_websites=False,
                    policy=pol,
                    budget=bud,
                    allow_paid_providers=False,
                )

            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(_run_one, p1, b1, "one")
                f2 = pool.submit(_run_one, p2, b2, "two")
                out1 = f1.result()
                out2 = f2.result()

        # Each invocation only sees its own bing_html call(s) & physical count, not the other's
        self.assertGreaterEqual(out1["accounting"]["actual_requests"], 1)
        self.assertEqual(out1["accounting"]["actual_requests"], out1["diagnostics"]["provider_calls"]["bing_html"]["calls"])
        self.assertEqual(out2["accounting"]["actual_requests"], out2["diagnostics"]["provider_calls"]["bing_html"]["calls"])
        self.assertEqual(out1["diagnostics"]["search_calls_total"], out1["diagnostics"]["provider_calls"]["bing_html"]["calls"])
        self.assertEqual(out2["diagnostics"]["search_calls_total"], out2["diagnostics"]["provider_calls"]["bing_html"]["calls"])

    def test_8_targeted_budget_overhead_benchmark(self) -> None:
        srv, port = _start_test_server()
        try:
            urls = [f"http://127.0.0.1:{port}/bench{i}" for i in range(50)]
            for name, backend in (("python_async", PythonAsyncNetworkBackend()), ("go_worker", GoNetworkingBackend())):
                pol = NetworkPolicy(
                    allow_private_targets=True,
                    respect_robots=False,
                    request_budget=ResearchBudget(max_requests=50),
                )
                t0 = time.perf_counter()
                res = asyncio.run(backend.fetch_many(urls, policy=pol, include_body=False))
                dt = time.perf_counter() - t0
                self.assertEqual(sum(1 for r in res if r.get("ok")), 50, name)
                self.assertEqual(pol.stats()["actual_requests"], 50, name)
                self.assertLess(dt, 4.0, f"{name} benchmark too slow: {dt:.3f}s")
                print(f"[BENCH] {name}: 50 URLs budgeted fetch in {dt:.3f}s")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_9_parent_global_and_child_local_allowance_conservation(self) -> None:
        srv, port = _start_test_server()
        try:
            root_budget = ResearchBudget(max_requests=6)
            parent = NetworkPolicy(
                allow_private_targets=True,
                respect_robots=False,
                request_budget=root_budget,
            )
            # Parent spends 2 slots directly -> 4 remain globally
            for i in range(2):
                fetch_url_bytes(f"http://127.0.0.1:{port}/p{i}", policy=parent)

            c1 = parent.child(max_requests=3)
            c2 = parent.child(max_requests=3)
            # c1 consumes all 3 of its local allowance -> 4th blocked locally & rolled back cleanly on parent
            for i in range(3):
                fetch_url_bytes(f"http://127.0.0.1:{port}/c1_{i}", policy=c1)
            with self.assertRaises(BudgetExhaustedError):
                fetch_url_bytes(f"http://127.0.0.1:{port}/c1_extra", policy=c1)
            self.assertEqual(c1.stats()["actual_requests"], 3)
            self.assertEqual(c1.stats()["rejected_requests"], 1)
            self.assertEqual(root_budget.snapshot()["reserved_requests"], 0)
            self.assertEqual(root_budget.snapshot()["actual_requests"], 5)

            # c2 has local cap 3, but global root_budget only has 1 slot left -> 2nd blocked globally
            fetch_url_bytes(f"http://127.0.0.1:{port}/c2_0", policy=c2)
            with self.assertRaises(BudgetExhaustedError):
                fetch_url_bytes(f"http://127.0.0.1:{port}/c2_1", policy=c2)

            self.assertEqual(srv.hit_count, 6)
            self.assertEqual(root_budget.snapshot()["actual_requests"], 6)
            self.assertEqual(root_budget.snapshot()["reserved_requests"], 0)
            self.assertEqual(parent.stats()["actual_requests"], 6)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_10_browser_and_rest_provider_enforcement_coverage(self) -> None:
        from aniscrape.browser import PlaywrightBrowserRenderer
        from aniscrape.providers import DeclarativeRestProvider, ProviderCapability, RestProviderConfig

        srv, port = _start_test_server()
        try:
            br = PlaywrightBrowserRenderer()
            pol_zero = NetworkPolicy(allow_private_targets=True, respect_robots=False, max_requests=0)
            with self.assertRaises(BudgetExhaustedError):
                br.render_page(f"http://127.0.0.1:{port}/browser", policy=pol_zero)
            self.assertEqual(srv.hit_count, 0)
            self.assertEqual(pol_zero.stats()["rejected_requests"], 1)

            rest = DeclarativeRestProvider(
                RestProviderConfig(
                    name="local_rest",
                    base_url=f"http://127.0.0.1:{port}",
                    endpoint="/json",
                    http_method="GET",
                    auth_strategy="none",
                    capabilities=[ProviderCapability.SEARCH],
                )
            )
            pol_rest = NetworkPolicy(allow_private_targets=True, respect_robots=False, max_requests=1)
            out1 = rest.execute(ProviderCapability.SEARCH, {"query": "test"}, policy=pol_rest)
            self.assertEqual(out1["provider"], "local_rest")
            with self.assertRaises(BudgetExhaustedError):
                rest.execute(ProviderCapability.SEARCH, {"query": "test2"}, policy=pol_rest)
            self.assertEqual(pol_rest.stats()["actual_requests"], 1)
            self.assertEqual(pol_rest.stats()["rejected_requests"], 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_11_adaptive_discovery_verification_headroom_and_unlinked_protection(self) -> None:
        from aniscrape.router import allocate_discovery_verification_budget

        # Verify configurable 50-60% soft discovery ceiling protects verification request & deadline headroom
        a50 = allocate_discovery_verification_budget(
            total_requests=10, remaining_seconds=20.0, target_results=5, verify_websites=True, discovery_fraction=0.50
        )
        self.assertEqual(a50["discovery_soft_requests"], 5)
        self.assertEqual(a50["verification_protected_requests"], 5)
        self.assertGreaterEqual(a50["verification_reserve_seconds"], 8.0)

        a60 = allocate_discovery_verification_budget(
            total_requests=10, remaining_seconds=20.0, target_results=5, verify_websites=True, discovery_fraction=0.60
        )
        self.assertEqual(a60["discovery_soft_requests"], 6)
        self.assertEqual(a60["verification_protected_requests"], 4)

        srv, port = _start_test_server()
        try:
            # Previously, search (5 reqs) + greedy registries (5 reqs) starved Phase 3 verification with 0 requests left!
            # With ResearchBudget(max_requests=10, discovery_budget_fraction=0.55), Phase 1 stops at soft cap 6
            # and protects 4 requests so Phase 3 resolves & verifies the mined company homepage!
            def _greedy_search(q, max_results=8, pages=1, policy=None, allow_paid_providers=True, **kw):
                for _ in range(5):
                    policy.reserve_request(1)
                    policy.settle_request(1, outcome="actual")
                return [
                    {
                        "title": "Top 10 Industrial Pumps Mumbai",
                        "url": "https://directory.example/mumbai-pumps",
                        "snippet": "1. Acme Pumps Pvt Ltd builds industrial pumps in Mumbai.",
                        "engine": "Bing",
                    }
                ]

            def _greedy_reg(*args, policy=None, **kw):
                for _ in range(3):
                    policy.reserve_request(1)
                    policy.settle_request(1, outcome="actual")
                return []

            def _resolve_site(q, max_results=8, policy=None, **kw):
                if policy is not None:
                    policy.reserve_request(1)
                    policy.settle_request(1, outcome="actual")
                return [
                    {
                        "title": "Acme Pumps Pvt Ltd",
                        "url": f"http://acme-pumps.example:{port}/",
                        "snippet": "Industrial pumps manufacturer in Mumbai, India.",
                        "engine": "Bing",
                    }
                ]

            shared_budget = ResearchBudget(max_requests=10, discovery_budget_fraction=0.55)
            pol = NetworkPolicy(
                allow_private_targets=True,
                respect_robots=False,
                dns_resolver=lambda h, p: ["127.0.0.1"],
            )
            with (
                patch("aniscrape.discovery.federated_search", side_effect=_greedy_search),
                patch("aniscrape.discovery.query_public_registries", side_effect=_greedy_reg),
                patch("search_engine.search_web_live", side_effect=_resolve_site),
            ):
                out = deep_discover_companies(
                    industry="industrial pumps",
                    geography="Mumbai",
                    max_results=3,
                    use_directories=False,
                    use_registries=True,
                    verify_websites=True,
                    policy=pol,
                    budget=shared_budget,
                    allow_paid_providers=False,
                )

            snap = shared_budget.snapshot()
            self.assertLessEqual(snap["actual_requests"], 10)
            self.assertGreaterEqual(snap["reserved_requests"], 0)
            self.assertEqual(snap["reserved_requests"], 0)
            self.assertGreaterEqual(srv.hit_count, 1)
            self.assertGreaterEqual(len(out["candidates"]), 1)
            self.assertGreaterEqual(out["diagnostics"]["unlinked_names_resolved"], 1)
            self.assertLessEqual(out["diagnostics"]["budget_allocation"]["discovery_requests_spent"], 6)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_12_dynamic_redistribution_early_verification_and_unlikely_progress_stop(self) -> None:
        from aniscrape.router import rebalance_discovery_verification_budget

        srv, port = _start_test_server()
        try:
            # A. Low yield + spare verification budget -> dynamic expansion beyond initial soft cap,
            # while STILL protecting verification reserve for the newly discovered candidate!
            search_calls = []

            def _low_then_hit_search(q, max_results=8, pages=1, policy=None, allow_paid_providers=True, **kw):
                search_calls.append(q)
                for _ in range(4):
                    policy.reserve_request(1)
                    policy.settle_request(1, outcome="actual")
                if len(search_calls) == 1:
                    return []
                return [
                    {
                        "title": "Acme Pumps Pvt Ltd | Industrial Pumps Mumbai",
                        "url": f"http://acme-pumps.example:{port}/",
                        "snippet": "Industrial pumps manufacturer in Mumbai India.",
                        "engine": "Bing",
                    }
                ]

            b_expand = ResearchBudget(max_requests=12, discovery_budget_fraction=0.50)  # initial soft=6, verify=6
            pol_exp = NetworkPolicy(
                allow_private_targets=True,
                respect_robots=False,
                dns_resolver=lambda h, p: ["127.0.0.1"],
            )
            with (
                patch("aniscrape.discovery.federated_search", side_effect=_low_then_hit_search),
                patch("aniscrape.discovery.query_public_registries", return_value=[]),
            ):
                out_exp = deep_discover_companies(
                    industry="industrial pumps",
                    geography="Mumbai",
                    max_results=2,
                    use_directories=False,
                    use_registries=False,
                    verify_websites=True,
                    timeout_seconds=20.0,
                    policy=pol_exp,
                    budget=b_expand,
                    allow_paid_providers=False,
                )

            # Query 1 spent 4 + Query 2 spent 4 (= 8 > initial soft 6!) + 1 homepage verify = 9 <= 12
            self.assertEqual(len(search_calls), 2)
            self.assertEqual(out_exp["diagnostics"]["budget_allocation"]["discovery_requests_spent"], 8)
            self.assertEqual(out_exp["diagnostics"]["budget_allocation"]["trace"][1]["reallocation_direction"], "verification_to_discovery")
            self.assertEqual(len(out_exp["candidates"]), 1)
            self.assertLessEqual(b_expand.snapshot()["actual_requests"], 12)

            # B. Early Verification + Early Stop: fast search + early verify hits target=2 while slow registry sleeps -> cancels & finishes fast!
            srv.hit_count = 0
            reg_cancelled = {"seen": False}

            def _fast_search(q, max_results=8, pages=1, policy=None, allow_paid_providers=True, **kw):
                policy.reserve_request(1)
                policy.settle_request(1, outcome="actual")
                return [
                    {"title": "Alpha Pumps | Industrial Pumps Mumbai", "url": f"http://alpha.example:{port}/", "snippet": "Industrial pumps Mumbai India", "engine": "Bing"},
                    {"title": "Beta Pumps | Industrial Pumps Mumbai", "url": f"http://beta.example:{port}/", "snippet": "Industrial pumps Mumbai India", "engine": "Bing"},
                ]

            def _slow_registry(*args, policy=None, **kw):
                for _ in range(15):
                    try:
                        policy.check_cancelled_or_expired()
                    except CrawlCancelledError:
                        reg_cancelled["seen"] = True
                        raise
                    time.sleep(0.05)
                return []

            b_fast = ResearchBudget(max_requests=10, discovery_budget_fraction=0.55)
            pol_fast = NetworkPolicy(
                allow_private_targets=True,
                respect_robots=False,
                dns_resolver=lambda h, p: ["127.0.0.1"],
            )
            t0 = time.monotonic()
            with (
                patch("aniscrape.discovery.federated_search", side_effect=_fast_search),
                patch("aniscrape.discovery.query_public_registries", side_effect=_slow_registry),
            ):
                out_fast = deep_discover_companies(
                    industry="industrial pumps",
                    geography="Mumbai",
                    max_results=2,
                    use_directories=False,
                    use_registries=True,
                    verify_websites=True,
                    timeout_seconds=12.0,
                    policy=pol_fast,
                    budget=b_fast,
                    allow_paid_providers=False,
                )
            elapsed_fast = time.monotonic() - t0
            self.assertLess(elapsed_fast, 1.5)
            self.assertEqual(out_fast["stop_reason"], "targets_satisfied")
            self.assertEqual(len(out_fast["candidates"]), 2)
            self.assertEqual(len(out_fast["queries_executed"]), 1)

            # C. Unlikely-progress stop & deadline-headroom protection check
            rb_tiny = rebalance_discovery_verification_budget(
                remaining_requests=1,
                remaining_seconds=10.0,
                verified_count=0,
                target_results=3,
                pending_direct_count=0,
                pending_unlinked_count=0,
                evidence_quality=0.0,
                verify_websites=True,
                discovery_requests_spent=2,
                discovery_soft_requests=2,
                verification_reserve_seconds=3.0,
                raw_hits_count=0,
                prior_discovery_waves=1,
            )
            self.assertTrue(rb_tiny["stop_acquisition"])
            self.assertEqual(rb_tiny["stop_reason"], "insufficient_verification_budget")

            rb_time = rebalance_discovery_verification_budget(
                remaining_requests=5,
                remaining_seconds=3.2,
                verified_count=0,
                target_results=3,
                pending_direct_count=0,
                pending_unlinked_count=2,
                evidence_quality=0.35,
                verify_websites=True,
                discovery_requests_spent=5,
                discovery_soft_requests=6,
                verification_reserve_seconds=4.0,
                raw_hits_count=2,
                prior_discovery_waves=1,
            )
            self.assertFalse(rb_time["allow_extra_discovery"])
            self.assertEqual(rb_time["reallocation_direction"], "discovery_to_verification")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_13_free_source_suitability_bot_challenge_and_query_relevance(self) -> None:
        from aniscrape.discovery import _build_industry_discovery_queries, _city_scoped_directory_urls
        import search_engine as se

        # 1. General service/hospitality queries must keep user modifiers and skip manufacturing directories
        q_hotels = _build_industry_discovery_queries(
            industry="Boutique hotels", geography="Mumbai", company_name="", products_services="", goal=""
        )
        self.assertTrue(any("boutique" in q.lower() and "mumbai" in q.lower() for q in q_hotels), q_hotels)
        q_travel = _build_industry_discovery_queries(
            industry="Corporate travel management", geography="Delhi", company_name="", products_services="", goal=""
        )
        self.assertFalse(any("manufacturers exporters" in q.lower() for q in q_travel), q_travel)
        self.assertEqual(_city_scoped_directory_urls("Corporate travel management", "Delhi"), [])
        self.assertTrue(len(_city_scoped_directory_urls("Industrial CNC machinery", "Ahmedabad")) >= 2)

        # 2. hn_algolia only runs for tech/SaaS queries, never for hospitality/travel agencies
        se.reset_search_provider_health()
        with (
            patch.object(se, "search_bing", return_value=[]),
            patch.object(se, "search_duckduckgo", return_value=[]),
            patch.object(se, "search_bing_news_rss", return_value=[]),
            patch.object(se, "search_google_news_rss", return_value=[]),
            patch.object(se, "search_hn_algolia", side_effect=AssertionError("hn_algolia unsuitable for hotels")),
        ):
            se.federated_search("Boutique hotels Mumbai", allow_paid_providers=False)

        hn_called = {"n": 0}
        with (
            patch.object(se, "search_bing", return_value=[]),
            patch.object(se, "search_duckduckgo", return_value=[]),
            patch.object(se, "search_bing_news_rss", return_value=[]),
            patch.object(se, "search_google_news_rss", return_value=[]),
            patch.object(se, "search_hn_algolia", side_effect=lambda *a, **k: (hn_called.__setitem__("n", hn_called["n"] + 1), [])[1]),
        ):
            se.federated_search("B2B SaaS workflow software", allow_paid_providers=False)
        self.assertEqual(hn_called["n"], 1)

        # 3. DDG bot-challenge anomaly triggers cooldown; Bing degraded >=4 zero-rel tarpit cools down after 2 calls
        se.reset_search_provider_health()
        with patch.object(se, "_search_fetch_text", return_value="<html><form id='challenge-form'>Unfortunately, bots use DuckDuckGo too</form></html>") as ddg_m:
            self.assertEqual(se.search_duckduckgo("corporate travel agency Delhi"), [])
            self.assertEqual(se.search_duckduckgo("corporate travel agency Delhi"), [])
        self.assertEqual(ddg_m.call_count, 1)
        st_ddg = se.get_search_provider_status()["duckduckgo_html"]
        self.assertGreater(st_ddg["cooldown_remaining_s"], 0.0)

        tarpit_html = "".join(
            f'<h2><a href="https://random{i}.example/">WhatsApp Random Unrelated {i}</a></h2>'
            for i in range(5)
        )
        with patch.object(se, "_search_fetch_text", return_value=tarpit_html) as bing_m:
            se.search_bing("corporate travel agency Delhi")
            se.search_bing("corporate travel agency Delhi")
            se.search_bing("corporate travel agency Delhi")
        self.assertEqual(bing_m.call_count, 2)
        self.assertGreater(se.get_search_provider_status()["bing_html"]["cooldown_remaining_s"], 0.0)
        se.reset_search_provider_health()

        # 4. _verify_candidate_homepage separates 403 WAF access_restricted from network unreachable
        pol_403 = NetworkPolicy(
            allow_private_targets=True,
            respect_robots=False,
            transport=lambda u, **kw: FetchResponse(
                body=b"Access Denied", final_url=u, status_code=403, headers={}, content_type="text/html"
            ),
        )
        with (
            patch("aniscrape.discovery.federated_search", return_value=[]),
            patch("aniscrape.discovery._city_scoped_directory_urls", return_value=[]),
            patch(
                "aniscrape.discovery.query_public_registries",
                return_value=[
                    {
                        "company_name": "Taj Palace Mumbai",
                        "website_url": "https://taj.example/mumbai",
                        "registry": "Wikidata_SPARQL",
                        "source_url": "https://wikidata.org/wiki/Q1",
                        "description": "hotel in Mumbai",
                    }
                ],
            ),
        ):
            out_403 = deep_discover_companies(
                industry="Boutique hotels",
                geography="Mumbai",
                max_results=2,
                use_directories=False,
                use_registries=True,
                verify_websites=True,
                policy=pol_403,
                budget=ResearchBudget(max_requests=6),
                allow_paid_providers=False,
            )
        self.assertEqual(out_403["diagnostics"]["filtered_reasons"]["access_restricted"], 1)
        self.assertEqual(out_403["diagnostics"]["filtered_reasons"]["unreachable"], 0)

    def test_14_identity_only_vs_verified_relevance_and_contradictions(self) -> None:
        from aniscrape.discovery import verify_geography_and_industry

        # 1. Word-boundary & generic-modifier protection: "ai" substring in "India/retail" & "app/business" must NOT pass SaaS
        sub_check = verify_geography_and_industry(
            "India retail mobile app for everyday digital payments and business details",
            expected_geography="Bengaluru",
            expected_industry="B2B SaaS workflow software",
            primary_description="financial technology company Bengaluru",
        )
        self.assertEqual(sub_check["industry_state"], "contradicted")
        self.assertFalse(sub_check["industry_verified"])

        # 1b. Modifier-only / weak single hit -> "inferred", never "verified"
        inf_check = verify_geography_and_industry(
            "Leading B2B digital solutions in Bengaluru",
            expected_geography="Bengaluru",
            expected_industry="B2B SaaS workflow software",
        )
        self.assertEqual(inf_check["industry_state"], "inferred")
        self.assertNotEqual(inf_check["industry_state"], "verified")

        # 2. Controlled positive & negative HTML/registry discovery sweep
        pages = {
            "https://giftco.example/": (
                "<html><head><title>GiftCo Luxury Corporate Gifting</title></head>"
                "<body><h1>Corporate Gifting Hampers in Delhi</h1>"
                "<p>We craft travel mug gift hampers for corporate teams in Delhi.</p></body></html>"
            ),
            "https://furniture.example/": (
                "<html><head><title>RentDesk Furniture</title></head>"
                "<body><h1>Online furniture rental platform Bengaluru</h1>"
                "<p>Rent sofas, chairs, and mattresses with our easy app in Bengaluru.</p></body></html>"
            ),
            "https://neutralco.example/": (
                "<html><head><title>NeutralCorp Solutions</title></head>"
                "<body><h1>Welcome to NeutralCorp</h1>"
                "<p>Leading commercial group operating across Bengaluru, India.</p></body></html>"
            ),
            "https://saasco.example/": (
                "<html><head><title>FlowStack | B2B SaaS Workflow Software</title></head>"
                "<body><h1>Cloud SaaS Workflow Automation Software</h1>"
                "<p>Enterprise workflow software and developer API built in Bengaluru, India.</p></body></html>"
            ),
        }

        def _transport(url, **kw):
            body = pages.get(url, "<html><body>Not found</body></html>").encode("utf-8")
            return FetchResponse(
                body=body,
                final_url=url,
                status_code=200 if url in pages else 404,
                headers={},
                content_type="text/html",
            )

        pol = NetworkPolicy(allow_private_targets=True, respect_robots=False, transport=_transport)

        # 2a. Contradicted corporate gifting must NOT pass "Corporate travel management" even with incidental "travel mug"
        with (
            patch("aniscrape.discovery.federated_search", return_value=[]),
            patch("aniscrape.discovery._city_scoped_directory_urls", return_value=[]),
            patch(
                "aniscrape.discovery.query_public_registries",
                return_value=[
                    {
                        "company_name": "GiftCo",
                        "website_url": "https://giftco.example/",
                        "registry": "Wikidata_SPARQL",
                        "source_url": "https://wikidata.org/wiki/Q_GIFT",
                        "description": "Indian corporate gifting brand based in Delhi; Headquartered in Delhi (Wikidata P159)",
                    }
                ],
            ),
        ):
            out_gift = deep_discover_companies(
                industry="Corporate travel management",
                geography="Delhi",
                max_results=2,
                use_directories=False,
                use_registries=True,
                verify_websites=True,
                policy=pol,
                budget=ResearchBudget(max_requests=6),
                allow_paid_providers=False,
            )
        self.assertEqual(out_gift["candidates"], [])
        self.assertGreaterEqual(out_gift["diagnostics"]["filtered_reasons"]["industry_contradicted"], 1)

        # 2b. Furniture rental (contradicted) + NeutralCorp (identity-only inferred) + FlowStack (verified relevant)
        with (
            patch("aniscrape.discovery.federated_search", return_value=[]),
            patch("aniscrape.discovery._city_scoped_directory_urls", return_value=[]),
            patch(
                "aniscrape.discovery.query_public_registries",
                return_value=[
                    {
                        "company_name": "RentDesk Furniture",
                        "website_url": "https://furniture.example/",
                        "registry": "Wikidata_SPARQL",
                        "source_url": "https://wikidata.org/wiki/Q_FURN",
                        "description": "Online furniture rental platform; Headquartered in Bengaluru (Wikidata P159)",
                    },
                    {
                        "company_name": "NeutralCorp Solutions",
                        "website_url": "https://neutralco.example/",
                        "registry": "Wikidata_SPARQL",
                        "source_url": "https://wikidata.org/wiki/Q_NEUT",
                        "description": "Bengaluru commercial enterprise company; Headquartered in Bengaluru (Wikidata P159)",
                    },
                    {
                        "company_name": "FlowStack Systems",
                        "website_url": "https://saasco.example/",
                        "registry": "Wikidata_SPARQL",
                        "source_url": "https://wikidata.org/wiki/Q_SAAS",
                        "description": "B2B SaaS workflow software company; Headquartered in Bengaluru (Wikidata P159)",
                    },
                ],
            ),
        ):
            out_saas = deep_discover_companies(
                industry="B2B SaaS workflow software",
                geography="Bengaluru",
                max_results=3,
                use_directories=False,
                use_registries=True,
                verify_websites=True,
                policy=pol,
                budget=ResearchBudget(max_requests=10),
                allow_paid_providers=False,
            )
        domains = [c["resolved_domain"] for c in out_saas["candidates"]]
        self.assertEqual(domains, ["saasco.example"])
        self.assertEqual(out_saas["quality"]["verified_geo_industry_count"], 1)
        self.assertEqual(out_saas["quality"]["identity_only_count"], 1)
        self.assertEqual(out_saas["identity_only_candidates"][0]["resolved_domain"], "neutralco.example")
        self.assertEqual(out_saas["identity_only_candidates"][0]["evidence_states"]["identity"], "verified")
        self.assertEqual(out_saas["identity_only_candidates"][0]["evidence_states"]["industry"], "unknown")
        self.assertEqual(out_saas["candidates"][0]["evidence_states"], {
            "identity": "verified",
            "official_domain": "verified",
            "industry": "verified",
            "geography": "verified",
            "commercial_fit": "unknown",
        })
        self.assertGreaterEqual(out_saas["diagnostics"]["filtered_reasons"]["industry_contradicted"], 1)
        # Target=3 must NOT be treated as satisfied by 1 verified + 1 identity-only!
        self.assertEqual(out_saas["status"], "partial")


if __name__ == "__main__":
    unittest.main()
