"""Verification and contract tests for aniscrape 2.7.0 performance and backend optimizations."""

from __future__ import annotations

import asyncio
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import aniscrape
from aniscrape import (
    AsyncPinnedConnectionPool,
    CONTRACT_VERSION,
    CrawlCancelledError,
    ExtractionBackendProtocol,
    GlobalConcurrencyScheduler,
    NativeRustExtractionBackend,
    NetworkPolicy,
    PythonExtractionBackend,
    async_crawl_urls,
    async_fetch_url_bytes,
    detect_technologies,
    extract_all_from_html,
    get_extraction_backend,
    normalize_url,
    register_extraction_backend,
)
from ingest_to_rag import sanitize_text


class _KeepAliveChunkedHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    request_count = 0

    def log_message(self, format, *args):
        return

    def do_GET(self):
        type(self).request_count += 1
        body = (
            "<!DOCTYPE html><html><head><title>OptTest</title></head>"
            f"<body><main><h1>Page {self.path}</h1><p>Precision forging in Ahmedabad Gujarat.</p></main></body></html>"
        ).encode("utf-8")
        if self.path == "/chunked":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (body[:40], body[40:100], body[100:]):
                if part:
                    self.wfile.write(f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        elif self.path.startswith("/slow"):
            time.sleep(0.35)
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


class V270OptimizationsTests(unittest.TestCase):
    def test_version_contract(self):
        self.assertEqual(aniscrape.__version__, "2.7.4")
        self.assertEqual(CONTRACT_VERSION, "2.7.4")

    def test_async_content_length_chunked_pooling_and_cancellation(self):
        class QuietServer(ThreadingHTTPServer):
            daemon_threads = True

        srv = QuietServer(("127.0.0.1", 0), _KeepAliveChunkedHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        port = srv.server_address[1]
        base = f"http://127.0.0.1:{port}"
        try:
            async def _exercise():
                pool = AsyncPinnedConnectionPool(max_per_host=4, max_total=8)
                pol = NetworkPolicy(allow_private_targets=True, respect_robots=False, max_total_bytes=2_000_000)

                # Sequential keep-alive reuse check
                r1 = await async_fetch_url_bytes(f"{base}/a", policy=pol, async_pool=pool)
                r2 = await async_fetch_url_bytes(f"{base}/b", policy=pol, async_pool=pool)
                self.assertEqual(r1.status_code, 200)
                self.assertEqual(r2.status_code, 200)
                self.assertIn(b"Page /a", r1.body)
                self.assertIn(b"Page /b", r2.body)

                # Chunked framing check
                rc = await async_fetch_url_bytes(f"{base}/chunked", policy=pol, async_pool=pool)
                self.assertEqual(rc.status_code, 200)
                self.assertIn(b"Page /chunked", rc.body)

                # Bounded concurrent crawl
                sched = GlobalConcurrencyScheduler(max_global=4, max_per_origin=4)
                res = await async_crawl_urls(
                    [f"{base}/p-{i}" for i in range(12)],
                    policy=pol,
                    scheduler=sched,
                    connection_pool=pool,
                )
                self.assertEqual(len(res), 12)
                self.assertTrue(all(x["ok"] for x in res))

                # Cooperative cancellation propagation
                cev = threading.Event()
                cpol = NetworkPolicy(
                    allow_private_targets=True,
                    respect_robots=False,
                    cancel_event=cev,
                    max_total_bytes=2_000_000,
                )

                async def _cancel_soon():
                    await asyncio.sleep(0.05)
                    cev.set()

                ctask = asyncio.create_task(_cancel_soon())
                with self.assertRaises(CrawlCancelledError):
                    await async_crawl_urls(
                        [f"{base}/slow-{i}" for i in range(6)],
                        policy=cpol,
                        scheduler=GlobalConcurrencyScheduler(max_global=2, max_per_origin=2),
                        connection_pool=pool,
                    )
                await ctask
                await pool.close_all()

            asyncio.run(_exercise())
        finally:
            srv.shutdown()
            srv.server_close()

    def test_extraction_backend_protocol_and_provider_swap(self):
        html = """<!DOCTYPE html><html lang="en-IN"><head>
        <title>Swap Mfg Co</title>
        <link rel="alternate" hreflang="en-IN" href="https://swap.test/en-in" />
        <script type="application/ld+json">{"@type":"Organization","name":"Swap Mfg"}</script>
        </head><body>
        <main><h1>Swap Mfg Co</h1><p>Industrial castings in Ahmedabad.</p>
        <div itemscope itemtype="https://schema.org/Product"><span itemprop="name">Flange</span></div>
        <form action="/rfq" method="post"><input type="email" name="email" /></form>
        <a href="mailto:hi@swap.test">hi@swap.test</a></main></body></html>"""

        py_be = get_extraction_backend("python")
        self.assertIsInstance(py_be, ExtractionBackendProtocol)
        auto_be = get_extraction_backend("auto")
        self.assertIsNotNone(auto_be)

        res = extract_all_from_html(html, "https://swap.test/", backend=py_be)
        self.assertEqual(res["title"], "Swap Mfg Co")
        self.assertEqual(len(res["jsonld_blocks"]), 1)
        self.assertEqual(len(res["microdata_items"]), 1)
        self.assertEqual(len(res["forms"]), 1)
        self.assertEqual(res["hreflangs"][0]["hreflang"], "en-IN")
        self.assertEqual(res["mailto_links"], ["hi@swap.test"])

        # Negative check: unavailable native module returns False without crashing
        missing_native = NativeRustExtractionBackend(module_name="aniscrape_nonexistent_native_mod")
        self.assertFalse(missing_native.is_available())
        with self.assertRaises(RuntimeError):
            missing_native.extract_page(html, "https://swap.test/")

        # Provider swap test via register_extraction_backend
        class _DummyCustomBackend:
            name = "custom_test"

            def is_available(self) -> bool:
                return True

            def extract_page(self, html_text: str, base_url: str):
                return {"title": "FromCustom", "clean_text": "custom", "backend": self.name}

            def strip_html_for_verify(self, html_text: str):
                return ("FromCustom", "custom", [])

        register_extraction_backend("custom_test", _DummyCustomBackend())
        swapped = get_extraction_backend("custom_test")
        out = extract_all_from_html(html, "https://swap.test/", backend=swapped)
        self.assertEqual(out["backend"], "custom_test")
        self.assertEqual(out["title"], "FromCustom")

    def test_sanitize_fast_path_tech_and_url_normalization(self):
        clean = "Acme Precision manufactures forged brass flanges in Ahmedabad."
        self.assertEqual(sanitize_text(clean), clean)

        dirty = "Authorization: Bearer sk_live_secret_token_abc123 api_key=mysecretvalue1234"
        redacted = sanitize_text(dirty)
        self.assertNotIn("sk_live_secret_token_abc123", redacted)
        self.assertNotIn("mysecretvalue1234", redacted)

        techs = detect_technologies(
            headers={"server": "nginx", "cf-ray": "abc"},
            html_text='<div data-reactroot="1"><script src="https://cdn.shopify.com/app.js"></script></div>',
            script_urls=["https://www.googletagmanager.com/gtag/js?id=G-123"],
            source_url="https://swap.test/",
        )
        names = {t.name for t in techs}
        self.assertTrue({"Nginx", "Cloudflare", "React", "Shopify", "Google Analytics"}.issubset(names), names)

        self.assertEqual(normalize_url("https://acme.in/products"), "https://acme.in/products")
        self.assertEqual(
            normalize_url("https://acme.in//products/?utm_source=x&fbclid=y#top"),
            "https://acme.in/products/",
        )

    def test_search_provider_health_tracking_and_cooldown(self):
        from unittest.mock import patch
        import search_engine as se

        se.reset_search_provider_health()
        try:
            with patch.object(se, "_search_fetch_text", side_effect=RuntimeError("HTTP 503")) as mocked:
                for _ in range(3):
                    self.assertEqual(se.search_bing("ahmedabad steel"), [])
                self.assertEqual(mocked.call_count, 3)
                # 4th call must be skipped cleanly by cooldown without hitting network
                self.assertEqual(se.search_bing("ahmedabad steel"), [])
                self.assertEqual(mocked.call_count, 3)
            st = se.get_search_provider_status()["bing_html"]
            self.assertFalse(st["healthy"])
            self.assertEqual(st["consecutive_failures"], 3)
            self.assertGreater(st["cooldown_remaining_s"], 0.0)
        finally:
            se.reset_search_provider_health()

    def test_company_monitoring_snapshot_change_detection_and_research_cache(self):
        from aniscrape import ResearchEngine, ResearchMode

        state = {"price": "$99/mo", "hits": 0}

        class MutableHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *a): return
            def do_GET(self):
                state["hits"] += 1
                html = (
                    "<!DOCTYPE html><html><head><title>MonTest</title></head><body>"
                    f"<main><h1>MonTest</h1><p>Starter Plan {state['price']} for B2B teams.</p>"
                    '<a href="mailto:sales@montest.local">sales@montest.local</a></main></body></html>'
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)

        class Srv(ThreadingHTTPServer):
            daemon_threads = True

        srv = Srv(("127.0.0.1", 0), MutableHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_address[1]}/"
        try:
            pol = NetworkPolicy(allow_private_targets=True, respect_robots=False)
            eng = ResearchEngine(policy=pol)

            # 1. Temporary research cache hit on DOMAIN_RESEARCH
            d1 = eng.run(ResearchMode.DOMAIN_RESEARCH, url, max_pages=2)
            hits_after_d1 = state["hits"]
            d2 = eng.run(ResearchMode.DOMAIN_RESEARCH, url, max_pages=2)
            self.assertTrue(d2.custom_extractions.get("from_research_cache"))
            self.assertEqual(state["hits"], hits_after_d1)

            # 2. Monitoring cold -> warm unchanged -> warm changed
            m1 = eng.run(ResearchMode.COMPANY_MONITORING, url, max_pages=2)
            snap1 = m1.custom_extractions.get("snapshot")
            self.assertIsInstance(snap1, dict)
            self.assertTrue(snap1.get("pages"))

            m2 = eng.run(ResearchMode.COMPANY_MONITORING, url, max_pages=2, previous_snapshot=snap1)
            self.assertEqual(m2.change_events, [])

            state["price"] = "$199/mo"
            m3 = eng.run(ResearchMode.COMPANY_MONITORING, url, max_pages=2, previous_snapshot=snap1)
            self.assertTrue(len(m3.change_events) >= 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_browser_and_asyncio_no_conflict(self):
        from aniscrape import PlaywrightBrowserRenderer

        class SimpleHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *a): return
            def do_GET(self):
                body = b"<html><head><title>PW</title></head><body><h1>BrowserOK</h1></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class Srv(ThreadingHTTPServer):
            daemon_threads = True

        srv = Srv(("127.0.0.1", 0), SimpleHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_address[1]}/"
        br = PlaywrightBrowserRenderer()
        try:
            if not br.is_available():
                self.skipTest("Playwright not installed")
            pol = NetworkPolicy(allow_private_targets=True, respect_robots=False)
            html = br.render_page(url, policy=pol, timeout=15.0, max_scrolls=0).html
            self.assertIn("BrowserOK", html)
            # Must NOT raise RuntimeError: asyncio.run() cannot be called from a running event loop
            async def _ping():
                await asyncio.sleep(0.01)
                return "ASYNC_OK"
            self.assertEqual(asyncio.run(_ping()), "ASYNC_OK")
        finally:
            br.close()
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
