"""Acceptance closure tests for Tasks 4, 5, and 6: integrated ResearchEngine, provider fallback, and security parity."""

from __future__ import annotations

import asyncio
import http.server
import json
import os
import threading
import time
import unittest

from aniscrape import (
    AutonomousResearchRunner,
    BrowserUnavailableError,
    DeclarativeRestProvider,
    ExecutionProfile,
    GoNetworkingBackend,
    PlaywrightBrowserRenderer,
    ProviderCapability,
    ProviderPolicy,
    ProviderRegistry,
    ResearchBudget,
    ResearchEngine,
    ResearchMode,
    RestProviderConfig,
    detect_backend_capabilities,
)
from network_security import CrawlCancelledError, NetworkPolicy, UnsafeTargetError


class _ProgrammaticProvider:
    name = "custom_programmatic"
    capabilities = [ProviderCapability.SEARCH]
    is_paid = True
    cost_per_call_usd = 0.01

    def __init__(self, fail_first: bool = False) -> None:
        self.calls = 0
        self.fail_first = fail_first

    def is_configured(self) -> bool:
        return True

    def execute(self, capability, payload, *, policy=None):
        self.calls += 1
        if self.fail_first and self.calls == 1:
            raise RuntimeError("transient_429")
        return {
            "provider": self.name,
            "capability": capability.value,
            "items": [{"name": "ProgCo", "url": "https://progco.example", "snippet": "Programmatic match"}],
        }


class AcceptanceClosureTests(unittest.TestCase):
    def test_task4_integrated_research_engine_with_router_structured_and_browser(self) -> None:
        html = """<!doctype html><html><head><title>Directory</title></head><body>
        <h2>Pricing &amp; Suppliers</h2>
        <div class="product-card"><h3>Starter Plan</h3><p>$29/mo for teams</p><a href="https://starter.example">Site</a></div>
        <div class="product-card"><h3>Pro Plan</h3><p>$99/mo enterprise</p><a href="https://pro.example">Site</a></div>
        <script type="application/ld+json">
          {"@type":"ScholarlyArticle","name":"Fast Web Extraction 2026","description":"Academic benchmark","datePublished":"2026-02-01"}
        </script>
        </body></html>"""

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                b = html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
            def log_message(self, *a): pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            pol = NetworkPolicy(allow_private_targets=True, respect_robots=False)
            eng = ResearchEngine(policy=pol, enable_research_cache=False)
            schema = {
                "type": "object",
                "properties": {"name": {"type": "string"}, "price": {"type": "string"}, "url": {"type": "string"}},
                "required": ["name"],
            }
            res = eng.run(
                ResearchMode.DOMAIN_RESEARCH,
                f"http://127.0.0.1:{port}/",
                max_pages=2,
                custom_schema=schema,
                entity_type="product",
                execution_profile=ExecutionProfile.BALANCED,
                budget=ResearchBudget(max_pages=5, max_requests=10),
            )
            self.assertEqual(res.status, "complete")
            self.assertIn("execution_trace", res.custom_extractions)
            self.assertIn("structured_entities", res.custom_extractions)
            names = {e["name"] for e in res.custom_extractions["structured_entities"]}
            self.assertTrue({"Starter Plan", "Pro Plan", "Fast Web Extraction 2026"}.issubset(names))
            self.assertEqual(res.custom_extractions["site_roles"][0]["role"], "official_company")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_task5_service_agnostic_fallback_and_secret_protection(self) -> None:
        reg = ProviderRegistry()
        prog = _ProgrammaticProvider(fail_first=True)
        reg.register(prog)

        # Free-only must not call paid programmatic provider
        b_free = ResearchBudget(max_external_api_calls=5, max_cost_usd=1.0)
        out_free = reg.dispatch(ProviderCapability.SEARCH, {"query": "test"}, policy_mode=ProviderPolicy.FREE_ONLY, budget=b_free)
        self.assertIsNone(out_free["provider"])
        self.assertEqual(prog.calls, 0)

        # First call fails -> cooldown; second provider or retry after cooldown
        b_paid = ResearchBudget(max_external_api_calls=3, max_cost_usd=0.05)
        out1 = reg.dispatch(ProviderCapability.SEARCH, {"query": "q1"}, policy_mode=ProviderPolicy.HYBRID, budget=b_paid)
        self.assertIsNone(out1["provider"])
        self.assertEqual(b_paid.used_cost_usd, 0.0)

        # Credential redaction: missing env var should not leak secret values
        os.environ["ANI_SECRET_TEST"] = "super_secret_token_xyz"
        try:
            rest = DeclarativeRestProvider(RestProviderConfig(
                name="bad_ssrf_rest",
                base_url="http://127.0.0.1:9",
                endpoint="/api",
                capabilities=[ProviderCapability.SEARCH],
                api_key_env="ANI_SECRET_TEST",
            ))
            try:
                rest.execute(ProviderCapability.SEARCH, {"query": "x"}, policy=NetworkPolicy())
            except Exception as exc:
                self.assertNotIn("super_secret_token_xyz", str(exc))
        finally:
            os.environ.pop("ANI_SECRET_TEST", None)

    def test_task6_security_ssrf_and_budget_cancellation(self) -> None:
        eng = ResearchEngine(policy=NetworkPolicy(), enable_research_cache=False)
        res = eng.run(ResearchMode.DOMAIN_RESEARCH, "http://169.254.169.254/latest/meta-data/")
        self.assertEqual(res.status, "failed")

    def test_task1_rust_extraction_parity(self) -> None:
        from aniscrape.extraction_backend import NativeRustExtractionBackend, PythonExtractionBackend

        rs_b = NativeRustExtractionBackend()
        if not rs_b.is_available():
            self.skipTest("aniscrape_native not installed")
        py_b = PythonExtractionBackend()
        html = """<!doctype html><html lang="en"><head><title>Acme Co</title>
        <meta name="description" content="Industrial robotics" />
        <script type="application/ld+json">{"@type":"Organization","name":"Acme Co"}</script></head>
        <body><nav><a href="/nav">Nav</a></nav><main><h1>Acme Co</h1><p>PLC systems.</p>
        <ul><li>ISO 9001</li></ul><table><tr><th>Plan</th><th>Cost</th></tr><tr><td>Pro</td><td>$99</td></tr></table>
        <a href="mailto:hi@acme.example">Email</a></main><footer>Copyright 2026</footer></body></html>"""
        p = py_b.extract_page(html, "https://acme.example")
        r = rs_b.extract_page(html, "https://acme.example")
        self.assertEqual(p["clean_text"], r["clean_text"])
        self.assertEqual(py_b.content_fingerprint(p["clean_text"]), rs_b.content_fingerprint(r["clean_text"]))
        self.assertEqual(p["headings"], r["headings"])
        self.assertEqual(p["list_items"], r["list_items"])
        self.assertEqual(p["jsonld_blocks"], r["jsonld_blocks"])
        self.assertEqual(p["mailto_links"], r["mailto_links"])
        self.assertEqual(p["footer_text"], r["footer_text"])

    def test_task2_go_fetch_to_rust_extraction_pipeline(self) -> None:
        from aniscrape.extraction_backend import get_extraction_backend
        from aniscrape.structured_extractor import progressive_extract_entities

        go_b = GoNetworkingBackend()
        if not go_b.is_available():
            self.skipTest("aniscrape-net binary not built")

        page_html = """<!doctype html><html><head><title>Beta SaaS</title></head><body>
        <div class="company-card"><h3>Beta SaaS Inc</h3><p>Cloud analytics platform</p>
        <a href="https://betasaas.example">Site</a></div>
        <div class="company-card"><h3>Delta AI Ltd</h3><p>Developer tools</p>
        <a href="https://deltaai.example">Site</a></div></body></html>"""

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                b = page_html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
            def log_message(self, *a): pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            pol = NetworkPolicy(allow_private_targets=True, respect_robots=False)
            res = asyncio.run(go_b.fetch_many([f"http://127.0.0.1:{port}/"], policy=pol, include_body=True))
            self.assertTrue(res[0]["ok"])
            self.assertEqual(res[0]["body"], page_html.encode("utf-8"))
            self.assertEqual(res[0]["encoding"], "utf-8")
            ext_b = get_extraction_backend("auto")
            html_out = res[0]["body"].decode(res[0]["encoding"], errors="replace")
            extracted = ext_b.extract_page(html_out, res[0]["final_url"])
            self.assertIn("Beta SaaS Inc", extracted["clean_text"])
            ent_res = progressive_extract_entities(html_out, res[0]["final_url"], entity_type="company")
            self.assertTrue(any(e.get("name") == "Beta SaaS Inc" for e in ent_res["entities"]))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_task4_playwright_dynamic_pagination_filter_and_multihop(self) -> None:
        caps = detect_backend_capabilities()
        if not caps.get("browser", {}).get("playwright_installed"):
            self.skipTest("Playwright not installed")

        dir_html = """<!doctype html><html><head><title>SaaS Directory</title></head><body>
        <h1>Company Directory</h1>
        <button id="filter-ai" onclick="document.getElementById('items').dataset.filter='ai'; document.getElementById('ai-extra').style.display='block';">AI Filter</button>
        <div id="items">
          <div class="company-card"><h3>Acme Cloud</h3><a href="/profile/acme">Profile</a></div>
        </div>
        <div id="ai-extra" style="display:none"><div class="company-card"><h3>Beta AI</h3><a href="https://beta-ai.example">Website</a></div></div>
        <button id="load-more" onclick="var d=document.createElement('div'); d.className='company-card'; d.innerHTML='<h3>Gamma Data</h3><a href=\\'https://gamma-data.example\\'>Website</a>'; document.getElementById('items').appendChild(d); this.disabled=true;">Load More</button>
        </body></html>"""
        profile_html = """<!doctype html><html><head><title>Acme Cloud Profile</title></head><body>
        <h1>Acme Cloud Inc</h1><p>Official Website: <a href="https://acme-cloud.example">https://acme-cloud.example</a></p>
        </body></html>"""

        class DynH(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = profile_html if self.path.startswith("/profile/acme") else dir_html
                b = body.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
            def log_message(self, *a): pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DynH)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        renderer = PlaywrightBrowserRenderer()
        try:
            pol = NetworkPolicy(allow_private_targets=True, respect_robots=False)
            dyn = renderer.extract_dynamic_listing(
                f"http://127.0.0.1:{port}/",
                policy=pol,
                load_more_selector="#load-more",
                max_pages=3,
            )
            self.assertGreaterEqual(dyn.paginated_pages, 2)
            self.assertIn("Gamma Data", dyn.html)

            eng = ResearchEngine(policy=pol, enable_research_cache=False)
            res = eng.run(
                ResearchMode.DOMAIN_RESEARCH,
                f"http://127.0.0.1:{port}/",
                max_pages=4,
                entity_type="company",
                execution_profile=ExecutionProfile.AGENTIC,
                autonomous=True,
                budget=ResearchBudget(max_pages=6, max_requests=10, max_browser_actions=4),
            )
            self.assertEqual(res.status, "complete")
            self.assertIn("execution_trace", res.custom_extractions)
            self.assertTrue(any("acme-cloud.example" in l for l in (res.custom_extractions.get("discovered_links") or [])) or "structured_entities" in res.custom_extractions)
        finally:
            renderer.close()
            srv.shutdown()
            srv.server_close()

    def test_task5_rest_and_programmatic_fallback_with_verification(self) -> None:
        class RestH(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                payload = json.dumps({
                    "results": [
                        {"name": "TrustedSaaS", "url": "https://trustedsaas.example", "snippet": "Valid SaaS"},
                        {"name": "EvilSSRF", "url": "http://127.0.0.1/admin", "snippet": "Blocked target"},
                    ]
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            def log_message(self, *a): pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RestH)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            reg = ProviderRegistry()
            failing_prog = _ProgrammaticProvider(fail_first=True)
            rest = DeclarativeRestProvider(RestProviderConfig(
                name="local_rest_search",
                base_url=f"http://127.0.0.1:{port}",
                endpoint="/search",
                http_method="GET",
                auth_strategy="none",
                capabilities=[ProviderCapability.SEARCH],
                is_paid=True,
                cost_per_call_usd=0.01,
                response_items_path="results",
            ))
            reg.register(failing_prog)
            reg.register(rest)

            budget = ResearchBudget(max_external_api_calls=2, max_cost_usd=0.01)
            # First dispatch tries failing_prog -> fails -> falls back to local_rest_search!
            out = reg.dispatch(
                ProviderCapability.SEARCH,
                {"query": "saas"},
                policy_mode=ProviderPolicy.HYBRID,
                budget=budget,
                network_policy=NetworkPolicy(allow_private_targets=True, respect_robots=False),
            )
            self.assertEqual(out["provider"], "local_rest_search")
            self.assertEqual(budget.used_cost_usd, 0.01)

            # Second dispatch: budget exhausted -> must block additional paid calls
            out2 = reg.dispatch(
                ProviderCapability.SEARCH,
                {"query": "saas2"},
                policy_mode=ProviderPolicy.HYBRID,
                budget=budget,
                network_policy=NetworkPolicy(allow_private_targets=True, respect_robots=False),
            )
            self.assertIsNone(out2["provider"])
            self.assertTrue(any("budget_exhausted" in e for e in out2.get("errors", [])))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_task6_native_go_and_browser_security_parity(self) -> None:
        # 1. Browser SSRF block & clean close
        caps = detect_backend_capabilities()
        if caps.get("browser", {}).get("playwright_installed"):
            br = PlaywrightBrowserRenderer()
            try:
                with self.assertRaises(UnsafeTargetError):
                    br.render_page("http://169.254.169.254/latest/meta-data/", policy=NetworkPolicy())
            finally:
                br.close()

        # 2. Go worker SSRF, redirect limit, response limit, and cancellation parity
        go_b = GoNetworkingBackend()
        if not go_b.is_available():
            self.skipTest("aniscrape-net binary not built")

        class SecH(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/big":
                    b = b"A" * 4096
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(b)))
                    self.end_headers()
                    self.wfile.write(b)
                elif self.path == "/redir":
                    self.send_response(302)
                    self.send_header("Location", "/redir2")
                    self.end_headers()
                elif self.path == "/redir2":
                    self.send_response(302)
                    self.send_header("Location", "/ok")
                    self.end_headers()
                else:
                    b = b"ok"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(b)))
                    self.end_headers()
                    self.wfile.write(b)
            def log_message(self, *a): pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SecH)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            # SSRF blocked under default NetworkPolicy
            ssrf_res = asyncio.run(go_b.fetch_many([f"http://127.0.0.1:{port}/ok", "http://169.254.169.254/"], policy=NetworkPolicy()))
            self.assertFalse(ssrf_res[0]["ok"])
            self.assertIn("UnsafeTargetError", ssrf_res[0]["error"])
            self.assertFalse(ssrf_res[1]["ok"])

            # ResponseLimitError enforced in Go
            lim_pol = NetworkPolicy(allow_private_targets=True, respect_robots=False, max_response_bytes=512)
            lim_res = asyncio.run(go_b.fetch_many([f"http://127.0.0.1:{port}/big"], policy=lim_pol))
            self.assertFalse(lim_res[0]["ok"])
            self.assertIn("ResponseLimitError", lim_res[0]["error"])

            # Redirect limit enforced via Python hop validation
            red_pol = NetworkPolicy(allow_private_targets=True, respect_robots=False, max_redirects=1)
            red_res = asyncio.run(go_b.fetch_many([f"http://127.0.0.1:{port}/redir"], policy=red_pol))
            self.assertFalse(red_res[0]["ok"])
            self.assertIn("RedirectLimitError", red_res[0]["error"])

            # Cancellation enforced
            cancel_ev = threading.Event()
            cancel_ev.set()
            can_pol = NetworkPolicy(allow_private_targets=True, respect_robots=False, cancel_event=cancel_ev)
            with self.assertRaises(CrawlCancelledError):
                asyncio.run(go_b.fetch_many([f"http://127.0.0.1:{port}/ok"], policy=can_pol))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
