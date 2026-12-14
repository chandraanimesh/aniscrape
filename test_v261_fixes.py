"""Verification tests for aniscrape 2.6.1 fixes."""

from __future__ import annotations

import json
import threading
import time
import unittest
from unittest.mock import patch
import zipfile
import io
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import aniscrape
from agentic_site import AgentPack, CrawledPage, CrawlOutcome, build_pack_zip_bytes, validate_agent_pack
from aniscrape import (
    BoundedTTLCache,
    CrawlCancelledError,
    NetworkPolicy,
    PlaywrightBrowserRenderer,
    UnsafeTargetError,
    build_company_profile,
    discover_similar_companies,
    extract_directory_listings,
    fetch_and_extract_document,
    fetch_url_bytes,
    normalize_url,
    score_result_relevance,
    verify_geography_and_industry,
)


class V261FixesTests(unittest.TestCase):
    def test_url_normalization_and_tracking_removal(self):
        raw = "HTTPS://Example.COM:443/en/page//?msockid=abc123&utm_source=bing&id=42&fbclid=xyz#section"
        self.assertEqual(normalize_url(raw), "https://example.com/en/page/?id=42")

    def test_search_relevance_rejects_car_rental_and_offgeo_conflicts(self):
        car_hit = {
            "title": "Car Rental with Great Rates | Enterprise Rent-A-Car",
            "url": "https://www.enterprise.com/en/home.html?msockid=123",
            "snippet": "Book car rental online with Enterprise.",
        }
        ai_hit = {
            "title": "AI Governance Trends for Enterprises in 2026",
            "url": "https://example.org/ai-governance-trends",
            "snippet": "Enterprise AI governance framework and policy adoption.",
        }
        self.assertLess(score_result_relevance("enterprise AI governance trends", car_hit), 0.25)
        self.assertGreaterEqual(score_result_relevance("enterprise AI governance trends", ai_hit), 0.7)

        agra_ver = verify_geography_and_industry(
            "BMT Tools - Manufacturer of Brush Machine from Agra, Uttar Pradesh, India",
            expected_geography="Ahmedabad Gujarat",
            expected_industry="industrial machinery manufacturing",
        )
        self.assertFalse(agra_ver["geography_verified"])
        self.assertIn("agra", agra_ver["conflicting_locations"])

        apple_ver = verify_geography_and_industry(
            "Buy now and pickup at any Machines store. iPhone 18 Pro.",
            expected_geography="Ahmedabad Gujarat",
            expected_industry="industrial machinery manufacturing",
            candidate_url="https://www.machines.com.my/",
        )
        self.assertFalse(apple_ver["industry_verified"])
        self.assertTrue(apple_ver["disqualified_noise"])

    def test_breadcrumb_jsonld_excluded_from_directory_listings(self):
        html = (
            '<html><head><script type="application/ld+json">'
            '{"@type":"BreadcrumbList","itemListElement":[{"@type":"ListItem","name":"IndiaMART"},{"@type":"ListItem","name":"Ahmedabad"}]}'
            '</script></head><body><a href="https://www.realmanufacturer.example/">Real CNC Pvt Ltd</a></body></html>'
        )
        items = extract_directory_listings(html, "https://dir.indiamart.com/ahmedabad/industrial-machinery.html")
        names = [x["company_name"] for x in items]
        self.assertNotIn("IndiaMART", names)
        self.assertNotIn("Ahmedabad", names)
        self.assertIn("Real CNC Pvt Ltd", names)

    def test_profile_location_tech_signals_and_evidence_serialization(self):
        pg = CrawledPage(
            path="/",
            source_url="https://acmemfg.test/",
            title="Acme CNC Pvt Ltd",
            description="ISO 9001 CNC machinery manufacturer in Ahmedabad, Gujarat - 382445",
            summary="Manufacturer in Ahmedabad, Gujarat",
            version="hash123",
            clean_text="Acme CNC Pvt Ltd is an ISO 9001 exporter & manufacturer in Ahmedabad, Gujarat. We are hiring engineers.",
            raw_headers={"server": "nginx", "cf-ray": "12345"},
            script_urls=["https://cdn.shopify.com/app.js"],
            html_markers='<meta name="generator" content="WordPress">',
        )
        pack = AgentPack(
            handle="acmemfg",
            display_name="Acme CNC",
            website="https://acmemfg.test/",
            canonical_url="https://acmemfg.test/",
            description=pg.description,
            language="en",
            photo_url="",
            services=["CNC Turning Centers"],
            offerings=[{"name": "CNC Turning Centers", "description": "Precision machine"}],
            contacts=["sales@acmemfg.test"],
            pricing_facts=["INR 450,000 base lathe"],
            key_pages=[],
            pages=[pg],
            scanned_at="2026-12-07T00:00:00Z",
            schema_version="2.6.1",
        )
        prof = build_company_profile(CrawlOutcome(status="complete", root_url="https://acmemfg.test/", pages=[pg], pack=pack))
        d = prof.to_dict()
        self.assertTrue(any("Ahmedabad" in loc for loc in d["locations"]))
        self.assertTrue(d["headquarters"])
        self.assertEqual(d["legal_name"], "Acme CNC Pvt Ltd")
        self.assertEqual(d["industry"], "Industrial Machinery Manufacturing")
        tech_names = {t["name"] for t in d["technologies"]}
        self.assertTrue({"Nginx", "Cloudflare", "WordPress", "Shopify"}.issubset(tech_names), tech_names)
        sig_types = {s["signal_type"] for s in d["signals"]}
        self.assertTrue({"compliance_trust", "hiring", "expansion"}.issubset(sig_types), sig_types)
        self.assertTrue(d["evidence"])
        self.assertIn("locations", d["field_provenance"])
        self.assertIn("technologies", d["field_provenance"])

        # Schema consistency inside AgentPack ZIP
        zbytes = build_pack_zip_bytes(pack, "https://acmemfg.test")
        with zipfile.ZipFile(io.BytesIO(zbytes), "r") as zf:
            for_ai = json.loads(zf.read("for-ai.json"))
            agent_j = json.loads(zf.read("agent.json"))
            manifest = json.loads(zf.read("manifest.json"))
        self.assertEqual(for_ai["schema_version"], "2.6.1")
        self.assertEqual(agent_j["schema_version"], "2.6.1")
        self.assertEqual(manifest["schema_version"], "2.6.1")
        self.assertIn("pricing_plans", for_ai)
        self.assertTrue(validate_agent_pack(pack)["valid"])

    def test_remote_pdf_and_playwright_isolation(self):
        # Local HTTP server serving a multi-row PDF + dynamic JS page embedding a blocked private subresource
        stream_data = zlib.compress(b"BT (Plan   Price   Seats) Tj (Starter   $99/mo   5) Tj (Pro   $299/mo   25) Tj ET")
        pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Length " + str(len(stream_data)).encode() + b" >>\nstream\n" + stream_data + b"\nendstream\n%%EOF"

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/pricing.pdf":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/pdf")
                    self.send_header("Content-Length", str(len(pdf_bytes)))
                    self.end_headers()
                    self.wfile.write(pdf_bytes)
                elif self.path == "/app":
                    body = b'<html><body><div id="out"></div><script>document.getElementById("out").innerText="Hydrated JS Text";</script></body></html>'
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404); self.end_headers()

            def log_message(self, *a): pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            pol = NetworkPolicy(allow_private_targets=True, respect_robots=False)
            pdf_out = fetch_and_extract_document(f"http://127.0.0.1:{port}/pricing.pdf", policy=pol)
            self.assertTrue(pdf_out["success"])
            self.assertTrue(pdf_out["tables"], f"Expected extracted table rows, got {pdf_out}")
            self.assertEqual(pdf_out["source_url"], f"http://127.0.0.1:{port}/pricing.pdf")

            # SSRF guard blocks fetch_and_extract_document when allow_private_targets=False
            with self.assertRaises(UnsafeTargetError):
                fetch_and_extract_document(f"http://127.0.0.1:{port}/pricing.pdf", policy=NetworkPolicy(allow_private_targets=False))

            if PlaywrightBrowserRenderer.is_available():
                with PlaywrightBrowserRenderer() as br:
                    with self.assertRaises(UnsafeTargetError):
                        br.render_page(f"http://127.0.0.1:{port}/app", policy=NetworkPolicy(allow_private_targets=False))
                    rendered = br.render_page(f"http://127.0.0.1:{port}/app", policy=pol, max_scrolls=1)
                    self.assertIn("Hydrated JS Text", rendered.visible_text)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_discovery_deadline_partial_cancel_and_cache_stats(self):
        # Verify cache telemetry + child stats aggregation
        cache = BoundedTTLCache(max_entries=16, ttl_seconds=60.0)
        parent = NetworkPolicy(allow_private_targets=True, respect_robots=False, response_cache=cache)
        child = parent.child(connect_timeout=2.0)

        class FastHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"<html><title>Ok</title><body><p>Hello</p></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a): pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), FastHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            u = f"http://127.0.0.1:{port}/"
            fetch_url_bytes(u, policy=child)
            fetch_url_bytes(u, policy=parent)
            st = parent.stats()
            self.assertEqual(st["requests_made"], 1)
            self.assertEqual(st["cache_hits"], 1)
        finally:
            srv.shutdown()
            srv.server_close()

        # Cooperative cancellation immediately raises CrawlCancelledError
        ev = threading.Event()
        ev.set()
        prof = build_company_profile(CrawlOutcome(status="complete", root_url="https://negotio.test/", pages=[], pack=AgentPack(
            handle="neg", display_name="Neg", website="https://negotio.test/", canonical_url="https://negotio.test/",
            description="Hotel price negotiation SaaS for travel agencies", language="en", photo_url="",
            services=["Hotel Negotiation"], offerings=[], contacts=[], pricing_facts=[], key_pages=[], pages=[], scanned_at="",
        )))
        with self.assertRaises(CrawlCancelledError):
            discover_similar_companies(prof, policy=NetworkPolicy(cancel_event=ev))

        # Tight deadline safely returns partial/empty without hanging
        def _slow_verify(cand, **kw):
            if "fast" in cand["candidate_url"]:
                return {**cand, "website_reachable": True, "page_title": "Hotel Rate Platform", "evidence": [{"snippet": "hotel travel booking rate software"}]}
            time.sleep(2.5)
            return {**cand, "website_reachable": False}

        with (
            patch("aniscrape.discovery.search_bing_news_rss", return_value=[
                {"title": "FastHotel", "url": "https://fasthotel.example/", "snippet": "hotel software"},
                {"title": "SlowHotel", "url": "https://slowhotel.example/", "snippet": "hotel software"},
            ]),
            patch("aniscrape.discovery.search_google_news_rss", return_value=[]),
            patch("aniscrape.discovery.search_bing", return_value=[]),
            patch("aniscrape.discovery._verify_candidate_homepage", side_effect=_slow_verify),
        ):
            t0 = time.perf_counter()
            res = discover_similar_companies(prof, max_results=2, timeout_seconds=1.1)
            elapsed = time.perf_counter() - t0
            self.assertLess(elapsed, 2.2)
            self.assertEqual(len(res["candidates"]), 1)
            self.assertEqual(res["candidates"][0]["resolved_domain"], "fasthotel.example")


if __name__ == "__main__":
    unittest.main()
