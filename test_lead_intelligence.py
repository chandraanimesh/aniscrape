"""End-to-end functional, security, and contract tests for aniscrape 2.5.0 lead intelligence."""

from __future__ import annotations

import io
import json
import tempfile
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import aniscrape
from aniscrape import (
    AdaptiveDomainLimiter,
    BatchResearchRunner,
    BoundedTTLCache,
    NetworkPolicy,
    PinnedConnectionPool,
    ResearchEngine,
    ResearchMode,
    UnsafeTargetError,
    build_a2a_agent_card,
    build_mcp_tool_manifest,
    classify_business_contact,
    classify_page,
    compare_snapshots,
    crawl_site,
    detect_technologies,
    extract_document_text,
    extract_forms_and_languages,
    extract_microdata_and_rdfa,
    fetch_url_bytes,
    load_pack_from_zip_bytes,
    normalize_company_name,
    normalize_domain,
    normalize_phone,
)
from agentic_site import build_pack_zip_bytes, scan_site
from search_engine import dedupe_and_rank_results, resolve_official_domain


SITE_PAGES = {
    "/": (
        b'<!doctype html><html lang="en"><head>'
        b"<title>NovaCloud AI | Enterprise Workflow Automation</title>"
        b'<meta name="description" content="NovaCloud AI builds B2B workflow automation.">'
        b'<meta property="og:locale" content="en_US">'
        b'<script src="/_next/static/chunks/main.js"></script>'
        b'<script src="https://js.stripe.com/v3/"></script>'
        b'<script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization","name":"NovaCloud AI Inc.","email":"sales@novacloud.test"}</script>'
        b"</head><body><h1>NovaCloud AI</h1>"
        b"<p>Enterprise B2B platform with SOC 2 Type II compliance and ISO 27001 certification.</p>"
        b'<div itemscope itemtype="https://schema.org/Product"><span itemprop="name">NovaFlow Pro</span></div>'
        b'<form action="/demo" method="POST"><input name="email" type="email"><input name="company" type="text"></form>'
        b'<a href="/pricing">Pricing</a><a href="/careers">Careers</a><a href="/contact">Contact</a>'
        b"</body></html>"
    ),
    "/pricing": (
        b"<html><head><title>Pricing | NovaCloud AI</title></head><body>"
        b"<h1>Pricing Plans</h1><p>Starter plan is $99/mo. Enterprise starts at $499/mo.</p>"
        b"</body></html>"
    ),
    "/careers": (
        b"<html><head><title>Careers | NovaCloud AI</title></head><body>"
        b"<h1>Join our team</h1><p>We are hiring senior backend engineers and AI researchers.</p>"
        b"</body></html>"
    ),
    "/contact": (
        b"<html><head><title>Contact | NovaCloud AI</title></head><body>"
        b"<h1>Contact Us</h1><p>Reach sales at sales@novacloud.test or +1 (415) 555-0199.</p>"
        b"</body></html>"
    ),
    "/llms.txt": b"# NovaCloud AI\n## Services\n- Workflow Automation\n",
    "/agent.json": b'{"name":"NovaCloud AI","version":"1.0"}',
}


class _TestSiteHandler(BaseHTTPRequestHandler):
    etag_val = '"v1-nova"'

    def do_GET(self):
        path = self.path.split("?")[0]
        if self.headers.get("If-None-Match") == self.etag_val and path == "/":
            self.send_response(304)
            self.send_header("ETag", self.etag_val)
            self.end_headers()
            return
        body = SITE_PAGES.get(path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        ctype = "application/json" if path.endswith(".json") else ("text/plain" if path.endswith(".txt") else "text/html")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("ETag", self.etag_val)
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class LeadIntelligenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _TestSiteHandler)
        cls.port = cls.srv.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_conditional_304_pool_and_cache(self):
        pool = PinnedConnectionPool()
        cache = BoundedTTLCache(max_entries=16, ttl_seconds=60.0)
        pol = NetworkPolicy(allow_private_targets=True, respect_robots=False, connection_pool=pool, response_cache=cache)
        try:
            r1 = fetch_url_bytes(f"{self.base_url}/", policy=pol)
            self.assertEqual(r1.status_code, 200)
            self.assertFalse(r1.from_cache)
            self.assertEqual(r1.etag, '"v1-nova"')

            r2 = fetch_url_bytes(f"{self.base_url}/", policy=pol)
            self.assertTrue(r2.from_cache)

            r3 = fetch_url_bytes(f"{self.base_url}/", policy=pol, if_none_match='"v1-nova"')
            self.assertEqual(r3.status_code, 304)
            self.assertTrue(r3.not_modified)
            self.assertEqual(r3.body, b"")
        finally:
            pool.close_all()

    def test_rate_limiter_backoff(self):
        lim = AdaptiveDomainLimiter(default_delay=0.0, max_backoff=2.0)
        lim.record_status("example.test", 429)
        self.assertIn("example.test", lim._backoff)
        lim.record_status("example.test", 200)

    def test_extraction_microdata_forms_and_docx(self):
        html = SITE_PAGES["/"].decode("utf-8")
        md_items = extract_microdata_and_rdfa(html)
        self.assertTrue(any(it["@type"].endswith("Product") and "NovaFlow Pro" in it["properties"].get("name", []) for it in md_items))

        fl = extract_forms_and_languages(html, self.base_url)
        self.assertEqual(fl["languages"], ["en"])
        self.assertEqual(len(fl["forms"]), 1)
        self.assertEqual(fl["forms"][0].purpose, "demo_request")

        cls = classify_page(f"{self.base_url}/pricing", "Pricing")
        self.assertEqual(cls.category, "pricing")

        # Build minimal in-memory DOCX
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(
                "word/document.xml",
                '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                "<w:body><w:p><w:r><w:t>Enterprise Brochure 2026</w:t></w:r></w:p></w:body></w:document>",
            )
        doc_res = extract_document_text(buf.getvalue(), "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "brochure.docx")
        self.assertTrue(doc_res["success"])
        self.assertIn("Enterprise Brochure 2026", doc_res["text"])

        # PDF gracefully warns if pypdf absent
        pdf_res = extract_document_text(b"%PDF-1.4", "application/pdf", "brochure.pdf")
        self.assertIn(pdf_res["method"], ("pdf", "pdf_pypdf", "pdf_pypdfium2", "pdf_stdlib"))

    def test_agentpack_zip_roundtrip_and_zip_slip_guard(self):
        pack = scan_site(self.base_url, max_pages=5, allow_private=True)
        zbytes = build_pack_zip_bytes(pack, "http://127.0.0.1:8088")
        restored = load_pack_from_zip_bytes(zbytes)
        self.assertEqual(restored.handle, pack.handle)
        self.assertEqual(len(restored.pages), len(pack.pages))
        self.assertTrue(restored.forms)

        bad_buf = io.BytesIO()
        with zipfile.ZipFile(bad_buf, "w") as zf:
            zf.writestr("../evil.txt", "boom")
        with self.assertRaises(ValueError):
            load_pack_from_zip_bytes(bad_buf.getvalue())

    def test_normalization_contacts_tech_and_domain_resolution(self):
        self.assertEqual(normalize_company_name("NovaCloud AI, Inc."), "NovaCloud AI")
        self.assertEqual(normalize_domain("https://www.NovaCloud.io/pricing"), "novacloud.io")
        self.assertEqual(normalize_phone("+1 (415) 555-0199"), "+14155550199")

        bc = classify_business_contact("Sales (sales@novacloud.test)", self.base_url, check_mx=False)
        self.assertEqual(bc.verification_status, "SYNTAX_ONLY")
        self.assertIsNone(bc.mx_verified)
        self.assertEqual(bc.department, "sales")
        self.assertTrue(bc.is_role_based)

        techs = detect_technologies(html_text=SITE_PAGES["/"].decode("utf-8"), source_url=self.base_url)
        tech_names = {t.name for t in techs}
        self.assertIn("Next.js", tech_names)
        self.assertIn("Stripe", tech_names)

        hits = [
            {"title": "NovaCloud AI - LinkedIn", "url": "https://www.linkedin.com/company/novacloud", "snippet": "Profile", "engine": "Bing"},
            {"title": "NovaCloud AI Official", "url": "https://novacloud.io/", "snippet": "Official", "engine": "Bing"},
        ]
        resolved = resolve_official_domain("NovaCloud AI", search_results=hits)
        self.assertEqual(resolved["resolved_domain"], "novacloud.io")
        self.assertTrue(resolved["is_official_domain"])

        deduped = dedupe_and_rank_results(hits + [hits[1]])
        self.assertEqual(len(deduped), 2)

    def test_research_engine_modes_monitoring_and_ssrf(self):
        pol = NetworkPolicy(allow_private_targets=True, respect_robots=False)
        engine = ResearchEngine(policy=pol)

        res = engine.run(ResearchMode.DOMAIN_RESEARCH, self.base_url, max_pages=5)
        self.assertEqual(res.status, "complete")
        self.assertEqual(len(res.profiles), 1)
        prof = res.profiles[0]
        self.assertTrue(prof.is_untrusted_web_content)
        self.assertTrue(any(s.signal_type == "hiring" and not s.is_confirmed_intent for s in prof.signals))
        self.assertTrue(any(s.signal_type == "compliance_trust" for s in prof.signals))
        self.assertIn("legal_name", prof.unknown_fields)

        # Monitoring diff
        prev_snap = {
            "canonical_domain": prof.canonical_domain,
            "pages": {f"{self.base_url}/": "oldhash", f"{self.base_url}/old-page": "deadhash"},
            "pricing_summary": ["$10/mo"],
            "contacts": ["old@novacloud.test"],
        }
        mon = engine.run(ResearchMode.COMPANY_MONITORING, self.base_url, max_pages=5, previous_snapshot=prev_snap)
        chg_types = {e.change_type for e in mon.change_events}
        self.assertIn("page_modified", chg_types)
        self.assertIn("page_removed", chg_types)
        self.assertIn("page_added", chg_types)
        self.assertIn("pricing_changed", chg_types)

        # Agent discovery
        ag = engine.run(ResearchMode.AGENT_DISCOVERY, self.base_url)
        self.assertIn("/llms.txt", ag.custom_extractions["discovered_agent_surfaces"])
        self.assertFalse(ag.custom_extractions["auto_executed"])

        # SSRF fail-closed negative control
        strict_engine = ResearchEngine(policy=NetworkPolicy(allow_private_targets=False))
        with self.assertRaises(UnsafeTargetError):
            strict_engine.run(ResearchMode.AGENT_DISCOVERY, "http://127.0.0.1:8080")

        # MCP & A2A manifests
        self.assertTrue(build_mcp_tool_manifest()["read_only"])
        self.assertTrue(build_a2a_agent_card()["capabilities"]["readOnly"])

    def test_batch_runner_checkpoint_resume_and_partial_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            ckpt = str(Path(tmp) / "batch_ckpt.json")
            runner = BatchResearchRunner(max_workers=2, checkpoint_path=ckpt)

            def _worker(tgt: str):
                if tgt == "bad.test":
                    raise RuntimeError("simulated error")
                return {"domain": tgt, "ok": True}

            res1 = runner.run_batch(["good.test", "bad.test"], _worker)
            self.assertEqual(res1["status"], "partial")
            self.assertEqual(res1["completed_count"], 1)
            self.assertEqual(res1["failed_count"], 1)

            # Resume: good.test should not re-run, bad.test can now succeed
            calls = []
            def _worker2(tgt: str):
                calls.append(tgt)
                return {"domain": tgt, "ok": True}

            res2 = runner.run_batch(["good.test", "bad.test"], _worker2)
            self.assertEqual(res2["status"], "complete")
            self.assertEqual(calls, ["bad.test"])


if __name__ == "__main__":
    unittest.main()
