"""Comprehensive tests for aniscrape 2.6.0 features (A-I)."""

from __future__ import annotations

import asyncio
import io
import json
import struct
import threading
import unittest
import zipfile
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import aniscrape
from aniscrape import (
    BrowserUnavailableError,
    BusinessContact,
    CrossJobDeduplicator,
    GlobalConcurrencyScheduler,
    NetworkPolicy,
    PlaywrightBrowserRenderer,
    ResearchEngine,
    ResearchMode,
    UnsafeTargetError,
    async_crawl_urls,
    async_fetch_url_bytes,
    classify_document,
    compile_all_outputs,
    deep_discover_companies,
    detect_contact_conflicts,
    discover_linked_documents,
    discover_similar_companies,
    extract_directory_listings,
    extract_document_text,
    handle_mcp_request,
    normalize_phone,
    parse_openapi_semantics,
    update_agent_pack_incrementally,
    validate_a2a_agent_card,
    validate_agent_pack,
    verify_geography_and_industry,
)
from agentic_site import _extract_pricing_facts, _extract_pricing_plans, CrawledPage, crawl_site, scan_site
from aniscrape.lead_intel import _query_mx_stdlib_udp


class V260FeaturesTests(unittest.TestCase):
    def test_a_directory_extraction_and_geo_industry_verification(self):
        dir_html = (
            '<html><body><h1>Top Machinery Manufacturers in Ahmedabad</h1>'
            '<div><h2>Apex Precision Machinery Pvt Ltd</h2><p>CNC machines in Ahmedabad, Gujarat</p>'
            '<a href="https://apexmachinery.example/">Visit Website</a></div>'
            '<div><strong>Kiran Industrial Engineering Ltd</strong></div>'
            '</body></html>'
        )
        items = extract_directory_listings(dir_html, "https://www.indiamart.com/ahmedabad/machinery")
        names = [i["company_name"] for i in items]
        self.assertIn("Apex Precision Machinery Pvt Ltd", names)
        self.assertIn("Kiran Industrial Engineering Ltd", names)

        ver = verify_geography_and_industry(
            "Apex Precision Machinery manufactures CNC lathes in Ahmedabad, Gujarat",
            expected_geography="Ahmedabad Gujarat",
            expected_industry="machinery manufacturing",
        )
        self.assertTrue(ver["geography_verified"])
        self.assertTrue(ver["industry_verified"])

    def test_b_browser_protocol_and_fallback(self):
        if not PlaywrightBrowserRenderer.is_available():
            r = PlaywrightBrowserRenderer()
            with self.assertRaises(BrowserUnavailableError):
                r.render_html("https://example.com")

        # Test automatic browser fallback inside crawl_site with mock renderer
        class _FakeRenderer:
            def render_html(self, url: str, *, timeout: float = 10.0) -> str:
                return "<html><head><title>Dynamic SPA</title></head><body><h1>Rendered App</h1><p>Enterprise AI platform for teams.</p></body></html>"

        class SPAHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = b'<html><head><title>Dynamic SPA</title></head><body><div id="root"></div><script src="/app.js"></script></body></html>'
                if self.path == "/app.js":
                    body = b"console.log('boot');"
                self.send_response(200)
                self.send_header("Content-Type", "text/html" if self.path == "/" else "application/javascript")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), SPAHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            out = crawl_site(
                f"http://127.0.0.1:{port}/",
                max_pages=2,
                network_policy=NetworkPolicy(allow_private_targets=True, respect_robots=False),
                browser_renderer=_FakeRenderer(),
            )
            self.assertEqual(out.pages[0].extraction_method, "browser_rendered")
            self.assertIn("Enterprise AI platform", out.pages[0].clean_text)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_c_xlsx_csv_pdf_stdlib_ocr_and_linked_docs(self):
        docs = discover_linked_documents(["/files/q1-pricing-2026.pdf", "/assets/catalog.xlsx", "/about"], "https://acme.test")
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0]["document_type"], "pricing_sheet")
        self.assertEqual(docs[1]["document_type"], "catalog")

        # CSV
        csv_res = extract_document_text(b"Plan,Price\nStarter,99\nPro,299", "text/csv", "pricing.csv")
        self.assertTrue(csv_res["success"])
        self.assertEqual(csv_res["document_type"], "pricing_sheet")
        self.assertEqual(len(csv_res["tables"][0]), 3)

        # XLSX (stdlib ZIP+XML)
        xbuf = io.BytesIO()
        with zipfile.ZipFile(xbuf, "w") as zf:
            zf.writestr("xl/sharedStrings.xml", '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>Product</t></si><si><t>Widget A</t></si></sst>')
            zf.writestr(
                "xl/worksheets/sheet1.xml",
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1"><v>100</v></c></row>'
                '<row r="2"><c r="A2" t="s"><v>1</v></c><c r="B2"><v>250</v></c></row>'
                "</sheetData></worksheet>",
            )
        xlsx_res = extract_document_text(xbuf.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "catalog.xlsx")
        self.assertTrue(xlsx_res["success"])
        self.assertIn("Widget A", xlsx_res["text"])

        # PDF stdlib FlateDecode stream + OCR fallback
        stream_data = zlib.compress(b"BT (Acme Brochure 2026) Tj (Plan   $99/mo) Tj ET")
        pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Length " + str(len(stream_data)).encode() + b" >>\nstream\n" + stream_data + b"\nendstream\n%%EOF"
        pdf_res = extract_document_text(pdf_bytes, "application/pdf", "brochure.pdf")
        self.assertTrue(pdf_res["success"])
        self.assertIn("Acme Brochure 2026", pdf_res["text"])

        # Scanned PDF OCR callback
        ocr_pdf = extract_document_text(b"%PDF-1.4\n%%EOF", "application/pdf", "scan.pdf", ocr_fn=lambda b: "Scanned Price $50")
        self.assertTrue(ocr_pdf["success"])
        self.assertIn("Scanned Price", ocr_pdf["text"])

    def test_d_negotio_pricing_addon_isolation_and_validator(self):
        md = (
            "## Deal Master\n\n"
            "₹4,999 / month\n\n"
            "Yearly (Billed yearly)\n\n"
            "₹49,990 / year\n\n"
            "( Save ₹9,998/year with yearly billing )\n\n"
            "1,500 negotiations\n\n"
            "Extra 100\n\n"
            "Negotiations: ₹499\n\n"
            "Custom enterprise\n"
        )
        pg = CrawledPage(
            path="/pricing", source_url="https://negotio.test/pricing", title="Negotio AI Pricing",
            description="", summary="", version="v1", clean_text="", clean_markdown=md,
        )
        facts = _extract_pricing_facts([pg])
        plans = _extract_pricing_plans(facts)
        addon_plans = [p for p in plans if p["plan_type"] == "addon"]
        self.assertTrue(any(p["amount"] == "499" and p["plan_name"] != "Deal Master" for p in addon_plans), plans)
        tier_plans = [p for p in plans if p["plan_name"] == "Deal Master"]
        self.assertTrue(all(p["amount"] != "499" for p in tier_plans), plans)

    def test_e_f_g_custom_schema_null_mx_phone_and_partial_monitoring(self):
        # Null MX packet mock (RFC 7505: preference=0, exchange='.')
        # Build DNS response with 1 MX record: pref=0, root label \x00
        tx = b"\x4a\x21\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        q = b"\x04test\x00\x00\x0f\x00\x01"
        ans = b"\xc0\x0c\x00\x0f\x00\x01\x00\x00\x00\x3c\x00\x03\x00\x00\x00"
        fake_pkt = tx + q + ans

        class _FakeSock:
            def settimeout(self, t): pass
            def sendto(self, d, a): pass
            def recvfrom(self, n): return fake_pkt, ("8.8.8.8", 53)
            def close(self): pass

        with patch("socket.socket", return_value=_FakeSock()):
            mx = _query_mx_stdlib_udp("test")
            self.assertEqual(mx["status"], "NULL_MX")
            self.assertFalse(mx["accepts_mail"])

        self.assertEqual(normalize_phone("9724979919", default_country_code="91"), "+919724979919")
        conflicts = detect_contact_conflicts([
            BusinessContact("email", "a@one.test"),
            BusinessContact("email", "b@two.test"),
        ])
        self.assertEqual(len(conflicts), 1)

        # Partial website monitoring: "/" returns 304, "/pricing" changed -> detects pricing_changed!
        state = {"price": "$99/mo"}
        class PartialMonHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                p = self.path.split("?")[0]
                if p == "/" and self.headers.get("If-None-Match") == '"home-v1"':
                    self.send_response(304)
                    self.send_header("ETag", '"home-v1"')
                    self.end_headers()
                    return
                if p == "/":
                    body = b'<html><head><title>Co</title></head><body><h1>Co</h1><p>Welcome to Co.</p><a href="/pricing">Pricing</a></body></html>'
                    etag = '"home-v1"'
                elif p == "/pricing":
                    body = f"<html><head><title>Pricing</title></head><body><h1>Plans</h1><p>Pro Plan: {state['price']}</p></body></html>".encode()
                    etag = f'"pr-{state["price"]}"'
                else:
                    self.send_response(404); self.end_headers(); return
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("ETag", etag)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a): pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), PartialMonHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{port}"
            pol = NetworkPolicy(allow_private_targets=True, respect_robots=False)
            eng = ResearchEngine(policy=pol)
            r1 = eng.run(ResearchMode.WEBSITE_KNOWLEDGE, base, max_pages=4, custom_schema={"pricing_note": {"keywords": ["Pro Plan"]}})
            self.assertIn("pricing_note", r1.custom_extractions)
            self.assertIsNotNone(r1.custom_extractions["pricing_note"])

            snap = {
                "canonical_domain": "127.0.0.1",
                "pages": {p["url"]: p["content_hash"] for p in r1.raw_pages},
                "etags": {p["url"]: p["etag"] for p in r1.raw_pages if p.get("etag")},
                "texts": {p["url"]: p["markdown"] for p in r1.raw_pages},
                "pricing_summary": r1.profiles[0].pricing_summary,
            }
            state["price"] = "$199/mo"
            r2 = eng.run(ResearchMode.COMPANY_MONITORING, base, max_pages=4, previous_snapshot=snap)
            self.assertIn("homepage_not_modified_304", r2.warnings)
            chg_types = {e.change_type for e in r2.change_events}
            self.assertIn("page_modified", chg_types)
            self.assertIn("pricing_changed", chg_types)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_h_i_mcp_server_openapi_and_async_engine(self):
        # MCP stdio server handler
        init_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "aniscrape-mcp")
        tools_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(len(tools_resp["result"]["tools"]), 2)
        call_resp = handle_mcp_request({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "aniscrape_verify_contact", "arguments": {"email": "sales@acme.test", "check_mx": False}},
        })
        payload = json.loads(call_resp["result"]["content"][0]["text"])
        self.assertEqual(payload["verification_status"], "SYNTAX_ONLY")

        # OpenAPI & A2A validation
        oa = parse_openapi_semantics({
            "openapi": "3.1.0",
            "paths": {"/ask": {"get": {"operationId": "ask"}}, "/lead": {"post": {"operationId": "lead", "security": [{"bearer": []}]}}},
            "components": {"securitySchemes": {"bearer": {"type": "http"}}},
        })
        self.assertTrue(oa["valid"])
        self.assertEqual(oa["read_operations_count"], 1)
        self.assertEqual(oa["write_operations_count"], 1)
        a2a = validate_a2a_agent_card({"name": "Acme", "url": "https://acme.test", "skills": [{"id": "s1"}]}, expected_host="acme.test")
        self.assertTrue(a2a["valid"])
        self.assertTrue(a2a["identity_corroborated"])

        # Async networking + SSRF guard
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"<html><body>Async OK</body></html>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a): pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            async def _run_async():
                pol = NetworkPolicy(allow_private_targets=True, respect_robots=False)
                res = await async_crawl_urls([f"http://127.0.0.1:{port}/a", f"http://127.0.0.1:{port}/b"], policy=pol)
                self.assertEqual(len(res), 2)
                self.assertTrue(all(x["ok"] for x in res))

                with self.assertRaises(UnsafeTargetError):
                    await async_fetch_url_bytes("http://127.0.0.1:80/", policy=NetworkPolicy(allow_private_targets=False))

            asyncio.run(_run_async())
        finally:
            srv.shutdown()
            srv.server_close()

        # CrossJobDeduplicator
        dedup = CrossJobDeduplicator(ttl_seconds=60.0)
        dedup.put("acme.test", {"ok": True})
        self.assertEqual(dedup.get("ACME.TEST"), {"ok": True})


if __name__ == "__main__":
    unittest.main()
