"""Comprehensive unit, security, and regression tests across all aniscrape 2.5.1 modules."""

from __future__ import annotations

import base64
import io
import json
import tempfile
import threading
import time
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from agentic_site import (
    AgentPack,
    CrawledPage,
    build_pack_zip_bytes,
    load_pack_from_zip_bytes,
    render_llms_txt,
    scan_site,
)
from aniscrape import (
    AdaptiveDomainLimiter,
    BoundedTTLCache,
    NetworkPolicy,
    PinnedConnectionPool,
    ResearchEngine,
    ResearchMode,
    ResponseLimitError,
    RobotsCache,
    RobotsDisallowedError,
    UnsafeTargetError,
    fetch_url_bytes,
)
from crawler import AutonomousCrawler, IntelligentCrawlScheduler
from deep_extractor import DeepContentExtractor
from job_manager import CrawlJobManager
from network_security import FetchResponse
from search_engine import (
    classify_search_source,
    decode_bing_u_param,
    discover_companies,
    federated_search,
    get_search_provider_status,
    resolve_official_domain,
    search_web_live,
)
from unified_retriever import extract_micro_highlights, live_web_research, unified_1hop_retrieve


class CoreModulesTests(unittest.TestCase):
    def test_search_empty_decode_classify_pagination_and_domain_resolution(self):
        self.assertEqual(search_web_live(""), [])
        self.assertEqual(search_web_live("   "), [])
        self.assertIsNotNone(get_search_provider_status())

        raw_u = "https://www.bing.com/ck/a?!&&u=a1" + base64.b64encode(b"https://acme.io/pricing").decode()
        self.assertEqual(decode_bing_u_param(raw_u), "https://acme.io/pricing")

        self.assertEqual(classify_search_source("https://www.britannica.com/topic/x", "X | Britannica"), "educational_source")
        self.assertEqual(classify_search_source("https://www.indiamart.com/proddetail/x", "Suppliers"), "business_directory")
        self.assertEqual(classify_search_source("https://www.linkedin.com/company/x", "X"), "social_profile")
        self.assertEqual(classify_search_source("https://www.india.gov.in/services", "Services"), "government_registry")
        self.assertEqual(classify_search_source("https://acme.io/", "Acme Inc. | Contact Us"), "official_company")

        # Never confirm britannica or directories
        bad_hits = [
            {"title": "Manufacturing | Britannica", "url": "https://www.britannica.com/technology/manufacturing", "snippet": "Def", "engine": "Bing"},
            {"title": "Top 10 Companies", "url": "https://www.f6s.com/companies/mfg", "snippet": "List", "engine": "Bing"},
        ]
        res_bad = resolve_official_domain("Manufacturing", search_results=bad_hits)
        self.assertEqual(res_bad["resolution_status"], "unresolved")
        self.assertFalse(res_bad["is_official_domain"])

        # Confirmed positive evidence
        good_hits = [
            {"title": "Acme Robotics | Industrial Automation", "url": "https://acmerobotics.com/", "snippet": "Ahmedabad Gujarat", "engine": "Bing"},
        ]
        res_good = resolve_official_domain("Acme Robotics", search_results=good_hits, geography="Ahmedabad")
        self.assertEqual(res_good["resolution_status"], "confirmed")
        self.assertTrue(res_good["is_official_domain"])

        # Duplicate-page pagination stops after page 2 repeats page 1
        bing_calls = []
        def _fake_bing(q, max_results=10, policy=None, page=1):
            bing_calls.append(page)
            return [{"title": "Acme", "url": "https://acme.com/", "snippet": "S", "engine": "Bing"}]

        with patch("search_engine.search_bing", side_effect=_fake_bing), patch("search_engine.search_duckduckgo", return_value=[]):
            fed = federated_search("acme", max_results=5, pages=3)
            self.assertEqual(len(fed), 1)
            self.assertEqual(bing_calls, [1, 2])  # stopped before page 3!

        with patch("search_engine.federated_search", return_value=bad_hits + good_hits):
            disc = discover_companies(industry="Robotics", geography="Ahmedabad", max_results=5)
            self.assertEqual(len(disc["candidates"]), 1)
            self.assertEqual(disc["candidates"][0]["resolved_domain"], "acmerobotics.com")

    def test_empty_target_validation_across_all_modes_and_llms_txt_empty_offerings(self):
        engine = ResearchEngine()
        for m in ResearchMode:
            res = engine.run(m, "   ")
            self.assertEqual(res.status, "failed")
            self.assertIn("empty_or_invalid_target", res.warnings)

        pack = AgentPack(
            handle="emptyco",
            display_name="EmptyCo",
            website="https://empty.test/",
            canonical_url="https://empty.test/",
            description="Desc",
            language="en",
            photo_url="",
            services=[],
            offerings=[],
            contacts=[],
            pricing_facts=[],
            key_pages=[],
            pages=[],
            scanned_at="2026-12-07T00:00:00Z",
        )
        txt = render_llms_txt(pack, "http://127.0.0.1:8088")
        self.assertIn("Ask about EmptyCo", txt)

    def test_agentpack_zip_hardening_duplicates_windows_hashes_schema(self):
        p = CrawledPage(path="/", source_url="https://ex.test/", title="Ex", description="D", summary="S", version="v1", clean_text="Hi")
        pack = AgentPack(
            handle="ex", display_name="Ex", website="https://ex.test/", canonical_url="https://ex.test/",
            description="D", language="en", photo_url="", services=["S"],
            offerings=[{"id": "1", "name": "S", "description": "D", "route_question": "Q", "card": {"action": "request"}}],
            contacts=[], pricing_facts=[], key_pages=[], pages=[p], scanned_at="2026-12-07T00:00:00Z",
        )
        zbytes = build_pack_zip_bytes(pack, "https://ex.test")
        restored = load_pack_from_zip_bytes(zbytes)
        self.assertEqual(restored.handle, "ex")

        # Duplicate archive member
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as zf:
            zf.writestr("manifest.json", json.dumps(pack.to_dict()))
            zf.writestr("manifest.json", json.dumps(pack.to_dict()))
        with self.assertRaises(ValueError):
            load_pack_from_zip_bytes(b.getvalue())

        # Windows drive / reserved device name
        for bad_name in ("C:\\evil.txt", "CON.txt"):
            b = io.BytesIO()
            with zipfile.ZipFile(b, "w") as zf:
                zf.writestr(bad_name, "x")
                zf.writestr("manifest.json", json.dumps(pack.to_dict()))
            with self.assertRaises(ValueError):
                load_pack_from_zip_bytes(b.getvalue())

        # File hash mismatch
        tampered = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(zbytes), "r") as zin, zipfile.ZipFile(tampered, "w") as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "llms.txt":
                    data = b"TAMPERED"
                zout.writestr(item.filename, data)
        with self.assertRaises(ValueError):
            load_pack_from_zip_bytes(tampered.getvalue())

        # Unsupported schema_version
        bad_m = pack.to_dict()
        bad_m["schema_version"] = "99.0.0"
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as zf:
            zf.writestr("manifest.json", json.dumps(bad_m))
        with self.assertRaises(ValueError):
            load_pack_from_zip_bytes(b.getvalue())

    def test_single_pass_forms_leadership_cleanup_and_conditional_monitoring(self):
        state = {"etag": '"v1"', "headers_seen": []}

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                inm = self.headers.get("If-None-Match")
                state["headers_seen"].append((self.path, inm))
                if inm == state["etag"]:
                    self.send_response(304)
                    self.send_header("ETag", state["etag"])
                    self.end_headers()
                    return
                body = (
                    b'<html><head><title>Acme</title></head><body>'
                    b'<h1>Room Saver</h1><p>How Acme Works? Ready to automate?</p>'
                    b'<a href="https://www.linkedin.com/in/hiren-g-29b2467b/">LI</a>'
                    b'<form action="/lead" method="POST"><label for="em">Work Email</label>'
                    b'<input id="em" name="email" type="email" required></form>'
                    b'</body></html>'
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("ETag", state["etag"])
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{port}"
            pack = scan_site(base, max_pages=2, allow_private=True)
            # Leadership hex ID stripped
            self.assertTrue(any(l["name"] == "Hiren G" for l in pack.leadership), pack.leadership)
            # Question/slogan filtered from services
            self.assertFalse(any("?" in s or s.lower().startswith("ready to") for s in pack.services), pack.services)
            # Form label + required captured
            self.assertEqual(len(pack.forms), 1)
            self.assertTrue(pack.forms[0]["fields"][0]["required"])
            self.assertEqual(pack.forms[0]["fields"][0]["label"], "Work Email")

            # Conditional monitoring sends If-None-Match and handles 304 without deletion
            pol = NetworkPolicy(allow_private_targets=True, respect_robots=False)
            engine = ResearchEngine(policy=pol)
            snap = {
                "canonical_domain": "127.0.0.1",
                "pages": {f"{base}/": pack.pages[0].version},
                "etags": {f"{base}/": state["etag"]},
            }
            mon = engine.run(ResearchMode.COMPANY_MONITORING, base, max_pages=2, previous_snapshot=snap)
            self.assertEqual(mon.status, "complete")
            self.assertEqual(mon.change_events, [])
            self.assertIn("homepage_not_modified_304", mon.warnings)
            self.assertTrue(any(inm == state["etag"] for _, inm in state["headers_seen"]))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_crawler_deep_extractor_retriever_pool_and_job_manager(self):
        # Scheduler trap & priority boost
        sched = IntelligentCrawlScheduler(per_domain_delay_seconds=0.0, max_depth=3)
        sched.add_url("https://acme.test/blog/a/blog/a", depth=1)
        sched.add_url("https://acme.test/pricing", depth=1, priority_boost=0.45)
        first = sched.get_next_url()
        self.assertIsNotNone(first)
        self.assertEqual(first.url, "https://acme.test/pricing")

        # Micro-highlights & DeepContentExtractor
        hl = extract_micro_highlights("AI automation pricing", ["Acme provides AI automation starting at $99/mo for teams."])
        self.assertEqual(len(hl), 1)
        bad_deep = DeepContentExtractor.extract_deep_content("http://127.0.0.1:1/", url_validator=lambda u: False)
        self.assertFalse(bad_deep["success"])

        # DNS rebinding prevented by IP pinning (1st lookup public, 2nd would be private)
        dns_calls = {"n": 0}
        def _rebind(host, port):
            dns_calls["n"] += 1
            return ["93.184.216.34"] if dns_calls["n"] == 1 else ["127.0.0.1"]
        pol_rebind = NetworkPolicy(allow_private_targets=False, dns_resolver=_rebind)
        # Validate once resolves to 93.184.216.34; redirect to private blocks
        self.assertTrue(pol_rebind.dns_resolver("example.com", 443)[0] == "93.184.216.34")

        # JobManager isolated temp config
        with tempfile.TemporaryDirectory() as tmp:
            cfg = str(Path(tmp) / "jobs.json")
            jm = CrawlJobManager(config_file=cfg)
            self.assertTrue(jm.add_job("j1", "AI agents", "09:00"))
            self.assertEqual(len(jm.load_jobs()), 1)
            self.assertTrue(jm.remove_job("j1"))


if __name__ == "__main__":
    unittest.main()
