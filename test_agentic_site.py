"""Tests for Tobira-compatible Agentic Site crawler, compiler, and server."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Tuple

from agentic_site import (
    create_agent_server,
    create_hub_server,
    is_safe_url,
    load_agent_pack,
    save_agent_pack,
    scan_site,
    sync_pack_to_rag,
)

FIXTURE_PAGES: Dict[str, Tuple[str, str]] = {
    "/": (
        "text/html; charset=utf-8",
        """<!DOCTYPE html>
<html lang="en">
<head>
  <title>Acme Soft | AI Automation &amp; Web Apps</title>
  <meta name="description" content="Acme Soft builds AI automation agents and scalable web platforms." />
  <meta property="og:site_name" content="Acme Soft" />
  <link rel="icon" href="/favicon.ico" />
</head>
<body>
  <script>window.__SECRET__ = "ignore_me";</script>
  <h1>AI Automation &amp; Custom Software</h1>
  <p>Acme Soft helps enterprises automate workflows and deploy web applications.</p>
  <h2>Our Services</h2>
  <ul>
    <li>AI Agent Development</li>
    <li>Web App Development</li>
    <li>Cloud &amp; DevOps</li>
  </ul>
  <a href="/services/ai-automation/">AI Automation</a>
  <a href="/case-studies/savings/">Case Study</a>
  <a href="/contact/">Contact</a>
</body>
</html>""",
    ),
    "/services/ai-automation/": (
        "text/html; charset=utf-8",
        """<!DOCTYPE html>
<html lang="en">
<head>
  <title>AI Agent Development - Acme Soft</title>
  <meta name="description" content="Custom AI agents and workflow automation services." />
</head>
<body>
  <h1>AI Agent Development</h1>
  <p>We deploy grounded customer support agents and invoice automation pipelines.</p>
</body>
</html>""",
    ),
    "/case-studies/savings/": (
        "text/html; charset=utf-8",
        """<!DOCTYPE html>
<html lang="en">
<head><title>Logistics Case Study - Acme Soft</title></head>
<body>
  <h1>Logistics AI Rollout</h1>
  <p>Corporate clients reported an average of $420 saved per shipment with 99.1% uptime.</p>
</body>
</html>""",
    ),
    "/contact/": (
        "text/html; charset=utf-8",
        """<!DOCTYPE html>
<html lang="en">
<head><title>Contact Us - Acme Soft</title></head>
<body>
  <h1>Contact Acme Soft</h1>
  <p>Reach our engineering team at hello@acmesoft.example or +1-555-019-2834.</p>
  <p>Chart coordinate noise 15000.0 38000.0 should never look like a phone number.</p>
  <a href="https://www.linkedin.com/company/acmesoft">LinkedIn</a>
</body>
</html>""",
    ),
    "/llms.txt": (
        "text/plain; charset=utf-8",
        """# Acme Soft
- Name: Acme Soft Inc.
- Location: Austin, Texas

## Leadership
- **Jane Doe**, Founder & CEO: Product & strategy. [LinkedIn](https://www.linkedin.com/in/janedoe-acme/)

### Social Profiles
- [LinkedIn](https://www.linkedin.com/company/acmesoft)

## Services
- [AI Agent Development](http://example.invalid/ai): automation
- [Web App Development](http://example.invalid/web): fullstack
""",
    ),
}


def _make_fixture_site(port_holder: list) -> ThreadingHTTPServer:
    class SiteHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path
            if path == "/sitemap.xml":
                base = f"http://127.0.0.1:{port_holder[0]}"
                xml = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    + "".join(
                        f"<url><loc>{base}{p}</loc></url>"
                        for p in FIXTURE_PAGES
                        if p != "/llms.txt"
                    )
                    + "</urlset>"
                ).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(xml)))
                self.end_headers()
                self.wfile.write(xml)
                return

            entry = FIXTURE_PAGES.get(path)
            if not entry:
                self.send_response(HTTPStatus.NOT_FOUND)
                self.end_headers()
                return
            ctype, body_str = entry
            raw = body_str.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), SiteHandler)
    port_holder.append(srv.server_address[1])
    return srv


def _http_req(url: str, method: str = "GET", payload=None, headers=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = dict(headers or {})
    if payload is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read().decode("utf-8")


class AgenticSiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.site_port = []
        cls.site_srv = _make_fixture_site(cls.site_port)
        cls.site_thread = threading.Thread(target=cls.site_srv.serve_forever, daemon=True)
        cls.site_thread.start()
        cls.site_url = f"http://127.0.0.1:{cls.site_port[0]}/"

        cls.tmp_dir = tempfile.TemporaryDirectory()
        cls.pack_dir = Path(cls.tmp_dir.name) / "acmesoft"

        cls.pack = scan_site(
            cls.site_url,
            handle="acmesoft",
            max_pages=10,
            per_domain_delay=0.0,
            allow_private=True,
        )
        cls.agent_srv = create_agent_server(
            cls.pack, host="127.0.0.1", port=0, pack_dir=cls.pack_dir
        )
        cls.agent_port = cls.agent_srv.server_address[1]
        cls.agent_base = f"http://127.0.0.1:{cls.agent_port}"
        save_agent_pack(cls.pack, cls.pack_dir, base_url=cls.agent_base)
        cls.agent_thread = threading.Thread(target=cls.agent_srv.serve_forever, daemon=True)
        cls.agent_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.agent_srv.shutdown()
        cls.agent_srv.server_close()
        cls.site_srv.shutdown()
        cls.site_srv.server_close()
        cls.tmp_dir.cleanup()

    def test_ssrf_blocks_private_by_default(self):
        self.assertFalse(is_safe_url("http://127.0.0.1:8080/", allow_private=False))
        self.assertFalse(is_safe_url("http://169.254.169.254/latest/meta-data", allow_private=False))
        self.assertFalse(is_safe_url("file:///etc/passwd", allow_private=False))
        self.assertTrue(is_safe_url("http://127.0.0.1:8080/", allow_private=True))

    def test_scan_and_persistence(self):
        self.assertEqual(self.pack.handle, "acmesoft")
        self.assertEqual(self.pack.display_name, "Acme Soft")
        self.assertGreaterEqual(len(self.pack.pages), 4)
        self.assertIn("AI Agent Development", self.pack.services)
        self.assertNotIn("Name", self.pack.services)
        self.assertNotIn("Location", self.pack.services)
        self.assertFalse(any("Jane Doe" in s for s in self.pack.services))
        self.assertTrue(any("hello@acmesoft.example" in c for c in self.pack.contacts))
        self.assertFalse(any("15000.0" in c for c in self.pack.contacts))
        self.assertTrue(any(p["name"] == "Jane Doe" and "linkedin.com/in/janedoe-acme" in p["url"] for p in self.pack.leadership))
        self.assertTrue(any(s["platform"] == "LinkedIn" and "linkedin.com/company/acmesoft" in s["url"] for s in self.pack.social_links))
        self.assertTrue(any("$420" in f and "(Source:" in f for f in self.pack.pricing_facts))
        self.assertTrue(all("ignore_me" not in p.clean_text for p in self.pack.pages))

        reloaded = load_agent_pack(self.pack_dir)
        self.assertEqual(reloaded.display_name, self.pack.display_name)
        self.assertEqual(len(reloaded.pages), len(self.pack.pages))

    def test_discovery_surfaces_and_headers(self):
        status, hdrs, body = _http_req(f"{self.agent_base}/@acmesoft")
        self.assertEqual(status, 200)
        self.assertIn("Link", hdrs)
        self.assertIn("guest-agent.json", hdrs["Link"])
        self.assertIn('<meta name="agent-handle" content="acmesoft" />', body)

        status, _, llms_txt = _http_req(f"{self.agent_base}/@acmesoft/llms.txt")
        self.assertEqual(status, 200)
        self.assertIn("## Public pricing and facts", llms_txt)
        self.assertIn("## Visitor AI assistant instructions", llms_txt)

        status, _, agents_md = _http_req(f"{self.agent_base}/@acmesoft/AGENTS.md")
        self.assertEqual(status, 200)
        self.assertIn("# AGENTS.md - Acme Soft", agents_md)
        self.assertIn("## Key people", agents_md)
        self.assertIn("Jane Doe", agents_md)
        self.assertIn("https://www.linkedin.com/company/acmesoft", agents_md)
        self.assertIn("## Data Safety", agents_md)

        status, _, agent_raw = _http_req(f"{self.agent_base}/@acmesoft/agent.json")
        self.assertEqual(status, 200)
        agent_doc = json.loads(agent_raw)
        self.assertEqual(agent_doc["object"], "agent_ready_public_address")
        self.assertEqual(agent_doc["agent_kind"], "site_agent")

        status, _, guest_raw = _http_req(f"{self.agent_base}/api/v1/agents/acmesoft/guest-agent.json")
        self.assertEqual(status, 200)
        guest_doc = json.loads(guest_raw)
        self.assertEqual(guest_doc["object"], "guest_agent_interface")
        self.assertIn("submit_authorized_contact", guest_doc["actions"])

        status, _, idx_raw = _http_req(f"{self.agent_base}/@acmesoft/for-ai/index.json")
        self.assertEqual(status, 200)
        idx_doc = json.loads(idx_raw)
        self.assertEqual(idx_doc["object"], "ai_knowledge_index")
        self.assertGreaterEqual(idx_doc["total"], 4)

        status, _, page_md = _http_req(f"{self.agent_base}/@acmesoft/for-ai?path=/case-studies/savings/&view=page")
        self.assertEqual(status, 200)
        self.assertIn("version: ", page_md)
        self.assertIn("$420", page_md)

        status, _, _ = _http_req(f"{self.agent_base}/@acmesoft/for-ai?path=/../secret&view=page")
        self.assertEqual(status, 400)

    def test_ask_and_guest_session_lifecycle(self):
        status, _, ask_json = _http_req(
            f"{self.agent_base}/@acmesoft/ask?q=how+much+savings+average",
            headers={"Accept": "application/json"},
        )
        self.assertEqual(status, 200)
        ans = json.loads(ask_json)
        self.assertIn("420", ans["answer"])

        status, _, sess_raw = _http_req(
            f"{self.agent_base}/api/v1/guest/session",
            method="POST",
            payload={
                "handle": "acmesoft",
                "visitor_type": "visitor_ai_agent",
                "transport": "json_guest_api",
                "source": "site_agent",
                "response_format": "json_with_structured",
            },
        )
        self.assertEqual(status, 201)
        token = json.loads(sess_raw)["token"]

        status, _, msg_raw = _http_req(
            f"{self.agent_base}/api/v1/guest/message",
            method="POST",
            payload={"token": token, "content": "What services do you offer?", "wait_seconds": 25},
        )
        self.assertEqual(status, 200)
        msg_doc = json.loads(msg_raw)
        self.assertEqual(len(msg_doc["messages"]), 2)
        asst = msg_doc["messages"][1]
        self.assertIn("AI Agent Development", asst["content"])
        self.assertIn("structured", asst["response"])

        # Poll with after=<last message id> returns empty list
        status, _, poll_raw = _http_req(
            f"{self.agent_base}/api/v1/guest/messages?token={token}&after={asst['id']}"
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(poll_raw)["messages"], [])

        # Action without explicit consent must fail
        status, _, bad_act = _http_req(
            f"{self.agent_base}/api/v1/guest/action",
            method="POST",
            payload={
                "token": token,
                "action": "submit_authorized_contact",
                "input": {"email": "lead@client.example", "authorized_by_user": False},
            },
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(bad_act)["code"], "authorization_required")

        # Action with explicit consent succeeds and persists lead
        status, _, ok_act = _http_req(
            f"{self.agent_base}/api/v1/guest/action",
            method="POST",
            payload={
                "token": token,
                "action": "submit_authorized_contact",
                "input": {"email": "lead@client.example", "authorized_by_user": True},
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(ok_act)["state"], "lead_captured")
        leads_text = (self.pack_dir / "leads.jsonl").read_text(encoding="utf-8")
        self.assertIn("lead@client.example", leads_text)

    def test_cli_agentify_end_to_end(self):
        with tempfile.TemporaryDirectory() as cli_out:
            cli_path = Path(__file__).resolve().parent / "cli.py"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(cli_path),
                    "agentify",
                    self.site_url,
                    "--handle",
                    "acmesoft-cli",
                    "--pages",
                    "5",
                    "--allow-private",
                    "--out",
                    cli_out,
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            self.assertIn("@acmesoft-cli", proc.stdout)
            for fname in ("manifest.json", "llms.txt", "AGENTS.md", "agent.json", "guest-agent.json", "for-ai.md"):
                self.assertTrue((Path(cli_out) / fname).exists(), f"Missing {fname}")

    def test_universal_hub_onboards_any_industry_url(self):
        bakery_pages = {
            "/": (
                "text/html; charset=utf-8",
                """<!DOCTYPE html>
<html lang="en">
<head>
  <title>Sweet Crumb Bakery</title>
  <script type="application/ld+json">
  {
    "@context": "https://schema.org",
    "@type": "LocalBusiness",
    "name": "Sweet Crumb Bakery",
    "description": "Artisan sourdough bakery and custom celebration cakes in Austin.",
    "telephone": "+1-512-555-0144",
    "email": "orders@sweetcrumb.example"
  }
  </script>
</head>
<body>
  <h1>Fresh Sourdough &amp; Custom Cakes</h1>
  <p>We bake daily sourdough loaves and bespoke wedding cakes.</p>
  <a href="/products/wedding-cakes/">Wedding Cakes</a>
</body>
</html>""",
            ),
            "/products/wedding-cakes/": (
                "text/html; charset=utf-8",
                """<!DOCTYPE html>
<html lang="en">
<head>
  <title>Custom Wedding Cakes - Sweet Crumb Bakery</title>
  <meta property="og:description" content="Tiered buttercream wedding cakes starting at $350." />
  <script type="application/ld+json">
  {"@type": "Product", "name": "Tiered Wedding Cake", "offers": {"@type": "Offer", "price": "350", "priceCurrency": "USD"}}
  </script>
</head>
<body>
  <h1>Custom Wedding Cakes</h1>
  <p>Handmade tiered cakes starting at $350 with tasting boxes included.</p>
</body>
</html>""",
            ),
        }

        class BakeryHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                p = urllib.parse.urlparse(self.path).path
                if p not in bakery_pages:
                    self.send_response(HTTPStatus.NOT_FOUND)
                    self.end_headers()
                    return
                ctype, text = bakery_pages[p]
                raw = text.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        bakery_srv = ThreadingHTTPServer(("127.0.0.1", 0), BakeryHandler)
        bakery_port = bakery_srv.server_address[1]
        threading.Thread(target=bakery_srv.serve_forever, daemon=True).start()

        with tempfile.TemporaryDirectory() as hub_packs_dir:
            hub_srv = create_hub_server(
                host="127.0.0.1", port=0, packs_root=Path(hub_packs_dir), allow_private=True
            )
            hub_port = hub_srv.server_address[1]
            hub_base = f"http://127.0.0.1:{hub_port}"
            threading.Thread(target=hub_srv.serve_forever, daemon=True).start()
            try:
                status, _, html_home = _http_req(f"{hub_base}/")
                self.assertEqual(status, 200)
                self.assertIn("Universal Agentic Site Generator", html_home)

                status, _, created_raw = _http_req(
                    f"{hub_base}/api/v1/agentify",
                    method="POST",
                    payload={
                        "url": f"http://127.0.0.1:{bakery_port}/",
                        "handle": "sweetcrumb",
                        "pages": 5,
                    },
                )
                self.assertEqual(status, 201, msg=created_raw)
                created = json.loads(created_raw)
                self.assertEqual(created["handle"], "sweetcrumb")
                self.assertEqual(created["display_name"], "Sweet Crumb Bakery")

                status, _, guest_raw = _http_req(
                    f"{hub_base}/api/v1/agents/sweetcrumb/guest-agent.json"
                )
                self.assertEqual(status, 200)
                guest = json.loads(guest_raw)
                offering_names = [o["name"] for o in guest["offerings"]]
                self.assertTrue(any("Wedding Cake" in n for n in offering_names), offering_names)
                self.assertNotIn("Cloud & DevOps", offering_names)

                status, _, ask_raw = _http_req(
                    f"{hub_base}/@sweetcrumb/ask?q=wedding+cake+price",
                    headers={"Accept": "application/json"},
                )
                self.assertEqual(status, 200)
                self.assertIn("350", json.loads(ask_raw)["answer"])

                # Verify GET /api/v1/agentify redirects cleanly to Hub UI instead of 404
                status, _, redir_body = _http_req(f"{hub_base}/api/v1/agentify")
                self.assertEqual(status, 200)
                self.assertIn("Universal Agentic Site Generator", redir_body)

                # Verify async onboarding timer & stage log polling
                status, _, start_raw = _http_req(
                    f"{hub_base}/api/v1/agentify/start",
                    method="POST",
                    payload={"url": f"http://127.0.0.1:{bakery_port}/", "handle": "sweetcrumb2", "pages": 5},
                )
                self.assertEqual(status, 202, msg=start_raw)
                job_id = json.loads(start_raw)["job_id"]
                job_doc = {}
                for _ in range(40):
                    _, _, poll_raw = _http_req(f"{hub_base}/api/v1/agentify/status?job_id={job_id}")
                    job_doc = json.loads(poll_raw)
                    if job_doc["status"] != "running":
                        break
                    time.sleep(0.05)
                self.assertEqual(job_doc["status"], "done", msg=job_doc)
                self.assertGreaterEqual(len(job_doc["logs"]), 3)
                self.assertIn("total_ms", job_doc["result"]["timings"])
            finally:
                hub_srv.shutdown()
                hub_srv.server_close()
                bakery_srv.shutdown()
                bakery_srv.server_close()

    def test_spa_shell_and_bundle_fallback(self):
        spa_assets = {
            "/": (
                "text/html; charset=utf-8",
                """<!DOCTYPE html>
<html lang="en">
<head>
  <title>NovaEng | Precision Manufacturing</title>
  <meta name="description" content="NovaEng builds precision industrial components." />
  <script type="module" src="/assets/app-main.js"></script>
</head>
<body><div id="root"></div></body>
</html>""",
            ),
            "/assets/app-main.js": (
                "application/javascript",
                """
const x = {href:`mailto:hello@novaeng.example`, children:`hello@novaeng.example`};
const h1 = {title:`Design Engineering`, description:`Precision mechanical design and CAD modeling for global plants.`};
const c = "assets/Services-chunk.js";
""",
            ),
            "/assets/Services-chunk.js": (
                "application/javascript",
                """const s = {title:`Quality Engineering`, description:`Automated QA inspection reducing defects by 40% across factories.`};""",
            ),
        }

        class SpaHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                p = urllib.parse.urlparse(self.path).path
                if p not in spa_assets:
                    self.send_response(HTTPStatus.NOT_FOUND)
                    self.end_headers()
                    return
                ctype, text = spa_assets[p]
                raw = text.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        spa_srv = ThreadingHTTPServer(("127.0.0.1", 0), SpaHandler)
        spa_port = spa_srv.server_address[1]
        threading.Thread(target=spa_srv.serve_forever, daemon=True).start()
        try:
            pack = scan_site(
                f"http://127.0.0.1:{spa_port}/", handle="novaeng", max_pages=5, allow_private=True
            )
            self.assertEqual(pack.display_name, "NovaEng")
            self.assertIn("hello@novaeng.example", pack.contacts)
            self.assertIn("Design Engineering", pack.services)
            self.assertIn("Quality Engineering", pack.services)
        finally:
            spa_srv.shutdown()
            spa_srv.server_close()

    def test_client_delivery_zip_setup_edit_and_rag_sync(self):
        # 1. Setup Studio UI, Downloadable Pack ZIP, & Config Editor (Use Cases 1, 4, 5)
        status, _, setup_html = _http_req(f"{self.agent_base}/@acmesoft/setup")
        self.assertEqual(status, 200)
        self.assertIn("Setup Studio", setup_html)
        self.assertIn("embed/widget.js", setup_html)

        with urllib.request.urlopen(f"{self.agent_base}/@acmesoft/pack.zip", timeout=5) as zresp:
            self.assertEqual(zresp.status, 200)
            zdata = zresp.read()
        with zipfile.ZipFile(io.BytesIO(zdata), "r") as zf:
            names = set(zf.namelist())
            for req_f in ("llms.txt", "AGENTS.md", "agent.json", "guest-agent.json", "for-ai.md", "head-snippet.html", "knowledge.md", "README_INSTALL.txt"):
                self.assertIn(req_f, names)

        orig_services = list(self.pack.services)
        orig_prices = list(self.pack.pricing_facts)
        status, _, cfg_raw = _http_req(
            f"{self.agent_base}/api/v1/agents/acmesoft/config",
            method="POST",
            payload={
                "display_name": "Acme Soft Pro",
                "services": "Custom AI Agents\nCloud Engineering",
                "pricing_facts": "$99/mo starter plan",
                "welcome_bubbles": "Hello! Ask Acme Soft Pro anything.",
            },
        )
        self.assertEqual(status, 200, msg=cfg_raw)
        self.assertEqual(json.loads(cfg_raw)["display_name"], "Acme Soft Pro")
        _, _, updated_md = _http_req(f"{self.agent_base}/@acmesoft/AGENTS.md")
        self.assertIn("Custom AI Agents", updated_md)
        self.assertIn("$99/mo starter plan", updated_md)

        # Restore original fields so sibling tests remain completely isolated
        _http_req(
            f"{self.agent_base}/api/v1/agents/acmesoft/config",
            method="POST",
            payload={
                "display_name": "Acme Soft",
                "services": orig_services,
                "pricing_facts": orig_prices,
                "welcome_bubbles": [],
            },
        )

        # 2. RAG Sync (Use Case 2) via injected mock RagBridge + clean knowledge.md
        status, _, kb_md = _http_req(f"{self.agent_base}/@acmesoft/knowledge.md")
        self.assertEqual(status, 200)
        self.assertIn("Crawled Pages Knowledge", kb_md)

        uploaded = []

        class MockRagBridge:
            def upload_briefing(self, file_path, article_urls=None):
                uploaded.append((Path(file_path).exists(), list(article_urls or [])))
                return {"success": True, "document_id": "doc_123", "chunks_created": 4}

        sync_res = sync_pack_to_rag(self.pack, self.pack_dir, bridge_cls=MockRagBridge)
        self.assertTrue(sync_res["success"])
        self.assertEqual(sync_res["document_id"], "doc_123")
        self.assertTrue(uploaded and uploaded[0][0])

    def test_negotio_pricing_plans_table_and_nav_boilerplate_stripping(self):
        pages = {
            "/": (
                "text/html; charset=utf-8",
                """<!DOCTYPE html><html><head><title>Negotio AI</title></head><body>
                <nav><a href="/">Home</a><a href="/pricing">Pricing</a><button>Close menu</button></nav>
                <main><h1>AI-Powered Hotel Price Negotiation</h1>
                <p>Negotio AI negotiates lower hotel rates for travel agencies across India.</p></main>
                <footer><div>Quick Links Home Pricing Privacy Policy</div>
                <div>Email hiren@whitestorksoft.com Mobile +91 9724979919</div></footer>
                </body></html>""",
            ),
            "/pricing": (
                "text/html; charset=utf-8",
                """<!DOCTYPE html><html><head><title>Negotio AI Pricing | Negotio AI</title></head><body>
                <nav><a href="/">Home</a><a href="/pricing">Pricing</a><button>Close menu</button></nav>
                <main>
                  <h1>Simple Pricing for Travel Agencies</h1>
                  <section>
                    <h3>Room Saver</h3>
                    <div>Monthly ₹999 / month</div>
                    <div>Yearly ₹9,990 / year</div>
                    <div>100 negotiations</div>
                  </section>
                  <section>
                    <h3>Best Rate</h3>
                    <div>Monthly ₹2,499 / month</div>
                    <div>Yearly ₹24,990 / year</div>
                    <div>500 negotiations</div>
                  </section>
                  <section>
                    <h3>Deal Master</h3>
                    <div>Monthly ₹4,999 / month</div>
                    <div>Yearly ₹49,990 / year</div>
                    <div>1,500 negotiations</div>
                  </section>
                  <p>Extra 100 Negotiations: ₹499</p>
                  <table>
                    <tr><th>Plan</th><th>Monthly</th><th>Negotiations</th></tr>
                    <tr><td>Room Saver</td><td>₹999</td><td>100</td></tr>
                    <tr><td>Best Rate</td><td>₹2,499</td><td>500</td></tr>
                    <tr><td>Deal Master</td><td>₹4,999</td><td>1,500</td></tr>
                  </table>
                </main>
                <footer><div>Quick Links Home About Contact</div><div>hiren@whitestorksoft.com</div></footer>
                </body></html>""",
            ),
        }

        class NegotioHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                p = urllib.parse.urlparse(self.path).path
                if p not in pages:
                    self.send_response(404)
                    self.end_headers()
                    return
                ctype, body = pages[p]
                raw = body.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), NegotioHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/"
            pack = scan_site(url, handle="negotio-test", max_pages=5, allow_private=True)
            self.assertIn("Room Saver", pack.services)
            self.assertIn("Best Rate", pack.services)
            self.assertIn("Deal Master", pack.services)
            offering_names = [o["name"] for o in pack.offerings]
            self.assertIn("Deal Master", offering_names)
            joined_facts = "\n".join(pack.pricing_facts)
            self.assertIn("₹999", joined_facts)
            self.assertIn("₹2,499", joined_facts)
            self.assertIn("₹4,999", joined_facts)
            self.assertIn("Deal Master", joined_facts)
            self.assertTrue(any("hiren@whitestorksoft.com" in c for c in pack.contacts))
            pricing_page = next(p for p in pack.pages if p.path == "/pricing")
            self.assertNotIn("Close menu", pricing_page.clean_markdown)
            self.assertNotIn("Quick Links", pricing_page.clean_markdown)
            self.assertIn("| Deal Master | ₹4,999 | 1,500 |", pricing_page.clean_markdown)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
