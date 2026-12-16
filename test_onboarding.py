"""Tests for Aniscrape Tobira-style modular onboarding engine and Hub API routes."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Tuple

from agentic_site import create_hub_server
from aniscrape.onboarding import OnboardingStore, build_service_evidence, compute_speedup_metrics

SAMPLE_SITE: Dict[str, Tuple[int, str, str]] = {
    "/": (
        200,
        "text/html; charset=utf-8",
        """<!DOCTYPE html>
<html lang="en">
<head>
  <title>Nova Cloud | Managed Kubernetes &amp; AI Ops</title>
  <meta name="description" content="Nova Cloud provides managed Kubernetes clusters and GPU inference." />
</head>
<body>
  <h1>Nova Cloud Infrastructure</h1>
  <p>Managed Kubernetes and GPU inference clusters for engineering teams.</p>
  <ul>
    <li>Managed Kubernetes</li>
    <li>GPU Inference</li>
  </ul>
  <a href="/pricing/">Pricing</a>
  <a href="/contact/">Contact</a>
</body>
</html>""",
    ),
    "/pricing/": (
        200,
        "text/html; charset=utf-8",
        """<!DOCTYPE html>
<html>
<head><title>Pricing | Nova Cloud</title></head>
<body>
  <h1>Simple Pricing</h1>
  <p>Managed Kubernetes starts at $199/month per cluster. GPU Inference is $2.50/hour.</p>
</body>
</html>""",
    ),
    "/contact/": (
        200,
        "text/html; charset=utf-8",
        """<!DOCTYPE html>
<html>
<head><title>Contact | Nova Cloud</title></head>
<body>
  <h1>Contact Nova Cloud</h1>
  <p>Reach us at <a href="mailto:hello@novacloud.example">hello@novacloud.example</a>.</p>
</body>
</html>""",
    ),
}


def _start_fixture_server(pages: Dict[str, Tuple[int, str, str]]) -> ThreadingHTTPServer:
    class SiteHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path not in pages:
                self.send_response(404)
                self.end_headers()
                return
            code, ctype, body = pages[path]
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), SiteHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _http_json(method: str, url: str, payload: dict | None = None) -> Tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class OnboardingTests(unittest.TestCase):
    def test_import_order_has_no_circular_import(self) -> None:
        for stmt in (
            "import agentic_site, aniscrape, aniscrape.onboarding",
            "import aniscrape, aniscrape.onboarding, agentic_site",
        ):
            proc = subprocess.run(
                [sys.executable, "-c", stmt],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_ssrf_and_invalid_token_rejected(self) -> None:
        store = OnboardingStore()
        code, body = store.start_preview("http://127.0.0.1:8080/", allow_private=False)
        self.assertEqual(code, HTTPStatus.BAD_REQUEST)
        self.assertIn("Unsafe", body["error"])

        code, body = store.get_snapshot("bad_token/../etc")
        self.assertEqual(code, HTTPStatus.BAD_REQUEST)
        self.assertIn("Invalid preview token", body["error"])

    def test_ttl_expiry_returns_gone(self) -> None:
        srv = _start_fixture_server(SAMPLE_SITE)
        try:
            url = f"http://127.0.0.1:{srv.server_port}/"
            store = OnboardingStore(ttl_seconds=0.35)
            code, snap = store.start_preview(url, allow_private=True, sync_wait=True)
            self.assertEqual(code, HTTPStatus.OK)
            token = snap["token"]
            time.sleep(0.4)
            exp_code, exp_body = store.get_snapshot(token)
            self.assertEqual(exp_code, HTTPStatus.GONE)
            self.assertIn("expired", exp_body["error"].lower())
        finally:
            srv.shutdown()
            srv.server_close()

    def test_end_to_end_http_sse_progress_and_claim(self) -> None:
        site_srv = _start_fixture_server(SAMPLE_SITE)
        with tempfile.TemporaryDirectory() as tmpdir:
            packs_root = Path(tmpdir) / "packs"
            hub = create_hub_server(host="127.0.0.1", port=0, packs_root=packs_root, allow_private=True)
            threading.Thread(target=hub.serve_forever, daemon=True).start()
            hub_base = f"http://127.0.0.1:{hub.server_port}"
            try:
                site_url = f"http://127.0.0.1:{site_srv.server_port}/"
                code, started = _http_json(
                    "POST",
                    f"{hub_base}/api/v1/onboarding/start",
                    {"url": site_url, "handle": "novacloud", "max_pages": 6},
                )
                self.assertEqual(code, HTTPStatus.ACCEPTED)
                token = started["token"]

                # Stream SSE events until terminal 'done' event closes the stream
                with urllib.request.urlopen(f"{hub_base}/api/v1/onboarding/{token}/events", timeout=15) as sse_resp:
                    self.assertIn("text/event-stream", sse_resp.headers.get("Content-Type", ""))
                    sse_body = sse_resp.read().decode("utf-8")
                self.assertIn("event: phase", sse_body)
                self.assertIn("event: done", sse_body)

                code, snap = _http_json("GET", f"{hub_base}/api/v1/onboarding/{token}")
                self.assertEqual(code, HTTPStatus.OK)
                self.assertEqual(snap["status"], "ready")
                self.assertGreaterEqual(snap["stats"]["pages_fetched"], 2)
                self.assertTrue(snap["prepared_examples"])
                self.assertIn("llms_txt", snap["ai_files"])
                self.assertIn("ai_agent_install_prompt", snap["ai_files"])
                self.assertGreater(snap["ai_files"]["speedup"]["speedup_ratio"], 0)

                # Inline progress edit via PATCH (Tobira Steps 2 & 9)
                code, edited = _http_json(
                    "PATCH",
                    f"{hub_base}/api/v1/onboarding/{token}/progress",
                    {
                        "display_name": "Nova Cloud AI",
                        "pricing_facts": ["Managed Kubernetes - $199/month per cluster"],
                        "widget_look": {"layout": "open", "style": "glass", "accent_color": "#10b981"},
                        "custom_rules": [{"when": "buyer asks about SLA", "then": "Mention 99.95% uptime SLA"}],
                    },
                )
                self.assertEqual(code, HTTPStatus.OK)
                self.assertEqual(edited["facts"]["display_name"], "Nova Cloud AI")
                self.assertEqual(edited["widget_look"]["style"], "glass")
                self.assertEqual(len(edited["custom_rules"]), 1)

                # Atomic claim -> commits permanent pack + serves live handle endpoints
                code, claimed = _http_json(
                    "POST",
                    f"{hub_base}/api/v1/onboarding/{token}/claim",
                    {"handle": "novacloud"},
                )
                self.assertEqual(code, HTTPStatus.CREATED)
                self.assertEqual(claimed["status"], "claimed")
                self.assertEqual(claimed["claimed_handle"], "novacloud")
                self.assertTrue((packs_root / "novacloud" / "onboarding_meta.json").exists())

                # Re-claiming same token must fail with 409 Conflict
                re_code, _ = _http_json("POST", f"{hub_base}/api/v1/onboarding/{token}/claim", {})
                self.assertEqual(re_code, HTTPStatus.CONFLICT)

                # Verify live published endpoints work immediately after claim
                with urllib.request.urlopen(f"{hub_base}/@novacloud/llms.txt", timeout=5) as resp:
                    llms_body = resp.read().decode("utf-8")
                    self.assertIn("Nova Cloud AI", llms_body)

                sess_code, sess = _http_json(
                    "POST",
                    f"{hub_base}/api/v1/guest/session",
                    {
                        "handle": "novacloud",
                        "visitor_type": "visitor_ai_agent",
                        "transport": "json_guest_api",
                    },
                )
                self.assertEqual(sess_code, HTTPStatus.CREATED)
                msg_code, msg_resp = _http_json(
                    "POST",
                    f"{hub_base}/api/v1/guest/message",
                    {"token": sess["token"], "content": "What is the pricing?", "wait_seconds": 5},
                )
                self.assertEqual(msg_code, HTTPStatus.OK)
                self.assertIn("$199/month", msg_resp["messages"][1]["content"])
            finally:
                hub.shutdown()
                hub.server_close()
                site_srv.shutdown()
                site_srv.server_close()

    def test_blocked_site_fallback_with_llms_txt_and_agents_md(self) -> None:
        blocked_site = {
            "/": (403, "text/html; charset=utf-8", "<html><body>Cloudflare Access Denied</body></html>"),
        }
        site_srv = _start_fixture_server(blocked_site)
        with tempfile.TemporaryDirectory() as tmpdir:
            packs_root = Path(tmpdir) / "packs"
            hub = create_hub_server(host="127.0.0.1", port=0, packs_root=packs_root, allow_private=True)
            threading.Thread(target=hub.serve_forever, daemon=True).start()
            hub_base = f"http://127.0.0.1:{hub.server_port}"
            try:
                site_url = f"http://127.0.0.1:{site_srv.server_port}/"
                code, snap = _http_json(
                    "POST",
                    f"{hub_base}/api/v1/onboarding/start",
                    {"url": site_url, "handle": "shieldcorp", "sync_wait": True},
                )
                self.assertEqual(code, HTTPStatus.OK)
                self.assertEqual(snap["status"], "blocked_fallback")
                self.assertIsNotNone(snap["blocked_diagnostics"])
                self.assertIn("submit_materials", snap["blocked_diagnostics"]["recovery_options"])
                token = snap["token"]

                # Cannot claim while still blocked without materials
                c_code, _ = _http_json("POST", f"{hub_base}/api/v1/onboarding/{token}/claim", {})
                self.assertEqual(c_code, HTTPStatus.CONFLICT)

                # Fallback using caller-supplied llms_txt & agents_md (Tobira-style agentic shortcut)
                m_code, ready_snap = _http_json(
                    "POST",
                    f"{hub_base}/api/v1/onboarding/{token}/materials",
                    {
                        "display_name": "Shield Corp",
                        "description": "Zero-trust enterprise API firewall.",
                        "services": ["API Firewall"],
                        "pricing_facts": ["API Firewall - $499/month"],
                        "llms_txt": "# Shield Corp\n> Zero-trust enterprise API firewall starting at $499/month.",
                        "agents_md": "Use guest-agent.json for API Firewall pricing questions.",
                    },
                )
                self.assertEqual(m_code, HTTPStatus.OK)
                self.assertEqual(ready_snap["status"], "ready")
                self.assertTrue(ready_snap["materials_only"])

                claim_code, claimed = _http_json(
                    "POST", f"{hub_base}/api/v1/onboarding/{token}/claim", {"handle": "shieldcorp"}
                )
                self.assertEqual(claim_code, HTTPStatus.CREATED)
                self.assertEqual(claimed["claimed_handle"], "shieldcorp")

                # Second claim on same handle without overwrite must fail with 409
                _, dup = _http_json(
                    "POST",
                    f"{hub_base}/api/v1/onboarding/start",
                    {"url": site_url, "sync_wait": True},
                )
                _http_json(
                    "POST",
                    f"{hub_base}/api/v1/onboarding/{dup['token']}/materials",
                    {"text": "Duplicate test content"},
                )
                dup_code, _ = _http_json(
                    "POST",
                    f"{hub_base}/api/v1/onboarding/{dup['token']}/claim",
                    {"handle": "shieldcorp"},
                )
                self.assertEqual(dup_code, HTTPStatus.CONFLICT)
            finally:
                hub.shutdown()
                hub.server_close()
                site_srv.shutdown()
                site_srv.server_close()


if __name__ == "__main__":
    unittest.main()
