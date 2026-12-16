"""End-to-end tests for automated re-sync, incremental AgentPack refresh, and signed webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from agentic_site import (
    answer_question,
    crawl_site,
    create_hub_server,
    resync_agent_pack,
    save_agent_pack,
    scan_site,
)
from aniscrape import NetworkPolicy, update_agent_pack_incrementally


def _http_json(url: str, *, method: str = "GET", payload: dict | None = None, headers: dict | None = None):
    raw = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = dict(headers or {})
    if raw is not None:
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=raw, method=method, headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class AutoResyncWebhookTests(unittest.TestCase):
    def _start_demo_site(self):
        state = {"price": "$49/mo", "etag_ver": "v1", "extra_page": False}

        class DemoHandler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                p = self.path.split("?")[0]
                if p == "/" and self.headers.get("If-None-Match") == '"home-v1"':
                    self.send_response(304)
                    self.send_header("ETag", '"home-v1"')
                    self.end_headers()
                    return
                if p == "/pricing" and self.headers.get("If-None-Match") == f'"pr-{state["etag_ver"]}"':
                    self.send_response(304)
                    self.send_header("ETag", f'"pr-{state["etag_ver"]}"')
                    self.end_headers()
                    return
                if p == "/":
                    extra_link = '<a href="/faq">FAQ</a>' if state["extra_page"] else ""
                    body = (
                        f"<html><head><title>DemoCo</title></head><body>"
                        f"<h1>DemoCo</h1><p>Cloud analytics platform.</p>"
                        f'<a href="/pricing">Pricing</a>{extra_link}</body></html>'
                    ).encode("utf-8")
                    etag = '"home-v1"'
                elif p == "/pricing":
                    body = (
                        f"<html><head><title>DemoCo Pricing</title></head><body>"
                        f"<h1>Pricing</h1><p>Pro Plan costs {state['price']} for teams.</p>"
                        f"</body></html>"
                    ).encode("utf-8")
                    etag = f'"pr-{state["etag_ver"]}"'
                elif p == "/faq" and state["extra_page"]:
                    body = b"<html><head><title>FAQ</title></head><body><p>24/7 email support included.</p></body></html>"
                    etag = '"faq-v1"'
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("ETag", etag)
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv, state, f"http://127.0.0.1:{srv.server_address[1]}"

    def test_incremental_pack_update_refreshes_derived_pricing_without_stale_leak(self):
        srv, state, base = self._start_demo_site()
        try:
            pack = scan_site(base, handle="democo", max_pages=5, allow_private=True)
            self.assertTrue(any("$49" in f for f in pack.pricing_facts))

            state["price"] = "$149/mo"
            state["etag_ver"] = "v2"
            pol = NetworkPolicy(allow_private_targets=True, respect_robots=False)
            prev_pages = {p.source_url: p for p in pack.pages}
            out = crawl_site(
                base,
                max_pages=5,
                network_policy=pol,
                previous_etags={p.source_url: p.etag for p in pack.pages if p.etag},
                previous_pages=prev_pages,
                bypass_cache=True,
            )
            changed = [p for p in out.pages if p.source_url.endswith("/pricing")]
            update_agent_pack_incrementally(pack, changed)

            self.assertTrue(any("$149" in f for f in pack.pricing_facts), pack.pricing_facts)
            self.assertFalse(any("$49" in f for f in pack.pricing_facts), pack.pricing_facts)
            ans = answer_question(pack, "What is the Pro Plan price?")
            self.assertIn("$149", ans["answer"])
            self.assertNotIn("$49", ans["answer"])

            # Negative control: removed_urls prunes deleted page from pack.pages and key_pages
            update_agent_pack_incrementally(pack, [], removed_urls=[f"{base}/pricing"])
            self.assertFalse(any(p.source_url.endswith("/pricing") for p in pack.pages))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_crawl_site_304_without_previous_pages_recovers_cleanly(self):
        srv, _, base = self._start_demo_site()
        try:
            pol = NetworkPolicy(allow_private_targets=True, respect_robots=False)
            out = crawl_site(
                base,
                max_pages=4,
                network_policy=pol,
                previous_etags={base: '"home-v1"'},
                bypass_cache=True,
            )
            self.assertEqual(out.status, "complete")
            self.assertGreaterEqual(len(out.pages), 2)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_resync_agent_pack_detects_change_updates_chatbot_syncs_rag_and_sends_signed_webhook(self):
        srv, state, base = self._start_demo_site()
        received_hooks = []

        class HookReceiver(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n)
                received_hooks.append({
                    "sig": self.headers.get("X-Aniscrape-Signature", ""),
                    "event": self.headers.get("X-Aniscrape-Event", ""),
                    "raw": raw,
                    "json": json.loads(raw.decode("utf-8")),
                })
                resp = b'{"received":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        hook_srv = ThreadingHTTPServer(("127.0.0.1", 0), HookReceiver)
        threading.Thread(target=hook_srv.serve_forever, daemon=True).start()
        hook_url = f"http://127.0.0.1:{hook_srv.server_address[1]}/hook"
        secret = "whsec_test_123"

        uploaded_docs = []

        class MockRagBridge:
            def upload_briefing(self, file_path, article_urls=None):
                content = Path(file_path).read_text(encoding="utf-8")
                uploaded_docs.append((content, list(article_urls or [])))
                return {"success": True, "document_id": f"doc_{len(uploaded_docs)}", "chunks_created": 3}

        try:
            with tempfile.TemporaryDirectory() as tmp:
                pack_dir = Path(tmp) / "democo"
                pack = scan_site(base, handle="democo", max_pages=5, allow_private=True)
                save_agent_pack(pack, pack_dir)

                # 1. Unchanged resync -> no change, no RAG upload, no webhook
                r_same = resync_agent_pack(
                    pack,
                    pack_dir=pack_dir,
                    allow_private=True,
                    sync_rag=True,
                    webhook_url=hook_url,
                    webhook_secret=secret,
                    bridge_cls=MockRagBridge,
                )
                self.assertTrue(r_same["ok"])
                self.assertFalse(r_same["changed"])
                self.assertEqual(r_same["events"], [])
                self.assertEqual(len(uploaded_docs), 0)
                self.assertEqual(len(received_hooks), 0)

                # 2. Mutate site price -> resync detects change, updates chatbot, syncs RAG, posts signed webhook
                state["price"] = "$299/mo"
                state["etag_ver"] = "v2"
                r_chg = resync_agent_pack(
                    pack,
                    pack_dir=pack_dir,
                    allow_private=True,
                    sync_rag=True,
                    webhook_url=hook_url,
                    webhook_secret=secret,
                    bridge_cls=MockRagBridge,
                )
                self.assertTrue(r_chg["ok"])
                self.assertTrue(r_chg["changed"])
                self.assertIn("pricing_changed", {e["change_type"] for e in r_chg["events"]})
                self.assertTrue(r_chg["rag_sync"]["success"])
                self.assertEqual(len(uploaded_docs), 1)
                self.assertIn("$299/mo", uploaded_docs[0][0])
                self.assertNotIn("$49/mo", uploaded_docs[0][0])

                ans = answer_question(pack, "What is the Pro Plan price?")
                self.assertIn("$299", ans["answer"])
                self.assertNotIn("$49", ans["answer"])

                self.assertEqual(len(received_hooks), 1)
                hk = received_hooks[0]
                self.assertEqual(hk["event"], "site.changed")
                expected_sig = "sha256=" + hmac.new(secret.encode("utf-8"), hk["raw"], hashlib.sha256).hexdigest()
                self.assertTrue(hmac.compare_digest(hk["sig"], expected_sig))

                # 3. Security negative control: outbound webhook to loopback blocked when allow_private=False
                r_ssrf = resync_agent_pack(
                    pack,
                    pack_dir=pack_dir,
                    allow_private=False,
                    force=True,
                    webhook_url=hook_url,
                )
                # Crawl itself also blocks loopback when allow_private=False
                self.assertFalse(r_ssrf["ok"])
        finally:
            srv.shutdown()
            srv.server_close()
            hook_srv.shutdown()
            hook_srv.server_close()

    def test_hub_inbound_webhook_auth_rejection_and_live_chatbot_auto_update(self):
        srv, state, base = self._start_demo_site()
        uploaded = []

        class MockRagBridge:
            def upload_briefing(self, file_path, article_urls=None):
                uploaded.append(Path(file_path).read_text(encoding="utf-8"))
                return {"success": True, "document_id": f"doc_{len(uploaded)}", "chunks_created": 2}

        secret = "hub_wh_secret_999"
        with tempfile.TemporaryDirectory() as tmp:
            hub = create_hub_server(
                host="127.0.0.1",
                port=0,
                packs_root=Path(tmp),
                allow_private=True,
                auto_sync_rag=True,
                webhook_secret=secret,
                bridge_cls=MockRagBridge,
            )
            threading.Thread(target=hub.serve_forever, daemon=True).start()
            hub_base = f"http://127.0.0.1:{hub.server_address[1]}"
            try:
                st, created = _http_json(
                    f"{hub_base}/api/v1/agentify",
                    method="POST",
                    payload={"url": base, "handle": "democo", "pages": 5},
                )
                self.assertEqual(st, 201, created)

                # Start guest chatbot session and ask before site change
                st, sess = _http_json(
                    f"{hub_base}/api/v1/guest/session",
                    method="POST",
                    payload={"handle": "democo", "visitor_type": "human", "transport": "web_chat"},
                )
                self.assertEqual(st, 201, sess)
                tok = sess["token"]

                st, msg1 = _http_json(
                    f"{hub_base}/api/v1/guest/message",
                    method="POST",
                    payload={"token": tok, "content": "What is the Pro Plan price?"},
                )
                self.assertEqual(st, 200, msg1)
                self.assertIn("$49", msg1["messages"][-1]["content"])

                # Update target website
                state["price"] = "$199/mo"
                state["etag_ver"] = "v2"

                # Negative control 1: unauthenticated inbound webhook must be rejected (401)
                wh_payload = {"url": base}
                st_unauth, _ = _http_json(f"{hub_base}/api/v1/webhooks/recrawl", method="POST", payload=wh_payload)
                self.assertEqual(st_unauth, 401)

                # Negative control 2: invalid HMAC signature must be rejected (401)
                st_bad, _ = _http_json(
                    f"{hub_base}/api/v1/webhooks/recrawl",
                    method="POST",
                    payload=wh_payload,
                    headers={"X-Aniscrape-Signature": "sha256=deadbeef"},
                )
                self.assertEqual(st_bad, 401)

                # Positive control: valid HMAC triggers recrawl + chatbot update + RAG sync
                raw_wh = json.dumps(wh_payload).encode("utf-8")
                sig = "sha256=" + hmac.new(secret.encode("utf-8"), raw_wh, hashlib.sha256).hexdigest()
                req = urllib.request.Request(
                    f"{hub_base}/api/v1/webhooks/recrawl",
                    data=raw_wh,
                    method="POST",
                    headers={"Content-Type": "application/json", "X-Aniscrape-Signature": sig},
                )
                with urllib.request.urlopen(req, timeout=8.0) as resp:
                    wh_res = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(wh_res["ok"])
                self.assertTrue(wh_res["changed"])
                self.assertTrue(wh_res["rag_sync"]["success"])
                self.assertIn("$199/mo", uploaded[-1])

                # Live guest chatbot now answers with $199 and no $49!
                st, msg2 = _http_json(
                    f"{hub_base}/api/v1/guest/message",
                    method="POST",
                    payload={"token": tok, "content": "What is the Pro Plan price?"},
                )
                self.assertEqual(st, 200, msg2)
                self.assertIn("$199", msg2["messages"][-1]["content"])
                self.assertNotIn("$49", msg2["messages"][-1]["content"])
            finally:
                hub.shutdown()
                hub.server_close()
                srv.shutdown()
                srv.server_close()

    def test_auto_resync_scheduler_background_cycle_and_clean_shutdown(self):
        srv, state, base = self._start_demo_site()
        rag_synced_event = threading.Event()
        uploaded = []

        class MockRagBridge:
            def upload_briefing(self, file_path, article_urls=None):
                txt = Path(file_path).read_text(encoding="utf-8")
                uploaded.append(txt)
                if "$399/mo" in txt:
                    rag_synced_event.set()
                return {"success": True, "document_id": f"doc_{len(uploaded)}", "chunks_created": 2}

        with tempfile.TemporaryDirectory() as tmp:
            hub = create_hub_server(
                host="127.0.0.1",
                port=0,
                packs_root=Path(tmp),
                allow_private=True,
                auto_resync_interval_seconds=0.15,
                auto_sync_rag=True,
                bridge_cls=MockRagBridge,
            )
            threading.Thread(target=hub.serve_forever, daemon=True).start()
            hub_base = f"http://127.0.0.1:{hub.server_address[1]}"
            try:
                st, _ = _http_json(
                    f"{hub_base}/api/v1/agentify",
                    method="POST",
                    payload={"url": base, "handle": "democo", "pages": 5},
                )
                self.assertEqual(st, 201)

                # Change site price and wait deterministically for background AutoResyncScheduler
                state["price"] = "$399/mo"
                state["etag_ver"] = "v2"
                self.assertTrue(rag_synced_event.wait(timeout=5.0), "Background auto-resync did not sync within 5s")

                st_status, status_data = _http_json(f"{hub_base}/api/v1/resync/status")
                self.assertEqual(st_status, 200)
                self.assertTrue(status_data["enabled"])
                self.assertTrue(any(r.get("changed") for r in status_data["recent_runs"]))

                # Verify /@democo/ask immediately reflects updated price
                with urllib.request.urlopen(f"{hub_base}/@democo/ask?q=Pro+Plan+price", timeout=5.0) as resp:
                    ask_text = resp.read().decode("utf-8")
                self.assertIn("$399", ask_text)
                self.assertNotIn("$49", ask_text)
            finally:
                scheduler = hub.resync_scheduler
                hub.shutdown()
                hub.server_close()
                if scheduler and scheduler._thread:
                    self.assertFalse(scheduler._thread.is_alive())
                srv.shutdown()
                srv.server_close()

    def test_job_manager_executes_site_resync_job(self):
        from job_manager import CrawlJobManager

        srv, state, base = self._start_demo_site()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                packs_root = Path(tmp) / "packs"
                pack_dir = packs_root / "democo"
                pack = scan_site(base, handle="democo", max_pages=5, allow_private=True)
                save_agent_pack(pack, pack_dir)

                state["price"] = "$599/mo"
                state["etag_ver"] = "v2"

                jm = CrawlJobManager(config_file=str(Path(tmp) / "jobs.json"))
                results = jm.execute_site_resync_job({
                    "job_id": "site-watch",
                    "type": "site_resync",
                    "packs_root": str(packs_root),
                    "handle": "democo",
                    "sync_rag": False,
                    "allow_private": True,
                })
                self.assertEqual(len(results), 1)
                self.assertTrue(results[0]["ok"])
                self.assertTrue(results[0]["changed"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
