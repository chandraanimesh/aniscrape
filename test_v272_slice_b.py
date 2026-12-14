"""Slice B acceptance tests: site role classification, repeated DOM detection, link-preserving extraction, pagination stops, and guardrails."""

from __future__ import annotations

import unittest

from aniscrape.dom_intel import (
    classify_site_role,
    detect_access_block_or_captcha,
    detect_repeated_dom_structures,
    extract_link_preserving_records,
    is_irrelevant_navigation_link,
    should_stop_pagination,
)


class SliceBTests(unittest.TestCase):
    def test_b1_b2_site_role_classification(self) -> None:
        r_dir = classify_site_role("https://clutch.co/it-services/india", title="Top IT Companies")
        self.assertEqual(r_dir.role, "directory")
        self.assertTrue(r_dir.is_aggregator_source)

        r_news = classify_site_role("https://techcrunch.com/2026/01/10/top-ai-startups/", title="Top 20 AI Startups")
        self.assertEqual(r_news.role, "news_article")
        self.assertTrue(r_news.is_aggregator_source)

        r_reg = classify_site_role("https://www.zaubacorp.com/company/ACME")
        self.assertEqual(r_reg.role, "registry")
        self.assertTrue(r_reg.is_aggregator_source)

        r_co = classify_site_role("https://acmeindustrial.com/", title="Acme Industrial Valves")
        self.assertEqual(r_co.role, "official_company")
        self.assertFalse(r_co.is_aggregator_source)

        r_spa = classify_site_role("https://app.example.com/", html='<html><body><div id="root"></div></body></html>')
        self.assertEqual(r_spa.role, "dynamic_application")

    def test_b3_b4_repeated_dom_and_link_preserving_extraction(self) -> None:
        html = """
        <html><body>
          <h2>Featured Manufacturers in Ahmedabad</h2>
          <div class="company-card">
            <h3><a href="/company/apex-valves">Apex Valves Pvt Ltd</a></h3>
            <p>Industrial ball valves in Ahmedabad, Gujarat. <a href="https://apexvalves.example">Website</a></p>
            <a href="/login">Login</a>
          </div>
          <div class="company-card">
            <h3><a href="/company/nova-pumps">Nova Pumps India</a></h3>
            <p>Centrifugal pumps in Pune, Maharashtra. <a href="https://novapumps.example">Official Site</a></p>
          </div>
          <table>
            <tr><th>Company</th><th>City</th></tr>
            <tr><td>Zenith Gears</td><td>Rajkot</td></tr>
          </table>
          <script type="application/ld+json">{"@type": "ItemList", "numberOfItems": 3}</script>
        </body></html>
        """
        dom = detect_repeated_dom_structures(html, "https://dir.example/list")
        self.assertEqual(dom["repeated_card_count"], 2)
        self.assertEqual(len(dom["tables"]), 1)
        self.assertEqual(len(dom["structured_metadata"]), 1)

        records = extract_link_preserving_records(html, "https://dir.example/list")
        names = {r["name"] for r in records}
        self.assertIn("Apex Valves Pvt Ltd", names)
        self.assertIn("Nova Pumps India", names)
        self.assertIn("Zenith Gears", names)

        apex = next(r for r in records if r["name"] == "Apex Valves Pvt Ltd")
        self.assertEqual(apex["primary_link"], "https://apexvalves.example")
        self.assertIn("Ahmedabad", apex["locations"])
        self.assertEqual(apex["section"], "Featured Manufacturers in Ahmedabad")
        # Login link must be filtered out
        self.assertFalse(any("/login" in u for u in apex["internal_links"]))

    def test_b8_b9_pagination_stop_conditions_and_guardrails(self) -> None:
        self.assertTrue(is_irrelevant_navigation_link("https://example.com/login", "Login"))
        self.assertTrue(is_irrelevant_navigation_link("https://example.com/cart", "Cart"))
        self.assertFalse(is_irrelevant_navigation_link("https://acme.example/products", "Products"))

        self.assertEqual(detect_access_block_or_captcha('<div class="cf-turnstile"></div>', 403), "CAPTCHA_OR_WAF_BLOCKED")
        self.assertIsNone(detect_access_block_or_captcha("<html><body>Normal page</body></html>", 200))

        stop1, r1 = should_stop_pagination(
            current_fingerprint="abc",
            seen_fingerprints={"abc"},
            new_entities_count=5,
            current_url="https://dir.example?page=2",
            seen_nav_states=set(),
            has_next_control=True,
        )
        self.assertTrue(stop1)
        self.assertEqual(r1, "REPEATED_CONTENT_FINGERPRINT")

        stop2, r2 = should_stop_pagination(
            current_fingerprint="def",
            seen_fingerprints={"abc"},
            new_entities_count=0,
            current_url="https://dir.example?page=2",
            seen_nav_states=set(),
            has_next_control=True,
        )
        self.assertTrue(stop2)
        self.assertEqual(r2, "NO_NEW_ENTITIES")

        stop3, r3 = should_stop_pagination(
            current_fingerprint="ghi",
            seen_fingerprints={"abc"},
            new_entities_count=3,
            current_url="https://dir.example?page=2",
            seen_nav_states=set(),
            has_next_control=True,
        )
        self.assertFalse(stop3)
        self.assertEqual(r3, "CONTINUE")

    def test_b5_b6_b7_dynamic_playwright_load_more_and_stop(self) -> None:
        from aniscrape.browser import PlaywrightBrowserRenderer
        from aniscrape.router import ResearchBudget
        from network_security import NetworkPolicy
        import http.server, threading

        if not PlaywrightBrowserRenderer.is_available():
            self.skipTest("Playwright not installed")

        html = """<!doctype html><html><body>
        <div id="list"></div>
        <button id="more">Load More</button>
        <script>
          let page = 0;
          const data = [
            [{name: "Alpha Castings", url: "https://alphacast.example"}, {name: "Beta Forging", url: "https://betaforge.example"}],
            [{name: "Gamma Gears", url: "https://gammagears.example"}]
          ];
          function render() {
            const list = document.getElementById("list");
            if (page < data.length) {
              data[page].forEach(c => {
                const d = document.createElement("div");
                d.className = "company-card";
                d.innerHTML = `<h3><a href="${c.url}">${c.name}</a></h3><p>Manufacturer in Ahmedabad</p>`;
                list.appendChild(d);
              });
              page++;
            }
            if (page >= data.length) {
              document.getElementById("more").style.display = "none";
            }
          }
          render();
          document.getElementById("more").addEventListener("click", render);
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
            budget = ResearchBudget(max_pages=5, max_browser_actions=5)
            with PlaywrightBrowserRenderer() as br:
                res = br.extract_dynamic_listing(
                    f"http://127.0.0.1:{port}/",
                    policy=pol,
                    budget=budget,
                    load_more_selector="#more",
                    max_pages=4,
                    max_scrolls=1,
                )
            names = {r["name"] for r in res.extracted_records}
            self.assertEqual(names, {"Alpha Castings", "Beta Forging", "Gamma Gears"})
            self.assertEqual(res.paginated_pages, 2)
            self.assertEqual(res.stop_reason, "NO_PAGINATION_CONTROL")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
