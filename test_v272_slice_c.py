"""Slice C acceptance tests: universal entity schemas, structure-aware chunking, multi-hop resolution, provenance, and dedupe."""

from __future__ import annotations

import http.server
import threading
import unittest

from aniscrape.structured_extractor import (
    dedupe_canonical_entities,
    progressive_extract_entities,
    resolve_entities_multi_hop,
    structure_aware_chunk_html,
)
from network_security import NetworkPolicy


class SliceCTests(unittest.TestCase):
    def test_c1_to_c5_progressive_schema_extraction_and_chunking(self) -> None:
        html = """
        <html><body>
          <h2>Industrial Suppliers</h2>
          <div class="supplier-card">
            <h3>Acme Bearings</h3>
            <p>Precision roller bearings. Price: $450/unit. Email: sales@acmebearings.example</p>
            <a href="https://acmebearings.example">Website</a>
          </div>
          <div class="supplier-card">
            <h3>Beta Seals</h3>
            <p>Rubber gaskets and O-rings in Gujarat.</p>
            <a href="/profile/beta-seals">View Profile</a>
          </div>
          <script type="application/ld+json">
            {"@type": "Product", "name": "TurboPump X2", "description": "High-pressure pump", "offers": {"price": "1200", "priceCurrency": "USD"}}
          </script>
        </body></html>
        """
        chunks = structure_aware_chunk_html(html, "https://dir.example/suppliers")
        self.assertGreaterEqual(len(chunks), 1)

        schema = {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "url": {"type": "string"},
                "price": {"type": "string"},
                "revenue": {"type": "string"},  # missing -> must be None, never fabricated
            },
            "required": ["name"],
        }
        res = progressive_extract_entities(html, "https://dir.example/suppliers", entity_type="supplier", schema=schema)
        self.assertTrue(res["schema_compliant"])
        names = {e["name"] for e in res["entities"]}
        self.assertIn("Acme Bearings", names)
        self.assertIn("Beta Seals", names)
        self.assertIn("TurboPump X2", names)
        acme = next(e for e in res["entities"] if e["name"] == "Acme Bearings")
        self.assertIsNone(acme["revenue"])
        self.assertEqual(acme["price"], "$450/unit")
        self.assertIn("name", acme["_provenance"])

    def test_c6_to_c9_multi_hop_profile_unwrap_and_safe_dedupe(self) -> None:
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/profile/beta-seals":
                    b = b'<html><body><h1>Beta Seals</h1><a href="https://betaseals.example">Official Website</a></body></html>'
                else:
                    b = b"<html><body>OK</body></html>"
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
            base = f"http://127.0.0.1:{port}"
            entities = [
                {"name": "Beta Seals", "url": f"{base}/profile/beta-seals", "external_links": []},
                {"name": "Gamma Labs", "url": None, "external_links": []},
            ]
            pol = NetworkPolicy(allow_private_targets=True, respect_robots=False)
            resolved = resolve_entities_multi_hop(
                entities,
                source_url=f"{base}/list",
                policy=pol,
                search_fn=lambda q: ["https://gammalabs.example"] if "Gamma Labs" in q else [],
            )
            beta = next(e for e in resolved if e["name"] == "Beta Seals")
            gamma = next(e for e in resolved if e["name"] == "Gamma Labs")
            self.assertEqual(beta["official_domain"], "betaseals.example")
            self.assertEqual(beta["verification_status"], "VERIFIED")
            self.assertEqual(gamma["official_domain"], "gammalabs.example")

            # Distinct companies with similar names but distinct domains must NOT be merged
            distinct = dedupe_canonical_entities([
                {"name": "Apex", "official_domain": "apexvalves.example"},
                {"name": "Apex", "official_domain": "apexsoftware.example"},
            ])
            self.assertEqual(len(distinct), 2)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
