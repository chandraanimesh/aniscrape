"""Slice G controlled quality + performance + live real-world free-only benchmarks for aniscrape 2.7.2."""

from __future__ import annotations

import asyncio
import http.server
import json
import statistics
import sys
import threading
import time
import tracemalloc

from aniscrape.async_engine import GlobalConcurrencyScheduler, async_crawl_urls
from aniscrape.autonomous_research import AutonomousResearchRunner
from aniscrape.dom_intel import classify_site_role
from aniscrape.extraction_backend import PythonExtractionBackend
from aniscrape.net_backend import detect_backend_capabilities
from aniscrape.router import ResearchBudget
from aniscrape.structured_extractor import (
    dedupe_canonical_entities,
    progressive_extract_entities,
    resolve_entities_multi_hop,
)
from network_security import NetworkPolicy
from search_engine import discover_companies


def run_controlled_quality_benchmark() -> dict:
    # 20 ground-truth entities across a directory + duplicate mentions
    cards = []
    expected_domains = set()
    for i in range(1, 21):
        dom = f"comp{i}.example"
        expected_domains.add(dom)
        cards.append(
            f'<div class="company-card"><h3>Company {i} Pvt Ltd</h3>'
            f'<p>Industrial equipment in Ahmedabad, Gujarat. <a href="https://{dom}">Website</a></p></div>'
        )
    # Inject 5 duplicates with slightly different wording
    for i in range(1, 6):
        cards.append(
            f'<div class="company-card"><h3>Company {i}</h3>'
            f'<p>Duplicate listing. <a href="https://comp{i}.example">Official</a></p></div>'
        )
    html = "<html><body><h2>Ahmedabad Directory</h2>" + "\n".join(cards) + "</body></html>"
    role = classify_site_role("https://dir.example/ahmedabad", html=html, repeated_card_count=25)
    schema = {
        "type": "object",
        "properties": {"name": {"type": "string"}, "url": {"type": "string"}, "revenue": {"type": "string"}},
        "required": ["name"],
    }
    ext = progressive_extract_entities(html, "https://dir.example/ahmedabad", entity_type="company", schema=schema)
    resolved = resolve_entities_multi_hop(ext["entities"], source_url="https://dir.example/ahmedabad")
    extracted_domains = {e["official_domain"] for e in resolved if e.get("official_domain")}
    recall = len(extracted_domains & expected_domains) / len(expected_domains)
    precision = len(extracted_domains & expected_domains) / max(1, len(extracted_domains))
    fabricated = sum(1 for e in ext["entities"] if e.get("revenue") is not None)
    return {
        "site_role": role.role,
        "is_aggregator": role.is_aggregator_source,
        "raw_cards": 25,
        "deduped_count": len(resolved),
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "schema_compliant": ext["schema_compliant"],
        "fabricated_fields": fabricated,
    }


def run_performance_benchmark() -> dict:
    html = (
        '<html><head><title>Acme Industrial Co</title>'
        '<meta name="description" content="Precision valves and pumps in Ahmedabad, Gujarat">'
        '</head><body><h1>Acme Industrial</h1>'
        '<p>Leading manufacturer since 2005. Contact sales@acmeind.example.</p>'
        '<a href="/products">Products</a><a href="/about">About</a></body></html>'
    ) * 4
    b = PythonExtractionBackend()
    tracemalloc.start()
    lat = []
    t0 = time.perf_counter()
    for _ in range(1000):
        s = time.perf_counter()
        b.extract_links(html, "https://acmeind.example/")
        b.content_fingerprint(html)
        lat.append((time.perf_counter() - s) * 1000)
    t_cpu = time.perf_counter() - t0
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    lat.sort()

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_GET(self):
            body = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a): pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        pol = NetworkPolicy(allow_private_targets=True, respect_robots=False)
        sched = GlobalConcurrencyScheduler(max_global=16, max_per_origin=16)
        urls = [f"http://127.0.0.1:{port}/p{i}" for i in range(100)]
        t1 = time.perf_counter()
        res = asyncio.run(async_crawl_urls(urls, policy=pol, scheduler=sched))
        t_net = time.perf_counter() - t1
        ok = sum(1 for r in res if isinstance(r, dict) and r.get("ok"))
    finally:
        srv.shutdown()
        srv.server_close()

    return {
        "cpu_1000_links_fp_s": round(t_cpu, 4),
        "cpu_rate_pages_per_s": round(1000 / t_cpu, 1),
        "cpu_p50_ms": round(lat[500], 4),
        "cpu_p95_ms": round(lat[950], 4),
        "cpu_peak_ram_mb": round(peak / 1024 / 1024, 3),
        "net_100_ok": ok,
        "net_100_s": round(t_net, 4),
        "net_rate_req_per_s": round(100 / t_net, 1),
    }


from aniscrape.contracts import ResearchMode
from aniscrape.research_engine import ResearchEngine


def run_live_free_sample() -> dict:
    # Sample live free-only discovery queries (bounded budget, zero paid APIs)
    queries = [
        ("ahmedabad_manufacturing", "Ahmedabad industrial valve manufacturers"),
        ("india_b2b_saas", "India B2B SaaS companies"),
    ]
    eng = ResearchEngine()
    out = {}
    for label, q in queries:
        t0 = time.perf_counter()
        try:
            res = eng.run(ResearchMode.COMPANY_DISCOVERY, q, max_results=5)
            out[label] = {
                "status": res.status,
                "count": len(res.discoveries),
                "elapsed_s": round(time.perf_counter() - t0, 2),
                "sample_domains": [d.resolved_domain or d.candidate_url for d in res.discoveries[:3]],
            }
        except Exception as exc:
            out[label] = {"error": f"{type(exc).__name__}: {exc}"}
    return out


if __name__ == "__main__":
    report = {
        "capabilities": detect_backend_capabilities(),
        "controlled_quality": run_controlled_quality_benchmark(),
        "performance": run_performance_benchmark(),
        "live_free_sample": run_live_free_sample(),
    }
    print(json.dumps(report, indent=2))
