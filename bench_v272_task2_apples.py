"""Final Integrated Benchmark: 100, 1,000, and 10,000-page apples-to-apples comparison across Python, Rust, and Go."""

from __future__ import annotations

import asyncio
import collections
import http.server
import json
import subprocess
import sys
import threading
import time
import tracemalloc
from typing import Any, Dict, List

from aniscrape.async_engine import GlobalConcurrencyScheduler
from aniscrape.extraction_backend import (
    NativeRustExtractionBackend,
    PythonExtractionBackend,
)
from aniscrape.net_backend import (
    GoNetworkingBackend,
    PythonAsyncNetworkBackend,
    detect_backend_capabilities,
)
from network_security import NetworkPolicy


_SAMPLE_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Acme Industrial Automation Pvt Ltd - Ahmedabad</title>
  <meta name="description" content="Industrial automation, PLC panels, and robotics systems in Ahmedabad, Gujarat." />
  <script type="application/ld+json">
  {"@context":"https://schema.org","@type":"Organization","name":"Acme Industrial Automation Pvt Ltd","url":"https://acme-automation.example"}
  </script>
</head>
<body>
  <header><nav><a href="/about">About</a><a href="/products">Products</a><a href="/contact">Contact</a></nav></header>
  <main>
    <h1>Acme Industrial Automation Pvt Ltd</h1>
    <p>Leading manufacturer of CNC controllers, robotic palletizers, and factory SCADA software.</p>
    <ul>
      <li>ISO 9001 Certified Automation Line</li>
      <li>Turnkey PLC &amp; SCADA Integration</li>
    </ul>
    <table><tr><th>Product</th><th>Price</th></tr><tr><td>PLC Pro</td><td>$499</td></tr></table>
    <div class="company-card">
      <h3>Partner: Gujarat Precision Gears</h3>
      <a href="https://gujarat-gears.example">Official Website</a>
    </div>
    <p>Contact: sales@acme-automation.example | +91 79 4000 1234 | GIDC Vatva, Ahmedabad.</p>
  </main>
  <footer>Copyright 2026 Acme Industrial</footer>
</body>
</html>
""".encode("utf-8")


class _SilentHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(_SAMPLE_HTML)))
        self.end_headers()
        self.wfile.write(_SAMPLE_HTML)

    def log_message(self, *args: Any) -> None:
        pass


class _FastHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    request_queue_size = 256
    daemon_threads = True


def _start_server() -> tuple[http.server.ThreadingHTTPServer, int]:
    srv = _FastHTTPServer(("127.0.0.1", 0), _SilentHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = int(round((len(s) - 1) * pct))
    return round(s[min(max(k, 0), len(s) - 1)], 3)


def _measure_cold_start() -> Dict[str, float]:
    out: Dict[str, float] = {}
    t0 = time.perf_counter()
    p = subprocess.run([sys.executable, "-c", "import aniscrape"], capture_output=True, text=True, timeout=15)
    out["python_import_ms"] = round((time.perf_counter() - t0) * 1000, 2) if p.returncode == 0 else -1.0

    t1 = time.perf_counter()
    p_rust = subprocess.run([sys.executable, "-c", "import aniscrape_native"], capture_output=True, text=True, timeout=15)
    out["rust_import_ms"] = round((time.perf_counter() - t1) * 1000, 2) if p_rust.returncode == 0 else -1.0

    go_b = GoNetworkingBackend()
    if go_b.is_available() and go_b._binary_path:
        t2 = time.perf_counter()
        p_go = subprocess.run([go_b._binary_path], input="", capture_output=True, text=True, timeout=15)
        out["go_worker_cold_ms"] = round((time.perf_counter() - t2) * 1000, 2) if p_go.returncode == 0 else -1.0
    else:
        out["go_worker_cold_ms"] = -1.0
    return out


def _bench_extraction(count: int, backend_name: str, backend: Any) -> Dict[str, Any]:
    html_str = _SAMPLE_HTML.decode("utf-8")
    url = "https://acme-automation.example/dir"
    tracemalloc.start()
    cpu0 = time.process_time()
    t0 = time.perf_counter()
    sample_out: Dict[str, Any] = {}
    lat_ms: List[float] = []
    for i in range(count):
        s = time.perf_counter()
        res = backend.extract_page(html_str, url)
        fp = backend.content_fingerprint(res.get("clean_text", ""))
        if i % 10 == 0:
            lat_ms.append((time.perf_counter() - s) * 1000.0)
        if i == 0:
            sample_out = {
                "title": res.get("title", ""),
                "headings": res.get("headings", []),
                "list_items": res.get("list_items", []),
                "link_count": len(res.get("links", [])),
                "jsonld_count": len(res.get("jsonld_blocks", [])),
                "clean_text_len": len(res.get("clean_text", "")),
                "footer_text": res.get("footer_text", ""),
                "content_fp": fp,
            }
    elapsed = max(1e-6, time.perf_counter() - t0)
    cpu_s = time.process_time() - cpu0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {
        "backend": backend_name,
        "count": count,
        "elapsed_s": round(elapsed, 4),
        "pages_per_s": round(count / elapsed, 1),
        "p50_ms": _percentile(lat_ms, 0.50),
        "p95_ms": _percentile(lat_ms, 0.95),
        "cpu_s": round(cpu_s, 4),
        "peak_ram_mb": round(peak_bytes / (1024 * 1024), 3),
        "sample": sample_out,
    }


async def _bench_integrated_config(
    n_pages: int,
    config_name: str,
    net_backend: Any,
    ext_backend: Any,
) -> Dict[str, Any]:
    srv, port = _start_server()
    policy = NetworkPolicy(
        allow_private_targets=True,
        respect_robots=False,
        max_response_bytes=512_000,
        read_timeout=20.0,
    )
    sched = GlobalConcurrencyScheduler(max_global=32, max_per_origin=32)
    urls = [f"http://127.0.0.1:{port}/page/{i}" for i in range(n_pages)]
    try:
        tracemalloc.start()
        cpu0 = time.process_time()
        t0 = time.perf_counter()

        res_list = await net_backend.fetch_many(urls, policy=policy, scheduler=sched, include_body=True)
        fetch_elapsed = max(1e-6, time.perf_counter() - t0)

        t_ext = time.perf_counter()
        extracted_ok = 0
        sample_fp = ""
        sample_len = 0
        page_lat_ms: List[float] = []
        fail_counts: collections.Counter[str] = collections.Counter()
        body_hashes = set()

        for idx, r in enumerate(res_list):
            if not r.get("ok") or not r.get("body"):
                fail_counts[str(r.get("error") or f"status_{r.get('status_code')}_empty_body")] += 1
                continue
            body_hashes.add(r.get("content_hash", ""))
            enc = r.get("encoding") or "utf-8"
            s = time.perf_counter()
            html_text = r["body"].decode(enc, errors="replace")
            page_dict = ext_backend.extract_page(html_text, r.get("final_url") or r.get("url") or "")
            fp = ext_backend.content_fingerprint(page_dict.get("clean_text", ""))
            if idx % 10 == 0:
                page_lat_ms.append((time.perf_counter() - s) * 1000.0)
            if page_dict.get("clean_text"):
                extracted_ok += 1
            if not sample_fp:
                sample_fp = fp
                sample_len = len(page_dict.get("clean_text", ""))

        ext_elapsed = time.perf_counter() - t_ext
        total_elapsed = max(1e-6, time.perf_counter() - t0)
        cpu_s = time.process_time() - cpu0
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        return {
            "config": config_name,
            "pages_requested": n_pages,
            "successful_extracted_pages": extracted_ok,
            "failures": n_pages - extracted_ok,
            "failure_errors": dict(fail_counts.most_common(5)),
            "fetch_s": round(fetch_elapsed, 4),
            "extract_s": round(ext_elapsed, 4),
            "total_s": round(total_elapsed, 4),
            "successful_pages_per_s": round(extracted_ok / total_elapsed, 1),
            "extract_p50_ms": _percentile(page_lat_ms, 0.50),
            "extract_p95_ms": _percentile(page_lat_ms, 0.95),
            "cpu_s": round(cpu_s, 4),
            "peak_ram_mb": round(peak_bytes / (1024 * 1024), 3),
            "unique_body_hashes": sorted(body_hashes),
            "extracted_clean_text_len": sample_len,
            "extracted_content_fp": sample_fp,
        }
    finally:
        srv.shutdown()
        srv.server_close()


def main() -> None:
    caps = detect_backend_capabilities()
    cold = _measure_cold_start()
    py_ext = PythonExtractionBackend()
    rust_ext = NativeRustExtractionBackend()
    py_net = PythonAsyncNetworkBackend()
    go_net = GoNetworkingBackend()

    extraction_results: List[Dict[str, Any]] = []
    for n in (100, 1000, 10000):
        extraction_results.append(_bench_extraction(n, "python_ext", py_ext))
        if rust_ext.is_available():
            extraction_results.append(_bench_extraction(n, "rust_ext", rust_ext))

    e2e_results: List[Dict[str, Any]] = []
    for n in (100, 1000, 10000):
        e2e_results.append(asyncio.run(_bench_integrated_config(n, "python_ext+python_net", py_net, py_ext)))
        if rust_ext.is_available():
            e2e_results.append(asyncio.run(_bench_integrated_config(n, "rust_ext+python_net", py_net, rust_ext)))
        if go_net.is_available():
            e2e_results.append(asyncio.run(_bench_integrated_config(n, "python_ext+go_net", go_net, py_ext)))
        if rust_ext.is_available() and go_net.is_available():
            e2e_results.append(asyncio.run(_bench_integrated_config(n, "rust_ext+go_net", go_net, rust_ext)))

    print(json.dumps({
        "capabilities": caps,
        "cold_start": cold,
        "extraction_benchmarks": extraction_results,
        "integrated_benchmarks": e2e_results,
    }, indent=2))


if __name__ == "__main__":
    main()
