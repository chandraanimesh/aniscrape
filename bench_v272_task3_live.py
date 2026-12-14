"""Task 3: Full 5-query, 25-entity live free-only discovery benchmark (45s timeout)."""

from __future__ import annotations

import json
import time

from aniscrape.contracts import ResearchMode
from aniscrape.research_engine import ResearchEngine
from aniscrape.router import ResearchBudget
from network_security import NetworkPolicy

SCENARIOS = [
    ("ahmedabad_manufacturing", "Ahmedabad manufacturing companies"),
    ("india_b2b_saas", "India B2B SaaS companies"),
    ("india_hospitality", "India hospitality companies"),
    ("india_education", "India education institutions"),
    ("austin_b2b_saas", "Austin B2B SaaS companies"),
]

results = {}
for key, query in SCENARIOS:
    t0 = time.perf_counter()
    pol = NetworkPolicy(connect_timeout=8.0, read_timeout=12.0, deadline_monotonic=time.monotonic() + 45.0)
    eng = ResearchEngine(policy=pol, enable_research_cache=False)
    try:
        res = eng.run(
            ResearchMode.COMPANY_DISCOVERY,
            query,
            max_results=25,
            budget=ResearchBudget(max_elapsed_seconds=45.0, max_requests=80, max_external_api_calls=0, max_cost_usd=0.0),
        )
        verified_domains = [d.resolved_domain for d in res.discoveries if d.resolved_domain]
        confirmed = [d for d in res.discoveries if d.domain_resolution_method == "confirmed"]
        results[key] = {
            "status": res.status,
            "requested": 25,
            "returned": len(res.discoveries),
            "verified_domain_count": len(verified_domains),
            "confirmed_count": len(confirmed),
            "elapsed_s": round(time.perf_counter() - t0, 2),
            "sample_domains": verified_domains[:5],
            "filtered_out_count": (res.custom_extractions or {}).get("filtered_out_count", 0),
        }
    except Exception as exc:
        results[key] = {
            "status": "error",
            "error": f"{type(exc).__name__}: {exc}",
            "elapsed_s": round(time.perf_counter() - t0, 2),
        }

print(json.dumps(results, indent=2))
