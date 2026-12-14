"""Task 4: Comparable 2.7.1 vs 2.7.4 5-query live free-only discovery benchmark (45s budget, max_results=25)."""

from __future__ import annotations

import json
import re
import time

from aniscrape.contracts import ResearchMode
from aniscrape.research_engine import ResearchEngine
from network_security import NetworkPolicy

SCENARIOS = [
    ("ahmedabad_manufacturing", "Ahmedabad manufacturing companies"),
    ("india_b2b_saas", "India B2B SaaS companies"),
    ("india_hospitality", "India hospitality companies"),
    ("india_education", "India education institutions"),
    ("austin_b2b_saas", "Austin B2B SaaS companies"),
]

_PLACEHOLDER_EMAIL_RE = re.compile(r"(?:example\.com|test@|noreply@|no-reply@|user@domain|placeholder)", re.I)

def run_suite() -> dict:
    import aniscrape
    results = {"version": aniscrape.__version__, "scenarios": {}}
    for key, query in SCENARIOS:
        t0 = time.perf_counter()
        pol = NetworkPolicy(connect_timeout=8.0, read_timeout=12.0, deadline_monotonic=time.monotonic() + 45.0)
        eng = ResearchEngine(policy=pol, enable_research_cache=False)
        first_verified_s = None
        def _on_progress(ev):
            nonlocal first_verified_s
            if first_verified_s is None and isinstance(ev, dict):
                if ev.get("event") in ("domain_confirmed", "discovery_verified", "company_verified"):
                    first_verified_s = round(time.perf_counter() - t0, 2)
        try:
            kwargs = {"max_results": 25}
            try:
                from aniscrape.router import ResearchBudget
                kwargs["budget"] = ResearchBudget(max_elapsed_seconds=45.0, max_requests=80, max_external_api_calls=0, max_cost_usd=0.0)
            except ImportError:
                pass
            res = eng.run(ResearchMode.COMPANY_DISCOVERY, query, **kwargs)
            elapsed = round(time.perf_counter() - t0, 2)
            verified = [d for d in res.discoveries if d.resolved_domain]
            confirmed = [d for d in res.discoveries if d.domain_resolution_method == "confirmed"]
            with_evidence = [d for d in res.discoveries if getattr(d, "evidence_snippets", None) or getattr(d, "sources", None)]
            emails = []
            placeholder_rejected = 0
            for d in res.discoveries:
                for em in (getattr(d, "emails", None) or []):
                    if _PLACEHOLDER_EMAIL_RE.search(em):
                        placeholder_rejected += 1
                    else:
                        emails.append(em)
            results["scenarios"][key] = {
                "status": res.status,
                "requested": 25,
                "returned": len(res.discoveries),
                "verified_domain_count": len(verified),
                "confirmed_count": len(confirmed),
                "with_evidence_count": len(with_evidence),
                "usable_emails_count": len(emails),
                "placeholder_emails_detected": placeholder_rejected,
                "filtered_out_count": (res.custom_extractions or {}).get("filtered_out_count", 0),
                "total_latency_s": elapsed,
                "time_to_first_verified_s": first_verified_s if first_verified_s is not None else elapsed,
                "sample_domains": [d.resolved_domain for d in verified[:5]],
            }
        except Exception as exc:
            results["scenarios"][key] = {
                "status": "error",
                "error": f"{type(exc).__name__}: {exc}",
                "total_latency_s": round(time.perf_counter() - t0, 2),
            }
    return results

if __name__ == "__main__":
    print(json.dumps(run_suite(), indent=2))
