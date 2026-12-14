"""
Unified 1-Hop Neural Retrieval Engine (Exa-Style)
=================================================
Location: C:\\sidehuss\\universal_scrapper\\unified_retriever.py
Reverse-engineered from Exa.ai's Unified 1-Hop Architecture.

Capabilities:
1. Unified 1-Hop Roundtrip:
   Executes [Search -> Parallel Fetch -> Boilerplate Strip -> Micro-Highlighting] in ONE call.
2. Query-Conditioned Micro-Highlighting:
   Scores sentences against user query intent and extracts top 2-3 sharpest factual sentences.
3. Concurrent Asynchronous Fetching:
   ThreadPoolExecutor fetches all candidate URLs in parallel (sub-second latency).
4. Zero External API Keys, Zero Cloud Cost.
"""

import time
import re
import math
import html
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, List, Dict, Optional, Callable

# Local imports
from search_engine import score_result_relevance, search_web_live
from deep_extractor import DeepContentExtractor
from network_security import (
    CrawlCancelledError,
    CrawlTimeoutError,
    NetworkPolicy,
    is_safe_url,
    normalize_url,
)


# ============================================================
# HELPER: QUERY-CONDITIONED MICRO-HIGHLIGHTER
# ============================================================
def extract_micro_highlights(query: str, paragraphs: List[str], num_highlights: int = 2) -> List[str]:
    """
    Extracts the sharpest 2-3 sentences matching the query from all article paragraphs.
    Reverse-engineered from Exa.ai's highlight extraction model.
    """
    # 1. Clean query tokens (remove punctuation and lower-case)
    q_tokens = set(re.findall(r'\b[a-zA-Z0-9_-]{3,}\b', query.lower()))
    stop_words = {
        "what", "when", "where", "which", "who", "why", "how", "give", "tell", "show",
        "about", "with", "from", "that", "this", "these", "those", "have", "more", "most",
        "latest", "available", "between", "under", "into", "their", "there"
    }
    informative_q = q_tokens - stop_words
    if not informative_q:
        informative_q = q_tokens

    # 2. Extract and sanitize all candidate sentences from paragraphs
    candidate_sentences = []
    for para in paragraphs:
        # Split on sentence boundaries
        raw_sentences = re.split(r'(?<=[.!?])\s+', para)
        for s in raw_sentences:
            s_clean = html.unescape(s.strip())
            s_clean = re.sub(r'<[^>]+>', '', s_clean)
            s_clean = re.sub(r'\s+', ' ', s_clean).strip()
            # Must be a real factual sentence (> 35 chars, doesn't look like navigation/cookie text)
            if len(s_clean) >= 35 and not any(junk in s_clean.lower() for junk in ["click here", "read more", "cookie", "privacy policy", "terms of service", "copyright"]):
                candidate_sentences.append(s_clean)

    if not candidate_sentences:
        return [p[:200] + "..." for p in paragraphs[:num_highlights]]

    # 3. Score each sentence against the query (Lexical density + exact n-gram matching)
    scored_sentences = []
    q_str = " ".join(informative_q).lower()

    for idx, sentence in enumerate(candidate_sentences):
        s_lower = sentence.lower()
        s_tokens = set(re.findall(r'\b[a-zA-Z0-9_-]{3,}\b', s_lower))

        overlap = informative_q.intersection(s_tokens)
        if not overlap:
            # Low priority baseline
            score = 0.05
        else:
            # BM25-like overlap density
            score = len(overlap) / math.sqrt(len(s_tokens) + 1e-5)
            # Bonus for multiple keyword hits
            score += len(overlap) * 0.35

        # Phrase / n-gram bonus if consecutive query terms appear
        if q_str in s_lower:
            score += 1.5

        # Position prior: earlier sentences in a paragraph usually have higher informative density
        position_penalty = (idx / len(candidate_sentences)) * 0.15
        final_score = max(0.01, score - position_penalty)

        scored_sentences.append((final_score, sentence))

    # 4. Sort by score descending and return top N unique highlights
    scored_sentences.sort(key=lambda x: x[0], reverse=True)
    
    unique_highlights = []
    seen = set()
    for _, s in scored_sentences:
        norm = s[:40].lower()
        if norm not in seen:
            seen.add(norm)
            unique_highlights.append(s)
            if len(unique_highlights) >= num_highlights:
                break

    return unique_highlights


# ============================================================
# UNIFIED 1-HOP RETRIEVER
# ============================================================
def unified_1hop_retrieve(
    query: str,
    num_results: int = 5,
    num_highlights: int = 2,
    max_workers: int = 5,
    timeout_per_page: float = 6.0,
    url_validator: Optional[Callable[[str], bool]] = None,
    cancel_event: Optional[threading.Event] = None,
    max_duration_seconds: Optional[float] = 20.0,
    max_response_bytes: int = 2_000_000,
    max_total_bytes: int = 10_000_000,
    max_redirects: int = 5,
    policy: Optional[NetworkPolicy] = None,
) -> Dict:
    """
    Exa-style 1-Hop Retrieval Engine:
    Executes search, parallel in-page extraction, and query-conditioned micro-highlighting in a single call.
    Enforces strict SSRF validation, verified TLS, bounded concurrency/bytes/duration, and cooperative cancellation.
    """
    t_start = time.perf_counter()
    eff_workers = max(1, min(int(max_workers), 6))
    eff_num_results = max(1, min(int(num_results), 20))
    deadline = (
        policy.deadline_monotonic
        if policy and policy.deadline_monotonic is not None
        else (time.monotonic() + float(max_duration_seconds) if max_duration_seconds is not None else None)
    )
    eff_policy = policy or NetworkPolicy(
        max_redirects=max(0, int(max_redirects)),
        connect_timeout=float(timeout_per_page),
        read_timeout=float(timeout_per_page),
        max_response_bytes=max(1024, int(max_response_bytes)),
        max_decompressed_bytes=max(max(1024, int(max_response_bytes)) * 2, 4_000_000),
        max_total_bytes=max(1024, int(max_total_bytes)),
        respect_robots=False,
        cancel_event=cancel_event,
        deadline_monotonic=deadline,
    )

    eff_policy.check_cancelled_or_expired()

    # Step 1: Live Web Search (Zero API Keys)
    search_results = search_web_live(query, max_results=eff_num_results, policy=eff_policy)
    if not search_results:
        return {
            "query": query,
            "total_results": 0,
            "elapsed_ms": round((time.perf_counter() - t_start) * 1000, 2),
            "results": []
        }

    # Step 2: Concurrent Parallel Deep Extraction
    def _fetch_and_highlight(sr: Dict) -> Dict:
        eff_policy.check_cancelled_or_expired()
        url = sr["url"]

        if not is_safe_url(url, policy=eff_policy, resolve_dns=True):
            return {
                "title": sr.get("title", ""),
                "url": url,
                "engine": sr.get("engine", "LiveWeb"),
                "word_count": 0,
                "meta_description": "SSRF guard: rejected unsafe URL",
                "highlights": [],
                "key_takeaways": [],
                "paragraphs": [],
                "content": "",
                "success": False,
                "error": "SSRF guard: rejected unsafe URL",
            }

        if url_validator and not url_validator(url):
            return {
                "title": sr.get("title", ""),
                "url": url,
                "engine": sr.get("engine", "LiveWeb"),
                "word_count": 0,
                "meta_description": "SSRF guard: rejected unsafe URL",
                "highlights": [],
                "key_takeaways": [],
                "paragraphs": [],
                "content": "",
                "success": False,
                "error": "SSRF guard: rejected unsafe URL",
            }

        content_data = DeepContentExtractor.extract_deep_content(
            url,
            max_paragraphs=6,
            url_validator=url_validator,
            max_bytes=eff_policy.max_response_bytes,
            policy=eff_policy,
        )

        paragraphs = content_data.get("paragraphs", [])
        if not paragraphs and sr.get("snippet"):
            paragraphs = [sr["snippet"]]

        highlights = extract_micro_highlights(query, paragraphs, num_highlights=num_highlights)

        raw_title = content_data.get("title") or sr["title"]
        clean_title = html.unescape(re.sub(r'<[^>]+>', '', raw_title)).strip()
        cleaned_content = "\n\n".join(paragraphs).strip()

        return {
            "title": clean_title,
            "url": normalize_url(url),
            "final_url": normalize_url(content_data.get("final_url", url)),
            "engine": sr.get("engine", "LiveWeb"),
            "word_count": content_data.get("word_count", 0),
            "meta_description": html.unescape(content_data.get("description") or sr.get("snippet", "")),
            "highlights": highlights,
            "key_takeaways": content_data.get("key_takeaways", []),
            "paragraphs": paragraphs,
            "content": cleaned_content,
            "http_status": content_data.get("http_status"),
            "content_type": content_data.get("content_type", ""),
            "content_hash": content_data.get("content_hash", ""),
            "etag": content_data.get("etag"),
            "last_modified": content_data.get("last_modified"),
            "relevance_score": max(
                float(sr.get("relevance_score", 0.0)),
                score_result_relevance(
                    query,
                    {
                        "title": clean_title,
                        "url": content_data.get("final_url", url),
                        "snippet": f"{content_data.get('description', '')} {' '.join(highlights)} {cleaned_content[:400]}",
                    },
                ),
            ),
            "warnings": content_data.get("warnings", []),
            "error": content_data.get("error"),
            "success": content_data.get("success", True),
        }

    final_results = []
    pool = ThreadPoolExecutor(max_workers=eff_workers)
    try:
        future_to_sr = {executor_submit_sr: sr for sr in search_results for executor_submit_sr in [pool.submit(_fetch_and_highlight, sr)]}
        for future in as_completed(future_to_sr):
            if eff_policy.cancel_event is not None and eff_policy.cancel_event.is_set():
                raise CrawlCancelledError("1-hop retrieval cancelled")
            try:
                res = future.result(timeout=timeout_per_page)
                final_results.append(res)
            except (CrawlCancelledError, CrawlTimeoutError):
                raise
            except Exception as exc:
                sr = future_to_sr[future]
                fallback_snippet = sr.get("snippet", "")
                final_results.append({
                    "title": sr["title"],
                    "url": sr["url"],
                    "engine": sr.get("engine", "LiveWeb"),
                    "word_count": 0,
                    "meta_description": fallback_snippet,
                    "highlights": [fallback_snippet] if fallback_snippet else [],
                    "key_takeaways": [fallback_snippet] if fallback_snippet else [],
                    "paragraphs": [fallback_snippet] if fallback_snippet else [],
                    "content": fallback_snippet,
                    "error": str(exc),
                    "success": False,
                })
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    final_results.sort(key=lambda r: float(r.get("relevance_score", 0.5)), reverse=True)
    elapsed_ms = round((time.perf_counter() - t_start) * 1000, 2)

    return {
        "query": query,
        "total_results": len(final_results),
        "elapsed_ms": elapsed_ms,
        "results": final_results,
    }


def live_web_research(
    query: str,
    *,
    mode: str = "fast",
    num_results: int = 5,
    num_highlights: int = 3,
    policy: Optional[NetworkPolicy] = None,
    progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """
    Citation-ready live web research supporting 'fast' (1-hop) and 'deep' (expanded queries) modes
    with optional partial result streaming callback.
    """
    from search_engine import expand_search_queries

    t0 = time.perf_counter()
    queries = [query] if mode == "fast" else expand_search_queries(query, max_variants=2)
    merged: List[Dict[str, Any]] = []
    seen_urls: set[str] = set()

    for q in queries:
        if policy is not None:
            policy.check_cancelled_or_expired()
        res = unified_1hop_retrieve(
            q,
            num_results=num_results,
            num_highlights=num_highlights,
            policy=policy,
        )
        for item in res.get("results", []):
            u = normalize_url(item.get("final_url") or item.get("url", ""))
            if not u or u in seen_urls:
                continue
            seen_urls.add(u)
            item_with_citation = dict(item)
            item_with_citation["url"] = normalize_url(item.get("url", u))
            item_with_citation["query_used"] = q
            item_with_citation["is_untrusted_web_content"] = True
            merged.append(item_with_citation)
            if progress_cb is not None:
                progress_cb(item_with_citation)

    merged.sort(key=lambda r: float(r.get("relevance_score", 0.5)), reverse=True)
    return {
        "query": query,
        "mode": mode,
        "queries_executed": queries,
        "total_results": len(merged),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
        "results": merged[: max(1, int(num_results)) * (1 if mode == "fast" else 2)],
    }


# ============================================================
# CLI HARNESS
# ============================================================
if __name__ == "__main__":
    import sys
    q = sys.argv[1] if len(sys.argv) > 1 else "latest quantum computing breakthroughs 2026"
    print(f"\n⚡ [Exa-Style 1-Hop Retrieval] Query: '{q}'\n")
    data = unified_1hop_retrieve(q, num_results=3, num_highlights=2)
    print(f"Elapsed Time: {data['elapsed_ms']} ms | Results Found: {data['total_results']}\n")
    for i, r in enumerate(data["results"], 1):
        print(f"[{i}] {r['title']}")
        print(f"    URL:        {r['url']}")
        print(f"    Words:      {r['word_count']} words")
        print(f"    Highlights:")
        for h in r["highlights"]:
            print(f"      • \"{h}\"")
        print()
