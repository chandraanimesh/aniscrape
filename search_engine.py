"""
Universal Zero-API Live Search Engine, Source Classifier & Domain Resolution
=============================================================================
Location: C:\\sidehuss\\universal_scrapper\\search_engine.py
"""

from __future__ import annotations

import base64
import html
import json
import os
import re
import sys
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional

from network_security import (
    BudgetExhaustedError,
    CrawlCancelledError,
    CrawlTimeoutError,
    NetworkPolicy,
    fetch_url_bytes,
    is_safe_url,
    normalize_url,
)

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)

SOCIAL_DOMAINS = frozenset({
    "linkedin.com", "facebook.com", "x.com", "twitter.com",
    "youtube.com", "instagram.com", "reddit.com", "github.com",
    "pinterest.com", "quora.com", "medium.com", "substack.com",
})

DIRECTORY_DOMAINS = frozenset({
    "indiamart.com", "tradeindia.com", "justdial.com", "sulekha.com", "exportersindia.com",
    "weblink.in", "zaubacorp.com", "tofler.in", "crunchbase.com", "g2.com", "capterra.com",
    "glassdoor.com", "glassdoor.co.in", "indeed.com", "naukri.com", "monsterindia.com",
    "yelp.com", "clutch.co", "goodfirms.co", "sortlist.com", "getapp.com", "softwareadvice.com",
    "saasworthy.com", "alternativeto.net", "producthunt.com", "f6s.com", "zoominfo.com",
    "apollo.io", "pitchbook.com", "tracxn.com", "ambitionbox.com", "trustpilot.com",
    "yellowpages.com", "dnb.com", "kompass.com", "thomasnet.com", "builtin.com", "builtinaustin.com",
    "booking.com", "goibibo.com", "makemytrip.com", "tripadvisor.com", "tripadvisor.in",
    "agoda.com", "expedia.com", "expedia.co.in", "trivago.in", "yatra.com", "cleartrip.com",
    "easemytrip.com", "airbnb.com", "shiksha.com", "collegedunia.com", "careers360.com",
    "timeshighereducation.com", "topuniversities.com",
})

MARKETPLACE_DOMAINS = frozenset({
    "amazon.com", "amazon.in", "flipkart.com", "alibaba.com", "made-in-china.com",
    "tradewheel.com", "udaan.com", "ebay.com", "etsy.com", "uspoloassn.com",
})

EDUCATIONAL_DOMAINS = frozenset({
    "wikipedia.org", "britannica.com", "geeksforgeeks.org", "investopedia.com",
    "cambridge.org", "merriam-webster.com", "oxfordlearnersdictionaries.com",
    "w3schools.com", "tutorialspoint.com", "coursera.org", "edx.org", "olympics.com",
})

NEWS_DOMAINS = frozenset({
    "indiatimes.com", "economictimes.indiatimes.com", "livemint.com", "moneycontrol.com",
    "business-standard.com", "financialexpress.com", "ndtv.com", "indiatoday.in", "hindustantimes.com",
    "reuters.com", "bloomberg.com", "techcrunch.com", "forbes.com", "inc42.com", "yourstory.com",
    "entrackr.com", "vccircle.com", "bbc.com", "bbc.co.uk", "cnn.com", "cnbc.com", "cnbctv18.com",
    "okcredit.in", "prnewswire.com", "einpresswire.com", "businesswire.com", "globenewswire.com",
    "msn.com", "finance.yahoo.com", "yahoo.com", "marketwatch.com",
    "hotelbusiness.com", "hospitalitynet.org", "skift.com", "hotelierindia.com", "hospitalitybizindia.com",
    "hotelmanagement.net", "hotelnewsresource.com", "kalkine.com.au", "cnet.com",
    "cdotrends.com", "technologymagazine.com", "analyticsinsight.net", "cio.com", "analyticsindiamag.com",
    "themachinemaker.com", "machinemaker.in", "manufacturingtodayindia.com", "ibef.org",
    "theprint.in", "outlookmoney.com", "outlookindia.com", "indianewengland.com", "bioengineer.org",
    "orfonline.org", "news18.com", "therealdeal.com", "zeebiz.com", "businessworld.in",
    "bain.com", "mckinsey.com", "statista.com", "researchnester.com", "researchandmarkets.com",
    "grandviewresearch.com", "fortunebusinessinsights.com", "mordorintelligence.com",
})

AGGREGATOR_DOMAINS = (
    SOCIAL_DOMAINS | DIRECTORY_DOMAINS | MARKETPLACE_DOMAINS | EDUCATIONAL_DOMAINS | NEWS_DOMAINS
)


def decode_bing_u_param(raw_url: str) -> Optional[str]:
    """Unpack Bing's Base64-encoded destination URL (&u=a1...) or News RSS &url= param and strip tracking."""
    try:
        cleaned_url = html.unescape(raw_url)
        parsed = urllib.parse.urlparse(cleaned_url)
        params = urllib.parse.parse_qs(parsed.query)
        u_val = params.get("u", [None])[0]
        if u_val:
            if u_val.startswith(("a1", "a0")):
                u_val = u_val[2:]
            u_val += "=" * ((4 - len(u_val) % 4) % 4)
            decoded = base64.b64decode(u_val).decode("utf-8", errors="ignore")
            if decoded.startswith("http"):
                return normalize_url(decoded)
        direct_u = params.get("url", [None])[0]
        if direct_u:
            dec = urllib.parse.unquote(direct_u)
            if dec.startswith("http"):
                return normalize_url(dec)
    except Exception:
        pass
    return None


_PROVIDER_HEALTH_LOCK = threading.Lock()
_PROVIDER_HEALTH: Dict[str, Dict[str, Any]] = {}


def reset_search_provider_health() -> None:
    """Clear runtime search provider health counters (mainly for deterministic tests)."""
    with _PROVIDER_HEALTH_LOCK:
        _PROVIDER_HEALTH.clear()


def _is_provider_available(provider: str) -> bool:
    """Return False while provider is in circuit-breaker cooldown after repeated failures."""
    with _PROVIDER_HEALTH_LOCK:
        st = _PROVIDER_HEALTH.get(provider)
        if not st:
            return True
        return time.monotonic() >= float(st.get("cooldown_until", 0.0))


_TECH_QUERY_RE = re.compile(
    r"\b(ai|saas|software|cloud|api|app|dev|devops|developer|crm|erp|ml|llm|startup|startups|cyber|security|database|data|analytics|fintech|tech|code|open\s*source)\b",
    re.I,
)
_US_MARKET_RE = re.compile(
    r"\b(usa|united\s+states|u\.s\.|austin|texas|california|new\s+york|nyc|seattle|boston|chicago|san\s+francisco|silicon\s+valley|delaware)\b",
    re.I,
)


def _is_tech_or_startup_query(query: str) -> bool:
    return bool(_TECH_QUERY_RE.search(query or ""))


def _uses_us_market(query: str) -> bool:
    return bool(_US_MARKET_RE.search(query or ""))


def _strip_search_modifiers(query: str) -> str:
    cleaned = re.sub(
        r"\b(official\s+website|official|website|companies|company|manufacturers|exporters|suppliers|directory)\b",
        " ",
        query or "",
        flags=re.I,
    )
    return " ".join(cleaned.split()).strip() or (query or "").strip()


def _record_provider_health(
    provider: str,
    *,
    ok: bool,
    latency_ms: float,
    result_count: int = 0,
    error: Optional[str] = None,
    degraded: bool = False,
) -> None:
    now = time.monotonic()
    with _PROVIDER_HEALTH_LOCK:
        st = _PROVIDER_HEALTH.setdefault(
            provider,
            {
                "success_count": 0,
                "failure_count": 0,
                "empty_count": 0,
                "degraded_count": 0,
                "consecutive_failures": 0,
                "consecutive_degraded": 0,
                "total_latency_ms": 0.0,
                "calls": 0,
                "last_error": None,
                "cooldown_until": 0.0,
            },
        )
        st["calls"] += 1
        st["total_latency_ms"] += max(0.0, float(latency_ms))
        if ok and not degraded:
            st["success_count"] += 1
            st["consecutive_failures"] = 0
            st["consecutive_degraded"] = 0
            st["cooldown_until"] = 0.0
            if result_count == 0:
                st["empty_count"] += 1
        elif ok and degraded:
            st["success_count"] += 1
            st["degraded_count"] = st.get("degraded_count", 0) + 1
            st["consecutive_degraded"] = st.get("consecutive_degraded", 0) + 1
            st["last_error"] = (error or "degraded_irrelevant_serp")[:160]
            if st["consecutive_degraded"] >= 2:
                st["cooldown_until"] = now + 60.0
        else:
            st["failure_count"] += 1
            st["consecutive_failures"] += 1
            st["last_error"] = (error or "unknown_error")[:160]
            err_low = str(error or "").lower()
            if st["consecutive_failures"] >= 3 or any(m in err_low for m in ("429", "403", "bot_challenge")):
                st["cooldown_until"] = now + (120.0 if "bot_challenge" in err_low else 45.0)


def _search_fetch_text(url: str, headers: Dict[str, str], policy: Optional[NetworkPolicy] = None) -> str:
    eff_policy = policy or NetworkPolicy(
        connect_timeout=8.0,
        read_timeout=10.0,
        max_response_bytes=2_000_000,
        max_decompressed_bytes=4_000_000,
        max_retries=1,
        respect_robots=False,
    )
    resp = fetch_url_bytes(url, policy=eff_policy, headers=headers, check_robots=False, raise_for_status=True)
    return resp.body.decode("utf-8", errors="ignore")


def get_search_provider_status() -> Dict[str, Any]:
    """Report configured search providers plus live runtime health, latency, and cooldown status."""
    now = time.monotonic()
    base: Dict[str, Dict[str, Any]] = {
        "brave_api": {"configured": bool(os.environ.get("BRAVE_API_KEY")), "requires_key": True, "paid": True},
        "tavily_api": {"configured": bool(os.environ.get("TAVILY_API_KEY")), "requires_key": True, "paid": True},
        "serper_api": {"configured": bool(os.environ.get("SERPER_API_KEY")), "requires_key": True, "paid": True},
        "bing_html": {"configured": True, "requires_key": False, "paid": False, "pagination_note": "Stateless GET &first= may repeat results on some SERPs; duplicate-page guard active"},
        "bing_news_rss": {"configured": True, "requires_key": False, "paid": False},
        "google_news_rss": {"configured": True, "requires_key": False, "paid": False},
        "hn_algolia": {"configured": True, "requires_key": False, "paid": False},
        "duckduckgo_html": {"configured": True, "requires_key": False, "paid": False, "note": "May return 0 results if rate-limited or bot-challenged"},
    }
    with _PROVIDER_HEALTH_LOCK:
        for name, info in base.items():
            st = _PROVIDER_HEALTH.get(name)
            if st:
                cd_rem = max(0.0, round(float(st.get("cooldown_until", 0.0)) - now, 2))
                calls = max(1, int(st.get("calls", 0)))
                info.update({
                    "healthy": cd_rem == 0.0 and int(st.get("consecutive_failures", 0)) < 3,
                    "calls": st.get("calls", 0),
                    "success_count": st.get("success_count", 0),
                    "failure_count": st.get("failure_count", 0),
                    "empty_count": st.get("empty_count", 0),
                    "consecutive_failures": st.get("consecutive_failures", 0),
                    "avg_latency_ms": round(float(st.get("total_latency_ms", 0.0)) / calls, 1),
                    "cooldown_remaining_s": cd_rem,
                    "last_error": st.get("last_error"),
                })
            else:
                info.update({
                    "healthy": bool(info.get("configured", True)),
                    "calls": 0,
                    "success_count": 0,
                    "failure_count": 0,
                    "empty_count": 0,
                    "consecutive_failures": 0,
                    "avg_latency_ms": 0.0,
                    "cooldown_remaining_s": 0.0,
                    "last_error": None,
                })
    return base


def _run_provider(
    provider_name: str,
    fn,
    *,
    policy: Optional[NetworkPolicy] = None,
    paid: bool = False,
) -> List[Dict[str, str]]:
    if policy is not None:
        policy.check_cancelled_or_expired()
    if not _is_provider_available(provider_name):
        return []
    t0 = time.perf_counter()
    try:
        items = fn()
        _record_provider_health(
            provider_name,
            ok=True,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            result_count=len(items),
        )
        if policy is not None:
            policy.record_provider_call(provider_name, ok=True, paid=paid, result_count=len(items))
        return items
    except (CrawlCancelledError, CrawlTimeoutError, BudgetExhaustedError):
        raise
    except Exception as exc:
        _record_provider_health(
            provider_name,
            ok=False,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            error=f"{type(exc).__name__}: {exc}",
        )
        if policy is not None:
            policy.record_provider_call(
                provider_name, ok=False, paid=paid, error=f"{type(exc).__name__}: {exc}"
            )
        return []


def _prepare_search_policy(
    policy: Optional[NetworkPolicy] = None,
    *,
    budget: Optional[Any] = None,
    max_requests: Optional[int] = None,
) -> NetworkPolicy:
    if policy is not None:
        if budget is None and max_requests is None:
            return policy
        return policy.child(
            request_budget=budget if budget is not None else policy.request_budget,
            max_requests=max_requests if max_requests is not None else policy.max_requests,
        )
    return NetworkPolicy(
        connect_timeout=8.0,
        read_timeout=10.0,
        max_retries=1,
        respect_robots=False,
        max_requests=max_requests,
        request_budget=budget,
    )


def search_bing(
    query: str, max_results: int = 10, policy: Optional[NetworkPolicy] = None, page: int = 1
) -> List[Dict[str, str]]:
    if not query or not str(query).strip():
        return []
    q_encoded = urllib.parse.quote_plus(query.strip())
    first = max(1, (max(1, int(page)) - 1) * 10 + 1)
    mkt_part = "&mkt=en-US" if _uses_us_market(query) else ""
    url = f"https://www.bing.com/search?q={q_encoded}&count={max_results * 2}&first={first}{mkt_part}&setlang=en"
    req_headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept-Language": "en-US,en;q=0.9",
        "Referer": "https://www.bing.com/",
    }

    def _fetch() -> List[Dict[str, str]]:
        results: List[Dict[str, str]] = []
        html_text = _search_fetch_text(url, req_headers, policy=policy)
        h2_matches = re.findall(r'<h2[^>]*><a[^>]+href="([^"]+)"[^>]*>(.*?)</a></h2>', html_text, re.DOTALL)
        snippets = re.findall(r'<p[^>]*class="(?:b_algoSlug|b_lineclamp[^"]*)"[^>]*>(.*?)</p>', html_text, re.DOTALL)
        for idx, (raw_link, raw_title) in enumerate(h2_matches):
            title = html.unescape(urllib.parse.unquote(re.sub(r"<[^>]+>", "", raw_title).strip()))
            clean_url = decode_bing_u_param(raw_link) or normalize_url(html.unescape(raw_link))
            snippet = html.unescape(re.sub(r"<[^>]+>", "", snippets[idx]).strip()) if idx < len(snippets) else ""
            if title and clean_url.startswith("http") and "bing.com/ck" not in clean_url:
                results.append({
                    "title": title,
                    "url": clean_url,
                    "snippet": snippet,
                    "engine": "Bing (Direct Unpack)",
                })
                if len(results) >= max_results:
                    break
        return results

    if policy is not None:
        policy.check_cancelled_or_expired()
    if not _is_provider_available("bing_html"):
        return []
    t0 = time.perf_counter()
    try:
        items = _fetch()
        is_degraded = len(items) >= 4 and all(score_result_relevance(query, it) < 0.20 for it in items)
        _record_provider_health(
            "bing_html",
            ok=True,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            result_count=len(items),
            degraded=is_degraded,
            error="degraded_irrelevant_serp" if is_degraded else None,
        )
        if policy is not None:
            policy.record_provider_call(
                "bing_html",
                ok=not is_degraded,
                paid=False,
                result_count=len(items),
                error="degraded_irrelevant_serp" if is_degraded else None,
            )
        return items
    except (CrawlCancelledError, CrawlTimeoutError, BudgetExhaustedError):
        raise
    except Exception as exc:
        _record_provider_health(
            "bing_html",
            ok=False,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            error=f"{type(exc).__name__}: {exc}",
        )
        if policy is not None:
            policy.record_provider_call(
                "bing_html", ok=False, paid=False, error=f"{type(exc).__name__}: {exc}"
            )
        return []


def search_bing_news_rss(
    query: str, max_results: int = 10, policy: Optional[NetworkPolicy] = None
) -> List[Dict[str, str]]:
    """Zero-key Bing News RSS search returning clean titles, snippets, and unpacked publisher URLs."""
    if not query or not str(query).strip():
        return []
    mkt_part = "&mkt=en-US" if _uses_us_market(query) else ""
    url = f"https://www.bing.com/news/search?q={urllib.parse.quote_plus(query.strip())}&format=rss{mkt_part}&setlang=en"

    def _fetch() -> List[Dict[str, str]]:
        results: List[Dict[str, str]] = []
        xml_txt = _search_fetch_text(url, {"User-Agent": DEFAULT_USER_AGENT, "Accept-Language": "en-US,en;q=0.9"}, policy=policy)
        root = ET.fromstring(xml_txt)
        for item in root.findall(".//item"):
            title = html.unescape((item.findtext("title") or "").strip())
            raw_link = (item.findtext("link") or "").strip()
            clean_url = decode_bing_u_param(raw_link) or normalize_url(raw_link)
            desc = html.unescape(re.sub(r"<[^>]+>", "", (item.findtext("description") or "").strip()))
            if title and clean_url.startswith("http") and "bing.com/" not in urllib.parse.urlsplit(clean_url).netloc.lower():
                results.append({
                    "title": title,
                    "url": clean_url,
                    "snippet": desc[:320],
                    "engine": "Bing News RSS",
                })
                if len(results) >= max_results:
                    break
        return results

    return _run_provider("bing_news_rss", _fetch, policy=policy, paid=False)


def search_google_news_rss(
    query: str, max_results: int = 10, policy: Optional[NetworkPolicy] = None
) -> List[Dict[str, str]]:
    """Zero-key Google News RSS search exposing publisher URLs, headlines, and entity citations."""
    if not query or not str(query).strip():
        return []
    locale = "hl=en-US&gl=US&ceid=US:en" if _uses_us_market(query) else "hl=en"
    url = f"https://news.google.com/rss/search?q={urllib.parse.quote_plus(query.strip())}&{locale}"

    def _fetch() -> List[Dict[str, str]]:
        results: List[Dict[str, str]] = []
        xml_txt = _search_fetch_text(url, {"User-Agent": DEFAULT_USER_AGENT, "Accept-Language": "en-US,en;q=0.9"}, policy=policy)
        root = ET.fromstring(xml_txt)
        for item in root.findall(".//item"):
            title = html.unescape((item.findtext("title") or "").strip())
            src_el = item.find("source")
            pub_url = normalize_url(src_el.attrib.get("url", "")) if src_el is not None and src_el.attrib.get("url") else ""
            pub_name = (src_el.text or "").strip() if src_el is not None else ""
            link = normalize_url((item.findtext("link") or "").strip())
            pub_date = (item.findtext("pubDate") or "").strip()
            target_url = pub_url or link
            if title and target_url.startswith("http"):
                results.append({
                    "title": title,
                    "url": target_url,
                    "article_link": link,
                    "publisher_name": pub_name,
                    "publisher_url": pub_url,
                    "source_class": "news_source",
                    "snippet": f"{title} ({pub_name}, {pub_date})".strip(" ,()"),
                    "engine": "Google News RSS",
                })
                if len(results) >= max_results:
                    break
        return results

    return _run_provider("google_news_rss", _fetch, policy=policy, paid=False)


def search_hn_algolia(
    query: str, max_results: int = 8, policy: Optional[NetworkPolicy] = None
) -> List[Dict[str, str]]:
    """Zero-key Hacker News Algolia search for technical, AI, software, and SaaS articles."""
    if not query or not str(query).strip():
        return []
    url = f"https://hn.algolia.com/api/v1/search?query={urllib.parse.quote_plus(query.strip())}&hitsPerPage={max(1, min(int(max_results) * 2, 20))}"

    def _fetch() -> List[Dict[str, str]]:
        results: List[Dict[str, str]] = []
        data = json.loads(_search_fetch_text(url, {"User-Agent": "Aniscrape/2.7.1 (+https://aniscrape.local)"}, policy=policy))
        for hit in data.get("hits") or []:
            title = html.unescape(str(hit.get("title") or "").strip())
            hit_url = normalize_url(str(hit.get("url") or "").strip())
            if title and hit_url.startswith("http"):
                results.append({
                    "title": title,
                    "url": hit_url,
                    "snippet": f"{title} (HN points: {hit.get('points', 0)})",
                    "engine": "HN Algolia",
                })
                if len(results) >= max_results:
                    break
        return results

    return _run_provider("hn_algolia", _fetch, policy=policy, paid=False)


def search_duckduckgo(
    query: str, max_results: int = 10, policy: Optional[NetworkPolicy] = None, page: int = 1
) -> List[Dict[str, str]]:
    if not query or not str(query).strip():
        return []
    q_encoded = urllib.parse.quote(query.strip())
    offset = max(0, (max(1, int(page)) - 1) * 20)
    url = f"https://html.duckduckgo.com/html/?q={q_encoded}" + (f"&s={offset}" if offset else "")
    req_headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept-Language": "en-US,en;q=0.9",
        "Referer": "https://html.duckduckgo.com/",
    }

    def _fetch() -> List[Dict[str, str]]:
        results: List[Dict[str, str]] = []
        html_text = _search_fetch_text(url, req_headers, policy=policy)
        links = re.findall(r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', html_text, re.DOTALL)
        if not links:
            low_html = html_text.lower()
            if "anomaly" in low_html or "challenge-form" in low_html or "bots use duckduckgo" in low_html:
                raise RuntimeError("bot_challenge_202: DuckDuckGo returned bot-challenge anomaly page")
        snippets = re.findall(r'<a[^>]+class="result__snippet"[^>]*>(.*?)</a>', html_text, re.DOTALL)
        for idx, (raw_link, raw_title) in enumerate(links):
            title = html.unescape(re.sub(r"<[^>]+>", "", raw_title).strip())
            target_url = raw_link
            if "uddg=" in raw_link:
                try:
                    target_url = urllib.parse.unquote(raw_link.split("uddg=")[1].split("&")[0])
                except Exception:
                    pass
            snippet = html.unescape(re.sub(r"<[^>]+>", "", snippets[idx]).strip()) if idx < len(snippets) else ""
            if "duckduckgo.com/y.js" in target_url or "/y.js?" in target_url:
                continue
            target_url = normalize_url(target_url)
            if title and target_url.startswith("http"):
                results.append({
                    "title": title,
                    "url": target_url,
                    "snippet": snippet,
                    "engine": "DuckDuckGo",
                })
                if len(results) >= max_results:
                    break
        return results

    return _run_provider("duckduckgo_html", _fetch, policy=policy, paid=False)


def search_brave(
    query: str,
    max_results: int = 10,
    api_key: Optional[str] = None,
    policy: Optional[NetworkPolicy] = None,
) -> List[Dict[str, str]]:
    if not query or not str(query).strip():
        return []
    key = api_key or os.environ.get("BRAVE_API_KEY")
    if not key:
        return []
    q_encoded = urllib.parse.quote(query.strip())
    url = f"https://api.search.brave.com/res/v1/web/search?q={q_encoded}&count={max_results}"
    req_headers = {
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "X-Subscription-Token": key,
    }

    def _fetch() -> List[Dict[str, str]]:
        results: List[Dict[str, str]] = []
        data = json.loads(_search_fetch_text(url, req_headers, policy=policy))
        for r in data.get("web", {}).get("results", [])[:max_results]:
            results.append({
                "title": r.get("title", ""),
                "url": normalize_url(r.get("url", "")),
                "snippet": r.get("description", ""),
                "engine": "Brave Search (Official API)",
            })
        return results

    return _run_provider("brave_api", _fetch, policy=policy, paid=True)


def search_tavily(
    query: str,
    max_results: int = 10,
    api_key: Optional[str] = None,
    policy: Optional[NetworkPolicy] = None,
) -> List[Dict[str, str]]:
    """Optional paid Tavily web search provider (executes strictly when TAVILY_API_KEY is configured)."""
    if not query or not str(query).strip():
        return []
    key = api_key or os.environ.get("TAVILY_API_KEY")
    if not key:
        return []
    eff_policy = policy or NetworkPolicy(connect_timeout=8.0, read_timeout=10.0, respect_robots=False)

    def _fetch() -> List[Dict[str, str]]:
        import urllib.request
        payload = json.dumps({
            "api_key": key,
            "query": query.strip(),
            "search_depth": "basic",
            "max_results": max(1, min(int(max_results), 20)),
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.tavily.com/search",
            data=payload,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        timeout_s = eff_policy.effective_timeout(min(float(eff_policy.read_timeout), 10.0))
        eff_policy.reserve_request(1)
        settled = False
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            eff_policy.settle_request(1, outcome="actual")
            settled = True
        except Exception:
            if not settled:
                eff_policy.settle_request(1, outcome="uncertain")
            raise
        out: List[Dict[str, str]] = []
        for r in (data.get("results") or [])[:max_results]:
            u = normalize_url(str(r.get("url") or ""))
            if u.startswith("http"):
                out.append({
                    "title": str(r.get("title") or ""),
                    "url": u,
                    "snippet": str(r.get("content") or "")[:360],
                    "engine": "Tavily Search (Paid API)",
                })
        return out

    return _run_provider("tavily_api", _fetch, policy=eff_policy, paid=True)


def search_serper(
    query: str,
    max_results: int = 10,
    api_key: Optional[str] = None,
    policy: Optional[NetworkPolicy] = None,
) -> List[Dict[str, str]]:
    """Optional paid Serper Google SERP provider (executes strictly when SERPER_API_KEY is configured)."""
    if not query or not str(query).strip():
        return []
    key = api_key or os.environ.get("SERPER_API_KEY")
    if not key:
        return []
    eff_policy = policy or NetworkPolicy(connect_timeout=8.0, read_timeout=10.0, respect_robots=False)

    def _fetch() -> List[Dict[str, str]]:
        import urllib.request
        payload = json.dumps({
            "q": query.strip(),
            "num": max(1, min(int(max_results), 20)),
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://google.serper.dev/search",
            data=payload,
            headers={"Content-Type": "application/json", "X-API-KEY": key},
            method="POST",
        )
        timeout_s = eff_policy.effective_timeout(min(float(eff_policy.read_timeout), 10.0))
        eff_policy.reserve_request(1)
        settled = False
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            eff_policy.settle_request(1, outcome="actual")
            settled = True
        except Exception:
            if not settled:
                eff_policy.settle_request(1, outcome="uncertain")
            raise
        out: List[Dict[str, str]] = []
        for r in (data.get("organic") or [])[:max_results]:
            u = normalize_url(str(r.get("link") or ""))
            if u.startswith("http"):
                out.append({
                    "title": str(r.get("title") or ""),
                    "url": u,
                    "snippet": str(r.get("snippet") or "")[:360],
                    "engine": "Serper Google (Paid API)",
                })
        return out

    return _run_provider("serper_api", _fetch, policy=eff_policy, paid=True)


def _filter_safe_results(items: List[Dict[str, str]], policy: Optional[NetworkPolicy] = None) -> List[Dict[str, str]]:
    allow_priv = bool(policy and policy.allow_private_targets)
    return [
        item for item in items
        if item.get("url") and is_safe_url(item["url"], allow_private=allow_priv, resolve_dns=False)
    ]


_QUERY_STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "into", "that", "this", "what", "how", "why",
    "official", "website", "company", "companies", "list", "directory", "in", "of", "on",
    "to", "or", "by", "trends", "latest", "best", "top", "alternatives", "competitors",
    "software", "solutions", "services", "platform",
})


def _stem_token(tok: str) -> str:
    if len(tok) > 5 and tok.endswith("ies"):
        return tok[:-3] + "y"
    if len(tok) > 5 and tok.endswith("ing"):
        return tok[:-3]
    if len(tok) > 5 and tok.endswith("ance"):
        return tok[:-4]
    if len(tok) > 4 and tok.endswith("s"):
        return tok[:-1]
    return tok


def score_result_relevance(query: str, item: Dict[str, Any]) -> float:
    """
    Score search result relevance [0.0, 1.0] against query intent.
    Penalizes single-token generic matches, car-rental/auto hijacks, and off-language bot noise.
    """
    q_low = (query or "").lower()
    raw_tokens = [t for t in re.findall(r"[a-z0-9]{2,}", q_low) if t not in ("a", "an", "is", "are")]
    informative = [t for t in raw_tokens if t not in _QUERY_STOPWORDS] or raw_tokens
    if not informative:
        return 1.0

    title = str(item.get("title") or "")
    snippet = str(item.get("snippet") or "")
    url = str(item.get("url") or "")
    parsed = urllib.parse.urlsplit(url)
    hay = f"{title} {snippet} {parsed.netloc} {parsed.path}".lower()

    # Off-language SERP spam when query is ASCII
    if all(ord(ch) < 128 for ch in q_low) and sum(1 for ch in title if ord(ch) > 0x2E80) >= 3:
        return 0.05

    # Common Bing brand/topic hijacks on unrelated queries
    if any(k in hay for k in ("car rental", "rent-a-car", "car hire")) and not any(k in q_low for k in ("car", "rental", "hire", "vehicle")):
        return 0.05
    if parsed.netloc.lower().startswith("gemini.google.") and "gemini" not in q_low:
        return 0.05
    if any(k in hay for k in ("kia carnival", "carwale", "carlelo", "baiduwiki")) and not any(k in q_low for k in ("kia", "car", "mpv", "auto")):
        return 0.05

    matched = 0
    for tok in informative:
        st = _stem_token(tok)
        if re.search(rf"\b{re.escape(tok)}\b", hay) or (len(st) >= 3 and st in hay):
            matched += 1

    if matched == 0:
        return 0.0
    if len(informative) >= 3 and matched == 1:
        return 0.15

    ratio = matched / len(informative)
    phrase_bonus = 0.25 if len(informative) >= 2 and " ".join(informative[:2]) in hay else 0.0
    return round(min(1.0, ratio * 0.75 + phrase_bonus), 3)


def search_web_live(
    query: str,
    max_results: int = 10,
    policy: Optional[NetworkPolicy] = None,
    *,
    allow_paid_providers: bool = True,
    budget: Optional[Any] = None,
    max_requests: Optional[int] = None,
) -> List[Dict[str, str]]:
    """
    Unified zero-API search entry point with relevance filtering and adaptive fallback
    across Brave, Tavily, Serper, Bing HTML, DuckDuckGo HTML, Bing News RSS, HN Algolia, and Google News RSS.
    Never returns None; returns [] for empty/whitespace queries.
    """
    if not query or not str(query).strip():
        return []
    eff_policy = _prepare_search_policy(policy, budget=budget, max_requests=max_requests)

    def _keep_relevant(items: List[Dict[str, str]], min_rel: float = 0.25) -> List[Dict[str, str]]:
        kept: List[Dict[str, str]] = []
        for it in _filter_safe_results(items, policy=eff_policy):
            rel = score_result_relevance(query, it)
            if rel >= min_rel:
                copy_it = dict(it)
                copy_it["relevance_score"] = rel
                kept.append(copy_it)
        return kept

    paid_results: List[Dict[str, str]] = []
    combined: List[Dict[str, str]] = []
    try:
        if allow_paid_providers:
            for fn in (search_brave, search_tavily, search_serper):
                paid_results.extend(_keep_relevant(fn(query, max_results=max_results, policy=eff_policy)))
                if len(paid_results) >= max(3, max_results):
                    return dedupe_and_rank_results(paid_results, max_results=max_results, query=query)[:max_results]

        combined = list(paid_results)
        bing_results = _keep_relevant(search_bing(query, max_results=max_results, policy=eff_policy))
        combined.extend(bing_results)
        if len(combined) >= max(4, max_results):
            return dedupe_and_rank_results(combined, max_results=max_results, query=query)

        ddg_results = _keep_relevant(search_duckduckgo(query, max_results=max_results, policy=eff_policy))
        combined.extend(ddg_results)
        if len(combined) >= min(3, max_results):
            return dedupe_and_rank_results(combined, max_results=max_results, query=query)

        # Zero-key adaptive fallback when HTML SERPs are empty or off-topic (parallelized)
        news_query = _strip_search_modifiers(query)
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_rss = pool.submit(search_bing_news_rss, news_query, max_results=max_results, policy=eff_policy)
            f_hn = (
                pool.submit(search_hn_algolia, news_query, max_results=max_results, policy=eff_policy)
                if _is_tech_or_startup_query(query)
                else None
            )
            for fut in [f for f in (f_rss, f_hn) if f is not None]:
                try:
                    combined.extend(_keep_relevant(fut.result(), min_rel=0.25))
                except (CrawlCancelledError, CrawlTimeoutError, BudgetExhaustedError):
                    f_rss.cancel()
                    if f_hn is not None:
                        f_hn.cancel()
                    raise
                except Exception:
                    pass

        if len(combined) < min(2, max_results):
            combined.extend(_keep_relevant(search_google_news_rss(news_query, max_results=max_results, policy=eff_policy), min_rel=0.25))

        if len(combined) < min(2, max_results):
            for vq in expand_search_queries(query, max_variants=2)[1:]:
                eff_policy.check_cancelled_or_expired()
                combined.extend(_keep_relevant(search_bing_news_rss(_strip_search_modifiers(vq), max_results=max_results, policy=eff_policy), min_rel=0.25))
                if _is_provider_available("bing_html"):
                    combined.extend(_keep_relevant(search_bing(vq, max_results=max_results, policy=eff_policy), min_rel=0.25))
    except BudgetExhaustedError:
        pass

    final_pool = combined or paid_results
    if final_pool:
        return dedupe_and_rank_results(final_pool, max_results=max_results, query=query)
    return []


def _canonical_result_url(url: str) -> str:
    norm = normalize_url(url, strip_tracking=True, drop_fragment=True, keep_trailing_slash=False)
    parsed = urllib.parse.urlsplit(norm)
    return urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path.rstrip("/") or "/", parsed.query, ""))


def _host_matches_set(host: str, domain_set: frozenset[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domain_set)


def classify_search_source(url: str, title: str = "", snippet: str = "") -> str:
    """
    Classify a search result URL into one of:
    official_company, business_directory, marketplace, news_source,
    educational_source, government_registry, social_profile, irrelevant_result, unknown_source.
    """
    parsed = urllib.parse.urlsplit((url or "").strip())
    host = parsed.netloc.lower().removeprefix("www.")
    path = parsed.path.lower()
    text = f"{title} {snippet}".lower()

    if not host:
        return "unknown_source"
    if host.endswith((".gov", ".gov.in", ".nic.in", ".mil", ".gov.uk")):
        return "government_registry"
    if _host_matches_set(host, EDUCATIONAL_DOMAINS):
        return "educational_source"
    if "/wiki/" in path or "/dictionary/" in path or "meaning" in title.lower() or "definition" in title.lower():
        return "educational_source"
    if host.endswith((".edu", ".ac.in", ".edu.in", ".edu.au", ".ac.uk")):
        return "educational_institution"
    if _host_matches_set(host, SOCIAL_DOMAINS):
        return "social_profile"
    if _host_matches_set(host, DIRECTORY_DOMAINS):
        return "business_directory"
    if _host_matches_set(host, MARKETPLACE_DOMAINS):
        return "marketplace"
    if _host_matches_set(host, NEWS_DOMAINS):
        return "news_source"
    if host.startswith(("jobs.", "careers.", "career.", "news.", "press.", "media.", "blog.")):
        return "news_source" if host.startswith(("news.", "press.", "media.", "blog.")) else "business_directory"

    # Content/path heuristics for listicles, date-stamped news articles & directories
    if re.search(r"/20[12]\d/\d{2}/", path):
        return "news_source"
    if re.search(r"\btop\s+\d+\b|\bbest\s+\d+\b|\blist\s+of\b|\bcompanies\s+in\b|\bmanufacturers\s+in\b|\buniversity\s+rankings\b|\bmarket\s+(?:size|report)\b", title.lower()):
        return "business_directory"
    if any(m in path for m in ("/companies/", "/directory/", "/suppliers/", "/vendors/", "/hotels-in-", "/rankings/", "/blog/", "/news/", "/article/")):
        if "/blog/" in path or "/news/" in path or "/article/" in path:
            return "news_source"
        return "business_directory"

    # Positive company indicator: clean root/product/about/contact path without directory/encyclopedia markers
    if path in ("", "/", "/index.html", "/about", "/about-us", "/products", "/services", "/contact", "/pricing"):
        return "official_company"
    if any(k in text for k in ("pvt ltd", "private limited", "inc.", "llc", "manufacturer", "iso 9001", "solutions", "contact us")):
        return "official_company"

    return "unknown_source"


def expand_search_queries(query: str, max_variants: int = 3) -> List[str]:
    """Deterministic adaptive query reformulation preserving clean natural search phrases."""
    base = " ".join((query or "").split()).strip()
    if not base:
        return []
    variants = [base]
    low = base.lower()
    tokens = [t for t in re.findall(r"[A-Za-z0-9_-]{2,}", base) if t.lower() not in _QUERY_STOPWORDS]
    if len(tokens) >= 2:
        phrase = " ".join(tokens[1:3]) if (len(tokens) >= 3 and tokens[0].lower() == "enterprise") else " ".join(tokens[:2])
        q_clean = " ".join([f'"{phrase}"'] + [t for t in tokens if t not in phrase.split()]).strip()
        if q_clean.lower() != low:
            variants.append(q_clean)
    if "official" not in low and len(variants) < max_variants:
        variants.append(f"{base} official website")
    if "companies" not in low and "contact" not in low and len(variants) < max_variants:
        variants.append(f"{base} companies")
    return list(dict.fromkeys(variants))[:max(1, int(max_variants))]


def dedupe_and_rank_results(
    items: List[Dict[str, str]],
    max_results: int = 10,
    *,
    query: Optional[str] = None,
    min_relevance: float = 0.25,
) -> List[Dict[str, str]]:
    """Deduplicate multi-engine search results by canonical URL and rank by relevance + consensus + source type."""
    by_url: Dict[str, Dict[str, Any]] = {}
    for idx, item in enumerate(items):
        raw_url = item.get("url", "")
        if not raw_url:
            continue
        clean_url = normalize_url(raw_url)
        key = _canonical_result_url(clean_url)
        rel = float(item["relevance_score"]) if "relevance_score" in item else (score_result_relevance(query, item) if query else 1.0)
        if query and rel < min_relevance:
            continue
        src_class = item.get("source_class") or classify_search_source(
            clean_url, item.get("title", ""), item.get("snippet", "")
        )
        score = max(0.1, 1.0 - (idx * 0.03)) + (rel * 0.9 if query else 0.0)
        if src_class == "official_company":
            score += 0.4
        elif src_class in ("educational_source", "irrelevant_result"):
            score -= 0.4

        if key not in by_url:
            entry = dict(item)
            entry["url"] = clean_url
            entry["source_class"] = src_class
            if query:
                entry["relevance_score"] = rel
            entry["_score"] = score
            entry["_engines"] = [item.get("engine", "web")]
            by_url[key] = entry
        else:
            by_url[key]["_score"] += 0.5
            eng = item.get("engine", "web")
            if eng not in by_url[key]["_engines"]:
                by_url[key]["_engines"].append(eng)
            if not by_url[key].get("snippet") and item.get("snippet"):
                by_url[key]["snippet"] = item["snippet"]

    ranked = sorted(by_url.values(), key=lambda x: x["_score"], reverse=True)
    out: List[Dict[str, str]] = []
    for r in ranked[:max_results]:
        cleaned = {k: v for k, v in r.items() if not k.startswith("_")}
        cleaned["engines"] = ", ".join(r["_engines"])
        out.append(cleaned)
    return out


def federated_search(
    query: str,
    max_results: int = 10,
    pages: int = 1,
    policy: Optional[NetworkPolicy] = None,
    *,
    allow_paid_providers: bool = True,
    budget: Optional[Any] = None,
    max_requests: Optional[int] = None,
) -> List[Dict[str, str]]:
    """
    Run federated multi-engine search with duplicate-page detection and relevance fallback:
    stops pagination for an engine if page > 1 repeats >= 80% of prior page URLs.
    """
    if not query or not str(query).strip():
        return []
    eff_policy = _prepare_search_policy(policy, budget=budget, max_requests=max_requests)
    all_raw: List[Dict[str, str]] = []
    eff_pages = max(1, min(int(pages), 3))
    prev_bing_urls: set[str] = set()
    prev_ddg_urls: set[str] = set()
    bing_stopped = False
    ddg_stopped = False
    budget_hit = False

    try:
        for pg in range(1, eff_pages + 1):
            eff_policy.check_cancelled_or_expired()
            if pg == 1 and allow_paid_providers:
                for pfn in (search_brave, search_tavily, search_serper):
                    all_raw.extend(_filter_safe_results(pfn(query, max_results=max_results, policy=eff_policy), policy=eff_policy))
            if not bing_stopped:
                b_res = _filter_safe_results(search_bing(query, max_results=max_results, policy=eff_policy, page=pg), policy=eff_policy)
                b_urls = {_canonical_result_url(r["url"]) for r in b_res}
                if pg > 1 and b_urls and prev_bing_urls and (len(b_urls & prev_bing_urls) / len(b_urls)) >= 0.8:
                    bing_stopped = True
                else:
                    prev_bing_urls |= b_urls
                    all_raw.extend(b_res)
            if not ddg_stopped:
                d_res = _filter_safe_results(search_duckduckgo(query, max_results=max_results, policy=eff_policy, page=pg), policy=eff_policy)
                d_urls = {_canonical_result_url(r["url"]) for r in d_res}
                if pg > 1 and d_urls and prev_ddg_urls and (len(d_urls & prev_ddg_urls) / len(d_urls)) >= 0.8:
                    ddg_stopped = True
                else:
                    prev_ddg_urls |= d_urls
                    all_raw.extend(d_res)
    except BudgetExhaustedError:
        budget_hit = True

    relevant = dedupe_and_rank_results(all_raw, max_results=max_results, query=query, min_relevance=0.25)
    rejected_count = len(all_raw) - len(relevant)
    if (not budget_hit) and ((not relevant) or (len(relevant) < min(2, max_results) and rejected_count >= 2)):
        fallback_items: List[Dict[str, str]] = []
        news_q = _strip_search_modifiers(query)
        try:
            fallback_items.extend(_filter_safe_results(search_bing_news_rss(news_q, max_results=max_results, policy=eff_policy), policy=eff_policy))
            if _is_tech_or_startup_query(query):
                fallback_items.extend(_filter_safe_results(search_hn_algolia(news_q, max_results=max_results, policy=eff_policy), policy=eff_policy))
            if len(relevant) + len(fallback_items) < min(2, max_results):
                fallback_items.extend(_filter_safe_results(search_google_news_rss(news_q, max_results=max_results, policy=eff_policy), policy=eff_policy))
        except BudgetExhaustedError:
            pass
        relevant = dedupe_and_rank_results(all_raw + fallback_items, max_results=max_results, query=news_q, min_relevance=0.22)

    return relevant


def _apex_domain(host: str) -> str:
    """Return registrable apex domain preserving multi-label ccTLDs like .co.in or .ac.in."""
    parts = [p for p in (host or "").strip().lower().removeprefix("www.").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts) >= 3 and parts[-2] in ("co", "ac", "edu", "gov", "org", "net", "com") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def resolve_official_domain(
    company_name: str,
    search_results: Optional[List[Dict[str, str]]] = None,
    policy: Optional[NetworkPolicy] = None,
    geography: Optional[str] = None,
    *,
    run_web_search: bool = True,
    allow_paid_providers: bool = True,
    allow_educational_institutions: bool = False,
    budget: Optional[Any] = None,
    max_requests: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Positive-evidence official domain resolver.
    Returns resolution_status in {'confirmed', 'candidate', 'unresolved', 'conflicting'}.
    Never confirms directories, reference encyclopedias, news, or social profiles as official domains.
    Treats subdomains of the same apex domain consistently without false conflict verdicts.
    """
    eff_policy = (
        _prepare_search_policy(policy, budget=budget, max_requests=max_requests)
        if (policy is not None or budget is not None or max_requests is not None)
        else None
    )
    if eff_policy is not None:
        eff_policy.check_cancelled_or_expired()
    clean_name = " ".join((company_name or "").split()).strip()
    if not clean_name:
        return {
            "company_name": "",
            "candidate_url": "",
            "resolved_domain": None,
            "is_official_domain": False,
            "resolution_status": "unresolved",
            "domain_resolution_method": "unresolved",
            "source_class": "unknown_source",
            "positive_signals": [],
            "snippet": "",
            "search_engine": "",
            "rank": 0,
        }

    is_edu_target = allow_educational_institutions or any(
        w in clean_name.lower() for w in ("university", "college", "institute", "iit ", "iim ", "nit ", "academy", "school")
    )
    results = (
        search_results
        if search_results is not None
        else (
            search_web_live(
                f"{clean_name} official website",
                max_results=8,
                policy=eff_policy,
                allow_paid_providers=allow_paid_providers,
            )
            if run_web_search
            else []
        )
    )
    tokens = [
        t for t in re.findall(r"[a-z0-9]+", clean_name.lower())
        if len(t) >= 2 and t not in ("inc", "llc", "ltd", "corp", "pvt", "co", "limited", "private", "the", "and", "of", "for")
    ]
    core_tokens = [t for t in tokens if t not in ("ai", "io", "tech", "software", "solutions", "systems", "india", "global", "group", "labs", "services", "technologies")] or tokens
    geo_tokens = [g for g in re.findall(r"[a-z0-9]+", (geography or "").lower()) if len(g) >= 3]

    candidates: List[Dict[str, Any]] = []
    for rank, item in enumerate(results, 1):
        url = item.get("url", "")
        title = item.get("title", "")
        snippet = item.get("snippet", "")
        parsed = urllib.parse.urlsplit(url)
        host = parsed.netloc.lower().removeprefix("www.")
        if not host:
            continue

        src_class = classify_search_source(url, title, snippet)
        disallowed = {"social_profile", "business_directory", "marketplace", "educational_source", "news_source", "government_registry"}
        if not is_edu_target:
            disallowed.add("educational_institution")
        if src_class in disallowed:
            continue

        apex = _apex_domain(host)
        apex_label = apex.split(".")[0]
        pos_signals: List[str] = []
        score = 0.0

        exact_concat = "".join(tokens)
        core_concat = "".join(core_tokens)
        initials_full = "".join(t[0] for t in core_tokens if t)
        initials_abbrev = (core_tokens[0] + "".join(t[0] for t in core_tokens[1:] if t)) if len(core_tokens) >= 2 else ""
        if (exact_concat and exact_concat == apex_label) or (core_concat and core_concat == apex_label):
            score += 2.1
            pos_signals.append("exact_brand_domain_match")
        elif core_tokens and all(tok in apex_label for tok in core_tokens[:2]):
            score += 1.6
            pos_signals.append("all_brand_tokens_in_domain")
        elif core_tokens and any(tok in apex_label for tok in core_tokens if len(tok) >= 4):
            score += 0.9
            pos_signals.append("partial_brand_token_in_domain")
        elif (
            (len(initials_abbrev) >= 3 and apex_label == initials_abbrev)
            or (len(initials_full) >= 3 and apex_label == initials_full)
            or (len(core_tokens) == 1 and len(core_tokens[0]) == 3 and apex_label == core_tokens[0])
        ):
            score += 1.5
            pos_signals.append("brand_acronym_domain_match")

        if (parsed.path or "/") in ("", "/", "/index.html"):
            score += 0.45
            pos_signals.append("root_homepage_url")
        if apex == host:
            score += 0.15
            pos_signals.append("apex_host")
        if tokens and any(tok in title.lower() for tok in tokens):
            score += 0.35
            pos_signals.append("brand_in_title")
        if geo_tokens and any(gt in f"{title} {snippet}".lower() for gt in geo_tokens):
            score += 0.3
            pos_signals.append("geography_match")

        if pos_signals and any(
            sig in pos_signals
            for sig in ("exact_brand_domain_match", "all_brand_tokens_in_domain", "partial_brand_token_in_domain", "brand_acronym_domain_match")
        ):
            candidates.append({
                "company_name": clean_name,
                "candidate_url": url,
                "resolved_domain": host,
                "apex_domain": apex,
                "source_class": "official_company" if src_class == "educational_institution" else src_class,
                "positive_signals": pos_signals,
                "score": score,
                "snippet": snippet,
                "search_engine": item.get("engine", "web"),
                "rank": rank,
            })

    if not candidates and search_results is None and core_tokens:
        # Parallel direct brand-domain probe inheriting caller pool/cache/deadline/cancel
        slug = "".join(t for t in core_tokens if len(t) >= 2)[:24]
        if len(slug) >= 4:
            if eff_policy is not None:
                eff_policy.check_cancelled_or_expired()
                probe_pol = eff_policy.child(
                    connect_timeout=min(3.0, eff_policy.connect_timeout),
                    read_timeout=min(3.5, eff_policy.read_timeout),
                    max_response_bytes=min(300_000, eff_policy.max_response_bytes),
                    max_redirects=3,
                    max_retries=0,
                    respect_robots=False,
                )
            else:
                probe_pol = NetworkPolicy(connect_timeout=3.0, read_timeout=3.5, max_response_bytes=300_000, max_redirects=3, max_retries=0, respect_robots=False)

            def _probe_one(domain_cand: str) -> Optional[Dict[str, Any]]:
                probe_url = f"https://{domain_cand}/"
                resp = fetch_url_bytes(probe_url, policy=probe_pol, check_robots=False, raise_for_status=False)
                if 200 <= resp.status_code < 300 and resp.body:
                    final_u = normalize_url(resp.final_url or probe_url)
                    final_host = urllib.parse.urlsplit(final_u).netloc.lower().removeprefix("www.")
                    raw_t = resp.body[:25_000].decode("utf-8", errors="ignore")
                    t_m = re.search(r"<title[^>]*>(.*?)</title>", raw_t, re.I | re.S)
                    ptitle = html.unescape(re.sub(r"<[^>]+>", "", t_m.group(1)).strip()) if t_m else ""
                    s_cls = classify_search_source(final_u, ptitle, raw_t[:300])
                    if s_cls in ("business_directory", "marketplace", "educational_source", "news_source", "social_profile", "government_registry"):
                        return None
                    if s_cls == "educational_institution" and not is_edu_target:
                        return None
                    if any(tok in f"{ptitle} {raw_t[:5000]}".lower() for tok in core_tokens):
                        return {
                            "company_name": clean_name,
                            "candidate_url": final_u,
                            "resolved_domain": final_host,
                            "is_official_domain": True,
                            "resolution_status": "confirmed",
                            "domain_resolution_method": "exact_brand_domain_match+live_homepage_verified",
                            "source_class": "official_company",
                            "positive_signals": ["exact_brand_domain_match", "live_homepage_verified"],
                            "snippet": ptitle,
                            "search_engine": "Direct Domain Probe",
                            "rank": 1,
                        }
                return None

            domain_cands = [f"{slug}.com", f"www.{slug}.com", f"{slug}.in", f"{slug}.co.in", f"{slug}.io", f"{slug}.ai"]
            if is_edu_target:
                domain_cands = [f"{slug}.ac.in", f"{slug}.edu.in", f"{slug}.edu", f"{slug}.org"] + domain_cands[:2]
            rem_probe_reqs = eff_policy.remaining_requests() if eff_policy is not None else None
            if rem_probe_reqs is not None:
                if rem_probe_reqs <= 0:
                    domain_cands = []
                else:
                    domain_cands = domain_cands[: max(1, min(len(domain_cands), int(rem_probe_reqs)))]
            if domain_cands:
                ppool = ThreadPoolExecutor(max_workers=min(4, len(domain_cands)))
                try:
                    futs = [ppool.submit(_probe_one, dc) for dc in domain_cands]
                    for fut in as_completed(futs):
                        try:
                            hit = fut.result()
                            if hit is not None:
                                for pf in futs:
                                    pf.cancel()
                                return hit
                        except (CrawlCancelledError, BudgetExhaustedError):
                            for pf in futs:
                                pf.cancel()
                            raise
                        except Exception:
                            continue
                finally:
                    ppool.shutdown(wait=False, cancel_futures=True)

    if not candidates:
        return {
            "company_name": clean_name,
            "candidate_url": "",
            "resolved_domain": None,
            "is_official_domain": False,
            "resolution_status": "unresolved",
            "domain_resolution_method": "unresolved",
            "source_class": "unknown_source",
            "positive_signals": [],
            "snippet": "",
            "search_engine": "",
            "rank": 0,
        }

    candidates.sort(key=lambda c: c["score"], reverse=True)
    top = candidates[0]
    distinct_apex = [c for c in candidates[1:] if c["apex_domain"] != top["apex_domain"]]
    second = distinct_apex[0] if distinct_apex else None

    top_has_strong_brand = bool(
        {"exact_brand_domain_match", "all_brand_tokens_in_domain"} & set(top["positive_signals"])
    )
    second_has_strong_brand = bool(
        second and ({"exact_brand_domain_match", "all_brand_tokens_in_domain"} & set(second["positive_signals"]))
    )

    conflict = False
    if second is not None and abs(top["score"] - second["score"]) < 0.25:
        if top_has_strong_brand and second_has_strong_brand:
            conflict = True
        elif (not top_has_strong_brand) and top["score"] < 1.6:
            conflict = True

    top_sigs = set(top["positive_signals"])
    if conflict:
        status = "conflicting"
        is_official = False
    elif top["score"] >= 1.5 and (
        "exact_brand_domain_match" in top_sigs
        or "all_brand_tokens_in_domain" in top_sigs
        or ("brand_acronym_domain_match" in top_sigs and ("root_homepage_url" in top_sigs or "brand_in_title" in top_sigs))
        or ("partial_brand_token_in_domain" in top_sigs and "root_homepage_url" in top_sigs and "brand_in_title" in top_sigs)
    ):
        status = "confirmed"
        is_official = True
    else:
        status = "candidate"
        is_official = False

    return {
        "company_name": clean_name,
        "candidate_url": top["candidate_url"],
        "resolved_domain": top["resolved_domain"],
        "is_official_domain": is_official,
        "resolution_status": status,
        "domain_resolution_method": "+".join(top["positive_signals"]) if top["positive_signals"] else "search_rank",
        "source_class": top["source_class"],
        "positive_signals": top["positive_signals"],
        "snippet": top["snippet"],
        "search_engine": top["search_engine"],
        "rank": top["rank"],
    }


def discover_companies(
    *,
    industry: str = "",
    geography: str = "",
    company_name: str = "",
    products_services: str = "",
    goal: str = "",
    max_results: int = 10,
    policy: Optional[NetworkPolicy] = None,
    budget: Optional[Any] = None,
    max_requests: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Structured B2B company discovery with positive source filtering.
    Returns fewer valid companies rather than padding with dictionaries/directories.
    """
    eff_policy = (
        _prepare_search_policy(policy, budget=budget, max_requests=max_requests)
        if (policy is not None or budget is not None or max_requests is not None)
        else None
    )
    parts = [p.strip() for p in (company_name, industry, products_services, geography) if p and p.strip()]
    if not parts and goal:
        parts = [goal.strip()]
    base_query = " ".join(parts).strip()
    if not base_query:
        return {"query": "", "candidates": [], "filtered_out_count": 0, "status": "failed", "reason": "Empty discovery criteria"}

    queries = [f"{base_query} \"pvt ltd\" OR \"official\" OR \"contact\""]
    if company_name:
        queries.insert(0, f"{company_name} {geography}".strip())
    else:
        queries.append(f"{base_query} manufacturers suppliers official website")

    raw_hits: List[Dict[str, str]] = []
    for q in queries[:2]:
        try:
            raw_hits.extend(federated_search(q, max_results=max_results * 2, pages=1, policy=eff_policy))
        except BudgetExhaustedError:
            break

    deduped = dedupe_and_rank_results(raw_hits, max_results=max_results * 3)
    candidates: List[Dict[str, Any]] = []
    seen_domains: set[str] = set()
    filtered_out = 0

    for item in deduped:
        url = item.get("url", "")
        src_class = item.get("source_class") or classify_search_source(url, item.get("title", ""), item.get("snippet", ""))
        if src_class in ("educational_source", "irrelevant_result", "news_source", "social_profile", "government_registry"):
            filtered_out += 1
            continue

        # Extract likely company name from title before resolving
        raw_title = item.get("title", "")
        cand_name = re.split(r"\s*[|\-–—:]\s*", raw_title)[0].strip() or raw_title
        if src_class in ("business_directory", "marketplace"):
            # Directory pages are not official websites; record as directory lead reference if distinct
            filtered_out += 1
            continue

        host = urllib.parse.urlsplit(url).netloc.lower().removeprefix("www.")
        if not host or host in seen_domains:
            continue
        seen_domains.add(host)

        resolved = resolve_official_domain(cand_name, search_results=[item], policy=eff_policy, geography=geography)
        candidates.append({
            "candidate_name": cand_name,
            "candidate_url": url,
            "resolved_domain": host,
            "is_official_domain": resolved["is_official_domain"],
            "resolution_status": resolved["resolution_status"],
            "domain_resolution_method": resolved["domain_resolution_method"],
            "source_class": src_class,
            "snippet": item.get("snippet", ""),
            "engine": item.get("engines") or item.get("engine", "web"),
        })
        if len(candidates) >= max_results:
            break

    status = "complete" if candidates else "partial"
    return {
        "query": base_query,
        "queries_executed": queries[:2],
        "candidates": candidates,
        "filtered_out_count": filtered_out,
        "status": status,
        "reason": None if candidates else "No verified company candidates passed source filtering",
    }


if __name__ == "__main__":
    q = sys.argv[1] if len(sys.argv) > 1 else "latest AI developments 2026"
    res = search_web_live(q, max_results=5)
    print(json.dumps(res, indent=2, ensure_ascii=False))
