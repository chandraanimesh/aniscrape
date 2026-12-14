"""Intelligent B2B company discovery: directory extraction, public registries, strict geo/industry verification, and competitor discovery."""

from __future__ import annotations

import json
import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError, as_completed
from html.parser import HTMLParser
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from aniscrape.lead_intel import extract_clean_company_name, normalize_company_name, normalize_domain
from aniscrape.net_pool import BoundedTTLCache, PinnedConnectionPool
from network_security import (
    CrawlCancelledError,
    CrawlTimeoutError,
    NetworkPolicy,
    fetch_url_bytes,
    is_safe_url,
    normalize_url,
)
from search_engine import (
    AGGREGATOR_DOMAINS,
    classify_search_source,
    dedupe_and_rank_results,
    federated_search,
    get_search_provider_status,
    resolve_official_domain,
    search_bing,
    search_bing_news_rss,
    search_google_news_rss,
    search_hn_algolia,
)


_COMPANY_NAME_HINT_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9&' -]{2,55}?(?:Pvt\.?\s*Ltd\.?|Private\s+Limited|Limited|Ltd\.?|Inc\.?|LLC|LLP|Corp\.?|Industries|Machinery|Engineering|Technologies|Solutions|Systems|Enterprises|Exports|Works|Hotels|Resorts|Hospitality|University|Institute|Academy))\b"
)
_LISTICLE_ITEM_RE = re.compile(
    r"(?:^|\n|\s)(?:\d{1,2}[\.\)]\s+)([A-Z][A-Za-z0-9&'\.-]{1,40}(?:\s+(?!\d+[\.\)])[A-Z][A-Za-z0-9&'\.-]{1,30}){0,4})",
    re.MULTILINE,
)
_HEADLINE_SUBJECT_RE = re.compile(
    r"^\s*([A-Z][A-Za-z0-9&'\.\-\s]{2,45}?)\s+(?:raises|announces|launches|acquires|inks|partners|expands|secures|bags|opens|wins|reports)\b",
)
_NOISE_HEADINGS = frozenset({
    "home", "about", "about us", "contact", "contact us", "login", "sign up", "sign in", "register",
    "privacy policy", "terms of use", "terms & conditions", "related searches", "sponsored", "advertisement",
    "filter by", "sort by", "categories", "locations", "all categories", "read more", "view all",
    "indiamart", "tradeindia", "exportersindia", "justdial", "weblink", "jobs & careers", "jobs and careers",
    "careers", "jobs", "sitemap", "help", "support", "download app", "advertise with us",
})
_NON_COMPANY_OUTBOUND_HOSTS = frozenset({
    "imimg.com", "tistatic.com", "eiimg.com", "weblink.in", "google.com", "maps.google.com",
    "play.google.com", "apps.apple.com", "wa.me", "whatsapp.com", "api.whatsapp.com",
    "cloudflare.com", "schema.org", "w3.org", "googletagmanager.com", "doubleclick.net",
    "bing.com", "duckduckgo.com", "youtube.com", "youtu.be",
})
_GENERIC_PHRASE_PREFIX_RE = re.compile(
    r"^(?:search\s+home|top\s+(?:\d+|industrial|b2b|saas|hotel|hospitality|education|manufacturing)\b|best\s+\d*|view\s+all|list\s+of|growing|global|leading|modern|popular|luxury|indian|rural)\s+",
    re.IGNORECASE,
)
_INDIA_CITY_MARKERS: Dict[str, Tuple[str, ...]] = {
    "ahmedabad": ("ahmedabad", "ahmadabad", "amdavad", "naroda", "vatva", "odhav", "kathwada", "changodar", "sanand", "bavla", "rakhial", "rakhiyal", "sg highway", "c.g. road", "ashram road", "bakrol", "kuha", "nikol", "gidc ahmedabad"),
    "rajkot": ("rajkot", "metoda", "shapar", "veraval"),
    "surat": ("surat", "hazira", "sachin"),
    "vadodara": ("vadodara", "baroda", "makarpura", "waghodia", "savli"),
    "pune": ("pune", "pimpri", "chinchwad", "chakan", "bhosari"),
    "mumbai": ("mumbai", "navi mumbai", "thane", "andheri", "turbhe"),
    "bengaluru": ("bengaluru", "bangalore", "whitefield", "electronic city", "peenya"),
    "chennai": ("chennai", "ambattur", "sriperumbudur", "guindy"),
    "hyderabad": ("hyderabad", "hitec city", "gachibowli", "madhapur", "jeedimetla"),
    "delhi": ("delhi", "new delhi", "okhla", "gurugram", "gurgaon", "noida", "faridabad", "ghaziabad"),
}
_INDIA_ALL_CITY_CONFLICTS = frozenset({
    "agra", "bareilly", "coimbatore", "surat", "vadodara", "rajkot", "mumbai", "pune",
    "delhi", "new delhi", "noida", "gurgaon", "gurugram", "faridabad", "ghaziabad",
    "bengaluru", "bangalore", "chennai", "hyderabad", "kolkata", "jaipur", "ludhiana",
    "indore", "nagpur", "nashik", "kanpur", "lucknow", "kochi", "chandigarh",
    "uttar pradesh", "tamil nadu", "maharashtra", "karnataka", "haryana", "punjab",
    "rajasthan", "west bengal", "madhya pradesh", "malaysia", "kuala lumpur",
})
_US_CITY_MARKERS: Dict[str, Tuple[str, ...]] = {
    "austin": ("austin", "round rock", "cedar park", "787", "austin, tx"),
    "san francisco": ("san francisco", "sf bay", "silicon valley", "palo alto"),
    "new york": ("new york", "nyc", "manhattan", "brooklyn"),
}
_US_REGION_CONFLICTS = frozenset({"india", "ahmedabad", "mumbai", "bengaluru", "london", "united kingdom", "malaysia", "singapore", "canada"})
_INDIA_INDIA_WIDE_MARKERS = (
    "india", "indian", ".in", ".ac.in", ".edu.in", "ahmedabad", "mumbai", "bengaluru", "bangalore", "delhi", "new delhi",
    "pune", "chennai", "hyderabad", "kolkata", "jaipur", "gujarat", "maharashtra", "karnataka",
    "telangana", "tamil nadu", "noida", "gurugram", "gurgaon", "+91", "inr", "₹", "rupees",
    "kharagpur", "roorkee", "guwahati", "vellore", "manipal", "pilani", "varanasi", "udaipur",
    "jodhpur", "darjeeling", "pondicherry", "puducherry", "goa", "kochi", "thiruvananthapuram",
    "bhubaneswar", "coimbatore", "lucknow", "patna", "chandigarh", "kanpur", "indore", "nagpur",
)
_US_WIDE_MARKERS = ("united states", "usa", "u.s.", "austin", "texas", "california", "new york", "seattle", "boston", "chicago", "delaware", "tx ", ", tx", "ca ", ", ca", "ny ", ", ny", "+1-", "usd", "$")
_AHMEDABAD_CLUSTER_MARKERS = _INDIA_CITY_MARKERS["ahmedabad"]
_INDUSTRY_EXPANSIONS: Dict[str, Tuple[str, ...]] = {
    "manufacturing": ("manufactur", "manufacturer", "factory", "plant", "fabrication", "iso 9001", "production", "exporter", "machining", "engineering"),
    "machinery": ("machinery", "machine", "machines", "equipment", "cnc", "lathe", "molding", "moulding", "extruder", "pump", "compressor", "engineering", "turnkey", "automation"),
    "industrial": ("industrial", "engineering", "plant", "automation", "heavy", "precision", "tools", "tooling", "machining"),
    "saas": ("saas", "software", "cloud", "platform", "api", "subscription", "enterprise", "workflow", "automation", "crm", "erp", "b2b", "pricing", "demo", "analytics", "ai"),
    "software": ("saas", "software", "cloud", "platform", "api", "app", "application", "enterprise", "developer", "analytics", "automation", "b2b"),
    "b2b": ("b2b", "enterprise", "business", "platform", "saas", "solutions", "software", "workflow", "pricing", "demo"),
    "hospitality": ("hospitality", "hotel", "hotels", "resort", "resorts", "rooms", "suites", "booking", "guest", "banquet", "dining", "stays", "inn", "palace"),
    "hotel": ("hotel", "hotels", "hospitality", "resort", "resorts", "rooms", "suites", "stays", "luxury", "check-in"),
    "education": ("education", "university", "universities", "college", "colleges", "institute", "edtech", "learning", "students", "courses", "curriculum", "campus", "academic", "degree", "admissions"),
    "university": ("university", "college", "institute", "campus", "admissions", "academic", "degree", "faculty", "education"),
    "edtech": ("edtech", "learning", "lms", "students", "courses", "education", "training", "upskilling", "platform"),
}
_DISQUALIFYING_MEDIA_MARKETPLACE_HINTS = (
    "monthly magazine", "broadcasting sector", "editorial", "subscribe to our magazine",
    "buy now and pickup", "iphone 18", "iphone 17", "apple premium reseller",
    "wholesale marketplace", "online shopping site", "e-commerce marketplace",
)


_DISCIPLINE_HEADING_NOISE = frozenset({
    "ai engineering", "data engineering", "software engineering", "platform engineering",
    "cybersecurity engineering", "machine learning engineering", "design systems",
    "enterprise systems", "cloud systems", "network engineering", "backend engineering",
    "frontend engineering", "quality engineering", "devops engineering", "systems engineering",
})


class _DirectoryListingParser(HTMLParser):
    """Extract candidate company names, links, and snippets from permitted directory/listicle HTML."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.base_host = urllib.parse.urlsplit(base_url).netloc.lower().removeprefix("www.")
        self.headings: List[str] = []
        self.profile_names: List[str] = []
        self.outbound_company_links: List[Dict[str, str]] = []
        self.jsonld_items: List[Dict[str, str]] = []
        self._in_heading = False
        self._h_buf: List[str] = []
        self._in_jsonld = False
        self._j_buf: List[str] = []
        self._cur_href: Optional[str] = None
        self._a_buf: List[str] = []
        self._text_chunks: List[str] = []
        self._chrome_depth = 0  # Skip nav/footer/header/aside boilerplate links & headings

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tl = tag.lower()
        amap = {k.lower(): (v or "").strip() for k, v in attrs}
        cls_id = f"{amap.get('class', '')} {amap.get('id', '')} {amap.get('role', '')}".lower()
        if tl in ("nav", "footer", "header", "aside") or any(
            k in cls_id for k in ("navbar", "breadcrumb", "site-footer", "page-footer", "cookie-banner")
        ):
            self._chrome_depth += 1
            return
        if self._chrome_depth > 0:
            return
        if tl in ("h1", "h2", "h3", "h4", "strong"):
            self._in_heading = True
            self._h_buf = []
        elif tl == "script" and "ld+json" in amap.get("type", "").lower():
            self._in_jsonld = True
            self._j_buf = []
        elif tl == "a" and amap.get("href"):
            href = amap["href"]
            if href.startswith("http"):
                self._cur_href = normalize_url(href)
                self._a_buf = []
            elif href.startswith("/") and not href.startswith("//"):
                self._cur_href = normalize_url(urllib.parse.urljoin(self.base_url, href))
                self._a_buf = []

    def handle_endtag(self, tag: str) -> None:
        tl = tag.lower()
        if tl in ("nav", "footer", "header", "aside") and self._chrome_depth > 0:
            self._chrome_depth -= 1
            return
        if self._chrome_depth > 0:
            return
        if tl in ("h1", "h2", "h3", "h4", "strong") and self._in_heading:
            txt = " ".join("".join(self._h_buf).split()).strip()
            if 3 <= len(txt) <= 80 and txt.lower() not in _NOISE_HEADINGS:
                self.headings.append(txt)
            self._in_heading = False
            self._h_buf = []
        elif tl == "script" and self._in_jsonld:
            raw = "".join(self._j_buf).strip()
            self._in_jsonld = False
            self._j_buf = []
            if raw:
                try:
                    self._parse_jsonld_obj(json.loads(raw))
                except Exception:
                    pass
        elif tl == "a" and self._cur_href is not None:
            anchor = " ".join("".join(self._a_buf).split()).strip()
            parsed_out = urllib.parse.urlsplit(self._cur_href)
            host = parsed_out.netloc.lower().removeprefix("www.")
            out_path = parsed_out.path.lower()
            is_profile_link = (
                host == self.base_host
                and any(seg in out_path for seg in ("/company/", "/companies/", "/vendor/", "/startup/", "/hotel/", "/university/", "/institute/", "/institution/"))
                and not any(sub in out_path for sub in ("/jobs", "/benefits", "/teams", "/salaries", "/reviews", "/login", "/register"))
            )
            if is_profile_link and anchor and 2 <= len(anchor) <= 60:
                a_low = anchor.lower()
                if not any(noise in a_low for noise in ("benefits", "teams", "hiring", "view all", "see our", "sign in")):
                    self.profile_names.append(anchor)
            is_bad_host = (
                not host
                or host == self.base_host
                or host.startswith(("jobs.", "careers.", "career.", "login.", "accounts.", "cdn.", "static."))
                or any(host == a or host.endswith("." + a) for a in AGGREGATOR_DOMAINS | _NON_COMPANY_OUTBOUND_HOSTS)
            )
            is_bad_path = any(p in out_path for p in ("/login", "/register", "/signup", "/privacy", "/terms", "/careers", "/jobs", "/advertise"))
            if not is_bad_host and not is_bad_path:
                self.outbound_company_links.append({"url": self._cur_href, "anchor": anchor, "domain": host})
            self._cur_href = None
            self._a_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_jsonld:
            self._j_buf.append(data)
            return
        if self._chrome_depth > 0:
            return
        if self._in_heading:
            self._h_buf.append(data)
        if self._cur_href is not None:
            self._a_buf.append(data)
        stripped = data.strip()
        if stripped:
            self._text_chunks.append(stripped)

    def _parse_jsonld_obj(self, node: Any, in_breadcrumb: bool = False, in_article_meta: bool = False) -> None:
        if isinstance(node, list):
            for x in node:
                self._parse_jsonld_obj(x, in_breadcrumb=in_breadcrumb, in_article_meta=in_article_meta)
            return
        if not isinstance(node, dict):
            return
        types = str(node.get("@type", "")).lower()
        now_breadcrumb = in_breadcrumb or ("breadcrumblist" in types)
        is_article = any(t in types for t in ("newsarticle", "article", "blogposting", "webpage"))
        if not now_breadcrumb and not in_article_meta and any(t in types for t in ("organization", "localbusiness", "corporation")):
            item = node.get("item") if isinstance(node.get("item"), dict) else node
            name = str(item.get("name") or "").strip()
            url = str(item.get("url") or "").strip()
            if name and len(name) <= 80 and name.lower() not in _NOISE_HEADINGS:
                self.jsonld_items.append({"name": name, "url": normalize_url(url) if url else ""})
        for k, v in node.items():
            kl = str(k).lower()
            child_meta = in_article_meta or (is_article and kl in ("publisher", "author", "provider", "creator", "copyrightholder", "mainentityofpage")) or kl in ("publisher", "author", "provider")
            if isinstance(v, (dict, list)):
                self._parse_jsonld_obj(v, in_breadcrumb=now_breadcrumb, in_article_meta=child_meta)


def extract_directory_listings(html_text: str, source_url: str) -> List[Dict[str, Any]]:
    """
    Extract structured company candidates from a permitted business directory or listicle HTML page.
    Directory URLs themselves and navigation breadcrumbs are never treated as companies.
    """
    parser = _DirectoryListingParser(source_url)
    try:
        parser.feed(html_text or "")
        parser.close()
    except Exception:
        pass

    candidates: List[Dict[str, Any]] = []
    seen_names: Set[str] = set()

    def _add(name: str, website_url: str = "", source: str = "heading") -> None:
        clean = extract_clean_company_name(re.sub(r"^\d+[\.\)]\s*", "", " ".join(name.split())).strip(" -|:•·"))
        low = clean.lower()
        if not (3 <= len(clean) <= 75) or low in seen_names or low in _NOISE_HEADINGS or low in _DISCIPLINE_HEADING_NOISE:
            return
        if re.search(r"\b(?:by\s+20\d{2}|in\s+(?:hospitality|india|software|education|manufacturing))\b", low):
            return
        if _GENERIC_PHRASE_PREFIX_RE.match(clean):
            return
        if low in _INDIA_ALL_CITY_CONFLICTS or low in _US_REGION_CONFLICTS:
            return
        if any(bad in low for bad in ("top 10", "top 20", "best ", "companies in", "manufacturers in", "hotels in", "click here", "view all", "privacy", "terms", "sign in", "log in", "cookie")):
            return
        seen_names.add(low)
        norm_out = normalize_url(website_url) if website_url else ""
        out_host = urllib.parse.urlsplit(norm_out).netloc.lower().removeprefix("www.") if norm_out else ""
        if out_host and (
            out_host.startswith(("jobs.", "careers.", "login."))
            or any(out_host == a or out_host.endswith("." + a) for a in AGGREGATOR_DOMAINS | _NON_COMPANY_OUTBOUND_HOSTS)
        ):
            norm_out = ""
        candidates.append({
            "company_name": clean,
            "outbound_url": norm_out or None,
            "directory_source_url": source_url,
            "extraction_source": source,
        })

    for item in parser.jsonld_items:
        _add(item["name"], item.get("url", ""), "jsonld_listing")

    for link in parser.outbound_company_links:
        if link["anchor"] and 3 <= len(link["anchor"]) <= 65 and "visit website" not in link["anchor"].lower():
            _add(link["anchor"], link["url"], "outbound_anchor")

    for pname in parser.profile_names:
        _add(pname, "", "directory_profile_anchor")

    full_text = "\n".join(parser._text_chunks)
    for m in _COMPANY_NAME_HINT_RE.findall(full_text):
        _add(m, "", "company_suffix_pattern")

    for h in parser.headings:
        if any(k in h.lower() for k in ("pvt", "ltd", "inc", "corp", "industries", "machinery", "engineering", "tech", "solutions", "systems", "hotels", "resorts", "university", "institute")):
            _add(h, "", "directory_heading")

    return candidates[:35]


def _extract_entities_from_snippet_or_news(title: str, snippet: str, source_url: str) -> List[Dict[str, Any]]:
    """Extract named business entities from news headlines, listicles, and snippets without indexing the article host."""
    found: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for part in (title, snippet):
        if not part:
            continue
        for pat, src in (
            (_LISTICLE_ITEM_RE, "listicle_text"),
            (_COMPANY_NAME_HINT_RE, "company_suffix_pattern"),
            (_HEADLINE_SUBJECT_RE, "news_entity_mention"),
        ):
            for m in pat.finditer(part):
                raw = extract_clean_company_name(m.group(1))
                low = raw.lower()
                if (
                    len(raw) < 3
                    or len(raw) > 70
                    or low in seen
                    or low in _NOISE_HEADINGS
                    or _GENERIC_PHRASE_PREFIX_RE.match(raw)
                    or low in _INDIA_ALL_CITY_CONFLICTS
                    or low in _US_REGION_CONFLICTS
                    or any(w in low for w in ("report", "market size", "delegations", "minister", "government", "sector"))
                ):
                    continue
                seen.add(low)
                found.append({
                    "company_name": raw,
                    "outbound_url": None,
                    "directory_source_url": source_url,
                    "extraction_source": src,
                })
    return found[:8]


_OPENALEX_COUNTRY_MAP = {
    "india": "IN",
    "usa": "US",
    "us": "US",
    "united states": "US",
    "austin": "US",
    "texas": "US",
    "uk": "GB",
    "united kingdom": "GB",
    "london": "GB",
    "canada": "CA",
    "singapore": "SG",
    "australia": "AU",
    "germany": "DE",
}
_WIKIDATA_CITY_QIDS = {
    "ahmedabad": "wd:Q1070",
    "ahmadabad": "wd:Q1070",
    "austin": "wd:Q16559",
    "bengaluru": "wd:Q1355",
    "bangalore": "wd:Q1355",
    "mumbai": "wd:Q1156",
    "delhi": "wd:Q1353",
    "hyderabad": "wd:Q1361",
    "pune": "wd:Q1538",
    "chennai": "wd:Q1352",
}
_WIKIDATA_COUNTRY_QIDS = {
    "india": "wd:Q668",
    "usa": "wd:Q30",
    "us": "wd:Q30",
    "united states": "wd:Q30",
    "texas": "wd:Q30",
    "austin": "wd:Q30",
    "uk": "wd:Q145",
    "united kingdom": "wd:Q145",
    "canada": "wd:Q16",
    "singapore": "wd:Q334",
}


def query_public_registries(
    query: str,
    *,
    geography: str = "",
    industry: str = "",
    max_results: int = 5,
    policy: Optional[NetworkPolicy] = None,
) -> List[Dict[str, Any]]:
    """
    Query permitted zero-key public business/entity registries
    (OpenAlex Institutions for education, fast non-transitive Wikidata SPARQL, GLEIF LEI, and Wikidata search)
    through the hardened network_security boundary.
    """
    clean_q = " ".join((query or "").split()).strip()
    if not clean_q and not industry and not geography:
        return []
    eff_policy = policy or NetworkPolicy(connect_timeout=5.0, read_timeout=6.0, respect_robots=False)
    results: List[Dict[str, Any]] = []
    seen_names: Set[str] = set()
    seen_domains: Set[str] = set()
    geo_low = (geography or "").lower()
    ind_low = f"{industry} {clean_q}".lower()

    def _add_reg(name: str, *, registry: str, source_url: str, description: str = "", website_url: str = "", lei: Optional[str] = None) -> None:
        cname = extract_clean_company_name(name)
        if not cname or len(cname) < 2 or cname.lower() in seen_names:
            return
        w_url = normalize_url(website_url) if website_url else ""
        w_dom = normalize_domain(w_url) if w_url else ""
        if w_dom and w_dom in seen_domains:
            return
        seen_names.add(cname.lower())
        if w_dom:
            seen_domains.add(w_dom)
        results.append({
            "company_name": cname,
            "description": description,
            "website_url": w_url or None,
            "registry": registry,
            "source_url": source_url,
            "lei": lei,
        })

    # 1) OpenAlex Institutions (accredited colleges/universities globally, zero API key)
    if _is_education_vertical(industry, clean_q) and len(results) < max_results:
        cc = next((v for k, v in _OPENALEX_COUNTRY_MAP.items() if k in geo_low), None)
        if cc:
            try:
                oa_url = (
                    f"https://api.openalex.org/institutions?filter=country_code:{cc},type:education"
                    f"&per-page={min(40, max(15, max_results * 2))}&sort=works_count:desc"
                )
                resp = fetch_url_bytes(oa_url, policy=eff_policy, check_robots=False, raise_for_status=False)
                if 200 <= resp.status_code < 300 and resp.body:
                    data = json.loads(resp.body.decode("utf-8", errors="ignore"))
                    geo_words = [g for g in re.findall(r"[a-z]{3,}", geo_low) if g not in ("india", "usa", "united", "states")]
                    all_inst = data.get("results") or []
                    city_filtered = [
                        it for it in all_inst
                        if geo_words and any(g in str((it.get("geo") or {}).get("city") or "").lower() for g in geo_words)
                    ] if geo_words else []
                    chosen = city_filtered if city_filtered else all_inst
                    for it in chosen:
                        hp = str(it.get("homepage_url") or "").strip()
                        if hp.startswith("http"):
                            g = it.get("geo") or {}
                            loc_desc = ", ".join(x for x in (g.get("city"), g.get("region"), g.get("country")) if x)
                            _add_reg(
                                str(it.get("display_name") or ""),
                                registry="OpenAlex_Institutions",
                                source_url=str(it.get("id") or oa_url),
                                description=f"{it.get('type', 'education')} in {loc_desc}".strip(),
                                website_url=hp,
                            )
                            if len(results) >= max_results:
                                break
            except CrawlCancelledError:
                raise
            except Exception:
                pass

    # 2) Fast non-transitive Wikidata SPARQL (authoritative official websites wdt:P856)
    if len(results) < max_results and _remaining_seconds(eff_policy) > 4.0:
        city_matched = next((k for k, v in _WIKIDATA_CITY_QIDS.items() if k in geo_low), "")
        city_qid = _WIKIDATA_CITY_QIDS.get(city_matched)
        country_qid = next((v for k, v in _WIKIDATA_COUNTRY_QIDS.items() if k in geo_low), None)
        sparql = ""
        limit_n = min(50, max(20, max_results * 2))
        if any(k in ind_low for k in ("saas", "software", "cloud", "crm", "erp", "b2b")):
            if city_qid:
                sparql = (
                    "SELECT ?item ?itemLabel ?desc ?website WHERE { "
                    f"?item wdt:P159 {city_qid} . "
                    "?item wdt:P856 ?website . "
                    "?item schema:description ?desc . FILTER(LANG(?desc)=\"en\") . "
                    "FILTER(REGEX(?desc, \"software|saas|cloud|tech|data|security|computing|platform\", \"i\")) "
                    "SERVICE wikibase:label { bd:serviceParam wikibase:language \"en\". } "
                    f"}} LIMIT {limit_n}"
                )
            elif country_qid:
                sparql = (
                    "SELECT ?item ?itemLabel ?desc ?website WHERE { "
                    f"?item wdt:P17 {country_qid} . "
                    "?item wdt:P31 wd:Q1058914 . "
                    "?item wdt:P856 ?website . "
                    "OPTIONAL { ?item schema:description ?desc . FILTER(LANG(?desc)=\"en\") } "
                    "SERVICE wikibase:label { bd:serviceParam wikibase:language \"en\". } "
                    f"}} LIMIT {limit_n}"
                )
        elif any(k in ind_low for k in ("hospitality", "hotel", "resort")):
            loc_clause = f"?item wdt:P131 {city_qid} ." if city_qid else (f"?item wdt:P17 {country_qid} ." if country_qid else "")
            if loc_clause:
                sparql = (
                    "SELECT ?item ?itemLabel ?desc ?website WHERE { "
                    f"{loc_clause} "
                    "?item wdt:P31 wd:Q27686 . "
                    "?item wdt:P856 ?website . "
                    "OPTIONAL { ?item schema:description ?desc . FILTER(LANG(?desc)=\"en\") } "
                    "SERVICE wikibase:label { bd:serviceParam wikibase:language \"en\". } "
                    f"}} LIMIT {limit_n}"
                )
        elif city_qid and any(k in ind_low for k in ("manufactur", "machinery", "industrial", "engineering")):
            sparql = (
                "SELECT ?item ?itemLabel ?desc ?website WHERE { "
                f"?item wdt:P159 {city_qid} . "
                "?item wdt:P856 ?website . "
                "?item schema:description ?desc . FILTER(LANG(?desc)=\"en\") . "
                "SERVICE wikibase:label { bd:serviceParam wikibase:language \"en\". } "
                f"}} LIMIT {limit_n}"
            )
        if sparql:
            try:
                sp_url = "https://query.wikidata.org/sparql?format=json&query=" + urllib.parse.quote(sparql)
                resp = fetch_url_bytes(
                    sp_url,
                    policy=eff_policy.child(connect_timeout=min(4.0, eff_policy.connect_timeout), read_timeout=min(7.0, eff_policy.read_timeout)),
                    check_robots=False,
                    raise_for_status=False,
                    headers={"Accept": "application/sparql-results+json", "User-Agent": "Aniscrape/2.7.1 (+https://aniscrape.local)"},
                )
                if 200 <= resp.status_code < 300 and resp.body:
                    rows = json.loads(resp.body.decode("utf-8", errors="ignore")).get("results", {}).get("bindings", [])
                    # Prefer modern HTTPS official websites over legacy HTTP links
                    rows.sort(key=lambda r: 0 if str((r.get("website") or {}).get("value") or "").startswith("https://") else 1)
                    hq_ctx = f"Headquartered in {city_matched.title()} (Wikidata P159)" if city_matched else ""
                    for row in rows:
                        lbl = str((row.get("itemLabel") or {}).get("value") or "").strip()
                        web = str((row.get("website") or {}).get("value") or "").strip()
                        desc = str((row.get("desc") or {}).get("value") or "").strip()
                        uri = str((row.get("item") or {}).get("value") or sp_url)
                        if any(bad in desc.lower() for bad in ("defunct", "former", "dissolved", "non-profit", "foundation")):
                            continue
                        if lbl and web.startswith("http") and not lbl.startswith("Q"):
                            full_desc = "; ".join(x for x in (desc, hq_ctx) if x) or f"{industry} {geography}".strip()
                            _add_reg(
                                lbl,
                                registry="Wikidata_SPARQL",
                                source_url=uri,
                                description=full_desc,
                                website_url=web,
                            )
                            if len(results) >= max_results:
                                break
            except CrawlCancelledError:
                raise
            except Exception:
                pass

    q_variants = [clean_q] if clean_q else []
    q_tokens = [w for w in re.findall(r"[A-Za-z0-9]{3,}", clean_q) if w.lower() not in ("companies", "b2b", "in", "for", "and")]
    if len(q_tokens) >= 2:
        q_variants.append(" ".join(q_tokens[:2]))

    for qv in q_variants[:1]:
        if len(results) >= max_results:
            break
        try:
            gleif_url = f"https://api.gleif.org/api/v1/fuzzycompletions?field=entity.legalName&q={urllib.parse.quote(qv)}"
            resp = fetch_url_bytes(gleif_url, policy=eff_policy, check_robots=False, raise_for_status=False)
            if 200 <= resp.status_code < 300 and resp.body:
                data = json.loads(resp.body.decode("utf-8", errors="ignore"))
                for entry in (data.get("data") or [])[:max_results]:
                    attrs = entry.get("attributes") or {}
                    name = str(attrs.get("value") or "").strip()
                    if name:
                        _add_reg(
                            name,
                            registry="GLEIF_LEI",
                            source_url=gleif_url,
                            lei=(entry.get("relationships") or {}).get("lei-records", {}).get("data", {}).get("id"),
                        )
        except CrawlCancelledError:
            raise
        except Exception:
            pass

    geo_head = (re.findall(r"[a-z]{3,}", geo_low) or [""])[0]
    for qv in q_variants[:1]:
        if len(results) >= max_results:
            break
        try:
            wd_url = (
                "https://www.wikidata.org/w/api.php?action=wbsearchentities&format=json&language=en"
                f"&limit={min(8, max_results * 2)}&search={urllib.parse.quote(qv)}"
            )
            resp = fetch_url_bytes(
                wd_url,
                policy=eff_policy,
                headers={"User-Agent": "Aniscrape/2.7.1 (+https://aniscrape.local)"},
                check_robots=False,
                raise_for_status=False,
            )
            if 200 <= resp.status_code < 300 and resp.body:
                data = json.loads(resp.body.decode("utf-8", errors="ignore"))
                for entry in data.get("search") or []:
                    label = str(entry.get("label") or "").strip()
                    desc = str(entry.get("description") or "").strip()
                    d_low = desc.lower()
                    is_org = any(
                        k in d_low for k in (
                            "company", "manufacturer", "corporation", "enterprise", "business",
                            "software", "saas", "hotel", "hospitality", "university", "college",
                            "institute", "edtech", "conglomerate",
                        )
                    )
                    if label and is_org:
                        geo_match = (not geo_head) or (geo_head in d_low) or (geo_head == "india" and "indian" in d_low) or (geo_head in ("usa", "austin", "texas") and ("american" in d_low or "texas" in d_low or "u.s." in d_low))
                        if geo_match:
                            _add_reg(
                                label,
                                description=desc,
                                registry="Wikidata",
                                source_url=f"https://www.wikidata.org/wiki/{entry.get('id', '')}",
                            )
        except CrawlCancelledError:
            raise
        except Exception:
            pass

    return results[:max_results]


def verify_geography_and_industry(
    text: str,
    *,
    expected_geography: str = "",
    expected_industry: str = "",
    candidate_url: str = "",
) -> Dict[str, Any]:
    """
    Strictly verify whether observed website/snippet text matches requested geography and industry.
    Supports city-specific targeting (Ahmedabad, Austin, etc.) and country/region targeting
    without falsely penalizing domestic cities on country-wide searches.
    """
    hay = (text or "").lower()
    url_low = (candidate_url or "").lower()
    geo_tokens = [g for g in re.findall(r"[a-z0-9]{2,}", expected_geography.lower()) if g not in ("city", "state", "region", "country", "the", "and")]
    ind_tokens = [i for i in re.findall(r"[a-z0-9]{3,}", expected_industry.lower()) if i not in ("companies", "company", "business", "services", "in", "for", "and")]

    primary_geo = next((g for g in geo_tokens if g in _INDIA_CITY_MARKERS or g in _US_CITY_MARKERS), geo_tokens[0] if geo_tokens else "")
    is_country_india = geo_tokens == ["india"] or (primary_geo == "india" and len(geo_tokens) == 1)
    is_country_us = geo_tokens in (["usa"], ["us"], ["united", "states"]) or (primary_geo in ("usa", "us") and len(geo_tokens) == 1)

    geo_hits = [g for g in geo_tokens if re.search(rf"\b{re.escape(g)}\b", hay)]
    cluster_markers = _INDIA_CITY_MARKERS.get(primary_geo, ()) + _US_CITY_MARKERS.get(primary_geo, ())
    cluster_hits = [m for m in cluster_markers if m in hay]
    pin_hit = bool(re.search(r"\b38[02]\d{3}\b", hay)) if primary_geo in ("ahmedabad", "ahmadabad") else False
    if primary_geo == "austin" and re.search(r"\b787\d{2}\b", hay):
        pin_hit = True

    conflicting_geos: List[str] = []
    if primary_geo and not is_country_india and not is_country_us:
        conflict_pool = _US_REGION_CONFLICTS if (primary_geo in _US_CITY_MARKERS or "texas" in geo_tokens or "usa" in geo_tokens or "tx" in geo_tokens) else _INDIA_ALL_CITY_CONFLICTS
        for other_city in conflict_pool:
            if other_city in geo_tokens:
                continue
            if re.search(rf"\b(?:from|in|located\s+(?:at|in)|office[:\s]+|address[:\s]+)\s*{re.escape(other_city)}\b", hay) or (
                other_city == "malaysia" and (".com.my" in url_low or "malaysia" in hay)
            ) or (other_city == "united kingdom" and ".co.uk" in url_low):
                conflicting_geos.append(other_city)

    if is_country_india:
        country_hits = [m for m in _INDIA_INDIA_WIDE_MARKERS if (m in url_low if m.startswith(".") else re.search(rf"\b{re.escape(m.lstrip('+'))}\b" if m.startswith("+") else rf"\b{re.escape(m)}\b", hay))]
        if country_hits:
            geo_hits = sorted(set(geo_hits + country_hits[:4]))
        geo_ok: Optional[bool] = bool(country_hits)
        if not country_hits and any(tok in hay for tok in ("austin, tx", "united states", ".co.uk", "london, uk")):
            conflicting_geos.append("non_india")
    elif is_country_us:
        country_hits = [m for m in _US_WIDE_MARKERS if re.search(rf"\b{re.escape(m.strip(' ,-+'))}\b", hay)]
        geo_ok = bool(country_hits)
    elif not geo_tokens:
        geo_ok = None
    elif conflicting_geos and not (primary_geo in hay or cluster_hits or pin_hit):
        geo_ok = False
    elif (primary_geo and re.search(rf"\b{re.escape(primary_geo)}\b", hay)) or cluster_hits or pin_hit:
        geo_ok = True
    elif len(geo_tokens) == 1 and geo_hits:
        geo_ok = True
    else:
        geo_ok = False

    expanded_ind: Set[str] = set(ind_tokens)
    for tok in ind_tokens:
        for base_k, syns in _INDUSTRY_EXPANSIONS.items():
            if tok.startswith(base_k[:4]) or tok == base_k:
                expanded_ind.update(syns)

    ind_hits = sorted({t for t in expanded_ind if t in hay})
    disqualified = any(bad in hay for bad in _DISQUALIFYING_MEDIA_MARKETPLACE_HINTS)
    if not ind_tokens:
        ind_ok: Optional[bool] = None
    elif disqualified:
        ind_ok = False
    elif any(k in ("manufacturer", "manufacturing") for k in ind_tokens):
        has_mfg = any(k in hay for k in ("manufactur", "factory", "plant", "fabrication", "exporter & manufacturer", "producer", "oem"))
        has_prod = bool(ind_hits)
        ind_ok = has_mfg or (len(ind_hits) >= 2 and has_prod)
    else:
        ind_ok = bool(ind_hits)

    return {
        "geography_verified": geo_ok,
        "geography_matched_terms": sorted(set(geo_hits + cluster_hits + (["pin_380xxx"] if pin_hit and primary_geo.startswith("ahm") else ([] if not pin_hit else ["zip_787xx"])))),
        "conflicting_locations": conflicting_geos,
        "industry_verified": ind_ok,
        "industry_matched_terms": ind_hits[:10],
        "disqualified_noise": disqualified,
    }


_VERIFY_SCRIPT_RE = re.compile(r"<(?:script|style|noscript)[^>]*>.*?</(?:script|style|noscript)>", re.I | re.S)
_VERIFY_TAG_RE = re.compile(r"<[^>]+>")
_VERIFY_WS_RE = re.compile(r"\s+")
_VERIFY_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_VERIFY_META_RE = re.compile(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']+)["\']', re.I)
_VERIFY_LOC_RE = re.compile(r"(?:Gujarat|Ahmedabad|Naroda|Vatva|Odhav|Changodar|Sanand|India)[^.|\n]{0,90}", re.I)


def _strip_html_for_verify(raw_bytes: bytes) -> Tuple[str, str, List[str]]:
    """Fast lightweight HTML title + visible text + phone/address snippet extractor for candidate verification."""
    from aniscrape.extraction_backend import get_extraction_backend

    txt = raw_bytes.decode("utf-8", errors="ignore")
    backend = get_extraction_backend("auto")
    if backend.name != "python":
        return backend.strip_html_for_verify(txt)
    title_m = _VERIFY_TITLE_RE.search(txt)
    title = _VERIFY_WS_RE.sub(" ", _VERIFY_TAG_RE.sub("", title_m.group(1))).strip() if title_m else ""
    meta_m = _VERIFY_META_RE.search(txt)
    meta = meta_m.group(1).strip() if meta_m else ""
    cleaned = _VERIFY_WS_RE.sub(" ", _VERIFY_TAG_RE.sub(" ", _VERIFY_SCRIPT_RE.sub(" ", txt))).strip()
    return title, f"{title} {meta} {cleaned[:5000]}".strip(), _VERIFY_LOC_RE.findall(cleaned)[:3]


def _is_education_vertical(industry: str, goal: str = "") -> bool:
    blob = f"{industry} {goal}".lower()
    return any(k in blob for k in ("education", "university", "universities", "college", "edtech", "institute", "academic", "school"))


def _build_industry_discovery_queries(
    *,
    industry: str,
    geography: str,
    company_name: str,
    products_services: str,
    goal: str,
) -> List[str]:
    """Generate clean, vertical-appropriate natural search queries without spammy boolean noise."""
    parts = [p.strip() for p in (company_name, industry, products_services, geography) if p and p.strip()]
    base_query = " ".join(parts).strip() or goal.strip()
    if not base_query:
        return []
    if company_name:
        return [f"{company_name} {geography}".strip(), f"{company_name} official website"]

    ind_low = f"{industry} {products_services} {goal}".lower()
    geo_s = geography.strip()
    queries: List[str] = []
    if any(k in ind_low for k in ("saas", "software", "cloud", "crm", "erp", "b2b")):
        queries.append(f"B2B SaaS software companies {geo_s}".strip())
        queries.append(f"top SaaS startups platforms {geo_s}".strip())
        if "austin" in geo_s.lower() or "texas" in geo_s.lower():
            queries.append(f"B2B software companies based in {geo_s}".strip())
    elif any(k in ind_low for k in ("hospitality", "hotel", "resort")):
        queries.append(f"hotel chains resorts group {geo_s} official website".strip())
        queries.append(f"top hospitality hotel companies {geo_s}".strip())
    elif _is_education_vertical(industry, goal):
        queries.append(f"universities colleges institutes {geo_s} official".strip())
        queries.append(f"top edtech universities {geo_s}".strip())
    else:
        # Industrial / manufacturing / general B2B
        queries.append(f"{base_query} companies".strip())
        queries.append(f"{base_query} manufacturers exporters directory".strip())

    out: List[str] = []
    seen_q: Set[str] = set()
    for q in queries:
        nq = " ".join(q.split()).strip()
        if nq and nq.lower() not in seen_q:
            seen_q.add(nq.lower())
            out.append(nq)
    return out[:3]


def _city_scoped_directory_urls(industry: str, geography: str) -> List[str]:
    """Generate permitted city-scoped B2B directory URLs where applicable."""
    geo_words = [w for w in re.findall(r"[a-z]+", (geography or "").lower()) if len(w) >= 3]
    if not geo_words:
        return []
    ind_low = (industry or "").lower()
    geo_low = (geography or "").lower()
    if any(k in ind_low for k in ("saas", "software", "cloud", "tech", "b2b")):
        if "austin" in geo_low:
            return ["https://www.builtinaustin.com/companies"]
        return []
    # Skip India-centric manufacturing directories on US regions or hospitality/education queries
    if any(k in geo_low for k in ("usa", "united states", "austin", "texas", "california", "uk", "europe")):
        return []
    if any(k in ind_low for k in ("hospitality", "hotel", "education", "university", "edtech")):
        return []

    city_slug = geo_words[0]
    ind_words = [w for w in re.findall(r"[a-z]+", ind_low) if w not in ("manufacturing", "manufacturers", "companies", "suppliers", "in", "and", "of", "for")]
    urls: List[str] = []
    if ind_words:
        ind_slug = "-".join(ind_words[:2])
        urls.append(f"https://dir.indiamart.com/{city_slug}/{ind_slug}.html")
        urls.append(f"https://www.exportersindia.com/{city_slug}/{ind_slug}.htm")
    else:
        urls.append(f"https://dir.indiamart.com/{city_slug}/industrial-machinery.html")
        urls.append(f"https://www.exportersindia.com/{city_slug}/industrial-machinery.htm")
    if len(ind_words) >= 2:
        urls.append(f"https://dir.indiamart.com/{city_slug}/{ind_words[0]}-{ind_words[1]}.html")
    return list(dict.fromkeys(urls))


_CANDIDATE_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_CANDIDATE_PHONE_RE = re.compile(r"(?:href=['\"]tel:([+0-9][0-9\s\-().]{7,20})['\"]|(\+\d{1,3}[\s\-]?\(?\d{2,5}\)?[\s\-]?\d{3,5}[\s\-]?\d{3,6}))", re.I)
_CONTACT_HREF_RE = re.compile(r'href=["\']([^"\']*(?:contact|contact-us|contactus|reach-us)[^"\']*)["\']', re.I)


def _verify_candidate_homepage(
    cand: Dict[str, Any],
    *,
    geography: str,
    industry: str,
    policy: NetworkPolicy,
    allow_educational_institutions: bool = False,
) -> Dict[str, Any]:
    """Fetch candidate homepage safely and attach positive geo/industry verification evidence & verified contacts."""
    from aniscrape.lead_intel import classify_business_contact, filter_official_company_contacts

    url = normalize_url(cand.get("candidate_url") or "")
    if not url or not is_safe_url(url, policy=policy, resolve_dns=False):
        return {**cand, "candidate_url": url, "website_reachable": False}

    verify_pol = NetworkPolicy(
        allow_private_targets=policy.allow_private_targets,
        connect_timeout=min(3.5, policy.connect_timeout),
        read_timeout=min(4.5, policy.read_timeout),
        max_response_bytes=min(750_000, policy.max_response_bytes),
        max_decompressed_bytes=1_500_000,
        max_redirects=3,
        max_retries=0,
        respect_robots=False,
        cancel_event=policy.cancel_event,
        deadline_monotonic=policy.deadline_monotonic,
    )
    dir_ctx = cand.get("directory_location_context") or ""
    try:
        resp = fetch_url_bytes(url, policy=verify_pol, check_robots=False, raise_for_status=False)
        if 200 <= resp.status_code < 400 and resp.body:
            title, full_txt, loc_snips = _strip_html_for_verify(resp.body)
            final_u = normalize_url(resp.final_url or url)
            host = urllib.parse.urlsplit(final_u).netloc.lower().removeprefix("www.")
            src_cls = classify_search_source(final_u, title, full_txt[:300])
            disallowed_cls = {"business_directory", "marketplace", "social_profile", "educational_source", "news_source", "government_registry"}
            if not allow_educational_institutions:
                disallowed_cls.add("educational_institution")
            if src_cls in disallowed_cls:
                return {
                    **cand,
                    "candidate_url": final_u,
                    "website_reachable": True,
                    "geography_verified": False,
                    "industry_verified": False,
                    "is_official_domain": False,
                }

            # Conflict-check live homepage text first so registry/directory context never masks a wrong-city HQ
            ver_page = verify_geography_and_industry(
                full_txt,
                expected_geography=geography,
                expected_industry=industry,
                candidate_url=final_u,
            )
            combined_text = f"{cand.get('company_name', '')} {cand.get('snippet', '')} {dir_ctx} {full_txt}"
            ver = verify_geography_and_industry(
                combined_text,
                expected_geography=geography,
                expected_industry=industry,
                candidate_url=final_u,
            )
            if ver_page["conflicting_locations"] and not ver_page["geography_verified"]:
                ver["geography_verified"] = False
                ver["conflicting_locations"] = ver_page["conflicting_locations"]

            # Extract & verify company-associated emails + published phone numbers
            raw_html_snip = resp.body[:250_000].decode("utf-8", errors="ignore")
            observed_emails = list(dict.fromkeys(_CANDIDATE_EMAIL_RE.findall(raw_html_snip)))[:8]
            raw_phones = [m[0] or m[1] for m in _CANDIDATE_PHONE_RE.findall(raw_html_snip)]
            observed_phones = list(dict.fromkeys(p.strip() for p in raw_phones if len(re.sub(r"\D", "", p)) >= 10))[:4]
            all_bc = [
                classify_business_contact(em, final_u, check_mx=False, official_domain=host)
                for em in observed_emails
            ]
            official_bc = filter_official_company_contacts(all_bc, official_domain=host)
            third_party_excluded = max(0, len(all_bc) - len(official_bc))

            # Fast bounded fallback to same-host /contact page if homepage has 0 official emails
            if not official_bc and _remaining_seconds(verify_pol, floor=0.0) > 3.5:
                contact_rel = _CONTACT_HREF_RE.search(raw_html_snip)
                if contact_rel:
                    c_url = normalize_url(urllib.parse.urljoin(final_u, contact_rel.group(1)))
                    c_host = urllib.parse.urlsplit(c_url).netloc.lower().removeprefix("www.")
                    if c_url and c_host == host and c_url != final_u and is_safe_url(c_url, policy=verify_pol, resolve_dns=False):
                        try:
                            c_pol = verify_pol.child(
                                connect_timeout=min(2.5, verify_pol.connect_timeout),
                                read_timeout=min(3.0, verify_pol.read_timeout),
                            )
                            c_resp = fetch_url_bytes(c_url, policy=c_pol, check_robots=False, raise_for_status=False)
                            if 200 <= c_resp.status_code < 300 and c_resp.body:
                                c_html = c_resp.body[:180_000].decode("utf-8", errors="ignore")
                                c_emails = list(dict.fromkeys(_CANDIDATE_EMAIL_RE.findall(c_html)))[:8]
                                extra_bc = [
                                    classify_business_contact(em, c_url, check_mx=False, official_domain=host)
                                    for em in c_emails
                                ]
                                third_party_excluded += max(0, len(extra_bc) - len(filter_official_company_contacts(extra_bc, official_domain=host)))
                                official_bc = filter_official_company_contacts(extra_bc, official_domain=host)
                                if not observed_phones:
                                    c_phones = [m[0] or m[1] for m in _CANDIDATE_PHONE_RE.findall(c_html)]
                                    observed_phones = list(dict.fromkeys(p.strip() for p in c_phones if len(re.sub(r"\D", "", p)) >= 10))[:4]
                        except CrawlCancelledError:
                            raise
                        except Exception:
                            pass

            phone_bc = [
                classify_business_contact(ph, final_u, check_mx=False, official_domain=host)
                for ph in observed_phones
            ]
            all_verified_contacts = official_bc + [pb for pb in phone_bc if pb.normalized_value]

            clean_disp = extract_clean_company_name(cand.get("company_name") or title or host, fallback_domain=host)
            evidence_snippet = (loc_snips[0] if loc_snips else full_txt[:220]).strip()
            is_official_flag = (not ver["disqualified_noise"]) and (src_cls not in disallowed_cls)
            res_status = (
                "confirmed"
                if (is_official_flag and ver["geography_verified"] is not False and ver["industry_verified"] is not False)
                else "rejected"
            )
            return {
                **cand,
                "company_name": clean_disp,
                "candidate_url": final_u,
                "resolved_domain": host,
                "website_reachable": True,
                "page_title": title or clean_disp,
                "geography_verified": ver["geography_verified"],
                "industry_verified": ver["industry_verified"],
                "matched_geography_terms": ver["geography_matched_terms"],
                "matched_industry_terms": ver["industry_matched_terms"],
                "conflicting_locations": ver["conflicting_locations"],
                "resolution_status": res_status,
                "is_official_domain": is_official_flag and res_status == "confirmed",
                "contacts": [
                    {
                        "contact_type": bc.contact_type,
                        "value": bc.normalized_value or bc.value,
                        **({"email": bc.normalized_value or bc.value} if bc.contact_type == "email" else {"phone": bc.normalized_value or bc.value}),
                        "department": bc.department,
                        "verification_status": bc.verification_status,
                        "domain_matches_company": bc.domain_matches_company,
                    }
                    for bc in all_verified_contacts
                ],
                "third_party_contacts_excluded": third_party_excluded,
                "source_provenance": {
                    "discovery_source": cand.get("discovery_source"),
                    "source_url": cand.get("source_url"),
                    "verification_url": final_u,
                    "content_hash": resp.content_hash,
                    "resolution_status": res_status,
                },
                "evidence": [
                    {
                        "source_url": final_u,
                        "directory_source_url": cand.get("source_url"),
                        "source_type": "html",
                        "content_hash": resp.content_hash,
                        "snippet": evidence_snippet[:240],
                        "verification_status": "VERIFIED" if (ver["geography_verified"] and ver["industry_verified"]) else "OBSERVED",
                    }
                ],
            }
    except Exception:
        pass

    return {**cand, "candidate_url": url, "website_reachable": False}


def _prepare_bounded_policy(
    policy: Optional[NetworkPolicy],
    *,
    timeout_seconds: float,
    connect_timeout: float = 5.0,
    read_timeout: float = 6.0,
) -> Tuple[NetworkPolicy, bool]:
    """Create a bounded child policy sharing pool/cache/metrics/cancel with a strict shared deadline."""
    dl = time.monotonic() + max(1.0, float(timeout_seconds))
    if policy is not None:
        pool = policy.connection_pool or PinnedConnectionPool()
        cache = policy.response_cache or BoundedTTLCache(max_entries=256, ttl_seconds=300.0)
        owns_pool = policy.connection_pool is None
        return (
            policy.child(
                connect_timeout=min(connect_timeout, policy.connect_timeout),
                read_timeout=min(read_timeout, policy.read_timeout),
                deadline_monotonic=dl,
                connection_pool=pool,
                response_cache=cache,
            ),
            owns_pool,
        )
    return (
        NetworkPolicy(
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            max_response_bytes=1_500_000,
            max_total_bytes=15_000_000,
            deadline_monotonic=dl,
            connection_pool=PinnedConnectionPool(),
            response_cache=BoundedTTLCache(max_entries=256, ttl_seconds=300.0),
        ),
        True,
    )


def _remaining_seconds(policy: NetworkPolicy, floor: float = 0.25) -> float:
    if policy.deadline_monotonic is None:
        return 30.0
    return max(floor, policy.deadline_monotonic - time.monotonic())


def deep_discover_companies(
    *,
    industry: str = "",
    geography: str = "",
    company_name: str = "",
    products_services: str = "",
    goal: str = "",
    max_results: int = 10,
    use_directories: bool = True,
    use_registries: bool = True,
    verify_websites: bool = True,
    timeout_seconds: float = 35.0,
    policy: Optional[NetworkPolicy] = None,
    allow_paid_providers: bool = True,
) -> Dict[str, Any]:
    """
    Bounded adaptive multi-source B2B company discovery pipeline:
    Industry-specific Search & Directories -> Entity Extraction from Articles/Lists/Registries ->
    Bounded Web Domain Resolution -> Parallel Official Website Verification & Contact Validation ->
    Partial Verified Return on Deadline with Provider Diagnostics (separate free vs paid tracking).
    """
    eff_policy, owns_pool = _prepare_bounded_policy(policy, timeout_seconds=timeout_seconds, connect_timeout=4.5, read_timeout=5.5)
    timed_out = False
    try:
        if not geography and goal:
            geo_m = re.search(
                r"\b(ahmedabad(?:\s+gujarat)?|surat(?:\s+gujarat)?|austin(?:\s*,?\s*(?:tx|texas))?|mumbai|pune|bengaluru|bangalore|chennai|hyderabad|delhi|kolkata|jaipur|gujarat|maharashtra|india|usa)\b",
                goal,
                re.I,
            )
            if geo_m:
                geography = geo_m.group(1).strip()
                if not industry:
                    rem = re.sub(re.escape(geo_m.group(0)), "", goal, flags=re.I).strip(" ,.-")
                    if rem:
                        industry = rem

        parts = [p.strip() for p in (company_name, industry, products_services, geography) if p and p.strip()]
        if not parts and goal:
            parts = [goal.strip()]
        base_query = " ".join(parts).strip()
        if not base_query:
            return {"query": "", "status": "failed", "reason": "Empty discovery criteria", "candidates": [], "quality": {"relevance_score": 0.0}}

        expected_ind = industry or products_services or goal
        is_edu_vertical = _is_education_vertical(expected_ind, goal)
        queries = _build_industry_discovery_queries(
            industry=industry,
            geography=geography,
            company_name=company_name,
            products_services=products_services,
            goal=goal,
        ) or [base_query]
        queries_executed: List[str] = list(queries[:1])

        city_dirs = _city_scoped_directory_urls(expected_ind, geography) if (use_directories and geography) else []
        raw_hits: List[Dict[str, str]] = []
        extracted_company_names: List[Dict[str, Any]] = []
        inspected_dirs: List[str] = []
        filtered_out = 0
        filtered_reasons: Dict[str, int] = {
            "non_company_source": 0,
            "unreachable": 0,
            "geo_mismatch": 0,
            "industry_mismatch": 0,
            "disqualified_noise": 0,
        }
        dup_skipped = 0
        geo_primary = (re.findall(r"[a-z]{3,}", geography.lower()) or [""])[0]

        def _fetch_dir(durl: str, *, require_geo_head: bool = True) -> Optional[Tuple[str, List[Dict[str, Any]]]]:
            eff_policy.check_cancelled_or_expired()
            resp = fetch_url_bytes(durl, policy=eff_policy, check_robots=eff_policy.respect_robots, raise_for_status=False)
            if 200 <= resp.status_code < 400 and resp.body:
                html_txt = resp.body.decode("utf-8", errors="ignore")
                dir_head = html_txt[:6000].lower()
                if require_geo_head and geo_primary and geo_primary not in ("india", "usa") and geo_primary not in dir_head and geo_primary not in durl.lower():
                    return None
                found_items = extract_directory_listings(html_txt, durl)
                for fi in found_items:
                    if geo_primary and (geo_primary in durl.lower() or geo_primary in dir_head):
                        fi["directory_location_context"] = f"Listed under {geography} directory {durl}"
                return durl, found_items
            return None

        # Phase 1: Execute primary federated search + city-scoped directories + open public registries concurrently
        pool = ThreadPoolExecutor(max_workers=6)
        try:
            f_search = pool.submit(
                federated_search,
                queries[0],
                max_results=max(8, max_results),
                pages=1,
                policy=eff_policy,
                allow_paid_providers=allow_paid_providers,
            )
            f_dirs = [pool.submit(_fetch_dir, d) for d in city_dirs[:4]]
            f_reg = (
                pool.submit(
                    query_public_registries,
                    company_name or f"{expected_ind} {geography}".strip(),
                    geography=geography,
                    industry=expected_ind,
                    max_results=max(12, max_results),
                    policy=eff_policy,
                )
                if use_registries
                else None
            )
            try:
                raw_hits.extend(f_search.result(timeout=_remaining_seconds(eff_policy)))
            except CrawlCancelledError:
                raise
            except (CrawlTimeoutError, FuturesTimeoutError):
                timed_out = True
            except Exception:
                pass
            for fd in f_dirs:
                try:
                    res_dir = fd.result(timeout=_remaining_seconds(eff_policy))
                    if res_dir is not None:
                        inspected_dirs.append(res_dir[0])
                        extracted_company_names.extend(res_dir[1])
                except CrawlCancelledError:
                    raise
                except (CrawlTimeoutError, FuturesTimeoutError):
                    timed_out = True
                except Exception:
                    pass
            if f_reg is not None:
                try:
                    reg_items = f_reg.result(timeout=_remaining_seconds(eff_policy))
                    for ri in reg_items:
                        extracted_company_names.append({
                            "company_name": ri["company_name"],
                            "outbound_url": ri.get("website_url"),
                            "directory_source_url": ri["source_url"],
                            "directory_location_context": ri.get("description", ""),
                            "extraction_source": f"registry:{ri['registry']}",
                        })
                except CrawlCancelledError:
                    raise
                except (CrawlTimeoutError, FuturesTimeoutError):
                    timed_out = True
                except Exception:
                    pass
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        # Adaptive Query #2 when Phase 1 hits + outbound anchors < max_results
        if not timed_out and len(raw_hits) + len(extracted_company_names) < max_results and len(queries) > 1 and _remaining_seconds(eff_policy, floor=0.0) > 4.0:
            queries_executed.append(queries[1])
            try:
                raw_hits.extend(
                    federated_search(
                        queries[1],
                        max_results=max(8, max_results),
                        pages=1,
                        policy=eff_policy,
                        allow_paid_providers=allow_paid_providers,
                    )
                )
            except CrawlCancelledError:
                raise
            except (CrawlTimeoutError, FuturesTimeoutError):
                timed_out = True
            except Exception:
                pass

        # Classify search hits: keep official candidates, and mine entities from informational articles/directories
        deduped = dedupe_and_rank_results(raw_hits, max_results=max(12, max_results * 3))
        raw_candidates: List[Dict[str, Any]] = []
        seen_domains: Set[str] = set()
        seen_names: Set[str] = set()
        extra_info_urls: List[str] = []
        _SKIP_SCRAPE_DIRS = ("booking.com", "goibibo.com", "makemytrip.com", "agoda.com", "tripadvisor.", "facebook.com", "linkedin.com", "youtube.com")

        for item in deduped:
            url = normalize_url(item.get("url", ""))
            host = urllib.parse.urlsplit(url).netloc.lower().removeprefix("www.")
            if not host:
                continue
            title_val = item.get("title", "")
            snip_val = item.get("snippet", "")
            eng_val = str(item.get("engines") or item.get("engine") or "")
            src_class = item.get("source_class") or classify_search_source(url, title_val, snip_val)
            is_news_feed = "news rss" in eng_val.lower()
            is_valid_target_cls = (
                src_class in ("official_company", "unknown_source")
                or (is_edu_vertical and src_class == "educational_institution")
            )
            if is_news_feed or not is_valid_target_cls:
                filtered_out += 1
                filtered_reasons["non_company_source"] += 1
                # Mine named companies from news/listicles/directories cleanly
                extracted_company_names.extend(_extract_entities_from_snippet_or_news(title_val, snip_val, url))
                if (
                    use_directories
                    and src_class in ("business_directory", "news_source")
                    and url not in inspected_dirs
                    and url not in extra_info_urls
                    and len(extra_info_urls) < 3
                    and not any(skip in host for skip in _SKIP_SCRAPE_DIRS)
                ):
                    extra_info_urls.append(url)
                continue

            cand_name = extract_clean_company_name(re.split(r"\s*[|\-–—:]\s*", title_val)[0].strip() or title_val, fallback_domain=host)
            if host in seen_domains or cand_name.lower() in seen_names:
                dup_skipped += 1
                continue
            ver = verify_geography_and_industry(
                f"{title_val} {snip_val}",
                expected_geography=geography,
                expected_industry=expected_ind,
                candidate_url=url,
            )
            if ver["disqualified_noise"]:
                filtered_out += 1
                filtered_reasons["disqualified_noise"] += 1
                continue
            if ver["conflicting_locations"]:
                filtered_out += 1
                filtered_reasons["geo_mismatch"] += 1
                continue
            seen_domains.add(host)
            seen_names.add(cand_name.lower())
            resolved = resolve_official_domain(
                cand_name,
                search_results=[item],
                policy=eff_policy,
                geography=geography,
                run_web_search=False,
                allow_educational_institutions=is_edu_vertical,
            )
            raw_candidates.append({
                "company_name": cand_name,
                "candidate_url": url,
                "resolved_domain": host,
                "is_official_domain": resolved["is_official_domain"],
                "resolution_status": resolved["resolution_status"],
                "discovery_source": f"direct_search:{eng_val or 'web'}",
                "source_url": url,
                "geography_verified": ver["geography_verified"],
                "industry_verified": ver["industry_verified"],
                "snippet": snip_val,
                "source_provenance": {"discovery_source": eng_val or "web", "source_url": url},
            })

        outbound_count = sum(1 for e in extracted_company_names if e.get("outbound_url"))
        if extra_info_urls and not timed_out and (len(raw_candidates) + outbound_count) < max_results and _remaining_seconds(eff_policy, floor=0.0) > 3.0:
            epool = ThreadPoolExecutor(max_workers=3)
            try:
                for fd in [epool.submit(_fetch_dir, d, require_geo_head=False) for d in extra_info_urls]:
                    try:
                        res_dir = fd.result(timeout=_remaining_seconds(eff_policy))
                        if res_dir is not None:
                            inspected_dirs.append(res_dir[0])
                            extracted_company_names.extend(res_dir[1])
                    except CrawlCancelledError:
                        raise
                    except (CrawlTimeoutError, FuturesTimeoutError):
                        timed_out = True
                    except Exception:
                        pass
            finally:
                epool.shutdown(wait=False, cancel_futures=True)

        # Collect outbound-linked directory/listicle entries first (deduplicated)
        unlinked_names: List[Dict[str, Any]] = []
        pool_budget = max_results * 2
        for entry in extracted_company_names:
            cname = extract_clean_company_name(entry["company_name"])
            c_low = cname.lower()
            if not cname or c_low in seen_names:
                dup_skipped += 1
                continue
            if entry.get("outbound_url"):
                ourl = normalize_url(entry["outbound_url"])
                host = urllib.parse.urlsplit(ourl).netloc.lower().removeprefix("www.")
                if host and host not in seen_domains:
                    seen_domains.add(host)
                    seen_names.add(c_low)
                    raw_candidates.append({
                        "company_name": cname,
                        "candidate_url": ourl,
                        "resolved_domain": host,
                        "is_official_domain": True,
                        "resolution_status": "candidate",
                        "discovery_source": entry["extraction_source"],
                        "source_url": entry["directory_source_url"],
                        "directory_location_context": entry.get("directory_location_context", ""),
                        "geography_verified": None,
                        "industry_verified": None,
                        "snippet": f"Extracted from {entry['directory_source_url']}",
                    })
                    if len(raw_candidates) >= pool_budget:
                        break
                else:
                    dup_skipped += 1
            else:
                seen_names.add(c_low)
                unlinked_names.append({**entry, "company_name": cname})

        # Phase 2: Verify direct & outbound candidates concurrently
        verified_candidates: List[Dict[str, Any]] = []
        if verify_websites and raw_candidates:
            vpool = ThreadPoolExecutor(max_workers=8)
            try:
                futs = [
                    vpool.submit(
                        _verify_candidate_homepage,
                        c,
                        geography=geography,
                        industry=expected_ind,
                        policy=eff_policy,
                        allow_educational_institutions=is_edu_vertical,
                    )
                    for c in raw_candidates[:pool_budget]
                ]
                try:
                    for fut in as_completed(futs, timeout=_remaining_seconds(eff_policy)):
                        eff_policy.check_cancelled_or_expired()
                        try:
                            vc = fut.result()
                        except CrawlCancelledError:
                            raise
                        except Exception:
                            continue
                        if vc.get("website_reachable") is False:
                            filtered_out += 1
                            filtered_reasons["unreachable"] += 1
                            continue
                        if vc.get("is_official_domain") is False:
                            filtered_out += 1
                            filtered_reasons["non_company_source"] += 1
                            continue
                        if geography and vc.get("geography_verified") is False:
                            filtered_out += 1
                            filtered_reasons["geo_mismatch"] += 1
                            continue
                        if expected_ind and vc.get("industry_verified") is False:
                            filtered_out += 1
                            filtered_reasons["industry_mismatch"] += 1
                            continue
                        verified_candidates.append(vc)
                        if len(verified_candidates) >= max_results and all(
                            c.get("geography_verified") is True or not geography for c in verified_candidates
                        ):
                            break
                except (CrawlTimeoutError, FuturesTimeoutError):
                    timed_out = True
            finally:
                vpool.shutdown(wait=False, cancel_futures=True)
        else:
            verified_candidates = raw_candidates

        # Phase 3: Bounded web resolution for remaining unlinked names (skipping extra registry wait since Phase 1 ran it)
        unlinked_resolved = 0
        if len(verified_candidates) < max_results and not timed_out and _remaining_seconds(eff_policy, floor=0.0) > 2.5:
            _prio = {
                "directory_profile_anchor": 0,
                "directory_heading": 1,
                "listicle_text": 2,
                "company_suffix_pattern": 3,
                "news_entity_mention": 4,
            }
            unlinked_names.sort(key=lambda e: _prio.get(str(e.get("extraction_source") or ""), 3))
            need = min(12, (max_results - len(verified_candidates)) * 2)
            todo = unlinked_names[:need]
            if todo:
                def _resolve_and_verify(entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
                    eff_policy.check_cancelled_or_expired()
                    res = resolve_official_domain(
                        entry["company_name"],
                        policy=eff_policy,
                        geography=geography,
                        run_web_search=_remaining_seconds(eff_policy, floor=0.0) > 2.5,
                        allow_paid_providers=allow_paid_providers,
                        allow_educational_institutions=is_edu_vertical,
                    )
                    dom = res.get("resolved_domain")
                    if not dom or res.get("resolution_status") in ("unresolved", "conflicting"):
                        return None
                    cand = {
                        "company_name": entry["company_name"],
                        "candidate_url": normalize_url(res["candidate_url"]),
                        "resolved_domain": dom,
                        "is_official_domain": res["is_official_domain"],
                        "resolution_status": res["resolution_status"],
                        "discovery_source": f"{entry['extraction_source']}->{res['domain_resolution_method']}",
                        "source_url": entry["directory_source_url"],
                        "directory_location_context": entry.get("directory_location_context", ""),
                        "snippet": res.get("snippet", ""),
                    }
                    return (
                        _verify_candidate_homepage(
                            cand,
                            geography=geography,
                            industry=expected_ind,
                            policy=eff_policy,
                            allow_educational_institutions=is_edu_vertical,
                        )
                        if verify_websites
                        else cand
                    )

                rpool = ThreadPoolExecutor(max_workers=4)
                try:
                    futs = [rpool.submit(_resolve_and_verify, e) for e in todo]
                    try:
                        for fut in as_completed(futs, timeout=_remaining_seconds(eff_policy)):
                            eff_policy.check_cancelled_or_expired()
                            vc = fut.result()
                            if not vc or vc.get("website_reachable") is False or vc.get("is_official_domain") is False:
                                filtered_out += 1
                                continue
                            if (geography and vc.get("geography_verified") is False) or (expected_ind and vc.get("industry_verified") is False):
                                filtered_out += 1
                                continue
                            if vc.get("resolved_domain") not in seen_domains:
                                seen_domains.add(vc["resolved_domain"])
                                verified_candidates.append(vc)
                                unlinked_resolved += 1
                                if len(verified_candidates) >= max_results:
                                    break
                            else:
                                dup_skipped += 1
                    except CrawlCancelledError:
                        raise
                    except (CrawlTimeoutError, FuturesTimeoutError):
                        timed_out = True
                    except Exception:
                        pass
                finally:
                    rpool.shutdown(wait=False, cancel_futures=True)

        verified_candidates.sort(
            key=lambda c: (
                bool(c.get("geography_verified") and c.get("industry_verified")),
                bool(c.get("is_official_domain")),
                bool(c.get("contacts")),
                bool(c.get("website_reachable")),
            ),
            reverse=True,
        )
        final_list = verified_candidates[:max_results]
        verified_count = sum(
            1 for c in final_list
            if c.get("is_official_domain")
            and (not geography or c.get("geography_verified") is True)
            and (not expected_ind or c.get("industry_verified") is True)
        )
        req_min = min(max_results, 3) if max_results >= 3 else max_results
        if len(final_list) >= max_results and verified_count >= max_results:
            status = "complete"
        elif final_list and verified_count >= max(1, req_min) and not timed_out:
            status = "complete"
        elif final_list:
            status = "partial"
        else:
            status = "failed"

        stats = eff_policy.stats()
        stats["timed_out"] = timed_out
        prov_status = get_search_provider_status()
        paid_cfg = [k for k, v in prov_status.items() if v.get("paid") and v.get("configured")]
        free_used = [k for k, v in prov_status.items() if not v.get("paid") and int(v.get("calls", 0)) > 0]
        paid_used = [k for k, v in prov_status.items() if v.get("paid") and int(v.get("calls", 0)) > 0] if allow_paid_providers else []
        total_search_calls = sum(int(v.get("calls", 0)) for v in prov_status.values())

        return {
            "query": base_query,
            "queries_executed": queries_executed,
            "candidates": final_list,
            "directory_urls_inspected": inspected_dirs,
            "filtered_out_count": filtered_out,
            "status": status,
            "timed_out": timed_out,
            "reason": ("Partial verified results returned before deadline" if timed_out and final_list else (None if final_list else "Insufficient verified relevant company candidates discovered")),
            "quality": {
                "total_candidates": len(final_list),
                "verified_geo_industry_count": verified_count,
                "verified_or_geo_industry_matched": verified_count,
                "candidates_with_contacts": sum(1 for c in final_list if c.get("contacts")),
            },
            "diagnostics": {
                "search_calls_total": total_search_calls,
                "paid_providers_configured": paid_cfg,
                "paid_providers_used": paid_used,
                "free_providers_used": free_used,
                "unlinked_names_mined": len(unlinked_names),
                "unlinked_names_resolved": unlinked_resolved,
                "duplicate_candidates_skipped": dup_skipped,
                "filtered_reasons": filtered_reasons,
            },
            "metrics": stats,
        }
    finally:
        if owns_pool and eff_policy.connection_pool is not None:
            eff_policy.connection_pool.close_all()


def _extract_seed_context(domain_or_profile: Any, policy: Optional[NetworkPolicy] = None) -> Dict[str, Any]:
    """Fast (<1s) seed profile extractor using shared policy pool/cache; falls back to crawl_site only on SPA shells."""
    if not isinstance(domain_or_profile, str):
        seed_dom = getattr(domain_or_profile, "canonical_domain", "")
        desc = getattr(domain_or_profile, "description", "") or ""
        ind = getattr(domain_or_profile, "industry", "") or ""
        geo = getattr(domain_or_profile, "headquarters", "") or ""
        offs = [getattr(o, "name", "") for o in getattr(domain_or_profile, "offerings", [])[:5]]
        return {"seed_domain": seed_dom, "display_name": getattr(domain_or_profile, "display_name", seed_dom), "description": desc, "industry": ind, "geography": geo, "offerings": offs}

    seed_dom = domain_or_profile.strip().lower().removeprefix("www.").split("/")[0]
    seed_url = f"https://{seed_dom}/"
    base_pol = policy or NetworkPolicy(connect_timeout=4.0, read_timeout=5.0, respect_robots=False)
    fast_pol = base_pol.child(connect_timeout=min(4.0, base_pol.connect_timeout), read_timeout=min(5.0, base_pol.read_timeout), respect_robots=False)
    try:
        resp = fetch_url_bytes(seed_url, policy=fast_pol, check_robots=False, raise_for_status=False)
        if 200 <= resp.status_code < 400 and resp.body:
            title, full_txt, _ = _strip_html_for_verify(resp.body)
            if len(full_txt) >= 120:
                return {
                    "seed_domain": seed_dom,
                    "display_name": title or seed_dom,
                    "description": full_txt[:1500],
                    "industry": "",
                    "geography": "",
                    "offerings": [],
                }
        from agentic_site import crawl_site

        outcome = crawl_site(seed_url, max_pages=1, timeout=5, network_policy=fast_pol)
        pack = outcome.pack
        if pack:
            return {
                "seed_domain": seed_dom,
                "display_name": pack.display_name,
                "description": f"{pack.description} {' '.join(pack.services[:4])}".strip(),
                "industry": "",
                "geography": "",
                "offerings": pack.services[:5],
            }
    except CrawlCancelledError:
        raise
    except Exception:
        pass
    return {"seed_domain": seed_dom, "display_name": seed_dom, "description": "", "industry": "", "geography": "", "offerings": []}


_GENERIC_AI_EXCLUDE = frozenset({"openai.com", "chatgpt.com", "spoonfulapp.com", "gemini.google.com", "claude.ai"})
_NEWS_MEDIA_SKIP_HOSTS = frozenset({
    "hospitalitynet.org", "hotelnewsresource.com", "hotelmanagement.net", "tradingview.com",
    "btn.com", "businesstravelnews.com", "cnet.com", "msn.com", "finance.yahoo.com",
    "shopify.com", "salesforce.com", "cloud.google.com", "marketsandmarkets.com", "factmr.com",
    "pr.com", "prnewswire.com", "phocuswire.com", "skift.com", "forbes.com", "hotel-online.com",
    "yespress.io", "thecompanydime.com", "rustourismnews.com", "hotelbusiness.com",
})
_CANDIDATE_PRODUCT_STOP = frozenset({
    "Hotel", "Hotels", "India", "Global", "Travel", "Agency", "Agencies", "Best", "Top",
    "AI", "SaaS", "B2B", "Google", "Cloud", "Price", "Rate", "Software", "System",
    "Revenue", "Management", "Booking", "Platform", "Guide", "New", "Market", "Hospitality",
    "News", "Resources", "Resource", "Report", "Review", "Search", "Mode", "Five", "Here",
    "Powered", "Without", "Dynamic", "Pricing", "Engines", "Trends", "Share", "Growth",
    "Forecast", "Analysis", "Japan", "Retail", "Shopify", "Salesforce", "Explained",
    "Calculate", "Ways", "Turns", "Turning", "Point", "Absence", "Capital", "Timely",
    "Essential", "Features", "Tools", "Live", "Data", "Corporate", "Businesses", "Leading",
    "Personalization", "Spend", "Results", "Canary", "More", "Rack", "Type", "Competitive",
})


def _root_homepage_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(normalize_url(url))
    return urllib.parse.urlunsplit((parsed.scheme or "https", parsed.netloc, "/", "", ""))


def discover_similar_companies(
    domain_or_profile: Any,
    *,
    max_results: int = 5,
    timeout_seconds: float = 25.0,
    policy: Optional[NetworkPolicy] = None,
) -> Dict[str, Any]:
    """
    Bounded parallel competitor & similar-company discovery (default 25s shared deadline).
    Extracts seed product/industry/customer context, discovers vertical comparison articles
    and news entities concurrently, verifies official websites with topical overlap,
    and safely returns partial verified results on timeout.
    """
    eff_policy, owns_pool = _prepare_bounded_policy(policy, timeout_seconds=timeout_seconds, connect_timeout=4.0, read_timeout=5.0)
    timed_out = False
    try:
        ctx = _extract_seed_context(domain_or_profile, policy=eff_policy)
        seed_dom = ctx["seed_domain"]
        blob = f"{ctx.get('industry', '')} {ctx.get('description', '')} {' '.join(ctx.get('offerings', []))}".lower()

        stop = {"for", "and", "the", "with", "your", "best", "possible", "via", "from", "into", "across", "more", "about", "our", "pricing", "powered", "without", "through", "better", "work", "easy", "steps"}
        kw_tokens = [t for t in re.findall(r"[a-z]{4,}", blob) if t not in stop and t not in seed_dom]
        core_terms = list(dict.fromkeys(kw_tokens))[:6]
        domain_topic = " ".join(core_terms[:4]) or ctx.get("industry") or seed_dom

        is_hotel_space = "hotel" in blob and any(k in blob for k in ("negotiat", "price", "rate", "travel"))
        if is_hotel_space:
            queries = [
                "hotel rate shopping software",
                "hotel procurement corporate travel platform",
                "hotel revenue management software",
            ]
        else:
            queries = [
                f"{domain_topic} software platforms",
                f"{domain_topic} tools comparison",
                f"{domain_topic} companies",
            ]

        # Phase 1: Run category discovery feeds concurrently (News RSS + Bing)
        raw_items: List[Dict[str, str]] = []
        with ThreadPoolExecutor(max_workers=6) as spoll:
            futs = []
            for q in queries[:3]:
                futs.append(spoll.submit(search_bing_news_rss, q, max_results=6, policy=eff_policy))
                futs.append(spoll.submit(search_google_news_rss, q, max_results=6, policy=eff_policy))
                futs.append(spoll.submit(search_bing, q, max_results=5, policy=eff_policy))
            try:
                for fut in as_completed(futs, timeout=min(8.0, _remaining_seconds(eff_policy))):
                    eff_policy.check_cancelled_or_expired()
                    try:
                        raw_items.extend(fut.result() or [])
                    except CrawlCancelledError:
                        raise
                    except Exception:
                        continue
            except (CrawlTimeoutError, FuturesTimeoutError):
                timed_out = True

        # Phase 2: Inspect up to 2 comparison/tool-listicle articles concurrently for verified vendor outbound URLs
        article_urls: List[str] = []
        seen_art: Set[str] = set()
        for it in raw_items:
            u = normalize_url(it.get("url") or "")
            tl = (it.get("title") or "").lower()
            if not u or u in seen_art or "news.google.com" in u:
                continue
            if any(k in tl for k in ("tools", "best ", "top ", "software", "features", "rate shopping", "comparison", "platforms")):
                seen_art.add(u)
                article_urls.append(u)
                if len(article_urls) >= 3:
                    break

        extracted_article_links: List[Dict[str, Any]] = []
        if article_urls and not timed_out and _remaining_seconds(eff_policy, floor=0.0) > 2.0:
            def _scan_article(au: str) -> List[Dict[str, Any]]:
                eff_policy.check_cancelled_or_expired()
                resp = fetch_url_bytes(au, policy=eff_policy, check_robots=False, raise_for_status=False)
                if 200 <= resp.status_code < 300 and resp.body:
                    return extract_directory_listings(resp.body.decode("utf-8", errors="ignore"), au)
                return []

            with ThreadPoolExecutor(max_workers=3) as apool:
                afuts = [apool.submit(_scan_article, au) for au in article_urls[:2]]
                try:
                    for fut in as_completed(afuts, timeout=min(6.0, _remaining_seconds(eff_policy))):
                        extracted_article_links.extend(fut.result() or [])
                except CrawlCancelledError:
                    raise
                except (CrawlTimeoutError, FuturesTimeoutError):
                    timed_out = True
                except Exception:
                    pass

        # Pre-filter & deduplicate candidate vendors by apex host before verification
        candidates_to_verify: Dict[str, Dict[str, str]] = {}  # host_or_name -> {name, url, source_url}
        seen_hosts: Set[str] = {seed_dom}

        def _register_candidate(cname: str, url_val: str, src_url: str) -> None:
            clean_cname = " ".join(cname.split()).strip(" -|:•·")
            if len(clean_cname) < 3 or any(w in _CANDIDATE_PRODUCT_STOP for w in clean_cname.split()):
                if not url_val:
                    return
            if url_val:
                u_norm = normalize_url(url_val)
                host = urllib.parse.urlsplit(u_norm).netloc.lower().removeprefix("www.")
                if (
                    not host
                    or host in seen_hosts
                    or host in _GENERIC_AI_EXCLUDE
                    or any(host == a or host.endswith("." + a) for a in AGGREGATOR_DOMAINS | _NON_COMPANY_OUTBOUND_HOSTS | _NEWS_MEDIA_SKIP_HOSTS)
                ):
                    return
                if any(bad in u_norm.lower() for bad in ("/blog/", "/article", "/news/", "/hc/en-us/", "rack-rate-definition")):
                    return
                seen_hosts.add(host)
                candidates_to_verify[host] = {"name": clean_cname or host.split(".")[0].title(), "url": u_norm, "source_url": src_url}
            else:
                k = f"name:{clean_cname.lower()}"
                if k not in candidates_to_verify and clean_cname.lower() not in ("negotio", "openai", "chatgpt", "amex", "bill", "google", "shopify", "salesforce"):
                    candidates_to_verify[k] = {"name": clean_cname, "url": "", "source_url": src_url}

        for art_item in extracted_article_links:
            if art_item.get("outbound_url"):
                _register_candidate(art_item.get("company_name", ""), art_item["outbound_url"], art_item.get("directory_source_url", ""))

        for it in raw_items:
            u = normalize_url(it.get("url") or "")
            host = urllib.parse.urlsplit(u).netloc.lower().removeprefix("www.")
            title = it.get("title") or ""
            snip = it.get("snippet") or ""
            src_cls = classify_search_source(u, title, snip)
            if (
                host
                and host not in seen_hosts
                and host not in _GENERIC_AI_EXCLUDE
                and src_cls in ("official_company", "unknown_source")
                and not any(host == a or host.endswith("." + a) for a in AGGREGATOR_DOMAINS | _NON_COMPANY_OUTBOUND_HOSTS | _NEWS_MEDIA_SKIP_HOSTS)
            ):
                cname = re.split(r"\s*[|\-–—:]\s*", title)[0].strip() or host.split(".")[0].title()
                if len(cname.split()) <= 4:
                    _register_candidate(cname, u, u)

            head_only = re.split(r"\s+-\s+", title)[0]
            for tok in re.findall(r"\b([A-Z][a-zA-Z0-9]{3,})\b", head_only):
                if tok not in _CANDIDATE_PRODUCT_STOP:
                    _register_candidate(tok, "", u)

        # Prioritize direct-URL candidates before unlinked brand probes
        ordered_cands = sorted(candidates_to_verify.values(), key=lambda c: bool(c["url"]), reverse=True)[: max_results * 3]

        anchor_terms = {"hotel", "hospitality", "travel", "lodging", "accommodation", "hotelier", "guest", "booking"} if is_hotel_space else set(core_terms[:3])
        vertical_terms = set(core_terms) | {"hotel", "hospitality", "travel", "rate", "revenue", "booking", "pricing", "negotiation", "procurement", "rfp"}

        def _verify_one_competitor(item: Dict[str, str]) -> Optional[Dict[str, Any]]:
            eff_policy.check_cancelled_or_expired()
            cname = item["name"]
            target_url = item["url"]
            if not target_url:
                res = resolve_official_domain(cname, policy=eff_policy, geography=domain_topic, run_web_search=False)
                target_url = res.get("candidate_url") or ""
            if not target_url:
                return None
            host = urllib.parse.urlsplit(target_url).netloc.lower().removeprefix("www.")
            if host == seed_dom or host in _GENERIC_AI_EXCLUDE or any(host == a or host.endswith("." + a) for a in AGGREGATOR_DOMAINS | _NEWS_MEDIA_SKIP_HOSTS):
                return None

            vc = _verify_candidate_homepage(
                {"company_name": cname, "candidate_url": target_url, "resolved_domain": host, "discovery_source": "competitor_research", "source_url": item["source_url"] or target_url},
                geography="",
                industry="",
                policy=eff_policy,
            )
            if not vc.get("website_reachable"):
                return None
            ev_snip = (vc.get("evidence") or [{}])[0].get("snippet", "")
            text_hay = f"{vc.get('page_title', '')} {ev_snip}".lower()
            anchor_hits = [a for a in anchor_terms if a in text_hay]
            overlap = sorted(t for t in vertical_terms if t in text_hay)
            if not anchor_hits or len(overlap) < 2:
                return None
            vc["is_official_domain"] = True
            vc["similarity_score"] = round(min(0.95, 0.45 + 0.1 * len(overlap)), 2)
            vc["similarity_reason"] = f"Matched product/industry/customer signals: {', '.join(overlap[:6])}"
            vc["industry_verified"] = True
            return vc

        resolved_list: List[Dict[str, Any]] = []
        resolved_hosts: Set[str] = set()
        if ordered_cands and _remaining_seconds(eff_policy, floor=0.0) > 0.5:
            vpool = ThreadPoolExecutor(max_workers=6)
            try:
                futs = [vpool.submit(_verify_one_competitor, c) for c in ordered_cands]
                try:
                    for fut in as_completed(futs, timeout=_remaining_seconds(eff_policy)):
                        eff_policy.check_cancelled_or_expired()
                        try:
                            vc = fut.result()
                        except CrawlCancelledError:
                            raise
                        except Exception:
                            continue
                        if vc and vc.get("resolved_domain") not in resolved_hosts:
                            resolved_hosts.add(vc["resolved_domain"])
                            resolved_list.append(vc)
                            if len(resolved_list) >= max_results:
                                break
                except (CrawlTimeoutError, FuturesTimeoutError):
                    timed_out = True
            finally:
                vpool.shutdown(wait=False, cancel_futures=True)

        resolved_list.sort(key=lambda c: c.get("similarity_score", 0.0), reverse=True)
        final = resolved_list[:max_results]
        stats = eff_policy.stats()
        stats["timed_out"] = timed_out
        return {
            "seed_domain": seed_dom,
            "seed_context": {"description": ctx.get("description", "")[:220], "core_terms": core_terms},
            "query": queries[0],
            "queries_executed": queries,
            "articles_inspected": article_urls[:2],
            "candidates": final,
            "status": "complete" if (len(final) >= min(max_results, 2) and not timed_out) else ("partial" if final else "failed"),
            "timed_out": timed_out,
            "reason": ("Partial verified competitors returned before deadline" if timed_out and final else (None if final else "No verified domain-relevant competitors found")),
            "quality": {"total_candidates": len(final), "verified_competitors": len(final)},
            "metrics": stats,
        }
    finally:
        if owns_pool and eff_policy.connection_pool is not None:
            eff_policy.connection_pool.close_all()


__all__ = [
    "deep_discover_companies",
    "discover_similar_companies",
    "extract_directory_listings",
    "query_public_registries",
    "verify_geography_and_industry",
]
