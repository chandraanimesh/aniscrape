"""DOM intelligence: site/page role classification, repeated structure detection, link-preserving extraction, and pagination stop/guardrail logic."""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from collections import Counter
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple


SITE_ROLES = (
    "official_company",
    "directory",
    "news_article",
    "registry",
    "product_listing",
    "documentation",
    "search_results",
    "dynamic_application",
    "unknown",
)

AGGREGATOR_ROLES = frozenset({"directory", "news_article", "registry", "search_results"})

_KNOWN_DIRECTORY_DOMAINS = (
    "ycombinator.com",
    "clutch.co",
    "g2.com",
    "capterra.com",
    "crunchbase.com",
    "producthunt.com",
    "indiamart.com",
    "tradeindia.com",
    "justdial.com",
    "thomasnet.com",
    "kompass.com",
    "angel.co",
    "wellfound.com",
)
_KNOWN_NEWS_DOMAINS = (
    "techcrunch.com",
    "inc42.com",
    "yourstory.com",
    "entrackr.com",
    "forbes.com",
    "reuters.com",
    "bloomberg.com",
    "economictimes.indiatimes.com",
    "livemint.com",
    "venturebeat.com",
)
_KNOWN_REGISTRY_DOMAINS = (
    "sec.gov",
    "zaubacorp.com",
    "tofler.in",
    "mca.gov.in",
    "opencorporates.com",
    "companieshouse.gov.uk",
)
_KNOWN_SEARCH_DOMAINS = ("google.com", "bing.com", "duckduckgo.com", "search.brave.com")

_IRRELEVANT_NAV_PATTERNS = re.compile(
    r"/(?:login|signin|sign-in|signup|sign-up|register|logout|cart|checkout|privacy|terms|cookie|advertise|ads|sponsor|unsubscribe)\b",
    re.I,
)
_IRRELEVANT_LABEL_PATTERNS = re.compile(
    r"^(?:log\s*in|sign\s*in|sign\s*up|register|subscribe|privacy\s*policy|terms\s*of\s*service|cookie\s*settings|advertise)$",
    re.I,
)
_CAPTCHA_OR_BLOCK_RE = re.compile(
    r"(?:cf-turnstile|g-recaptcha|h-captcha|hcaptcha|recaptcha|checking your browser|just a moment|"
    r"access denied|you have been blocked|verify you are human|captcha)",
    re.I,
)
_LOC_HINT_RE = re.compile(
    r"\b(?:Ahmedabad|Bengaluru|Bangalore|Mumbai|Delhi|Pune|Hyderabad|Chennai|Austin|San Francisco|New York|London|India|USA|UK|Gujarat|Maharashtra|Texas|California)\b",
    re.I,
)


@dataclass
class SiteRoleClassification:
    """Classification of a website/page role distinguishing primary entities from aggregator sources."""

    url: str
    role: str
    is_aggregator_source: bool
    confidence: float
    signals: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def classify_site_role(
    url: str,
    *,
    html: str = "",
    title: str = "",
    headings: Optional[List[str]] = None,
    repeated_card_count: int = 0,
) -> SiteRoleClassification:
    """Classify a page into official_company, directory, news_article, registry, product_listing, documentation, search_results, dynamic_application, or unknown."""
    parsed = urllib.parse.urlparse(url or "")
    host = (parsed.hostname or "").lower().removeprefix("www.")
    path = (parsed.path or "/").lower()
    query = (parsed.query or "").lower()
    head_text = " ".join(headings or []).lower()
    title_l = (title or "").lower()
    html_l = (html or "")[:20000].lower()

    if any(host == d or host.endswith("." + d) for d in _KNOWN_SEARCH_DOMAINS) or ("/search" in path and ("q=" in query or "query=" in query)):
        return SiteRoleClassification(url, "search_results", True, 0.92, ["search_domain_or_query"])

    if any(host == d or host.endswith("." + d) for d in _KNOWN_REGISTRY_DOMAINS) or any(
        k in path for k in ("/registry", "/companies-house", "/cin/", "/sec/")
    ):
        return SiteRoleClassification(url, "registry", True, 0.9, ["registry_marker"])

    if any(host == d or host.endswith("." + d) for d in _KNOWN_DIRECTORY_DOMAINS) or any(
        k in path for k in ("/directory", "/listings", "/companies", "/suppliers", "/vendors", "/startups")
    ) or repeated_card_count >= 5:
        sigs = ["directory_marker"]
        if repeated_card_count >= 5:
            sigs.append(f"repeated_cards:{repeated_card_count}")
        return SiteRoleClassification(url, "directory", True, 0.87, sigs)

    if any(host == d or host.endswith("." + d) for d in _KNOWN_NEWS_DOMAINS) or any(
        k in path for k in ("/news/", "/article/", "/story/", "/2025/", "/2026/")
    ) or ("top " in title_l and any(w in title_l for w in ("startups", "companies", "vendors", "tools", "best "))):
        return SiteRoleClassification(url, "news_article", True, 0.88, ["news_or_listicle_marker"])

    if any(k in path for k in ("/docs", "/documentation", "/api-reference", "/sdk")) or host.startswith("docs."):
        return SiteRoleClassification(url, "documentation", False, 0.88, ["docs_path_or_subdomain"])

    if any(k in path for k in ("/products", "/catalog", "/shop", "/pricing", "/plans")) or "add to cart" in html_l:
        return SiteRoleClassification(url, "product_listing", False, 0.8, ["product_listing_marker"])

    # SPA / dynamic application shell check
    if (
        ('<div id="root"></div>' in html_l or '<div id="app"></div>' in html_l or "__next_data__" in html_l)
        and len(re.sub(r"<[^>]+>", "", html_l).strip()) < 300
    ):
        return SiteRoleClassification(url, "dynamic_application", False, 0.82, ["spa_empty_shell"])

    if host and (title_l or head_text or html_l):
        return SiteRoleClassification(url, "official_company", False, 0.72, ["default_primary_site"])

    return SiteRoleClassification(url, "unknown", False, 0.2, [])


class _DOMStructureParser(HTMLParser):
    """Pure-stdlib DOM structure detector for repeated cards, lists, tables, JSON-LD, and link-preserving records."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self._stack: List[Dict[str, Any]] = []
        self._current_section_heading: str = ""
        self._heading_buf: Optional[List[str]] = None
        self._jsonld_buf: Optional[List[str]] = None
        self.jsonld_blocks: List[Any] = []

        # Tables
        self._in_table: Optional[Dict[str, Any]] = None
        self._in_row: Optional[List[str]] = None
        self._in_cell: Optional[List[str]] = None
        self._cell_is_header = False
        self.tables: List[Dict[str, Any]] = []

        # Lists
        self._in_list: Optional[List[Dict[str, Any]]] = None
        self._in_li: Optional[Dict[str, Any]] = None
        self.lists: List[List[Dict[str, Any]]] = []

        # Repeated card candidates: track blocks (article, li, div.card/item/listing/company)
        self._card_stack: List[Dict[str, Any]] = []
        self.raw_cards: List[Dict[str, Any]] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v or "").strip() for k, v in attrs}
        cls = amap.get("class", "")
        sig = f"{t}." + ".".join(sorted(cls.split())[:3]) if cls else t

        if t in ("script", "style", "noscript"):
            if t == "script" and amap.get("type", "").lower() == "application/ld+json":
                self._jsonld_buf = []
            self._stack.append({"tag": t, "skip": True})
            return

        self._stack.append({"tag": t, "sig": sig, "skip": False})

        if t in ("h1", "h2", "h3", "h4"):
            self._heading_buf = []

        # Table handling
        if t == "table":
            self._in_table = {"headers": [], "rows": []}
        elif t == "tr" and self._in_table is not None:
            self._in_row = []
            self._row_has_th = False
        elif t in ("td", "th") and self._in_row is not None:
            self._in_cell = []
            self._cell_is_header = t == "th"
            if t == "th":
                self._row_has_th = True

        # List handling
        if t in ("ul", "ol") and not self._in_list:
            self._in_list = []
        elif t == "li" and self._in_list is not None:
            self._in_li = {"text": [], "links": [], "section": self._current_section_heading}

        # Card candidate tracking (exclude <tr> since tables are tracked separately)
        is_card_tag = t == "article" or (
            t in ("div", "li", "section")
            and any(k in cls.lower() for k in ("card", "item", "listing", "company", "profile", "result", "vendor", "product"))
        )
        if is_card_tag and len(self._card_stack) == 0:
            self._card_stack.append({
                "sig": sig,
                "tag": t,
                "section": self._current_section_heading,
                "text_parts": [],
                "links": [],
                "headings": [],
            })

        # Link capture inside active card or li
        if t == "a" and amap.get("href"):
            href = amap["href"]
            if href and not href.startswith(("#", "javascript:")):
                abs_u = urllib.parse.urljoin(self.base_url, href)
                if self._card_stack:
                    self._card_stack[-1]["pending_href"] = abs_u
                    self._card_stack[-1]["pending_link_text"] = []
                if self._in_li is not None:
                    self._in_li["pending_href"] = abs_u
                    self._in_li["pending_link_text"] = []

    def handle_data(self, data: str) -> None:
        if self._jsonld_buf is not None:
            self._jsonld_buf.append(data)
            return
        if self._stack and self._stack[-1].get("skip"):
            return
        if not data or not data.strip():
            return
        if self._heading_buf is not None:
            self._heading_buf.append(data)
        if self._in_cell is not None:
            self._in_cell.append(data)
        if self._in_li is not None:
            self._in_li["text"].append(data)
            if "pending_link_text" in self._in_li:
                self._in_li["pending_link_text"].append(data)
        if self._card_stack:
            c = self._card_stack[-1]
            c["text_parts"].append(data)
            if "pending_link_text" in c:
                c["pending_link_text"].append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script" and self._jsonld_buf is not None:
            raw = "".join(self._jsonld_buf).strip()
            self._jsonld_buf = None
            if raw:
                try:
                    self.jsonld_blocks.append(json.loads(raw))
                except Exception:
                    pass

        if self._stack:
            self._stack.pop()

        if t in ("h1", "h2", "h3", "h4") and self._heading_buf is not None:
            h_txt = re.sub(r"\s+", " ", "".join(self._heading_buf)).strip()
            self._heading_buf = None
            if h_txt:
                self._current_section_heading = h_txt
                if self._card_stack:
                    self._card_stack[-1]["headings"].append(h_txt)

        if t == "a":
            if self._card_stack and "pending_href" in self._card_stack[-1]:
                c = self._card_stack[-1]
                lbl = re.sub(r"\s+", " ", "".join(c.pop("pending_link_text", []))).strip()
                u = c.pop("pending_href")
                c["links"].append({"url": u, "text": lbl})
            if self._in_li is not None and "pending_href" in self._in_li:
                lbl = re.sub(r"\s+", " ", "".join(self._in_li.pop("pending_link_text", []))).strip()
                u = self._in_li.pop("pending_href")
                self._in_li["links"].append({"url": u, "text": lbl})

        if t in ("td", "th") and self._in_cell is not None and self._in_row is not None:
            cell_txt = re.sub(r"\s+", " ", "".join(self._in_cell)).strip()
            self._in_row.append(cell_txt)
            self._in_cell = None
        elif t == "tr" and self._in_row is not None and self._in_table is not None:
            if any(self._in_row):
                if getattr(self, "_row_has_th", False) and not self._in_table["headers"]:
                    self._in_table["headers"] = self._in_row
                else:
                    self._in_table["rows"].append(self._in_row)
            self._in_row = None
        elif t == "table" and self._in_table is not None:
            if self._in_table["rows"]:
                self.tables.append(self._in_table)
            self._in_table = None

        if t == "li" and self._in_li is not None and self._in_list is not None:
            txt = re.sub(r"\s+", " ", "".join(self._in_li["text"])).strip()
            if txt:
                self._in_list.append({
                    "text": txt,
                    "links": self._in_li["links"],
                    "section": self._in_li["section"],
                })
            self._in_li = None
        elif t in ("ul", "ol") and self._in_list is not None:
            if len(self._in_list) >= 2:
                self.lists.append(self._in_list)
            self._in_list = None

        if self._card_stack and self._card_stack[-1]["tag"] == t:
            c = self._card_stack.pop()
            txt = re.sub(r"\s+", " ", " ".join(c["text_parts"])).strip()
            if txt and len(txt) >= 4:
                self.raw_cards.append({
                    "sig": c["sig"],
                    "section": c["section"],
                    "headings": c["headings"],
                    "text": txt,
                    "links": c["links"],
                })


def detect_repeated_dom_structures(html: str, base_url: str) -> Dict[str, Any]:
    """Detect repeated card blocks, lists, tables, profile blocks, and JSON-LD metadata."""
    parser = _DOMStructureParser(base_url)
    parser.feed(html or "")
    parser.close()

    sig_counts = Counter(c["sig"] for c in parser.raw_cards)
    repeated_cards = [c for c in parser.raw_cards if sig_counts[c["sig"]] >= 2]

    company_cards: List[Dict[str, Any]] = []
    product_cards: List[Dict[str, Any]] = []
    profile_blocks: List[Dict[str, Any]] = []

    for c in repeated_cards:
        sig_l = c["sig"].lower()
        txt_l = c["text"].lower()
        if any(k in sig_l for k in ("product", "pricing", "plan")) or "$" in txt_l or "/mo" in txt_l:
            product_cards.append(c)
        elif any(k in sig_l for k in ("profile", "team", "author", "person")):
            profile_blocks.append(c)
        else:
            company_cards.append(c)

    return {
        "company_cards": company_cards,
        "product_cards": product_cards,
        "profile_blocks": profile_blocks,
        "all_repeated_cards": repeated_cards,
        "lists": parser.lists,
        "tables": parser.tables,
        "structured_metadata": parser.jsonld_blocks,
        "repeated_card_count": len(repeated_cards),
    }


def extract_link_preserving_records(html: str, base_url: str) -> List[Dict[str, Any]]:
    """
    Extract entity-oriented records preserving relationships between entity name,
    description, outbound/profile links, detected locations, and supporting section heading.
    """
    dom = detect_repeated_dom_structures(html, base_url)
    records: List[Dict[str, Any]] = []
    seen_names: set[str] = set()
    base_host = (urllib.parse.urlparse(base_url).hostname or "").lower().removeprefix("www.")

    def _add_record(name: str, desc: str, links: List[Dict[str, str]], section: str, method: str) -> None:
        clean_name = re.sub(r"\s+", " ", (name or "")).strip(" -|:\t\n")
        if not clean_name or len(clean_name) < 2 or len(clean_name) > 120:
            return
        if _IRRELEVANT_LABEL_PATTERNS.match(clean_name):
            return
        key = clean_name.lower()
        if key in seen_names:
            return
        seen_names.add(key)

        ext_links = []
        internal_links = []
        for lk in links:
            u = lk.get("url", "")
            if is_irrelevant_navigation_link(u, lk.get("text", "")):
                continue
            h = (urllib.parse.urlparse(u).hostname or "").lower().removeprefix("www.")
            if h and h != base_host:
                ext_links.append(u)
            elif u:
                internal_links.append(u)

        locs = _LOC_HINT_RE.findall(desc or "")
        records.append({
            "name": clean_name,
            "description": (desc or "")[:400],
            "external_links": ext_links,
            "internal_links": internal_links,
            "primary_link": ext_links[0] if ext_links else (internal_links[0] if internal_links else None),
            "locations": list(dict.fromkeys(locs)),
            "section": section,
            "extraction_method": method,
        })

    # 1. Repeated cards (highest fidelity for directories)
    for c in dom["all_repeated_cards"]:
        name = c["headings"][0] if c["headings"] else ""
        if not name and c["links"]:
            for lk in c["links"]:
                if not is_irrelevant_navigation_link(lk["url"], lk.get("text", "")) and len(lk.get("text", "")) >= 2:
                    name = lk["text"]
                    break
        if not name:
            name = c["text"].split(" - ")[0].split("|")[0][:60]
        _add_record(name, c["text"], c["links"], c["section"], "repeated_dom_card")

    # 2. Tables
    for tbl in dom["tables"]:
        headers = [h.lower() for h in tbl.get("headers", [])]
        for row in tbl.get("rows", []):
            if not row:
                continue
            name = row[0]
            desc = " | ".join(f"{headers[i] if i < len(headers) else f'col{i}'}: {val}" for i, val in enumerate(row) if val)
            _add_record(name, desc, [], "", "html_table")

    # 3. Lists (for news listicles / bullet directories)
    for lst in dom["lists"]:
        for item in lst:
            txt = item["text"]
            links = item.get("links", [])
            name = ""
            for lk in links:
                if not is_irrelevant_navigation_link(lk["url"], lk.get("text", "")) and 2 <= len(lk.get("text", "")) <= 80:
                    name = lk["text"]
                    break
            if not name:
                # Try bold/prefix split e.g. "Acme Corp - AI logistics" or "1. Acme Corp: ..."
                m = re.match(r"^(?:\d+[.)]\s*)?([A-Z][A-Za-z0-9&.\- ]{1,60}?)(?:\s*[:\-–—]\s+|$)", txt)
                if m:
                    name = m.group(1)
            if name:
                _add_record(name, txt, links, item.get("section", ""), "dom_list_item")

    return records


def is_irrelevant_navigation_link(url: str, label: str = "") -> bool:
    """Prevent navigation into footer, login, signup, cart, advertisement, or unrelated utility links."""
    if not url:
        return True
    u_low = url.lower()
    if u_low.startswith(("mailto:", "tel:", "javascript:", "#")):
        return True
    if _IRRELEVANT_NAV_PATTERNS.search(urllib.parse.urlparse(u_low).path or ""):
        return True
    if label and _IRRELEVANT_LABEL_PATTERNS.match(label.strip()):
        return True
    return False


def detect_access_block_or_captcha(html: str, status_code: int = 200) -> Optional[str]:
    """Detect CAPTCHA or WAF block pages (reported cleanly, never bypassed)."""
    if status_code in (403, 429):
        if _CAPTCHA_OR_BLOCK_RE.search(html or ""):
            return "CAPTCHA_OR_WAF_BLOCKED"
        return f"HTTP_{status_code}_ACCESS_BLOCKED"
    if _CAPTCHA_OR_BLOCK_RE.search((html or "")[:15000]):
        return "CAPTCHA_DETECTED"
    return None


def should_stop_pagination(
    *,
    current_fingerprint: str,
    seen_fingerprints: set[str],
    new_entities_count: int,
    current_url: str,
    seen_nav_states: set[Tuple[str, str]],
    has_next_control: bool,
    budget_exhausted: bool = False,
) -> Tuple[bool, str]:
    """Evaluate all Slice B8 pagination stop conditions."""
    if budget_exhausted:
        return True, "BUDGET_EXHAUSTED"
    if current_fingerprint in seen_fingerprints:
        return True, "REPEATED_CONTENT_FINGERPRINT"
    nav_state = (current_url, current_fingerprint)
    if nav_state in seen_nav_states:
        return True, "REPEATED_NAVIGATION_STATE"
    if new_entities_count == 0:
        return True, "NO_NEW_ENTITIES"
    if not has_next_control:
        return True, "NO_PAGINATION_CONTROL"
    return False, "CONTINUE"


__all__ = [
    "AGGREGATOR_ROLES",
    "SITE_ROLES",
    "SiteRoleClassification",
    "classify_site_role",
    "detect_access_block_or_captcha",
    "detect_repeated_dom_structures",
    "extract_link_preserving_records",
    "is_irrelevant_navigation_link",
    "should_stop_pagination",
]
