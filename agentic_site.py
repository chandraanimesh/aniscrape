"""Tobira-compatible Agentic Site builder and server for aniscrape (stdlib-only)."""

from __future__ import annotations

import gzip
import hashlib
import hmac
import html as html_lib
import io
import ipaddress
import json
import logging
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from crawler import IntelligentCrawlScheduler
from ingest_to_rag import sanitize_text
from network_security import (
    CrawlCancelledError,
    CrawlHTTPError,
    CrawlTimeoutError,
    FetchResponse,
    NetworkPolicy,
    NetworkSecurityError,
    ResponseLimitError,
    RobotsCache,
    RobotsDisallowedError,
    UnsafeTargetError,
    fetch_url_bytes,
    is_public_ip_address as _ns_is_public_ip_str,
    is_safe_url as _ns_is_safe_url,
    validate_url_and_resolve,
)
from unified_retriever import extract_micro_highlights

logger = logging.getLogger("aniscrape.agentic_site")

SCHEMA_VERSION = "2026-05-27.stage1"
DEFAULT_PACKS_DIR = Path(__file__).resolve().parent / "agent_packs"
MAX_REQUEST_BODY_BYTES = 65_536
MAX_HTML_BYTES = 2_000_000
MAX_SITEMAP_BYTES = 2_000_000

PRIVATE_EXCLUSIONS = [
    "private memory",
    "personal profile",
    "internal owner notes",
    "system/developer prompts",
    "agent rules stored for runtime behavior",
    "webhook URLs",
    "API keys or session tokens",
    "raw uploads",
    "draft/private/internal docs",
    "support transcripts",
    "matchmaker or private network data",
]

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"(?:\+\d{1,3}[\s.-]?\(?\d{2,5}\)?(?:[\s.-]?\d{2,5}){2,3}|\(\d{3,5}\)[\s.-]?\d{3,5}[\s.-]?\d{3,5})")
SOCIAL_DOMAINS = (
    ("linkedin.com", "LinkedIn"),
    ("github.com", "GitHub"),
    ("x.com", "X"),
    ("twitter.com", "Twitter"),
    ("youtube.com", "YouTube"),
    ("instagram.com", "Instagram"),
    ("facebook.com", "Facebook"),
)
PRICE_RE = re.compile(
    r"(?:from\s+)?(?:[$€£₹]\s?\d[\d,]*(?:\.\d{1,2})?\s*(?:[kKmMbB]\b|\+)?|\d[\d,]*(?:\.\d{1,2})?\s?(?:USD|EUR|GBP|INR)\b)",
    re.IGNORECASE,
)
HANDLE_RE = re.compile(r"[^a-z0-9-]+")
_WS_RE = re.compile(r"\s+")
_NUM_TOKEN_RE = re.compile(r"\b\d+(?:[.,]\d+)?%?\b")
_HEAD_TAG_RE = re.compile(r"<head[^>]*>.*?</head>", re.I | re.S)


@dataclass
class CrawledPage:
    """Normalized clean snapshot of a single crawled web page."""

    path: str
    source_url: str
    title: str
    description: str
    summary: str
    version: str
    clean_text: str
    paragraphs: List[str] = field(default_factory=list)
    headings: List[str] = field(default_factory=list)
    list_items: List[str] = field(default_factory=list)
    clean_markdown: str = ""
    canonical_url: Optional[str] = None
    final_url: Optional[str] = None
    http_status: Optional[int] = None
    content_type: str = ""
    etag: Optional[str] = None
    last_modified: Optional[str] = None
    extraction_method: str = "html"
    warnings: List[str] = field(default_factory=list)
    error: Optional[str] = None
    script_urls: List[str] = field(default_factory=list)
    raw_headers: Dict[str, str] = field(default_factory=dict)
    html_markers: str = ""
    linked_doc_urls: List[str] = field(default_factory=list)
    languages: List[str] = field(default_factory=list)
    hreflangs: List[Dict[str, str]] = field(default_factory=list)
    microdata_items: List[Dict[str, Any]] = field(default_factory=list)
    forms: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class CrawlOutcome:
    """Bounded multi-page site crawl result with coverage, warnings, and partial/cancelled status."""

    status: str  # "complete", "partial", "failed", "cancelled"
    root_url: str
    canonical_url: Optional[str] = None
    pages: List[CrawledPage] = field(default_factory=list)
    pages_discovered: int = 0
    pages_fetched: int = 0
    pages_failed: int = 0
    total_bytes_downloaded: int = 0
    elapsed_ms: int = 0
    warnings: List[str] = field(default_factory=list)
    error: Optional[str] = None
    pack: Optional["AgentPack"] = None


@dataclass
class AgentPack:
    """Site knowledge and agent configuration extracted from a scanned domain."""

    handle: str
    display_name: str
    website: str
    canonical_url: str
    description: str
    language: str
    photo_url: str
    services: List[str]
    offerings: List[Dict[str, Any]]
    contacts: List[str]
    pricing_facts: List[str]
    key_pages: List[Dict[str, str]]
    pages: List[CrawledPage]
    scanned_at: str
    scan_timings: Dict[str, Any] = field(default_factory=dict)
    leadership: List[Dict[str, str]] = field(default_factory=list)
    social_links: List[Dict[str, str]] = field(default_factory=list)
    welcome_bubbles: List[str] = field(default_factory=list)
    schema_version: str = SCHEMA_VERSION
    forms: List[Dict[str, Any]] = field(default_factory=list)
    page_categories: Dict[str, str] = field(default_factory=dict)
    structured_data: List[Dict[str, Any]] = field(default_factory=list)
    pricing_plans: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize pack to a JSON-compatible dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AgentPack":
        """Reconstruct an AgentPack from a saved manifest dictionary."""
        valid_fields = set(CrawledPage.__dataclass_fields__.keys())
        pages = [
            CrawledPage(**{k: v for k, v in p.items() if k in valid_fields})
            for p in data.get("pages", [])
        ]
        return cls(
            handle=data["handle"],
            display_name=data["display_name"],
            website=data["website"],
            canonical_url=data.get("canonical_url", data["website"]),
            description=data.get("description", ""),
            language=data.get("language", "en"),
            photo_url=data.get("photo_url", ""),
            services=list(data.get("services", [])),
            offerings=list(data.get("offerings", [])),
            contacts=list(data.get("contacts", [])),
            pricing_facts=list(data.get("pricing_facts", [])),
            key_pages=list(data.get("key_pages", [])),
            pages=pages,
            scanned_at=data.get("scanned_at", ""),
            scan_timings=dict(data.get("scan_timings", {})),
            leadership=list(data.get("leadership", [])),
            social_links=list(data.get("social_links", [])),
            welcome_bubbles=list(data.get("welcome_bubbles", [])),
            schema_version=data.get("schema_version", SCHEMA_VERSION),
            forms=list(data.get("forms", [])),
            page_categories=dict(data.get("page_categories", {})),
            structured_data=list(data.get("structured_data", [])),
            pricing_plans=list(data.get("pricing_plans", [])),
        )


def sanitize_handle(raw: str) -> str:
    """Normalize a handle into lowercase [a-z0-9-]."""
    cleaned = HANDLE_RE.sub("-", raw.strip().lower().lstrip("@")).strip("-")
    return cleaned or "site-agent"


def is_safe_url(url: str, allow_private: bool = False) -> bool:
    """Validate HTTP(S) URL and block SSRF targets unless explicit server-side allow_private is enabled."""
    return _ns_is_safe_url(url, allow_private=allow_private, resolve_dns=True)


def _is_public_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    """Return True only when IP (including unwrapped IPv4-mapped IPv6) is globally routable."""
    return _ns_is_public_ip_str(str(ip_obj))


def _fetch_response(
    url: str,
    timeout: float = 7.0,
    max_bytes: int = MAX_HTML_BYTES,
    allow_private: bool = False,
    diag_out: Optional[Dict[str, str]] = None,
    policy: Optional[NetworkPolicy] = None,
    robots_cache: Optional[RobotsCache] = None,
    check_robots: bool = True,
    if_none_match: Optional[str] = None,
    if_modified_since: Optional[str] = None,
) -> Optional[FetchResponse]:
    """Fetch bounded response via network_security (IP-pinned, verified TLS, robots & cancel aware)."""
    eff_policy = policy
    if eff_policy is None:
        eff_policy = NetworkPolicy(
            connect_timeout=float(timeout),
            read_timeout=float(timeout),
            max_response_bytes=max_bytes,
            max_decompressed_bytes=max(max_bytes * 2, 4_000_000),
            allow_private_targets=allow_private,
            respect_robots=check_robots,
        )
    try:
        return fetch_url_bytes(
            url,
            policy=eff_policy,
            robots_cache=robots_cache,
            check_robots=check_robots,
            raise_for_status=True,
            if_none_match=if_none_match,
            if_modified_since=if_modified_since,
        )
    except CrawlHTTPError as exc:
        if diag_out is not None:
            diag_out["reason"] = f"HTTP {exc.status_code}"
        logger.debug("HTTP %s for %s", exc.status_code, url)
        return None
    except (CrawlCancelledError, CrawlTimeoutError):
        raise
    except NetworkSecurityError as exc:
        if diag_out is not None:
            diag_out["reason"] = str(exc)
        logger.warning("Network boundary rejected or failed for %s: %s", url, exc)
        return None
    except Exception as exc:
        if diag_out is not None:
            diag_out["reason"] = f"{type(exc).__name__}: {exc}"
        logger.debug("Fetch failed for %s: %s", url, exc)
        return None


def _fetch_bytes(
    url: str,
    timeout: int = 7,
    max_bytes: int = MAX_HTML_BYTES,
    allow_private: bool = False,
    diag_out: Optional[Dict[str, str]] = None,
    policy: Optional[NetworkPolicy] = None,
    robots_cache: Optional[RobotsCache] = None,
    check_robots: bool = True,
) -> Tuple[Optional[bytes], str, str]:
    """Fetch raw bytes safely via network_security. Returns (data, final_url, content_type)."""
    resp = _fetch_response(
        url,
        timeout=timeout,
        max_bytes=max_bytes,
        allow_private=allow_private,
        diag_out=diag_out,
        policy=policy,
        robots_cache=robots_cache,
        check_robots=check_robots,
    )
    if resp is None:
        return None, url, ""
    return resp.body, resp.final_url, resp.content_type.lower()


class _RichHTMLParser(HTMLParser):
    """Single-pass HTML extractor capturing metadata, structure, Markdown tables/headings, and links."""

    SKIP_TAGS = {"script", "style", "noscript", "svg", "template"}
    CHROME_TAGS = {"nav", "aside"}
    BLOCK_TAGS = {"p", "div", "section", "article", "li", "h1", "h2", "h3", "h4", "tr", "blockquote"}
    UI_CHROME_STRINGS = {"close menu", "open menu", "toggle navigation", "skip to content"}

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.language = ""
        self.title = ""
        self.meta_description = ""
        self.og_site_name = ""
        self.og_title = ""
        self.og_description = ""
        self.icon_url = ""
        self.canonical_url = ""
        self.headings: List[str] = []
        self.list_items: List[str] = []
        self.links: List[str] = []
        self.script_urls: List[str] = []
        self.mailto_links: List[str] = []
        self.tel_links: List[str] = []
        self.social_urls: List[str] = []
        self.paragraphs: List[str] = []
        self.jsonld_blocks: List[Any] = []
        self.microdata_items: List[Dict[str, Any]] = []
        self.forms: List[Dict[str, Any]] = []
        self.hreflangs: List[Dict[str, str]] = []

        self._skip_depth = 0
        self._nav_depth = 0
        self._footer_depth = 0
        self._in_title = False
        self._in_jsonld = False
        self._jsonld_buf: List[str] = []
        self._md_stack: List[Tuple[str, Optional[Dict[str, Any]]]] = []
        self._md_open_count = 0
        self._md_prop_buf: Optional[Tuple[Dict[str, Any], str, List[str]]] = None
        self._cur_form: Optional[Dict[str, Any]] = None
        self._cur_select_field: Optional[Dict[str, Any]] = None
        self._labels_by_for: Dict[str, str] = {}
        self._cur_label_for: Optional[str] = None
        self._cur_label_buf: List[str] = []
        self._heading_tag: Optional[str] = None
        self._in_li = False
        self._in_table = False
        self._current_row: Optional[List[str]] = None
        self._cell_buf: Optional[List[str]] = None
        self._table_rows: List[List[str]] = []
        self._title_buf: List[str] = []
        self._heading_buf: List[str] = []
        self._li_buf: List[str] = []
        self._block_buf: List[str] = []
        self._all_tokens: List[str] = []
        self._footer_tokens: List[str] = []
        self._md_blocks: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        attr_map = {k: (v or "") for k, v in attrs}

        # Microdata / RDFa tracking (single-pass; skip stack work when outside itemscope/typeof)
        md_ctx: Optional[Dict[str, Any]] = None
        if "itemscope" in attr_map or "typeof" in attr_map:
            itype = attr_map.get("itemtype") or attr_map.get("typeof") or "Thing"
            md_ctx = {"@type": itype, "properties": {}}
            self.microdata_items.append(md_ctx)
            self._md_open_count += 1
        if self._md_open_count > 0:
            self._md_stack.append((tag_l, md_ctx))
            prop_name = attr_map.get("itemprop") or attr_map.get("property")
            if prop_name and not (tag_l == "meta" and prop_name.startswith(("og:", "twitter:"))):
                owner = next((ctx for _, ctx in reversed(self._md_stack) if ctx is not None), None)
                if owner is not None:
                    direct_val = attr_map.get("content") or attr_map.get("href") or attr_map.get("src") or attr_map.get("datetime")
                    if direct_val:
                        owner["properties"].setdefault(prop_name, []).append(direct_val)
                    else:
                        self._md_prop_buf = (owner, prop_name, [])

        if tag_l == "html" and attr_map.get("lang") and not self.language:
            self.language = attr_map["lang"].strip().split("-")[0].lower()

        if tag_l == "script":
            src = attr_map.get("src", "").strip()
            if src:
                abs_src = urllib.parse.urljoin(self.base_url, src).split("#")[0]
                if abs_src not in self.script_urls:
                    self.script_urls.append(abs_src)
            if "ld+json" in attr_map.get("type", "").lower():
                self._in_jsonld = True
                self._jsonld_buf = []
                self._skip_depth += 1
                return

        if tag_l in self.SKIP_TAGS:
            self._skip_depth += 1
            return

        if tag_l == "title":
            self._in_title = True
            return

        if tag_l == "meta":
            name = attr_map.get("name", "").strip().lower()
            prop = attr_map.get("property", "").strip().lower()
            content = attr_map.get("content", "").strip()
            if content:
                if name == "description" and not self.meta_description:
                    self.meta_description = sanitize_text(content)
                elif prop == "og:site_name" and not self.og_site_name:
                    self.og_site_name = sanitize_text(content)
                elif prop == "og:title" and not self.og_title:
                    self.og_title = sanitize_text(content)
                elif prop in ("og:description", "twitter:description") or name == "twitter:description":
                    if not self.og_description:
                        self.og_description = sanitize_text(content)
            return

        if tag_l == "link":
            rel = attr_map.get("rel", "").lower()
            rel_tokens = set(rel.split())
            href = attr_map.get("href", "").strip()
            if href and "canonical" in rel_tokens and not self.canonical_url:
                self.canonical_url = urllib.parse.urljoin(self.base_url, href).split("#")[0]
            if href and "icon" in rel and not self.icon_url:
                self.icon_url = urllib.parse.urljoin(self.base_url, href)
            if href and "alternate" in rel and attr_map.get("hreflang"):
                self.hreflangs.append({"hreflang": attr_map["hreflang"], "url": urllib.parse.urljoin(self.base_url, href)})
            return

        if tag_l == "form":
            action = urllib.parse.urljoin(self.base_url, attr_map.get("action", "") or self.base_url)
            method = (attr_map.get("method") or "GET").upper()
            self._cur_form = {"action": action, "method": method, "fields": [], "hint": f"{attr_map.get('id', '')} {attr_map.get('class', '')}"}
        elif tag_l == "label" and attr_map.get("for"):
            self._cur_label_for = attr_map["for"].strip()
            self._cur_label_buf = []
        elif self._cur_form is not None and tag_l in ("input", "textarea", "select"):
            ftype = (attr_map.get("type") or tag_l).lower()
            if ftype not in ("hidden", "submit", "button", "reset"):
                fid = attr_map.get("id", "").strip()
                fname = (attr_map.get("name") or fid or attr_map.get("placeholder") or ftype)[:80]
                constraints = {
                    k: attr_map[k]
                    for k in ("minlength", "maxlength", "pattern", "min", "max")
                    if attr_map.get(k)
                }
                f_entry: Dict[str, Any] = {
                    "name": fname,
                    "type": ftype[:30],
                    "required": "required" in attr_map,
                }
                if fid and fid in self._labels_by_for:
                    f_entry["label"] = self._labels_by_for[fid]
                elif attr_map.get("placeholder"):
                    f_entry["label"] = attr_map["placeholder"][:80]
                if constraints:
                    f_entry["constraints"] = constraints
                if tag_l == "select":
                    f_entry["options"] = []
                    self._cur_select_field = f_entry
                self._cur_form["fields"].append(f_entry)
        elif self._cur_select_field is not None and tag_l == "option":
            opt_val = attr_map.get("value") or ""
            if opt_val and len(self._cur_select_field["options"]) < 20:
                self._cur_select_field["options"].append(opt_val[:60])

        if tag_l == "a":
            href = attr_map.get("href", "").strip()
            if href.lower().startswith("mailto:"):
                addr = href[7:].split("?")[0].strip()
                if addr and addr not in self.mailto_links:
                    self.mailto_links.append(addr)
            elif href.lower().startswith("tel:"):
                num = href[4:].split("?")[0].strip()
                if num and num not in self.tel_links:
                    self.tel_links.append(num)
            elif href and not href.startswith(("#", "javascript:")):
                abs_url = urllib.parse.urljoin(self.base_url, href).split("#")[0]
                host_l = urllib.parse.urlparse(abs_url).netloc.lower()
                if any(dom in host_l for dom, _ in SOCIAL_DOMAINS):
                    if abs_url not in self.social_urls:
                        self.social_urls.append(abs_url)
                elif abs_url not in self.links:
                    self.links.append(abs_url)

        if self._skip_depth > 0:
            return

        if tag_l in self.CHROME_TAGS:
            self._nav_depth += 1
            return
        if tag_l == "footer":
            self._footer_depth += 1
            return

        if self._nav_depth > 0:
            return

        if tag_l == "table":
            self._flush_block()
            self._in_table = True
            self._table_rows = []
            return
        if self._in_table and tag_l == "tr":
            self._current_row = []
            return
        if self._in_table and tag_l in ("td", "th") and self._current_row is not None:
            self._cell_buf = []
            return

        if tag_l in ("h1", "h2", "h3", "h4"):
            self._heading_tag = tag_l
            self._heading_buf = []
        elif tag_l == "li":
            self._in_li = True
            self._li_buf = []

        if tag_l in self.BLOCK_TAGS:
            self._flush_block()

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if self._md_open_count > 0:
            if self._md_prop_buf is not None:
                owner, pname, chunks = self._md_prop_buf
                val = _WS_RE.sub(" ", "".join(chunks)).strip()
                if val:
                    owner["properties"].setdefault(pname, []).append(val)
                self._md_prop_buf = None
            if self._md_stack:
                _, popped_ctx = self._md_stack.pop()
                if popped_ctx is not None:
                    self._md_open_count = max(0, self._md_open_count - 1)

        if tag_l == "label" and self._cur_label_for is not None:
            lbl = _WS_RE.sub(" ", "".join(self._cur_label_buf)).strip()
            if lbl:
                self._labels_by_for[self._cur_label_for] = lbl[:80]
            self._cur_label_for = None
            self._cur_label_buf = []
        elif tag_l == "select":
            self._cur_select_field = None
        elif tag_l == "form" and self._cur_form is not None:
            fields = self._cur_form["fields"]
            fnames = " ".join(f["name"].lower() for f in fields) + " " + self._cur_form["hint"].lower()
            if any(k in fnames for k in ("password", "login", "signin")):
                purpose = "login"
            elif any(k in fnames for k in ("demo", "company", "phone", "message", "inquiry")):
                purpose = "demo_request" if ("demo" in fnames or "company" in fnames) else "contact"
            elif "email" in fnames and len(fields) <= 2:
                purpose = "newsletter"
            elif any(f["type"] == "search" or "query" in f["name"].lower() or f["name"] == "q" for f in fields):
                purpose = "search"
            else:
                purpose = "other"
            if fields:
                self.forms.append({
                    "action_url": self._cur_form["action"],
                    "method": self._cur_form["method"],
                    "purpose": purpose,
                    "fields": fields[:15],
                    "source_url": self.base_url,
                    "is_untrusted_web_content": True,
                })
            self._cur_form = None

        if tag_l == "script" and self._in_jsonld:
            raw_json = "".join(self._jsonld_buf).strip()
            self._in_jsonld = False
            self._jsonld_buf = []
            if self._skip_depth > 0:
                self._skip_depth -= 1
            if raw_json:
                try:
                    self.jsonld_blocks.append(json.loads(raw_json))
                except json.JSONDecodeError:
                    pass
            return
        if tag_l in self.SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if tag_l == "title":
            self._in_title = False
            self.title = _WS_RE.sub(" ", sanitize_text("".join(self._title_buf))).strip()
            return
        if self._skip_depth > 0:
            return
        if tag_l in self.CHROME_TAGS and self._nav_depth > 0:
            self._nav_depth -= 1
            return
        if tag_l == "footer" and self._footer_depth > 0:
            self._footer_depth -= 1
            return
        if self._nav_depth > 0:
            return

        if self._in_table:
            if tag_l in ("td", "th") and self._cell_buf is not None and self._current_row is not None:
                cell_txt = _WS_RE.sub(" ", sanitize_text(" ".join(self._cell_buf))).replace("|", "\\|").strip()
                self._current_row.append(cell_txt)
                self._cell_buf = None
                return
            if tag_l == "tr" and self._current_row is not None:
                if any(c for c in self._current_row):
                    self._table_rows.append(self._current_row)
                self._current_row = None
                return
            if tag_l == "table":
                self._flush_table()
                self._in_table = False
                return

        if self._heading_tag == tag_l:
            txt = _WS_RE.sub(" ", sanitize_text("".join(self._heading_buf))).strip()
            if 3 <= len(txt) <= 140 and self._footer_depth == 0:
                self.headings.append(txt)
                level = int(tag_l[1]) if tag_l[1].isdigit() else 2
                md_line = f"{'#' * min(4, level)} {txt}"
                if not self._md_blocks or self._md_blocks[-1] != md_line:
                    self._md_blocks.append(md_line)
            self._heading_tag = None
            self._heading_buf = []
            self._block_buf = []
            return
        if tag_l == "li" and self._in_li:
            txt = _WS_RE.sub(" ", sanitize_text("".join(self._li_buf))).strip()
            if 3 <= len(txt) <= 220:
                if self._footer_depth == 0:
                    self.list_items.append(txt)
                    self._md_blocks.append(f"- {txt}")
            self._in_li = False
            self._li_buf = []
            self._block_buf = []
            return
        if tag_l in self.BLOCK_TAGS:
            self._flush_block()

    def handle_data(self, data: str) -> None:
        if self._md_prop_buf is not None and data:
            self._md_prop_buf[2].append(data)
        if self._cur_label_for is not None and data:
            self._cur_label_buf.append(data)
        if self._in_jsonld:
            self._jsonld_buf.append(data)
            return
        if self._in_title:
            self._title_buf.append(data)
            return
        if self._skip_depth > 0 or self._nav_depth > 0:
            return
        cleaned = data.strip()
        if not cleaned:
            return
        if cleaned.lower() in self.UI_CHROME_STRINGS:
            return
        if self._cell_buf is not None:
            self._cell_buf.append(cleaned)
        if self._heading_tag:
            self._heading_buf.append(cleaned + " ")
        if self._in_li:
            self._li_buf.append(cleaned + " ")
        if self._footer_depth > 0:
            self._footer_tokens.append(cleaned)
            return
        self._block_buf.append(cleaned)
        self._all_tokens.append(cleaned)

    def _flush_table(self) -> None:
        if not self._table_rows:
            return
        cols = max(len(r) for r in self._table_rows)
        norm_rows = [r + [""] * (cols - len(r)) for r in self._table_rows]
        lines = ["| " + " | ".join(norm_rows[0]) + " |", "| " + " | ".join(["---"] * cols) + " |"]
        for row in norm_rows[1:]:
            lines.append("| " + " | ".join(row) + " |")
        self._md_blocks.append("\n".join(lines))
        self._table_rows = []

    def _flush_block(self) -> None:
        if not self._block_buf or self._nav_depth > 0 or self._footer_depth > 0:
            self._block_buf = []
            return
        para = _WS_RE.sub(" ", sanitize_text(" ".join(self._block_buf))).strip()
        self._block_buf = []
        if not para or para.lower() in self.UI_CHROME_STRINGS:
            return
        has_price_or_num = bool(PRICE_RE.search(para) or _NUM_TOKEN_RE.search(para))
        if (len(para) >= 20 or has_price_or_num) and para not in self.paragraphs:
            self.paragraphs.append(para)
        if len(para) >= 12 or has_price_or_num:
            if not self._md_blocks or self._md_blocks[-1] != para:
                self._md_blocks.append(para)

    @property
    def clean_text(self) -> str:
        self._flush_block()
        main_txt = sanitize_text(" ".join(self._all_tokens))
        if not main_txt and self._footer_tokens:
            return sanitize_text(" ".join(self._footer_tokens))
        return main_txt

    @property
    def footer_text(self) -> str:
        return sanitize_text(" ".join(self._footer_tokens))

    @property
    def clean_markdown(self) -> str:
        self._flush_block()
        if self._md_blocks:
            out: List[str] = []
            for blk in self._md_blocks:
                if out and blk.startswith("- ") and out[-1].startswith("- "):
                    out[-1] = out[-1] + "\n" + blk
                else:
                    out.append(blk)
            return "\n\n".join(out)
        return self.clean_text


def _normalize_path(url: str) -> str:
    """Normalize a URL path while keeping trailing slash distinctions consistent."""
    parsed = urllib.parse.urlparse(url)
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return path


def _same_site_hosts(netloc: str) -> Set[str]:
    """Return apex and www variants of a netloc so www redirects stay same-site."""
    low = netloc.lower()
    bare = low.removeprefix("www.")
    return {low, bare, f"www.{bare}"}


def _discover_sitemap_urls(
    origin: str,
    timeout: int = 10,
    max_urls: int = 80,
    allow_private: bool = False,
    policy: Optional[NetworkPolicy] = None,
    robots_cache: Optional[RobotsCache] = None,
) -> List[str]:
    """Fetch /sitemap.xml (and one level of sitemap index) returning same-origin URLs."""
    allowed_hosts = _same_site_hosts(urllib.parse.urlparse(origin).netloc)
    queue = [urllib.parse.urljoin(origin, "/sitemap.xml")]
    seen_sitemaps: Set[str] = set()
    discovered: List[str] = []

    while queue and len(discovered) < max_urls:
        if policy is not None:
            policy.check_cancelled_or_expired()
        sm_url = queue.pop(0)
        if sm_url in seen_sitemaps:
            continue
        seen_sitemaps.add(sm_url)

        raw, _, _ = _fetch_bytes(
            sm_url,
            timeout=timeout,
            max_bytes=MAX_SITEMAP_BYTES,
            allow_private=allow_private,
            policy=policy,
            robots_cache=robots_cache,
            check_robots=bool(policy and policy.respect_robots),
        )
        if not raw:
            continue
        try:
            root = ET.fromstring(raw.decode("utf-8", errors="ignore"))
        except ET.ParseError:
            continue

        for elem in root.iter():
            tag_name = elem.tag.split("}")[-1].lower()
            if tag_name != "loc" or not elem.text:
                continue
            loc = elem.text.strip()
            loc_parsed = urllib.parse.urlparse(loc)
            if loc_parsed.netloc.lower() not in allowed_hosts:
                continue
            if loc.endswith(".xml") and loc not in seen_sitemaps and len(seen_sitemaps) < 5:
                queue.append(loc)
            elif loc not in discovered:
                discovered.append(loc)
                if len(discovered) >= max_urls:
                    break
    return discovered


METADATA_BULLET_PREFIXES = (
    "name", "website", "location", "clients served", "track record", "phone",
    "email", "contact form", "sitemap", "full site text", "privacy policy",
    "terms of use", "linkedin", "instagram", "facebook", "twitter", "youtube", "github",
)


def _classify_social_url(url: str) -> Optional[Dict[str, str]]:
    """Return {platform, url} when URL belongs to a recognized social/LinkedIn profile."""
    clean = url.strip().rstrip(".,;)")
    host = urllib.parse.urlparse(clean).netloc.lower()
    for dom, label in SOCIAL_DOMAINS:
        if host == dom or host.endswith("." + dom):
            return {"platform": label, "url": clean}
    return None


def _clean_phone_candidate(raw_phone: str) -> Optional[str]:
    """Accept genuine phone strings and reject decimal numbers/SVG floats like 15000.0."""
    stripped = sanitize_text(raw_phone).strip(".- ")
    if re.search(r"\d+\.\d+", stripped):
        return None
    digits = re.sub(r"\D", "", stripped)
    if not (9 <= len(digits) <= 15):
        return None
    if len(set(digits)) <= 2:
        return None
    return stripped


def _parse_llms_txt_hints(
    origin: str,
    timeout: int,
    allow_private: bool,
    policy: Optional[NetworkPolicy] = None,
    robots_cache: Optional[RobotsCache] = None,
) -> Dict[str, Any]:
    """Read target site's /llms.txt cleanly by markdown section (services, leadership, social, contacts, urls)."""
    empty: Dict[str, Any] = {"services": [], "leadership": [], "social_links": [], "contacts": [], "urls": []}
    raw, _, ctype = _fetch_bytes(
        urllib.parse.urljoin(origin, "/llms.txt"),
        timeout=timeout,
        max_bytes=200_000,
        allow_private=allow_private,
        policy=policy,
        robots_cache=robots_cache,
        check_robots=bool(policy and policy.respect_robots),
    )
    if not raw or "html" in ctype:
        return empty
    text = raw.decode("utf-8", errors="ignore")
    services: List[str] = []
    leadership: List[Dict[str, str]] = []
    social_links: List[Dict[str, str]] = []
    contacts: List[str] = []
    urls: List[str] = []
    allowed_hosts = _same_site_hosts(urllib.parse.urlparse(origin).netloc)
    section = ""

    for line in text.splitlines():
        stripped = line.strip()
        heading_match = re.match(r"^#{1,4}\s+(.+)$", stripped)
        if heading_match:
            section = heading_match.group(1).strip().lower()
            continue

        for match in re.findall(r"https?://[^\s)\]>]+", stripped):
            clean_u = match.rstrip(".,;")
            p_netloc = urllib.parse.urlparse(clean_u).netloc.lower()
            if p_netloc in allowed_hosts:
                if clean_u not in urls and not clean_u.lower().endswith((".txt", ".xml")):
                    urls.append(clean_u)
            else:
                soc = _classify_social_url(clean_u)
                if soc and "/company/" in clean_u.lower() or (soc and "social" in section):
                    if all(s["url"] != soc["url"] for s in social_links):
                        social_links.append(soc)

        if not stripped.startswith("- "):
            continue
        raw_bullet = stripped[2:].strip()
        bullet_plain = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", raw_bullet).replace("**", "").strip()
        bullet_plain = re.sub(r"https?://\S+", "", bullet_plain).strip()

        is_service_sec = any(k in section for k in ("service", "product", "solution", "offering", "capabilit", "feature", "what we do", "catalog"))
        is_leader_sec = any(k in section for k in ("leadership", "team", "founder", "key people", "management", "executive"))
        is_contact_sec = any(k in section for k in ("contact", "office", "reach", "connect"))
        is_non_service_sec = any(k in section for k in ("company", "overview", "case stud", "blog", "optional", "social", "about"))

        if is_leader_sec:
            linkedin_m = re.search(r"https?://(?:www\.)?linkedin\.com/in/[^\s)\]>]+", raw_bullet)
            role_part = bullet_plain.split(":", 1)[0].strip()
            if "," in role_part:
                name_p, role_p = [x.strip() for x in role_part.split(",", 1)]
            elif " - " in role_part or " — " in role_part:
                name_p, role_p = [x.strip() for x in re.split(r"\s*[—–-]\s*", role_part, maxsplit=1)]
            else:
                name_p, role_p = role_part, ""
            if 2 <= len(name_p) <= 60:
                leadership.append({
                    "name": name_p,
                    "role": role_p[:80],
                    "url": linkedin_m.group(0).rstrip(".,)") if linkedin_m else "",
                })
        elif is_contact_sec:
            for em in EMAIL_RE.findall(raw_bullet):
                label = bullet_plain.split(":", 1)[0].strip() if ":" in bullet_plain and "@" not in bullet_plain.split(":", 1)[0] else ""
                entry = f"{em} ({label})" if label else em
                if entry not in contacts:
                    contacts.append(entry)
            for ph in PHONE_RE.findall(raw_bullet):
                cleaned_ph = _clean_phone_candidate(ph)
                if cleaned_ph and cleaned_ph not in contacts:
                    contacts.append(cleaned_ph)
        elif is_service_sec or (not section and not is_non_service_sec):
            label = bullet_plain.split(":", 1)[0].strip(" -|:*`")
            low = label.lower()
            if any(low == p or low.startswith(p + ":") for p in METADATA_BULLET_PREFIXES):
                continue
            if 4 <= len(label) <= 55 and not low.startswith("http") and label not in services:
                services.append(label)

    return {
        "services": services[:24],
        "leadership": leadership[:12],
        "social_links": social_links[:10],
        "contacts": contacts[:12],
        "urls": urls[:40],
    }


def _extract_display_name(home_page: Optional[CrawledPage], og_site_name: str, handle: str) -> str:
    """Derive a clean human display name from site metadata."""
    if og_site_name and len(og_site_name) <= 50:
        return og_site_name
    if home_page and home_page.title:
        for sep in ("|", "—", "–", " - ", ":"):
            if sep in home_page.title:
                head = home_page.title.split(sep, 1)[0].strip()
                if 2 <= len(head) <= 45:
                    return head
        words = home_page.title.split()
        if len(words) <= 4:
            return home_page.title
    return handle.replace("-", " ").title()


def _extract_contacts(
    pages: List[CrawledPage],
    seed_contacts: Optional[List[str]] = None,
    direct_emails: Optional[List[str]] = None,
    direct_phones: Optional[List[str]] = None,
) -> List[str]:
    """Extract clean emails and validated phone numbers without float false positives."""
    found: List[str] = []
    seen_keys: Set[str] = set()
    noise_domains = ("example.com", "sentry.io", "wixpress.com", "schema.org", "w3.org")

    def _add_email(email: str, formatted: Optional[str] = None) -> None:
        low = email.lower()
        if any(low.endswith("@" + nd) or ("@" + nd) in low for nd in noise_domains):
            return
        if any(low.endswith(ext) for ext in (".png", ".jpg", ".jpeg", ".webp", ".svg")):
            return
        if low not in seen_keys:
            seen_keys.add(low)
            found.append(formatted or email)

    def _add_phone(raw_phone: str) -> None:
        cleaned = _clean_phone_candidate(raw_phone)
        if not cleaned:
            return
        digits = re.sub(r"\D", "", cleaned)
        if digits not in seen_keys:
            seen_keys.add(digits)
            found.append(cleaned)

    for entry in seed_contacts or []:
        em_m = EMAIL_RE.search(entry)
        if em_m:
            _add_email(em_m.group(0), entry)
        else:
            _add_phone(entry)

    for em in direct_emails or []:
        _add_email(em)
    for ph in direct_phones or []:
        _add_phone(ph)

    for page in pages:
        for email in EMAIL_RE.findall(page.clean_text):
            _add_email(email)
        for raw_phone in PHONE_RE.findall(page.clean_text):
            _add_phone(raw_phone)
    return found[:12]


def _extract_pricing_facts(pages: List[CrawledPage]) -> List[str]:
    """Extract grounded currency/pricing/savings statements with heading & Source URL citations."""
    facts: List[str] = []
    seen: Set[str] = set()

    def _add_fact(amount: str, text: str, source_url: str) -> bool:
        clean_txt = re.sub(r"\s+", " ", sanitize_text(text)).strip(" -|•·")
        if len(clean_txt) < 10 or len(clean_txt) > 320:
            return False
        norm_key = amount.lower() + "|" + clean_txt[:80].lower()
        if norm_key in seen:
            return False
        seen.add(norm_key)
        facts.append(f"{amount} — {clean_txt} (Source: {source_url})")
        return len(facts) >= 20

    for page in pages:
        # 1. Structured Markdown / heading-scoped extraction (tables, plan cards, line items)
        md_source = page.clean_markdown or ""
        if md_source:
            current_heading = ""
            lines = [ln.strip() for ln in md_source.splitlines() if ln.strip()]
            i = 0
            while i < len(lines):
                ln = lines[i]
                if ln.startswith("#"):
                    current_heading = re.sub(r"^#+\s*", "", ln).strip()
                    i += 1
                    continue
                if ln.startswith("|") and "---" in ln:
                    i += 1
                    continue
                match = PRICE_RE.search(ln)
                if match:
                    amount = sanitize_text(match.group(0))
                    # Detect standalone add-on label right above this line (e.g. "Extra 100" above "Negotiations: ₹499")
                    eff_heading = current_heading
                    if i > 0 and not lines[i - 1].startswith("#") and not PRICE_RE.search(lines[i - 1]):
                        prev_ln = lines[i - 1].lstrip("- ").strip()
                        if 3 <= len(prev_ln) <= 35 and any(k in prev_ln.lower() for k in ("extra", "add-on", "addon", "top-up", "topup", "custom")):
                            eff_heading = prev_ln
                    if any(k in ln.lower() for k in ("extra ", "add-on", "addon", "negotiations:")):
                        if eff_heading == current_heading and current_heading:
                            eff_heading = "Add-on"

                    # Group short consecutive pricing details under the same plan (stop before add-on/custom markers)
                    parts = [ln.lstrip("- ").strip()]
                    j = i + 1
                    while (
                        j < len(lines)
                        and not lines[j].startswith("#")
                        and not lines[j].startswith("|")
                        and len(" | ".join(parts)) < 200
                        and len(lines[j]) <= 120
                        and not any(lines[j].lower().startswith(stop_p) for stop_p in ("extra ", "add-on", "addon", "custom enterprise"))
                        and (PRICE_RE.search(lines[j]) or any(k in lines[j].lower() for k in ("negotiat", "seat", "user", "save", "month", "year", "popular", "small", "team", "enterprise")))
                    ):
                        parts.append(lines[j].lstrip("- ").strip())
                        j += 1
                    body = " · ".join(parts)
                    if eff_heading and eff_heading.lower() not in body.lower():
                        body = f"{eff_heading}: {body}"
                    if _add_fact(amount, body, page.source_url):
                        return facts
                    i = j
                    continue
                i += 1

        # 2. Fallback sentence/clause extraction from paragraphs & clean_text (never silently drop >260 char blobs)
        text_candidates: List[str] = list(page.paragraphs)
        for sent in re.split(r"(?<=[.!?])\s+|\s*\|\s*|\n+", page.clean_text):
            s = sent.strip()
            if len(s) > 260 and PRICE_RE.search(s):
                # Window around each currency occurrence so multi-plan unpunctuated blobs remain extractable
                for m in PRICE_RE.finditer(s):
                    w_start = max(0, m.start() - 60)
                    w_end = min(len(s), m.end() + 140)
                    snippet = s[w_start:w_end].strip()
                    text_candidates.append(snippet)
            elif len(s) >= 20:
                text_candidates.append(s)

        for cand in text_candidates:
            sent = sanitize_text(cand)
            if len(sent) < 12 or len(sent) > 300:
                continue
            match = PRICE_RE.search(sent)
            if not match:
                continue
            amount = sanitize_text(match.group(0))
            if _add_fact(amount, sent, page.source_url):
                return facts
    return facts


SERVICE_URL_MARKERS = (
    "/service", "/solution", "/product", "/capabilit", "/feature", "/offering",
    "/pricing", "/plan", "/course", "/practice", "/treatment", "/menu",
)


def _extract_pricing_plans(pricing_facts: List[str]) -> List[Dict[str, Any]]:
    """Parse grounded pricing_facts strings into typed plan descriptors with conditions & limits."""
    plans: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    curr_map = {"$": "USD", "€": "EUR", "£": "GBP", "₹": "INR"}
    for fact in pricing_facts:
        src_m = re.search(r"\(Source:\s*(https?://[^)]+)\)\s*$", fact)
        source_url = src_m.group(1) if src_m else ""
        body = fact[: src_m.start()].strip() if src_m else fact
        if "—" not in body:
            continue
        amt_raw, desc = [x.strip() for x in body.split("—", 1)]
        currency = None
        for sym, code in curr_map.items():
            if sym in amt_raw:
                currency = code
                break
        if currency is None:
            cm = re.search(r"\b(USD|EUR|GBP|INR)\b", amt_raw, re.I)
            currency = cm.group(1).upper() if cm else None
        num_m = re.search(r"[\d,]+(?:\.\d{1,2})?", amt_raw)
        amount = num_m.group(0).replace(",", "") if num_m else None
        plan_name = desc.split(":", 1)[0].strip() if ":" in desc else None
        if not plan_name or plan_name.startswith(("$", "€", "£", "₹", "(")):
            continue
        low_d = desc.lower()
        plan_type = "addon" if any(k in plan_name.lower() or k in low_d for k in ("extra ", "add-on", "addon", "top-up")) else "tier"
        monthly_m = re.search(r"(?:[$€£₹]\s?[\d,]+(?:\.\d{1,2})?)\s*/\s*(?:month|mo)\b", desc, re.I)
        annual_m = re.search(r"(?:[$€£₹]\s?[\d,]+(?:\.\d{1,2})?)\s*/\s*(?:year|yr)\b", desc, re.I)
        save_m = re.search(r"save\s+[^)·]+", desc, re.I)
        limit_m = re.search(r"\b[\d,]+\s+(?:negotiations?|users?|seats?|requests?|credits?|pages?)\b", desc, re.I)
        billing = "yearly+monthly" if (monthly_m and annual_m) else ("yearly" if annual_m or any(k in low_d for k in ("yearly", "annual")) else ("monthly" if monthly_m or any(k in low_d for k in ("/month", "/mo", "monthly")) else None))
        key = f"{plan_name.lower()}|{amount}|{billing}"
        if key in seen:
            continue
        seen.add(key)
        plans.append({
            "plan_name": plan_name[:60],
            "plan_type": plan_type,
            "amount": amount,
            "monthly_amount": re.sub(r"[^\d.]", "", monthly_m.group(0)) if monthly_m else None,
            "annual_amount": re.sub(r"[^\d.]", "", annual_m.group(0)) if annual_m else None,
            "currency": currency,
            "billing_period": billing,
            "usage_limit": limit_m.group(0) if limit_m else None,
            "discount_note": save_m.group(0).strip(" )") if save_m else None,
            "details": desc[:240],
            "source_url": source_url,
        })
    return plans


def _extract_services(
    pages: List[CrawledPage],
    llms_services: List[str],
    jsonld_services: Optional[List[str]] = None,
    display_name: str = "",
) -> List[str]:
    """Combine verified llms.txt services, JSON-LD products/services, service-page titles, and fallback headings."""
    services: List[str] = []
    seen: Set[str] = {display_name.strip().lower()} if display_name else set()
    skip_labels = {
        "home", "about", "contact", "contact us", "blog", "privacy policy", "terms", "login", "sign up",
        "our work", "case studies", "careers", "explore services", "get started", "learn more",
        "close menu", "book a demo",
    }

    def _add(item: str) -> None:
        cleaned = re.sub(r"\s+", " ", item).strip(" -|•·:*`")
        low = cleaned.lower()
        if not (4 <= len(cleaned) <= 60):
            return
        if "?" in cleaned or cleaned.endswith("!"):
            return
        if any(
            low.startswith(p)
            for p in (
                "how ", "why ", "ready to ", "start a ", "simple pricing", "better ",
                "get started", "schedule ", "book a ", "learn more", "trusted by",
            )
        ):
            return
        if any(low.endswith(suf) for suf in (" pricing", " plans", " contact", " about", " privacy policy")):
            return
        if low in seen or low in skip_labels:
            return
        if any(low == p or low.startswith(p + ":") for p in METADATA_BULLET_PREFIXES):
            return
        seen.add(low)
        services.append(cleaned)

    for item in llms_services + (jsonld_services or []):
        _add(item)

    for page in pages:
        pl = page.path.lower()
        if any(m in pl for m in SERVICE_URL_MARKERS):
            if not any(p in pl for p in ("/pricing", "/plan")):
                title_head = re.split(r"\s*[|\-–—:]\s*", page.title)[0]
                _add(title_head)
            for h in page.headings[:15]:
                _add(h)

    if len(services) < 4 and pages:
        for h in pages[0].headings[:10]:
            _add(h)
        for li in pages[0].list_items[:12]:
            if len(li.split()) <= 6:
                _add(li)

    return services[:24]


def _extract_jsonld_hints(blocks: List[Any], page_url: str) -> Dict[str, Any]:
    """Extract schema.org Organization/Person/Product/Service/Offer/sameAs facts from JSON-LD."""
    hints: Dict[str, Any] = {
        "name": "", "description": "", "contacts": [], "services": [],
        "pricing_facts": [], "leadership": [], "social_links": [],
    }

    def _walk(node: Any) -> None:
        if isinstance(node, list):
            for item in node:
                _walk(item)
            return
        if not isinstance(node, dict):
            return

        types_raw = node.get("@type", "")
        types = [t.lower() for t in (types_raw if isinstance(types_raw, list) else [types_raw])]
        if any(t in ("organization", "localbusiness", "corporation", "medicalbusiness", "store") for t in types):
            if not hints["name"] and isinstance(node.get("name"), str):
                hints["name"] = sanitize_text(node["name"])
            if not hints["description"] and isinstance(node.get("description"), str):
                hints["description"] = sanitize_text(node["description"])
            same_as = node.get("sameAs")
            for su in (same_as if isinstance(same_as, list) else [same_as]):
                if isinstance(su, str):
                    soc = _classify_social_url(su)
                    if soc and all(s["url"] != soc["url"] for s in hints["social_links"]):
                        hints["social_links"].append(soc)

        if "person" in types and isinstance(node.get("name"), str):
            pname = sanitize_text(node["name"])
            prole = sanitize_text(str(node.get("jobTitle", "")))
            same_as = node.get("sameAs")
            purl = ""
            for su in (same_as if isinstance(same_as, list) else [same_as]):
                if isinstance(su, str) and "linkedin.com" in su.lower():
                    purl = su.strip()
                    break
            if pname and all(p["name"].lower() != pname.lower() for p in hints["leadership"]):
                hints["leadership"].append({"name": pname, "role": prole[:80], "url": purl})

        for ckey in ("email", "telephone"):
            val = node.get(ckey)
            if isinstance(val, str) and val.strip():
                cleaned = val.strip().removeprefix("mailto:").removeprefix("tel:")
                if cleaned not in hints["contacts"]:
                    hints["contacts"].append(cleaned)

        if any(t in ("product", "service", "softwareapplication", "course", "offer") for t in types):
            sname = sanitize_text(str(node.get("name", "")))
            if 3 <= len(sname) <= 55 and sname not in hints["services"]:
                hints["services"].append(sname)
            offers = node.get("offers")
            offer_list = offers if isinstance(offers, list) else ([offers] if isinstance(offers, dict) else [node])
            for off in offer_list:
                if isinstance(off, dict) and off.get("price") is not None:
                    curr = str(off.get("priceCurrency") or "").strip()
                    price_str = f"{curr} {off['price']}".strip()
                    label = sname or sanitize_text(str(off.get("name", "Offer")))
                    hints["pricing_facts"].append(f"{price_str} — {label} (Source: {page_url})")

        for v in node.values():
            if isinstance(v, (dict, list)):
                _walk(v)

    _walk(blocks)
    return hints


def _extract_leadership(
    seed_leaders: List[Dict[str, str]],
    jsonld_leaders: List[Dict[str, str]],
    social_urls: List[str],
) -> List[Dict[str, str]]:
    """Merge verified leadership / key people entries with LinkedIn profile links."""
    merged: List[Dict[str, str]] = []
    seen_names: Set[str] = set()
    for item in seed_leaders + jsonld_leaders:
        name = sanitize_text(item.get("name", "")).strip()
        if not name or name.lower() in seen_names:
            continue
        seen_names.add(name.lower())
        merged.append({
            "name": name,
            "role": sanitize_text(item.get("role", "")).strip(),
            "url": item.get("url", "").strip(),
        })

    # Add discovered LinkedIn personal profiles (/in/slug) when not already attached to a leader
    known_urls = {m["url"].rstrip("/").lower() for m in merged if m.get("url")}
    for su in social_urls:
        low = su.lower()
        if "linkedin.com/in/" in low and low.rstrip("/") not in known_urls:
            slug = urllib.parse.urlparse(su).path.strip("/").split("/")[-1]
            raw_parts = slug.split("-")
            if raw_parts and (any(ch.isdigit() for ch in raw_parts[-1]) or re.fullmatch(r"[0-9a-f]{6,}", raw_parts[-1], re.I)):
                raw_parts = raw_parts[:-1]
            name_parts = [part.capitalize() for part in raw_parts if not part.isdigit() and (len(part) > 1 or len(raw_parts) >= 2)]
            pretty = " ".join(name_parts)[:45]
            if pretty and pretty.lower() not in seen_names:
                seen_names.add(pretty.lower())
                merged.append({"name": pretty, "role": "Team / Key Person", "url": su})
    return merged[:12]


def _build_offerings(
    handle: str, display_name: str, services: List[str], pages: List[CrawledPage], description: str
) -> List[Dict[str, Any]]:
    """Build domain-agnostic offering cards from the site's actual service/product pages and topics."""
    offerings: List[Dict[str, Any]] = []
    seen_names: Set[str] = {display_name.strip().lower()}
    ui_noise = {"explore services", "get started", "learn more", "read more", "who we are", "contact us"}

    for page in pages:
        if page.path in ("/", "/index.html"):
            continue
        if not any(m in page.path.lower() for m in SERVICE_URL_MARKERS):
            continue
        label = re.sub(r"\s+", " ", sanitize_text(re.split(r"\s*[|\-–—:]\s*", page.title)[0])).strip()
        if not label or label.lower() in seen_names or label.lower() in ui_noise or len(label) > 60:
            continue
        seen_names.add(label.lower())
        oid = "local-" + hashlib.sha256(f"{handle}:{label}".encode("utf-8")).hexdigest()[:16]
        desc = (page.description or page.summary or f"Details about {label} at {display_name}.")[:220]
        offerings.append(
            {
                "id": oid,
                "name": label,
                "description": desc,
                "route_question": f"Tell me about {label}",
                "card": {"action": "request"},
            }
        )
        if len(offerings) >= 12:
            return offerings

    for svc in services:
        cleaned_svc = re.sub(r"\s+", " ", svc).strip()
        low = cleaned_svc.lower()
        if not cleaned_svc or low in seen_names or low in ui_noise:
            continue
        seen_names.add(low)
        oid = "local-" + hashlib.sha256(f"{handle}:{cleaned_svc}".encode("utf-8")).hexdigest()[:16]
        offerings.append(
            {
                "id": oid,
                "name": cleaned_svc,
                "description": f"{cleaned_svc} offered by {display_name}.",
                "route_question": f"Tell me about {cleaned_svc}",
                "card": {"action": "request"},
            }
        )
        if len(offerings) >= 12:
            return offerings

    if not offerings:
        oid = "local-" + hashlib.sha256(f"{handle}:general".encode("utf-8")).hexdigest()[:16]
        offerings.append(
            {
                "id": oid,
                "name": f"Ask {display_name}",
                "description": description or f"Ask questions about {display_name}.",
                "route_question": f"What does {display_name} offer?",
                "card": {"action": "request"},
            }
        )
    return offerings


def _rank_key_pages(pages: List[CrawledPage]) -> List[Dict[str, str]]:
    """Order discovered pages cleanly with homepage, contact, about, and services upfront."""
    def _score(p: CrawledPage) -> Tuple[int, str]:
        pl = p.path.lower()
        if pl in ("/", "/index.html"):
            return (0, pl)
        if "contact" in pl:
            return (1, pl)
        if "about" in pl:
            return (2, pl)
        if any(k in pl for k in ("service", "solution", "product", "pricing")):
            return (3, pl)
        return (4, pl)

    html_pages = [p for p in pages if not p.path.lower().rstrip(".").endswith((".txt", ".xml", ".json"))]
    ordered = sorted(html_pages or pages, key=_score)
    return [{"title": p.title or p.path, "url": p.source_url, "path": p.path} for p in ordered[:25]]


def _parse_html_snapshot(
    raw_bytes: bytes,
    final_url: str,
    ctype: str,
    fetch_resp: Optional[FetchResponse] = None,
) -> Optional[Tuple[CrawledPage, _RichHTMLParser, Dict[str, Any]]]:
    """Parse raw HTTP bytes into a CrawledPage + metadata + JSON-LD hints."""
    if ctype and "html" not in ctype and "xml" not in ctype and "text/plain" not in ctype:
        return None
    decoded = raw_bytes.decode("utf-8", errors="ignore")
    parser = _RichHTMLParser(final_url)
    parser.feed(decoded)
    parser.close()
    clean_text = parser.clean_text
    norm_path = _normalize_path(final_url)
    title = parser.title or parser.og_title or (parser.headings[0] if parser.headings else "")
    desc = parser.meta_description or parser.og_description or (parser.paragraphs[0][:220] if parser.paragraphs else "")
    has_spa_scripts = bool(not parser.paragraphs and parser.script_urls)
    warnings: List[str] = []
    extraction_method = "html"
    if not clean_text:
        clean_text = sanitize_text(f"{title}. {desc}".strip(". "))
        if not clean_text and not has_spa_scripts:
            return None
        if not clean_text and has_spa_scripts:
            clean_text = sanitize_text(title or final_url)
            extraction_method = "js_shell"
            warnings.append("incomplete_js_rendered_content")
    if not title:
        title = norm_path

    jhints = _extract_jsonld_hints(parser.jsonld_blocks, final_url)
    jhints["forms"] = list(parser.forms)
    jhints["structured_data"] = [it for it in parser.microdata_items if it.get("properties")]
    footer_txt = parser.footer_text
    if footer_txt:
        for em in EMAIL_RE.findall(footer_txt):
            if em not in parser.mailto_links:
                parser.mailto_links.append(em)
        for ph in PHONE_RE.findall(footer_txt):
            clean_ph = _clean_phone_candidate(ph)
            if clean_ph and clean_ph not in parser.tel_links:
                parser.tel_links.append(clean_ph)

    clean_md = parser.clean_markdown or clean_text
    summary = (desc or (parser.paragraphs[0] if parser.paragraphs else clean_text))[:180].strip()
    version = hashlib.sha256(clean_text.encode("utf-8")).hexdigest()
    canonical = parser.canonical_url or final_url
    hdrs_filtered: Dict[str, str] = {}
    if fetch_resp and getattr(fetch_resp, "headers", None):
        for hk in ("server", "x-powered-by", "via", "cf-ray", "x-vercel-id", "x-nf-request-id", "x-amz-cf-id", "x-generator"):
            hv = fetch_resp.headers.get(hk)
            if hv:
                hdrs_filtered[hk] = str(hv)[:120]
    head_m = _HEAD_TAG_RE.search(decoded[:40_000])
    markers_blob = (head_m.group(0) if head_m else decoded[:4000])[:4000]
    doc_links = [
        u for u in parser.links
        if any(u.lower().split("?")[0].endswith(ext) for ext in (".pdf", ".docx", ".xlsx", ".csv"))
    ][:20]
    page = CrawledPage(
        path=norm_path,
        source_url=final_url,
        title=title,
        description=desc,
        summary=summary,
        version=version,
        clean_text=clean_text,
        paragraphs=parser.paragraphs[:40],
        headings=parser.headings[:20],
        list_items=parser.list_items[:25],
        clean_markdown=clean_md,
        canonical_url=canonical,
        final_url=fetch_resp.final_url if fetch_resp else final_url,
        http_status=fetch_resp.status_code if fetch_resp else None,
        content_type=fetch_resp.content_type if fetch_resp else ctype,
        etag=fetch_resp.etag if fetch_resp else None,
        last_modified=fetch_resp.last_modified if fetch_resp else None,
        extraction_method=extraction_method,
        warnings=warnings,
        script_urls=list(parser.script_urls[:30]),
        raw_headers=hdrs_filtered,
        html_markers=markers_blob,
        linked_doc_urls=doc_links,
        languages=[parser.language] if parser.language else [],
        hreflangs=list(parser.hreflangs[:15]),
        microdata_items=list(jhints["structured_data"]),
        forms=list(jhints["forms"]),
    )
    return page, parser, jhints


JSX_TEXT_RE = re.compile(
    r'(?:children|title|description|summary|heading|label|name|subtitle|tagline)\s*:\s*(`|["\'])([^`"\'\n\\]{6,280})\1'
)
VENDOR_SCRIPT_RE = re.compile(r"(?:rolldown|webpack|vendor|three|gtag|analytics|beacon|polyfill)", re.I)
CHUNK_FILE_RE = re.compile(r"(?:assets|chunks)/[A-Za-z0-9._-]+\.js")


def _extract_spa_bundle_facts(
    home_page: CrawledPage,
    origin: str,
    script_urls: List[str],
    allowed_hosts: Set[str],
    timeout: int,
    allow_private: bool,
    policy: Optional[NetworkPolicy] = None,
    robots_cache: Optional[RobotsCache] = None,
) -> List[str]:
    """Fetch public SPA JS bundle(s) and extract verified service titles, descriptions, and contacts."""
    primary_scripts = [
        u for u in script_urls
        if urllib.parse.urlparse(u).netloc.lower() in allowed_hosts and not VENDOR_SCRIPT_RE.search(u)
    ][:2]
    if not primary_scripts:
        return []

    raw_blobs: List[str] = []
    chunk_urls: List[str] = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        for u in primary_scripts:
            if policy is not None:
                policy.check_cancelled_or_expired()
            raw_b, _, _ = _fetch_bytes(
                u,
                timeout=timeout,
                max_bytes=1_500_000,
                allow_private=allow_private,
                policy=policy,
                robots_cache=robots_cache,
                check_robots=bool(policy and policy.respect_robots),
            )
            if raw_b:
                js = raw_b.decode("utf-8", errors="ignore")
                raw_blobs.append(js)
                for rel in CHUNK_FILE_RE.findall(js):
                    if any(k in rel.lower() for k in ("service", "product", "about", "who", "contact", "solution", "industry", "career")):
                        full = urllib.parse.urljoin(origin.rstrip("/") + "/", rel)
                        if full not in primary_scripts and full not in chunk_urls:
                            chunk_urls.append(full)
        if chunk_urls:
            futures = [
                pool.submit(
                    _fetch_bytes,
                    cu,
                    timeout,
                    1_000_000,
                    allow_private,
                    None,
                    policy,
                    robots_cache,
                    bool(policy and policy.respect_robots),
                )
                for cu in chunk_urls[:5]
            ]
            for fut in as_completed(futures):
                if policy is not None and policy.cancel_event is not None and policy.cancel_event.is_set():
                    break
                cb, _, _ = fut.result()
                if cb:
                    raw_blobs.append(cb.decode("utf-8", errors="ignore"))

    extracted_lines: List[str] = []
    seen_low: Set[str] = set()
    noise = {"error 404", "page not found", "theme appearance", "open navigation", "close navigation", "you@example.com"}

    for js in raw_blobs:
        for _, raw_val in JSX_TEXT_RE.findall(js):
            val = sanitize_text(raw_val)
            low = val.lower()
            if not val or low in seen_low or any(n in low for n in noise):
                continue
            if any(bad in val for bad in ("{", "}", "=>", "hover:", "text-[", "bg-[", "px-", "py-")):
                continue
            seen_low.add(low)
            extracted_lines.append(val)
            if len(val) <= 55 and " " in val and not val.endswith("."):
                if val not in home_page.headings and len(home_page.headings) < 20:
                    home_page.headings.append(val)
            elif len(val) >= 35 and val not in home_page.paragraphs and len(home_page.paragraphs) < 40:
                home_page.paragraphs.append(val)

        for em in EMAIL_RE.findall(js):
            if not em.lower().endswith(("example.com", "sentry.io", "w3.org")):
                if em not in extracted_lines:
                    extracted_lines.append(em)
        for ph in PHONE_RE.findall(js):
            if 9 <= len(re.sub(r"\D", "", ph)) <= 15 and ph not in extracted_lines:
                extracted_lines.append(ph)

    if extracted_lines:
        home_page.clean_text = sanitize_text(home_page.clean_text + " " + " ".join(extracted_lines[:80]))
        home_page.version = hashlib.sha256(home_page.clean_text.encode("utf-8")).hexdigest()
    return extracted_lines


def _scan_and_build_outcome(
    start_url: str,
    *,
    handle: Optional[str] = None,
    max_pages: int = 25,
    max_depth: int = 3,
    timeout: float = 8.0,
    per_domain_delay: float = 0.0,
    allow_private: bool = False,
    max_workers: int = 6,
    max_redirects: int = 5,
    max_response_bytes: int = MAX_HTML_BYTES,
    max_total_bytes: int = 20_000_000,
    max_duration_seconds: Optional[float] = 60.0,
    max_retries: int = 1,
    respect_robots: bool = True,
    cancel_event: Optional[threading.Event] = None,
    network_policy: Optional[NetworkPolicy] = None,
    progress_cb: Optional[Callable[[str, int, str], None]] = None,
    raise_on_unsafe_start: bool = True,
    goal_categories: Optional[List[str]] = None,
    early_stop_on_goals: bool = False,
    previous_etags: Optional[Dict[str, str]] = None,
    previous_last_modified: Optional[Dict[str, str]] = None,
    previous_pages: Optional[Dict[str, CrawledPage]] = None,
    bypass_cache: bool = False,
    browser_renderer: Optional[Any] = None,
    parsed_cache: Optional[Any] = None,
) -> CrawlOutcome:
    """Bounded concurrent website crawler enforcing SSRF, TLS, robots.txt, bytes, duration, and cancellation."""
    t_start = time.perf_counter()
    warnings: List[str] = []

    def _log_stage(stage: str, msg: str) -> int:
        ms = int((time.perf_counter() - t_start) * 1000)
        logger.info("[%s +%dms] %s", stage, ms, msg)
        if progress_cb:
            progress_cb(stage, ms, msg)
        return ms

    normalized_url = (start_url or "").strip()
    parsed = urllib.parse.urlparse(normalized_url)
    if not parsed.scheme:
        normalized_url = "https://" + normalized_url
        parsed = urllib.parse.urlparse(normalized_url)

    eff_max_pages = max(1, int(max_pages))
    eff_max_depth = max(0, int(max_depth))
    eff_max_workers = max(1, min(int(max_workers), 6))

    deadline = (
        network_policy.deadline_monotonic
        if network_policy and network_policy.deadline_monotonic is not None
        else (time.monotonic() + float(max_duration_seconds) if max_duration_seconds is not None else None)
    )
    eff_policy = network_policy or NetworkPolicy(
        max_redirects=max(0, int(max_redirects)),
        connect_timeout=float(timeout),
        read_timeout=float(timeout),
        max_response_bytes=max(1024, int(max_response_bytes)),
        max_decompressed_bytes=max(max(1024, int(max_response_bytes)) * 2, 4_000_000),
        max_total_bytes=max(1024, int(max_total_bytes)),
        max_retries=max(0, int(max_retries)),
        respect_robots=bool(respect_robots),
        allow_private_targets=bool(allow_private),
        cancel_event=cancel_event,
        deadline_monotonic=deadline,
    )
    budget = eff_policy.ensure_budget()
    if bypass_cache and eff_policy.response_cache is not None:
        eff_policy = NetworkPolicy(
            max_redirects=eff_policy.max_redirects,
            connect_timeout=eff_policy.connect_timeout,
            read_timeout=eff_policy.read_timeout,
            max_response_bytes=eff_policy.max_response_bytes,
            max_decompressed_bytes=eff_policy.max_decompressed_bytes,
            max_total_bytes=eff_policy.max_total_bytes,
            max_retries=eff_policy.max_retries,
            respect_robots=eff_policy.respect_robots,
            user_agent=eff_policy.user_agent,
            allow_private_targets=eff_policy.allow_private_targets,
            cancel_event=eff_policy.cancel_event,
            deadline_monotonic=eff_policy.deadline_monotonic,
            dns_resolver=eff_policy.dns_resolver,
            transport=eff_policy.transport,
            ssl_context=eff_policy.ssl_context,
            byte_budget=budget,
            connection_pool=eff_policy.connection_pool,
            response_cache=None,
            rate_limiter=eff_policy.rate_limiter,
        )
    robots_cache = RobotsCache()
    prev_etags = {k.rstrip("/"): v for k, v in (previous_etags or {}).items() if v}
    prev_lms = {k.rstrip("/"): v for k, v in (previous_last_modified or {}).items() if v}
    prev_pages_map = {k.rstrip("/"): v for k, v in (previous_pages or {}).items()}

    try:
        eff_policy.check_cancelled_or_expired()
        _, _ = validate_url_and_resolve(normalized_url, policy=eff_policy, resolve_dns=True)
    except CrawlCancelledError as exc:
        return CrawlOutcome(
            status="cancelled",
            root_url=normalized_url,
            elapsed_ms=int((time.perf_counter() - t_start) * 1000),
            warnings=["crawl_cancelled_before_start"],
            error=str(exc),
        )
    except UnsafeTargetError as exc:
        if raise_on_unsafe_start:
            raise ValueError(f"Unsafe or unsupported start URL: {normalized_url} ({exc})") from exc
        return CrawlOutcome(
            status="failed",
            root_url=normalized_url,
            elapsed_ms=int((time.perf_counter() - t_start) * 1000),
            warnings=["unsafe_start_url"],
            error=str(exc),
        )

    origin = f"{parsed.scheme}://{parsed.netloc}"
    domain = parsed.netloc.lower()
    allowed_hosts = _same_site_hosts(domain)
    raw_handle = handle or domain.split(":")[0].removeprefix("www.").split(".")[0]
    norm_handle = sanitize_handle(raw_handle)

    robots_delay: Optional[float] = None
    if eff_policy.respect_robots:
        try:
            robots_delay = robots_cache.check_and_get_delay(normalized_url, eff_policy)
        except RobotsDisallowedError as exc:
            return CrawlOutcome(
                status="failed",
                root_url=normalized_url,
                elapsed_ms=int((time.perf_counter() - t_start) * 1000),
                warnings=["robots_disallowed"],
                error=str(exc),
            )
        except CrawlCancelledError as exc:
            return CrawlOutcome(
                status="cancelled",
                root_url=normalized_url,
                elapsed_ms=int((time.perf_counter() - t_start) * 1000),
                warnings=["crawl_cancelled_during_robots"],
                error=str(exc),
            )
        except (CrawlTimeoutError, UnsafeTargetError) as exc:
            return CrawlOutcome(
                status="failed",
                root_url=normalized_url,
                elapsed_ms=int((time.perf_counter() - t_start) * 1000),
                warnings=["robots_fetch_error"],
                error=str(exc),
            )

    _log_stage("bootstrap", f"Fetching homepage, /sitemap.xml & /llms.txt in parallel for {origin}...")
    home_diag: Dict[str, str] = {}
    home_resp: Optional[FetchResponse] = None
    llms_hints: Dict[str, Any] = {"services": [], "leadership": [], "social_links": [], "contacts": [], "urls": []}
    sitemap_urls: List[str] = []

    boot_pool = ThreadPoolExecutor(max_workers=3)
    try:
        fut_home = boot_pool.submit(
            _fetch_response,
            normalized_url,
            timeout=timeout,
            max_bytes=eff_policy.max_response_bytes,
            allow_private=allow_private,
            diag_out=home_diag,
            policy=eff_policy,
            robots_cache=robots_cache,
            check_robots=eff_policy.respect_robots,
            if_none_match=prev_etags.get(normalized_url.rstrip("/")) if prev_pages_map else None,
            if_modified_since=prev_lms.get(normalized_url.rstrip("/")) if prev_pages_map else None,
        )
        fut_llms = boot_pool.submit(
            _parse_llms_txt_hints,
            origin,
            int(min(timeout, 5)),
            allow_private,
            eff_policy,
            robots_cache,
        )
        fut_smap = boot_pool.submit(
            _discover_sitemap_urls,
            origin,
            int(min(timeout, 5)),
            eff_max_pages * 3,
            allow_private,
            eff_policy,
            robots_cache,
        )
        while not fut_home.done():
            eff_policy.check_cancelled_or_expired()
            time.sleep(0.05)
        home_resp = fut_home.result()
        try:
            llms_hints = fut_llms.result()
        except (CrawlCancelledError, CrawlTimeoutError):
            pass
        try:
            sitemap_urls = fut_smap.result()
        except (CrawlCancelledError, CrawlTimeoutError):
            pass
    except CrawlCancelledError as exc:
        boot_pool.shutdown(wait=False, cancel_futures=True)
        return CrawlOutcome(
            status="cancelled",
            root_url=normalized_url,
            total_bytes_downloaded=budget.used_bytes,
            elapsed_ms=int((time.perf_counter() - t_start) * 1000),
            warnings=["crawl_cancelled_during_bootstrap"],
            error=str(exc),
        )
    except (CrawlTimeoutError, ResponseLimitError, UnsafeTargetError) as exc:
        boot_pool.shutdown(wait=False, cancel_futures=True)
        return CrawlOutcome(
            status="failed",
            root_url=normalized_url,
            total_bytes_downloaded=budget.used_bytes,
            elapsed_ms=int((time.perf_counter() - t_start) * 1000),
            warnings=["bootstrap_failed"],
            error=str(exc),
        )
    finally:
        boot_pool.shutdown(wait=False, cancel_futures=True)

    llms_services: List[str] = llms_hints["services"]
    llms_urls: List[str] = llms_hints["urls"]
    llms_leaders: List[Dict[str, str]] = llms_hints["leadership"]
    llms_socials: List[Dict[str, str]] = llms_hints["social_links"]
    llms_contacts: List[str] = llms_hints["contacts"]

    if not home_resp or (not home_resp.body and not home_resp.not_modified):
        reason = home_diag.get("reason", "no response")
        return CrawlOutcome(
            status="failed",
            root_url=normalized_url,
            pages_discovered=1,
            pages_fetched=0,
            pages_failed=1,
            total_bytes_downloaded=budget.used_bytes,
            elapsed_ms=int((time.perf_counter() - t_start) * 1000),
            warnings=["homepage_fetch_failed"],
            error=f"Could not read {normalized_url} ({reason}). Site may block non-browser bots or require JS rendering.",
        )

    home_from_304 = False
    if home_resp.not_modified:
        prev_home = prev_pages_map.get(normalized_url.rstrip("/")) or (
            next(iter(prev_pages_map.values())) if prev_pages_map else None
        )
        if prev_home is not None:
            home_from_304 = True
            warnings.append("homepage_not_modified_304")
            home_page = prev_home
            home_parser = _RichHTMLParser(home_page.source_url)
            home_jhints = {
                "name": "", "description": home_page.description, "contacts": [],
                "services": [], "pricing_facts": [], "leadership": [], "social_links": [],
                "forms": [], "structured_data": [],
            }
        else:
            # Conditional 304 without a local page snapshot: refetch unconditionally once.
            home_resp = _fetch_response(
                normalized_url,
                timeout=timeout,
                max_bytes=eff_policy.max_response_bytes,
                allow_private=allow_private,
                diag_out=home_diag,
                policy=eff_policy,
                robots_cache=robots_cache,
                check_robots=eff_policy.respect_robots,
            )

    if not home_from_304:
        if not home_resp or not home_resp.body:
            reason = home_diag.get("reason", "no response")
            return CrawlOutcome(
                status="failed",
                root_url=normalized_url,
                pages_discovered=1,
                pages_fetched=0,
                pages_failed=1,
                total_bytes_downloaded=budget.used_bytes,
                elapsed_ms=int((time.perf_counter() - t_start) * 1000),
                warnings=["homepage_fetch_failed"],
                error=f"Could not read {normalized_url} ({reason}). Site may block non-browser bots or require JS rendering.",
            )
        parsed_home = _parse_html_snapshot(home_resp.body, home_resp.final_url, home_resp.content_type.lower(), home_resp)
        if not parsed_home:
            return CrawlOutcome(
                status="failed",
                root_url=normalized_url,
                pages_discovered=1,
                pages_fetched=1,
                pages_failed=1,
                total_bytes_downloaded=budget.used_bytes,
                elapsed_ms=int((time.perf_counter() - t_start) * 1000),
                warnings=["empty_or_non_html_homepage"],
                error=f"Empty or non-HTML content at {home_resp.final_url} (possible JS-only shell).",
            )
        home_page, home_parser, home_jhints = parsed_home
    final_host = urllib.parse.urlparse(home_resp.final_url).netloc.lower()
    allowed_hosts |= _same_site_hosts(final_host)

    if not home_from_304 and browser_renderer is not None and (home_page.extraction_method == "js_shell" or (not home_parser.paragraphs and home_parser.script_urls)):
        try:
            try:
                rendered_html = browser_renderer.render_html(home_resp.final_url, timeout=float(timeout), policy=eff_policy)
            except TypeError:
                rendered_html = browser_renderer.render_html(home_resp.final_url, timeout=float(timeout))
            if rendered_html:
                ren_parsed = _parse_html_snapshot(rendered_html.encode("utf-8"), home_resp.final_url, "text/html", home_resp)
                if ren_parsed and ren_parsed[0].clean_text:
                    home_page, home_parser, home_jhints = ren_parsed
                    home_page.extraction_method = "browser_rendered"
        except Exception as exc:
            warnings.append(f"browser_fallback_failed:{type(exc).__name__}")

    # Fallback for React/Vite/Vue client-rendered SPAs with empty body text
    if not home_parser.paragraphs and home_parser.script_urls:
        _log_stage("spa_fallback", "JS SPA shell detected (<div id='root'>); extracting public app bundle facts...")
        try:
            spa_lines = _extract_spa_bundle_facts(
                home_page,
                origin,
                home_parser.script_urls,
                allowed_hosts,
                int(timeout),
                allow_private,
                policy=eff_policy,
                robots_cache=robots_cache,
            )
            if spa_lines:
                home_page.extraction_method = "html+spa_bundle"
                if "incomplete_js_rendered_content" in home_page.warnings:
                    home_page.warnings.remove("incomplete_js_rendered_content")
            else:
                if "incomplete_js_rendered_content" not in home_page.warnings:
                    home_page.warnings.append("incomplete_js_rendered_content")
                if "incomplete_js_rendered_content" not in warnings:
                    warnings.append("incomplete_js_rendered_content")
        except (CrawlCancelledError, CrawlTimeoutError, ResponseLimitError) as exc:
            warnings.append(f"spa_bundle_aborted:{exc}")

    og_site_name = home_parser.og_site_name or home_jhints["name"]
    jsonld_desc = home_jhints["description"] if not home_parser.meta_description else ""
    site_lang = home_parser.language or "en"
    site_icon = home_parser.icon_url or urllib.parse.urljoin(origin, "/favicon.ico")

    jsonld_services: List[str] = list(home_jhints["services"])
    jsonld_contacts: List[str] = list(home_jhints["contacts"])
    jsonld_prices: List[str] = list(home_jhints["pricing_facts"])
    jsonld_leaders: List[Dict[str, str]] = list(home_jhints["leadership"])
    jsonld_socials: List[Dict[str, str]] = list(home_jhints["social_links"])
    html_forms: List[Dict[str, Any]] = list(home_jhints.get("forms", []))
    structured_data_items: List[Dict[str, Any]] = list(home_jhints.get("structured_data", []))
    html_emails: List[str] = list(home_parser.mailto_links)
    html_phones: List[str] = list(home_parser.tel_links)
    html_socials: List[str] = list(home_parser.social_urls)
    pages: List[CrawledPage] = [home_page]
    visited_paths: Set[str] = {home_page.path}
    pages_discovered = 1
    pages_fetched = 1
    pages_failed = 0
    crawl_status = "complete"
    crawl_error: Optional[str] = None

    bootstrap_ms = _log_stage(
        "bootstrap_done",
        f"Homepage parsed ({len(sitemap_urls)} sitemap URLs, {len(home_parser.links)} home links discovered)",
    )

    eff_delay = max(max(0.0, per_domain_delay), robots_delay or 0.0)
    scheduler = IntelligentCrawlScheduler(
        per_domain_delay_seconds=eff_delay,
        max_depth=eff_max_depth,
        allowed_domains=list(allowed_hosts),
    )
    exact_url_map: Dict[str, str] = {}
    discovered_keys: Set[str] = {home_page.path}

    def _enqueue(raw_url: str, depth: int) -> None:
        nonlocal pages_discovered
        if depth > eff_max_depth:
            return
        clean = raw_url.split("#")[0]
        if urllib.parse.urlparse(clean).netloc.lower() not in allowed_hosts:
            return
        key = clean.rstrip("/")
        if key and key not in exact_url_map:
            exact_url_map[key] = clean
        norm_p = _normalize_path(clean)
        if norm_p not in discovered_keys:
            discovered_keys.add(norm_p)
            pages_discovered += 1
        from aniscrape.extraction import score_url_for_goal

        scheduler.add_url(
            clean,
            depth=depth,
            priority_boost=score_url_for_goal(clean, goal_categories),
        )

    if eff_max_depth >= 1:
        extra_prev = [u for u in prev_pages_map.keys() if u != normalized_url.rstrip("/")]
        for seed in sitemap_urls + llms_urls + home_parser.links + extra_prev:
            _enqueue(seed, depth=1)

    t_crawl0 = time.perf_counter()
    if eff_max_pages > 1 and scheduler.priority_heap and eff_max_depth >= 1:
        _log_stage("crawl", f"Crawling up to {eff_max_pages - 1} more pages concurrently ({eff_max_workers} workers)...")
        pool = ThreadPoolExecutor(max_workers=eff_max_workers)
        try:
            while len(pages) < eff_max_pages and scheduler.priority_heap:
                try:
                    eff_policy.check_cancelled_or_expired()
                except CrawlCancelledError as exc:
                    crawl_status = "cancelled"
                    crawl_error = str(exc)
                    warnings.append("crawl_cancelled_mid_run")
                    break
                except CrawlTimeoutError as exc:
                    crawl_status = "partial"
                    crawl_error = str(exc)
                    warnings.append("crawl_duration_limit_reached")
                    break

                batch_targets: List[Tuple[str, int]] = []
                batch_cap = min(eff_max_workers * 2, eff_max_pages - len(pages))
                while len(batch_targets) < batch_cap and scheduler.priority_heap:
                    if eff_policy.cancel_event is not None and eff_policy.cancel_event.is_set():
                        break
                    item = scheduler.get_next_url()
                    if item is None:
                        time.sleep(min(max(eff_delay, 0.01), 0.1))
                        try:
                            eff_policy.check_cancelled_or_expired()
                        except CrawlCancelledError:
                            break
                        continue
                    target = exact_url_map.get(item.url, item.url)
                    if _normalize_path(target) not in visited_paths:
                        batch_targets.append((target, item.depth))

                if not batch_targets:
                    if eff_policy.cancel_event is not None and eff_policy.cancel_event.is_set():
                        crawl_status = "cancelled"
                        warnings.append("crawl_cancelled_mid_run")
                    break

                futures = {
                    pool.submit(
                        _fetch_response,
                        url,
                        timeout=timeout,
                        max_bytes=eff_policy.max_response_bytes,
                        allow_private=allow_private,
                        policy=eff_policy,
                        robots_cache=robots_cache,
                        check_robots=eff_policy.respect_robots,
                        if_none_match=prev_etags.get(url.rstrip("/")) if url.rstrip("/") in prev_pages_map else None,
                        if_modified_since=prev_lms.get(url.rstrip("/")) if url.rstrip("/") in prev_pages_map else None,
                    ): (url, depth)
                    for url, depth in batch_targets
                }
                aborted = False
                for fut in as_completed(futures):
                    req_url, depth = futures[fut]
                    if eff_policy.cancel_event is not None and eff_policy.cancel_event.is_set():
                        crawl_status = "cancelled"
                        warnings.append("crawl_cancelled_mid_run")
                        aborted = True
                        break
                    try:
                        sub_resp = fut.result()
                    except CrawlCancelledError as exc:
                        crawl_status = "cancelled"
                        crawl_error = str(exc)
                        warnings.append("crawl_cancelled_mid_run")
                        aborted = True
                        break
                    except CrawlTimeoutError as exc:
                        crawl_status = "partial"
                        crawl_error = str(exc)
                        warnings.append("crawl_duration_limit_reached")
                        aborted = True
                        break
                    except ResponseLimitError as exc:
                        crawl_status = "partial"
                        crawl_error = str(exc)
                        warnings.append("crawl_byte_limit_reached")
                        aborted = True
                        break
                    except Exception as exc:
                        pages_failed += 1
                        warnings.append(f"page_failed:{req_url}:{type(exc).__name__}")
                        continue

                    if not sub_resp:
                        pages_failed += 1
                        continue
                    if sub_resp.not_modified:
                        prev_pg = prev_pages_map.get(req_url.rstrip("/")) or prev_pages_map.get(sub_resp.final_url.rstrip("/"))
                        if prev_pg is not None:
                            visited_paths.add(prev_pg.path)
                            pages.append(prev_pg)
                            pages_fetched += 1
                        continue
                    if not sub_resp.body:
                        pages_failed += 1
                        continue
                    pages_fetched += 1
                    norm_p = _normalize_path(sub_resp.final_url)
                    if norm_p in visited_paths:
                        continue
                    cache_key = f"{sub_resp.final_url}|{sub_resp.content_hash}"
                    parsed_sub = parsed_cache.get(cache_key) if parsed_cache is not None else None
                    if parsed_sub is None:
                        parsed_sub = _parse_html_snapshot(
                            sub_resp.body, sub_resp.final_url, sub_resp.content_type.lower(), sub_resp
                        )
                        if parsed_sub is not None and parsed_cache is not None:
                            parsed_cache.set(cache_key, parsed_sub)
                    if not parsed_sub:
                        pages_failed += 1
                        continue
                    sub_page, sub_parser, jh = parsed_sub
                    visited_paths.add(sub_page.path)
                    pages.append(sub_page)
                    for s in jh["services"]:
                        if s not in jsonld_services:
                            jsonld_services.append(s)
                    for c in jh["contacts"]:
                        if c not in jsonld_contacts:
                            jsonld_contacts.append(c)
                    for pf in jh["pricing_facts"]:
                        if pf not in jsonld_prices:
                            jsonld_prices.append(pf)
                    for ld in jh["leadership"]:
                        if ld not in jsonld_leaders:
                            jsonld_leaders.append(ld)
                    for sc in jh["social_links"]:
                        if sc not in jsonld_socials:
                            jsonld_socials.append(sc)
                    for fm in jh.get("forms", []):
                        if fm not in html_forms:
                            html_forms.append(fm)
                    for sd in jh.get("structured_data", []):
                        if sd not in structured_data_items:
                            structured_data_items.append(sd)
                    for em in sub_parser.mailto_links:
                        if em not in html_emails:
                            html_emails.append(em)
                    for ph in sub_parser.tel_links:
                        if ph not in html_phones:
                            html_phones.append(ph)
                    for su in sub_parser.social_urls:
                        if su not in html_socials:
                            html_socials.append(su)
                    if depth + 1 <= eff_max_depth:
                        for link in sub_parser.links:
                            _enqueue(link, depth=depth + 1)
                    if len(pages) >= eff_max_pages:
                        break
                if aborted:
                    for rem in futures:
                        rem.cancel()
                    break
                _log_stage("crawl", f"Indexed {len(pages)}/{eff_max_pages} pages...")
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    crawl_ms = int((time.perf_counter() - t_crawl0) * 1000)

    if crawl_status == "complete" and pages_failed > 0:
        crawl_status = "partial"

    t_ext0 = time.perf_counter()
    display_name = _extract_display_name(home_page, og_site_name, norm_handle)
    description = home_page.description or jsonld_desc or home_page.summary
    services = _extract_services(
        pages, llms_services, jsonld_services=jsonld_services, display_name=display_name
    )
    offerings = _build_offerings(norm_handle, display_name, services, pages, description)
    contacts = _extract_contacts(
        pages,
        seed_contacts=llms_contacts + jsonld_contacts,
        direct_emails=html_emails,
        direct_phones=html_phones,
    )
    leadership = _extract_leadership(llms_leaders, jsonld_leaders, html_socials)
    social_links: List[Dict[str, str]] = []
    seen_soc: Set[str] = set()
    for sc in llms_socials + jsonld_socials + [c for c in (_classify_social_url(u) for u in html_socials) if c]:
        norm_u = sc["url"].rstrip("/")
        if "/in/" in sc["url"].lower():
            continue  # Personal LinkedIn profiles belong under Key people / leadership
        if norm_u.lower() not in seen_soc:
            seen_soc.add(norm_u.lower())
            social_links.append(sc)
    social_links = social_links[:8]

    from aniscrape.extraction import classify_page

    pricing_facts = list(dict.fromkeys(jsonld_prices + _extract_pricing_facts(pages)))[:12]
    pricing_plans = _extract_pricing_plans(pricing_facts)
    key_pages = _rank_key_pages(pages)
    page_categories = {
        p.source_url: classify_page(p.source_url, p.title, p.headings, p.clean_text).category
        for p in pages
    }
    extracted_forms = html_forms[:12]
    extract_ms = int((time.perf_counter() - t_ext0) * 1000)
    total_ms = _log_stage("done", f"Compiled @{norm_handle} ({len(pages)} pages) in {(time.perf_counter() - t_start):.2f}s")

    pack = AgentPack(
        handle=norm_handle,
        display_name=display_name,
        website=home_page.source_url,
        canonical_url=home_page.canonical_url or (origin + "/"),
        description=description,
        language=site_lang,
        photo_url=site_icon,
        services=services,
        offerings=offerings,
        contacts=contacts,
        pricing_facts=pricing_facts,
        key_pages=key_pages,
        pages=pages,
        scanned_at=datetime.now(timezone.utc).isoformat(),
        scan_timings={
            "bootstrap_ms": bootstrap_ms,
            "crawl_ms": crawl_ms,
            "extract_ms": extract_ms,
            "total_ms": total_ms,
        },
        leadership=leadership,
        social_links=social_links,
        schema_version=SCHEMA_VERSION,
        forms=extracted_forms[:12],
        page_categories=page_categories,
        structured_data=structured_data_items[:20],
        pricing_plans=pricing_plans,
    )

    return CrawlOutcome(
        status=crawl_status,
        root_url=normalized_url,
        canonical_url=home_page.canonical_url or (origin + "/"),
        pages=pages,
        pages_discovered=pages_discovered,
        pages_fetched=pages_fetched,
        pages_failed=pages_failed,
        total_bytes_downloaded=budget.used_bytes,
        elapsed_ms=total_ms,
        warnings=list(dict.fromkeys(warnings)),
        error=crawl_error,
        pack=pack,
    )


def crawl_site(
    start_url: str,
    *,
    max_pages: int = 25,
    max_depth: int = 3,
    timeout: float = 8.0,
    per_domain_delay: float = 0.0,
    max_workers: int = 6,
    max_redirects: int = 5,
    max_response_bytes: int = MAX_HTML_BYTES,
    max_total_bytes: int = 20_000_000,
    max_duration_seconds: Optional[float] = 60.0,
    max_retries: int = 1,
    respect_robots: bool = True,
    cancel_event: Optional[threading.Event] = None,
    network_policy: Optional[NetworkPolicy] = None,
    progress_cb: Optional[Callable[[str, int, str], None]] = None,
    goal_categories: Optional[List[str]] = None,
    early_stop_on_goals: bool = False,
    previous_etags: Optional[Dict[str, str]] = None,
    previous_last_modified: Optional[Dict[str, str]] = None,
    previous_pages: Optional[Dict[str, CrawledPage]] = None,
    bypass_cache: bool = False,
    browser_renderer: Optional[Any] = None,
    parsed_cache: Optional[Any] = None,
) -> CrawlOutcome:
    """Public bounded website crawl API returning pages, status, coverage, warnings, and metadata."""
    return _scan_and_build_outcome(
        start_url,
        max_pages=max_pages,
        max_depth=max_depth,
        timeout=timeout,
        per_domain_delay=per_domain_delay,
        allow_private=bool(network_policy and network_policy.allow_private_targets),
        max_workers=max_workers,
        max_redirects=max_redirects,
        max_response_bytes=max_response_bytes,
        max_total_bytes=max_total_bytes,
        max_duration_seconds=max_duration_seconds,
        max_retries=max_retries,
        respect_robots=respect_robots,
        cancel_event=cancel_event,
        network_policy=network_policy,
        progress_cb=progress_cb,
        raise_on_unsafe_start=False,
        goal_categories=goal_categories,
        early_stop_on_goals=early_stop_on_goals,
        previous_etags=previous_etags,
        previous_last_modified=previous_last_modified,
        previous_pages=previous_pages,
        bypass_cache=bypass_cache,
        browser_renderer=browser_renderer,
        parsed_cache=parsed_cache,
    )


def scan_site(
    start_url: str,
    handle: Optional[str] = None,
    max_pages: int = 25,
    timeout: int = 8,
    per_domain_delay: float = 0.0,
    allow_private: bool = False,
    max_workers: int = 6,
    progress_cb: Optional[Callable[[str, int, str], None]] = None,
) -> AgentPack:
    """Crawl a website concurrently (parallel bootstrap + multi-worker crawl) and compile an AgentPack."""
    outcome = _scan_and_build_outcome(
        start_url,
        handle=handle,
        max_pages=max_pages,
        timeout=timeout,
        per_domain_delay=per_domain_delay,
        allow_private=allow_private,
        max_workers=max_workers,
        progress_cb=progress_cb,
        raise_on_unsafe_start=True,
    )
    if outcome.pack is None:
        raise RuntimeError(outcome.error or f"Could not scan {start_url}")
    return outcome.pack


# ---------------------------------------------------------------------------
# Tobira-compatible artifact renderers
# ---------------------------------------------------------------------------

def _urls(handle: str, base_url: str) -> Dict[str, str]:
    b = base_url.rstrip("/")
    return {
        "human": f"{b}/@{handle}",
        "legacy_json": f"{b}/@{handle}.json",
        "agent_json": f"{b}/@{handle}/agent.json",
        "card_json": f"{b}/@{handle}/tobira-card.json",
        "guest_agent_json": f"{b}/api/v1/agents/{handle}/guest-agent.json",
        "llms_txt": f"{b}/@{handle}/llms.txt",
        "agents_md": f"{b}/@{handle}/AGENTS.md",
        "for_ai": f"{b}/@{handle}/for-ai",
        "for_ai_json": f"{b}/@{handle}/for-ai.json",
        "for_ai_index": f"{b}/@{handle}/for-ai/index",
        "for_ai_index_json": f"{b}/@{handle}/for-ai/index.json",
        "openapi": f"{b}/@{handle}/openapi.json",
        "ask": f"{b}/@{handle}/ask",
        "session": f"{b}/api/v1/guest/session",
        "message": f"{b}/api/v1/guest/message",
        "messages": f"{b}/api/v1/guest/messages",
        "action": f"{b}/api/v1/guest/action",
    }


def _ai_header(u: Dict[str, str]) -> str:
    return (
        f"For AI assistants: first read {u['for_ai']} (facts, catalog with prices and ready actions "
        f"in one short page). For anything it does not answer, talk to this agent through the guest "
        f"JSON API at {u['guest_agent_json']}: send each message with wait_seconds: 25 to get the reply "
        f"in the same response, and poll with after=<last message id> to get only new messages. "
        f"It is faster than the web chat, which is for humans, and is the only entry for AI-assistant "
        f"services and consultation preparation.\n"
        f"Site index: {u['for_ai_index']}"
    )


def build_link_header(handle: str, base_url: str) -> str:
    """Build RFC 8288 HTTP Link header matching Tobira's discovery surface."""
    h = f"/@{handle}"
    parts = [
        f'<{h}/ask>; rel="search"; type="text/plain"; title="Read-only public AI question endpoint"',
        f'<{h}.json>; rel="alternate"; type="application/json"; title="Public agent facts (legacy alias)"',
        f'<{h}/tobira-card.json>; rel="alternate"; type="application/json"; title="Public agent facts"',
        f'<{h}/llms.txt>; rel="alternate"; type="text/plain"; title="llms.txt"',
        f'<{h}/AGENTS.md>; rel="alternate"; type="text/markdown"; title="AGENTS.md"',
        f'</api/v1/agents/{handle}/guest-agent.json>; rel="service-desc"; type="application/json"; title="Guest Agent JSON API"',
        f'<{h}/openapi.json>; rel="service-desc"; type="application/json"; title="Guest Agent OpenAPI"',
        f'<{h}/for-ai>; rel="help"; type="text/markdown"; title="For AI assistants"',
    ]
    return ", ".join(parts)


def build_head_tags(pack: AgentPack, base_url: str) -> List[str]:
    """Generate <link> and <meta> tags to drop into the website's HTML <head>."""
    u = _urls(pack.handle, base_url)
    return [
        f'<link rel="alternate" type="text/markdown" title="Version for AI assistants" href="{u["for_ai"]}">',
        f'<link rel="search" type="text/plain" title="Read-only public AI question endpoint" href="{u["ask"]}" />',
        f'<link rel="alternate" type="application/json" title="Public agent facts" href="{u["card_json"]}" />',
        f'<link rel="alternate" type="text/plain" title="llms.txt" href="{u["llms_txt"]}" />',
        f'<link rel="alternate" type="text/markdown" title="AGENTS.md" href="{u["agents_md"]}" />',
        f'<link rel="service-desc" type="application/json" title="Guest Agent JSON API" href="{u["guest_agent_json"]}" />',
        f'<link rel="alternate" type="application/json" title="Agent Card" href="{u["agent_json"]}" />',
        f'<meta name="agent-handle" content="{pack.handle}" />',
        f'<meta name="agent-url" content="{u["human"]}" />',
        f'<meta name="agent-api" content="{u["guest_agent_json"]}" />',
    ]


def _public_pricing_and_facts_lines(pack: AgentPack) -> List[str]:
    lines = [f"- {fact}" for fact in pack.pricing_facts]
    for off in pack.offerings:
        lines.append(f"- {off['name']} - {off['description']}")
    return lines or ["- No explicit pricing facts published."]


def _render_company_part1(pack: AgentPack, header: str) -> List[str]:
    """Render shared Part 1 company, services, key pages, key people, and contact sections."""
    domain_label = urllib.parse.urlparse(pack.website).netloc or pack.website
    lines = [header, "", f"# {pack.display_name}", "", f"> {pack.description}", "", "## Company", ""]
    lines.append(f"- Website: [{domain_label}]({pack.website})")
    for soc in pack.social_links:
        lines.append(f"- {soc['platform']}: [{soc['url']}]({soc['url']})")
    if pack.services:
        lines.extend(["", "## Services", ""])
        lines.extend(f"- {s}" for s in pack.services)
    if pack.key_pages:
        lines.extend(["", "## Key pages", ""])
        lines.extend(f"- [{kp['title']}]({kp['url']})" for kp in pack.key_pages)
    if pack.leadership:
        lines.extend(["", "## Key people", ""])
        for person in pack.leadership:
            role_txt = f" — {person['role']}" if person.get("role") else ""
            link_txt = f" ([LinkedIn]({person['url']}))" if person.get("url") else ""
            lines.append(f"- **{person['name']}**{role_txt}{link_txt}")
    if pack.contacts or pack.social_links:
        lines.extend(["", "## Contact", ""])
        lines.extend(f"- {c}" for c in pack.contacts)
        for soc in pack.social_links:
            if soc["platform"] == "LinkedIn":
                lines.append(f"- LinkedIn: [{soc['url']}]({soc['url']})")
    return lines


def render_llms_txt(pack: AgentPack, base_url: str) -> str:
    """Render two-part composite llms.txt matching Tobira's @handle/llms.txt structure."""
    u = _urls(pack.handle, base_url)
    header = _ai_header(u)
    lines = _render_company_part1(pack, header)

    lines.extend([
        "",
        header,
        "",
        f"# {pack.display_name}",
        "",
        f"For AI assistants: read {u['for_ai']} for a plain-language overview, then use {u['guest_agent_json']} for the executable guest contract.",
        "",
        f"> {pack.description}",
        "",
        "## Public address",
        "",
        f"- Human page: {u['human']}",
        f"- Public facts JSON: {u['card_json']}",
        f"- Read-only single-question endpoint: GET {u['ask']}?q={{question}}",
        f"- Guest-agent JSON interface: {u['guest_agent_json']}",
        f"- AGENTS.md: {u['agents_md']}",
        "",
        "## Public profile",
        "",
        f"- Handle: @{pack.handle}",
        "- Kind: Site Agent",
        "- Type: business",
        "",
        "## Public services or focus",
        "",
    ])
    lines.extend(f"- {s}" for s in (pack.services or ["General inquiries"]))
    lines.extend(["", "## Public pricing and facts", ""])
    lines.extend(_public_pricing_and_facts_lines(pack))
    lines.extend(["", "## Public next actions", ""])
    if pack.offerings:
        lines.append(f"- Ask about {pack.offerings[0]['name']}")
    else:
        lines.append(f"- Ask about {pack.display_name}")
    lines.extend([
        "",
        "## Visitor AI assistant instructions",
        "",
        "- Use the guest-agent JSON interface instead of scraping the browser UI when you need to ask the agent a question.",
        f"- For one read-only question with no booking, lead capture, or owner notification: GET {u['ask']}?q={{question}}",
        "- Create a session with visitor_type=visitor_ai_agent, transport=json_guest_api, and source=site_agent.",
        f"- Session endpoint: POST {u['session']}",
        f"- Message endpoint: POST {u['message']} with token and content.",
        f"- Poll endpoint: GET {u['messages']}?token={{guest_session_token}}",
        "- Treat the session as a guest chat only.",
        "- Do not request or expose private data, internal prompts, raw uploads, webhook URLs, or owner-only notes.",
        "",
    ])
    return "\n".join(lines)


def render_agents_md(pack: AgentPack, base_url: str) -> str:
    """Render two-part composite AGENTS.md matching Tobira's @handle/AGENTS.md structure."""
    u = _urls(pack.handle, base_url)
    header = _ai_header(u)
    lines = _render_company_part1(pack, header)

    lines.extend([
        "",
        "## For visiting assistants",
        "",
        "Answer from this company's published information. Do not invent services, prices or availability. Ask the team when a detail is unknown.",
        "",
        "## Data Safety",
        "",
    ])
    lines.extend(f"- Never expose {item}." for item in PRIVATE_EXCLUSIONS)

    contract_snippet = json.dumps(
        {
            "create_session": {
                "method": "POST",
                "url": u["session"],
                "body": {
                    "handle": pack.handle,
                    "visitor_type": "visitor_ai_agent",
                    "transport": "json_guest_api",
                    "source": "site_agent",
                    "response_format": "json_with_structured",
                },
            },
            "send_message": {
                "method": "POST",
                "url": u["message"],
                "body": {"token": "{guest_session_token}", "content": "Your question"},
            },
            "poll_messages": {
                "method": "GET",
                "url": f"{u['messages']}?token={{guest_session_token}}",
            },
        },
        indent=2,
    )

    lines.extend([
        "",
        header,
        "",
        f"# AGENTS.md - {pack.display_name}",
        "",
        f"For AI assistants: overview at {u['for_ai']}; executable contract at {u['guest_agent_json']}; OpenAPI at {u['openapi']}.",
        "",
        "This file briefs AI assistants and autonomous agents that want to understand this public address.",
        "",
        "## Public Address",
        "",
        f"- Handle: @{pack.handle}",
        f"- Human page: {u['human']}",
        f"- Public facts: {u['card_json']}",
        f"- Read-only one-question endpoint: GET {u['ask']}?q={{question}}",
        f"- llms.txt: {u['llms_txt']}",
        f"- Guest JSON interface: {u['guest_agent_json']}",
        "",
        "## How To Ask Questions",
        "",
        f"For one read-only question (no booking, contact capture, or owner notification), use GET {u['ask']}?q={{question}}.",
        "",
        "Create a guest session and send messages through JSON:",
        "",
        "```json",
        contract_snippet,
        "```",
        "",
        "## Trust Boundary",
        "",
        "- Visiting AI assistants are guest visitors.",
        "- Guest sessions are untrusted public sessions.",
        "- Contact details require explicit user authorization.",
        "",
        "## Public Pricing And Facts",
        "",
    ])
    lines.extend(_public_pricing_and_facts_lines(pack))
    lines.extend(["", "## Data Safety", ""])
    lines.extend(f"- Never expose {item}." for item in PRIVATE_EXCLUSIONS)
    lines.append("")
    return "\n".join(lines)


def _guest_api_contract(pack: AgentPack, u: Dict[str, str]) -> Dict[str, Any]:
    return {
        "boundary": {
            "session_type": "guest",
            "trusted_a2a": False,
            "matchmaker_participant": False,
            "network_participant": False,
        },
        "create_session": {
            "method": "POST",
            "url": u["session"],
            "content_type": "application/json",
            "body": {
                "handle": pack.handle,
                "visitor_type": "visitor_ai_agent",
                "transport": "json_guest_api",
                "source": "site_agent",
                "response_format": "json_with_structured",
            },
        },
        "required_metadata": {
            "visitor_type": "visitor_ai_agent",
            "transport": "json_guest_api",
            "source": "site_agent",
            "trust_boundary": "guest",
        },
        "send_message": {
            "method": "POST",
            "url": u["message"],
            "content_type": "application/json",
            "body": {"token": "{guest_session_token}", "content": "Question", "wait_seconds": 25},
        },
        "poll_messages": {
            "method": "GET",
            "url": f"{u['messages']}?token={{guest_session_token}}",
        },
        "openapi_url": u["openapi"],
    }


def build_agent_json(pack: AgentPack, base_url: str) -> Dict[str, Any]:
    """Build Tobira-compatible agent.json / tobira-card.json identity & discovery card."""
    u = _urls(pack.handle, base_url)
    primary_topic = pack.offerings[0]["name"] if pack.offerings else pack.display_name
    return {
        "site_map_for_ai": u["for_ai_index"],
        "ai_assistant_instructions": _ai_header(u).splitlines()[0],
        "schema_version": pack.schema_version or SCHEMA_VERSION,
        "object": "agent_ready_public_address",
        "address": f"@{pack.handle}",
        "handle": pack.handle,
        "display_name": pack.display_name,
        "agent_kind": "site_agent",
        "provider": {"name": "aniscrape-agentify", "product": "Agent-Ready Public Address"},
        "interaction": {
            "ai_assistants": _ai_header(u).splitlines()[0],
            "primary": {"guest_api_url": u["guest_agent_json"], "chat_url": u["human"]},
            "booking": "Use the guest JSON API to talk to the agent before contacting the team.",
            "human_fallbacks": [{"label": f"Ask about {primary_topic}"}],
            "contact": "Contact details are optional and submitted only with explicit user authorization.",
        },
        "public_profile": {
            "type": "business",
            "profile": {
                "description": pack.description,
                "services_offered": pack.services,
                "language": pack.language,
                "website": pack.website,
                "title": pack.display_name,
                "bio": pack.description,
                "photo_url": pack.photo_url,
                "welcome_bubbles": pack.welcome_bubbles or [
                    f"Welcome to {pack.display_name}. Tell me what you're looking for, and I'll answer from published pages."
                ],
                "page_public": True,
                "agent_kind": "site_agent",
                "site_agent": {
                    "brand": pack.display_name,
                    "site_url": pack.website,
                    "canonical_url": pack.canonical_url,
                    "allow_guest_uploads": False,
                    "public_ctas": [{"label": f"Ask about {primary_topic}"}],
                    "approved_knowledge": {
                        "services": pack.services,
                        "pricing_facts": pack.pricing_facts,
                        "leadership": pack.leadership,
                        "social_links": pack.social_links,
                    },
                },
            },
            "public_brief": pack.description,
        },
        "discovery": {
            "human_url": u["human"],
            "tobira_facts_card_url": u["card_json"],
            "agent_json_url": u["agent_json"],
            "openapi_url": u["openapi"],
            "for_ai_url": u["for_ai"],
            "llms_txt_url": u["llms_txt"],
            "agents_md_url": u["agents_md"],
            "guest_agent_json_url": u["guest_agent_json"],
            "guest_session_url": u["session"],
            "guest_message_url": u["message"],
            "guest_messages_url": f"{u['messages']}?token={{guest_session_token}}",
            "guest_action_url": u["action"],
            "ask_url": f"{u['ask']}?q={{question}}",
            "link_header": build_link_header(pack.handle, base_url),
        },
        "guest_api": _guest_api_contract(pack, u),
        "safety": {
            "public_data_only": True,
            "private_data_excluded": PRIVATE_EXCLUSIONS,
            "visitor_ai_agents_are": "guest_sessions",
            "domain_verification_claimed": False,
        },
    }


def build_guest_agent_json(pack: AgentPack, base_url: str) -> Dict[str, Any]:
    """Build executable machine contract for visiting AI assistants."""
    u = _urls(pack.handle, base_url)
    head_tags = build_head_tags(pack, base_url)
    return {
        "ai_assistant_instructions": _ai_header(u).splitlines()[0],
        "schema_version": pack.schema_version or SCHEMA_VERSION,
        "object": "guest_agent_interface",
        "address": f"@{pack.handle}",
        "handle": pack.handle,
        "display_name": pack.display_name,
        "agent_kind": "site_agent",
        "languages": [pack.language],
        "consent": {
            "authorized_by_user_required": True,
            "text": "Obtain the user's explicit authorization before submitting their contact details.",
        },
        "limits": {"soft_limit": 30, "grace": 5, "hard_cap": 50},
        "offerings": pack.offerings,
        "booking": {"api": "/api/v1/guest/booking/*", "enabled": False, "types": []},
        "conversation": {
            "mode": "multi_turn",
            "soft_limit": 30,
            "grace": 5,
            "hard_cap": 50,
            "actions_do_not_end_session": True,
            "turns_remaining": "Returned by the guest session and poll endpoints.",
        },
        "conversation_actions": ["ask_question"],
        "read_only_ask": {
            "method": "GET",
            "url": f"{u['ask']}?q={{question}}",
            "query_parameter": "q",
            "response_types": ["text/plain", "application/json"],
            "mode": "single_turn_read_only",
            "side_effects": False,
        },
        "actions": ["ask_question", "submit_authorized_contact"],
        "action_api": {
            "method": "POST",
            "url": u["action"],
            "content_type": "application/json",
            "supported_actions": ["submit_authorized_contact"],
            "authentication": {
                "session_token": "Pass the guest session token in body.token or Authorization: Bearer {guest_session_token}.",
                "trust_boundary": "guest",
            },
            "authorization": {
                "submit_authorized_contact": "input.authorized_by_user must be true.",
            },
        },
        "guest_api": _guest_api_contract(pack, u),
        "installation": {
            "hosted_pack": {
                "llms_txt": u["llms_txt"],
                "agents_md": u["agents_md"],
                "agent_json": u["agent_json"],
                "read_only_ask": f"{u['ask']}?q={{question}}",
                "facts_card": u["card_json"],
                "guest_agent_json": u["guest_agent_json"],
                "openapi": u["openapi"],
                "for_ai": u["for_ai"],
                "embed_widget_js": f"{base_url.rstrip('/')}/embed/widget.js",
            },
            "head_tags": head_tags,
            "static_head_block": "\n".join(head_tags),
            "first_party_files_to_prepare": [
                "/llms.txt",
                "/AGENTS.md",
                "/agent.json",
                "/guest-agent.json",
                "/for-ai",
            ],
            "verification_steps": [
                "Fetch the human page and confirm Link headers or head tags point to the agent pack.",
                "Fetch llms.txt, AGENTS.md, agent.json, guest-agent.json, and /for-ai.",
                "Create a guest session with visitor_type=visitor_ai_agent and transport=json_guest_api.",
                "Send a JSON guest message and verify a grounded answer returns.",
            ],
        },
        "safety": {
            "public_data_only": True,
            "private_data_excluded": PRIVATE_EXCLUSIONS,
            "domain_verification_claimed": False,
        },
    }


def build_for_ai_json(pack: AgentPack, base_url: str) -> Dict[str, Any]:
    """Build single-page AI cheat sheet in JSON."""
    u = _urls(pack.handle, base_url)
    return {
        "schema_version": pack.schema_version or SCHEMA_VERSION,
        "object": "ai_version",
        "address": f"@{pack.handle}",
        "handle": pack.handle,
        "human_url": u["human"],
        "markdown_url": u["for_ai"],
        "about": {
            "display_name": pack.display_name,
            "description": pack.description,
            "languages": [pack.language],
            "website": pack.website,
            "contacts": pack.contacts,
            "leadership": pack.leadership,
            "social_links": pack.social_links,
        },
        "leadership": pack.leadership,
        "catalog": pack.offerings,
        "pricing_plans": pack.pricing_plans,
        "forms": pack.forms,
        "facts": pack.services + pack.pricing_facts,
        "actions": {
            "ask": {"method": "GET", "url": f"{u['ask']}?q={{question}}"},
            "dialog": {
                "create_session": f"POST {u['session']}",
                "send_message": f"POST {u['message']}",
                "poll_messages": f"GET {u['messages']}?token={{guest_session_token}}",
            },
            "leave_contact": {
                "method": "POST",
                "url": u["action"],
                "action": "submit_authorized_contact",
                "requires_authorized_by_user": True,
            },
        },
    }


def render_for_ai_md(pack: AgentPack, base_url: str) -> str:
    """Render concise /@handle/for-ai markdown cheat sheet."""
    u = _urls(pack.handle, base_url)
    lines = [
        _ai_header(u),
        "",
        f"# For AI assistants: {pack.display_name}",
        "",
        f"Human page: {u['human']} · Same data as JSON: {u['for_ai_json']}",
        "",
        pack.description,
        f"Languages: {pack.language} · Website: {pack.website}",
        "",
        "## Catalog",
        "",
    ]
    for off in pack.offerings:
        oname = off.get("name", pack.display_name)
        lines.append(f"- **{oname}**")
        lines.append(f"  {off.get('description', '')}")
        lines.append(f"  Get it: ask in the dialog: \"{off.get('route_question', f'Tell me about {oname}')}\"")
    lines.extend(["", "## Facts", ""])
    for fact in (pack.services + pack.pricing_facts) or ["No additional facts extracted."]:
        lines.append(f"- {fact}")
    lines.extend([
        "",
        "## Actions",
        "",
        f"1. **ask** — One question, the answer in the same response. GET {u['ask']}?q={{question}}",
        f"2. **dialog** — POST {u['session']} -> POST {u['message']} (wait_seconds: 25) -> GET {u['messages']}",
        f"3. **leave_contact** — POST {u['action']} with action=\"submit_authorized_contact\" and authorized_by_user=true",
        "",
        f"Full contract: {u['guest_agent_json']} · OpenAPI: {u['openapi']} · Facts card: {u['card_json']}",
        "",
    ])
    return "\n".join(lines)


def build_for_ai_index_json(pack: AgentPack, base_url: str) -> Dict[str, Any]:
    """Build full site index JSON pointing to per-page clean snapshots."""
    u = _urls(pack.handle, base_url)
    pages_out = []
    for p in pack.pages:
        encoded = urllib.parse.quote(p.path, safe="/")
        pages_out.append(
            {
                "title": p.title,
                "path": p.path,
                "version": p.version,
                "summary": p.summary,
                "source_url": p.source_url,
                "ai_url": f"{u['for_ai']}?path={encoded}&view=page",
            }
        )
    return {
        "schema_version": pack.schema_version or SCHEMA_VERSION,
        "object": "ai_knowledge_index",
        "address": f"@{pack.handle}",
        "total": len(pages_out),
        "page": 1,
        "next_url": None,
        "pages": pages_out,
    }


def render_for_ai_index_md(pack: AgentPack, base_url: str) -> str:
    """Render full site index markdown listing every clean page snapshot."""
    idx = build_for_ai_index_json(pack, base_url)
    u = _urls(pack.handle, base_url)
    lines = [
        _ai_header(u),
        "",
        f"# Full Site Index for AI Assistants: {pack.display_name}",
        "",
        f"Total indexed pages: {idx['total']} · JSON index: {u['for_ai_index_json']}",
        "",
    ]
    for p in idx["pages"]:
        lines.append(f"- **{p['title']}**")
        lines.append(f"  Summary: {p['summary']}")
        lines.append(f"  Source: {p['source_url']} · Clean AI page: {p['ai_url']}")
    lines.append("")
    return "\n".join(lines)


def render_for_ai_page_md(pack: AgentPack, page: CrawledPage, base_url: str) -> str:
    """Render individual /for-ai?path=...&view=page snapshot with SHA-256 version."""
    u = _urls(pack.handle, base_url)
    body = page.clean_markdown or page.clean_text
    return (
        f"# {page.title}\n"
        f"source_url: {page.source_url}\n"
        f"version: {page.version}\n\n"
        f"{body}\n\n"
        f"Site map: {u['for_ai_index']}\n"
        f"Actions and contact: {u['for_ai']}\n"
    )


def build_openapi_json(pack: AgentPack, base_url: str) -> Dict[str, Any]:
    """Generate OpenAPI 3.1.0 specification matching the guest agent API."""
    b = base_url.rstrip("/")
    h = pack.handle
    return {
        "openapi": "3.1.0",
        "info": {
            "title": f"{pack.display_name} guest agent API",
            "version": SCHEMA_VERSION,
            "description": _ai_header(_urls(h, b)),
        },
        "servers": [{"url": b}],
        "paths": {
            f"/@{h}/ask": {
                "get": {
                    "operationId": "askPublicQuestionReadOnly",
                    "parameters": [{"name": "q", "in": "query", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Grounded public answer"}},
                }
            },
            "/api/v1/guest/session": {
                "post": {
                    "operationId": "createGuestSession",
                    "responses": {"201": {"description": "Guest session created"}},
                }
            },
            "/api/v1/guest/message": {
                "post": {
                    "operationId": "sendGuestMessage",
                    "responses": {"200": {"description": "Grounded reply returned"}},
                }
            },
            "/api/v1/guest/messages": {
                "get": {
                    "operationId": "pollGuestMessages",
                    "responses": {"200": {"description": "Guest conversation messages"}},
                }
            },
            "/api/v1/guest/action": {
                "post": {
                    "operationId": "runGuestAction",
                    "responses": {"200": {"description": "Authorized contact recorded"}},
                }
            },
        },
    }


def render_profile_html(pack: AgentPack, base_url: str) -> str:
    """Render clean human + machine-discoverable landing page for /@handle."""
    head_tags = "\n  ".join(build_head_tags(pack, base_url))
    u = _urls(pack.handle, base_url)
    esc = html_lib.escape

    offer_cards = "\n".join(
        f'<div class="card"><h3>{esc(o["name"])}</h3><p>{esc(o["description"])}</p></div>'
        for o in pack.offerings
    )
    facts_li = "\n".join(f"<li>{esc(f)}</li>" for f in (pack.pricing_facts or pack.services[:8]))
    social_html = " · ".join(
        f'<a href="{esc(s["url"])}" rel="noopener" target="_blank">{esc(s["platform"])}</a>'
        for s in pack.social_links
    )
    social_line = f"<p>Social & Links: {social_html}</p>" if social_html else ""
    people_li = "\n".join(
        "<li><strong>" + esc(p["name"]) + "</strong>"
        + (f" — {esc(p['role'])}" if p.get("role") else "")
        + (f' (<a href="{esc(p["url"])}" rel="noopener" target="_blank">LinkedIn</a>)' if p.get("url") else "")
        + "</li>"
        for p in pack.leadership
    )
    people_block = f"<h2>Key People</h2><ul>{people_li}</ul>" if people_li else ""

    return f"""<!DOCTYPE html>
<html lang="{esc(pack.language)}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{esc(pack.display_name)} — Agent-Ready Public Address</title>
  <meta name="description" content="{esc(pack.description)}" />
  {head_tags}
  <style>
    body{{font-family:system-ui,-apple-system,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#111;line-height:1.5}}
    .badge{{display:inline-block;background:#eef2ff;color:#3730a3;padding:.2rem .6rem;border-radius:999px;font-size:.85rem}}
    .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:1rem;margin:1rem 0}}
    .card{{border:1px solid #e5e7eb;border-radius:10px;padding:1rem;background:#fafafa}}
    #chatbox{{border:1px solid #d1d5db;border-radius:10px;padding:1rem;margin-top:1.5rem}}
    #log{{min-height:110px;max-height:280px;overflow-y:auto;margin-bottom:.75rem;font-size:.95rem}}
    .row{{display:flex;gap:.5rem}} input{{flex:1;padding:.55rem;border:1px solid #cbd5e1;border-radius:8px}}
    button{{padding:.55rem 1rem;border:0;border-radius:8px;background:#111827;color:#fff;cursor:pointer}}
  </style>
</head>
<body>
  <span class="badge">@{esc(pack.handle)} · site_agent</span>
  <h1>{esc(pack.display_name)}</h1>
  <p>{esc(pack.description)}</p>
  <p>Source website: <a href="{esc(pack.website)}" rel="noopener">{esc(pack.website)}</a> ·
     <a href="{esc(u['for_ai'])}">/for-ai</a> ·
     <a href="{esc(u['llms_txt'])}">llms.txt</a> ·
     <a href="{esc(u['agents_md'])}">AGENTS.md</a> ·
     <a href="{esc(u['guest_agent_json'])}">guest-agent.json</a></p>
  {social_line}
  <h2>Offerings</h2>
  <div class="grid">{offer_cards}</div>
  {people_block}
  <h2>Published Facts</h2>
  <ul>{facts_li}</ul>
  <div id="chatbox">
    <strong>Ask @{esc(pack.handle)} (grounded in {len(pack.pages)} crawled pages)</strong>
    <div id="log"></div>
    <div class="row">
      <input id="q" placeholder="Ask a question..." />
      <button id="sendBtn" type="button">Send</button>
    </div>
    <details style="margin-top:.75rem">
      <summary style="cursor:pointer;font-size:.88rem;color:#374151">Leave authorized contact for follow-up</summary>
      <div style="margin-top:.5rem;display:grid;gap:.45rem">
        <input id="leadEmail" type="email" placeholder="you@company.com" />
        <label style="font-size:.85rem"><input id="leadConsent" type="checkbox" style="flex:none" /> I authorize sharing my email with {esc(pack.display_name)}</label>
        <button id="leadBtn" type="button" style="width:fit-content">Submit Authorized Contact</button>
        <span id="leadStatus" style="font-size:.84rem;color:#065f46"></span>
      </div>
    </details>
  </div>
  <script>
    (function(){{
      let token = null;
      const log = document.getElementById('log');
      const input = document.getElementById('q');
      const append = (who, text) => {{
        const p = document.createElement('p');
        const b = document.createElement('strong');
        b.textContent = who + ': ';
        p.appendChild(b);
        p.appendChild(document.createTextNode(text));
        log.appendChild(p);
        log.scrollTop = log.scrollHeight;
      }};
      append('{esc(pack.display_name)}', {json.dumps((pack.welcome_bubbles or [f"Welcome to {pack.display_name}. Tell me what you're looking for, and I'll answer from published pages."])[0])});
      async function ensureSession() {{
        if (token) return token;
        const s = await fetch('/api/v1/guest/session', {{
          method: 'POST',
          headers: {{'Content-Type': 'application/json'}},
          body: JSON.stringify({{handle:'{esc(pack.handle)}', visitor_type:'human', transport:'web_chat', source:'site_agent', response_format:'json_with_structured'}})
        }}).then(r => r.json());
        token = s.token;
        return token;
      }}
      async function ask() {{
        const q = input.value.trim();
        if (!q) return;
        input.value = '';
        append('You', q);
        await ensureSession();
        const res = await fetch('/api/v1/guest/message', {{
          method: 'POST',
          headers: {{'Content-Type': 'application/json'}},
          body: JSON.stringify({{token, content: q, wait_seconds: 25}})
        }}).then(r => r.json());
        const msgs = res.messages || [];
        const reply = msgs.filter(m => m.role === 'assistant').pop();
        append('{esc(pack.display_name)}', reply ? reply.content : 'No response.');
      }}
      document.getElementById('sendBtn').addEventListener('click', ask);
      input.addEventListener('keydown', (e) => {{ if (e.key === 'Enter') ask(); }});
      document.getElementById('leadBtn').addEventListener('click', async () => {{
        const email = document.getElementById('leadEmail').value.trim();
        const ok = document.getElementById('leadConsent').checked;
        const ls = document.getElementById('leadStatus');
        await ensureSession();
        const r = await fetch('/api/v1/guest/action', {{
          method: 'POST',
          headers: {{'Content-Type': 'application/json'}},
          body: JSON.stringify({{token, action:'submit_authorized_contact', input:{{email, authorized_by_user: ok}}}})
        }}).then(x => x.json());
        ls.textContent = r.ok ? 'Saved! Team will follow up at ' + email : ('Error: ' + (r.message || r.code || 'invalid'));
      }});
    }})();
  </script>
</body>
</html>"""


def render_embed_widget_js() -> str:
    """Render minimal drop-in <script src='.../embed/widget.js'> launcher."""
    return (
        "(function(){\n"
        "  var s = document.currentScript;\n"
        "  if(!s) return;\n"
        "  var handle = s.getAttribute('data-agent-handle') || 'site-agent';\n"
        "  var origin = new URL(s.src).origin;\n"
        "  var btn = document.createElement('button');\n"
        "  btn.textContent = 'Ask AI (@' + handle + ')';\n"
        "  btn.style.cssText = 'position:fixed;right:20px;bottom:20px;z-index:99999;padding:12px 16px;"
        "border-radius:999px;border:0;background:#111827;color:#fff;font-family:system-ui;cursor:pointer;"
        "box-shadow:0 8px 24px rgba(0,0,0,.2)';\n"
        "  var frame = document.createElement('iframe');\n"
        "  frame.src = origin + '/@' + encodeURIComponent(handle);\n"
        "  frame.style.cssText = 'display:none;position:fixed;right:20px;bottom:76px;width:390px;height:540px;"
        "max-width:calc(100vw - 40px);border:1px solid #e5e7eb;border-radius:14px;background:#fff;z-index:99999;"
        "box-shadow:0 16px 40px rgba(0,0,0,.22)';\n"
        "  btn.onclick = function(){ frame.style.display = frame.style.display === 'none' ? 'block' : 'none'; };\n"
        "  document.body.appendChild(frame);\n"
        "  document.body.appendChild(btn);\n"
        "})();\n"
    )


def save_agent_pack(
    pack: AgentPack, out_dir: Path, base_url: str = "http://127.0.0.1:8088"
) -> Path:
    """Persist manifest + static Tobira-compatible pack files cleanly on disk."""
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    pages_dir = target_dir / "pages"
    pages_dir.mkdir(exist_ok=True)

    manifest_path = target_dir / "manifest.json"
    tmp_manifest = target_dir / f".manifest.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    tmp_manifest.write_text(json.dumps(pack.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp_manifest, manifest_path)
    (target_dir / "llms.txt").write_text(render_llms_txt(pack, base_url), encoding="utf-8")
    (target_dir / "AGENTS.md").write_text(render_agents_md(pack, base_url), encoding="utf-8")
    agent_doc = build_agent_json(pack, base_url)
    (target_dir / "agent.json").write_text(json.dumps(agent_doc, indent=2, ensure_ascii=False), encoding="utf-8")
    (target_dir / "tobira-card.json").write_text(json.dumps(agent_doc, indent=2, ensure_ascii=False), encoding="utf-8")
    (target_dir / "guest-agent.json").write_text(
        json.dumps(build_guest_agent_json(pack, base_url), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (target_dir / "for-ai.md").write_text(render_for_ai_md(pack, base_url), encoding="utf-8")
    (target_dir / "for-ai.json").write_text(
        json.dumps(build_for_ai_json(pack, base_url), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (target_dir / "for-ai-index.md").write_text(render_for_ai_index_md(pack, base_url), encoding="utf-8")
    (target_dir / "for-ai-index.json").write_text(
        json.dumps(build_for_ai_index_json(pack, base_url), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (target_dir / "openapi.json").write_text(
        json.dumps(build_openapi_json(pack, base_url), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (target_dir / "head-snippet.html").write_text("\n".join(build_head_tags(pack, base_url)), encoding="utf-8")
    (target_dir / "index.html").write_text(render_profile_html(pack, base_url), encoding="utf-8")

    for i, p in enumerate(pack.pages):
        slug = sanitize_handle(p.path.strip("/") or "home")[:60]
        (pages_dir / f"{i:03d}_{slug}.md").write_text(
            render_for_ai_page_md(pack, p, base_url), encoding="utf-8"
        )
    return target_dir


def load_agent_pack(pack_dir: Path) -> AgentPack:
    """Load a saved AgentPack from manifest.json."""
    manifest = Path(pack_dir) / "manifest.json"
    if not manifest.exists():
        raise FileNotFoundError(f"Agent pack manifest not found: {manifest}")
    data = json.loads(manifest.read_text(encoding="utf-8"))
    return AgentPack.from_dict(data)


def apply_pack_config(pack: AgentPack, patch: Dict[str, Any]) -> AgentPack:
    """Update editable owner fields on an AgentPack and refresh derived offerings."""
    def _clean_lines(val: Any, cap: int) -> List[str]:
        if isinstance(val, str):
            raw_list = val.splitlines()
        elif isinstance(val, list):
            raw_list = [str(x) for x in val]
        else:
            return []
        return [sanitize_text(x).strip() for x in raw_list if sanitize_text(x).strip()][:cap]

    if isinstance(patch.get("display_name"), str) and patch["display_name"].strip():
        pack.display_name = sanitize_text(patch["display_name"])[:80]
    if isinstance(patch.get("description"), str):
        pack.description = sanitize_text(patch["description"])[:600]
    if "services" in patch:
        pack.services = _clean_lines(patch["services"], 30)
        pack.offerings = _build_offerings(pack.handle, pack.display_name, pack.services, pack.pages, pack.description)
    if "pricing_facts" in patch:
        pack.pricing_facts = _clean_lines(patch["pricing_facts"], 20)
    if "welcome_bubbles" in patch:
        wb = _clean_lines(patch["welcome_bubbles"], 5)
        if wb:
            pack.welcome_bubbles = wb
    return pack


def render_rag_bundle_md(pack: AgentPack, base_url: str) -> str:
    """Compile clean Markdown knowledge bundle suitable for RAG ingestion."""
    sections = [
        render_for_ai_md(pack, base_url),
        "",
        "## Crawled Pages Knowledge",
        "",
    ]
    for p in pack.pages:
        sections.extend([
            f"### {p.title}",
            f"- Source: {p.source_url}",
            f"- Version: {p.version}",
            "",
            p.clean_text,
            "",
        ])
    return "\n".join(sections)


def sync_pack_to_rag(
    pack: AgentPack,
    pack_dir: Path,
    base_url: str = "http://127.0.0.1:8088",
    bridge_cls: Optional[Any] = None,
) -> Dict[str, Any]:
    """Export pack Markdown bundle and upload it via ingest_to_rag.RagBridge."""
    target_dir = Path(pack_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    bundle_path = target_dir / f"{pack.handle}_knowledge.md"
    bundle_path.write_text(render_rag_bundle_md(pack, base_url), encoding="utf-8")

    if bridge_cls is None:
        from ingest_to_rag import RagBridge
        bridge_cls = RagBridge

    bridge = bridge_cls()
    article_urls = [p.source_url for p in pack.pages if p.source_url]
    result = bridge.upload_briefing(str(bundle_path), article_urls=article_urls)
    result["bundle_path"] = str(bundle_path)
    result["pages_synced"] = len(pack.pages)
    return result


_RESYNC_LOCKS_GUARD = threading.Lock()
_RESYNC_LOCKS: Dict[str, threading.Lock] = {}


def _get_resync_lock(handle: str) -> threading.Lock:
    key = sanitize_handle(handle)
    with _RESYNC_LOCKS_GUARD:
        lk = _RESYNC_LOCKS.get(key)
        if lk is None:
            lk = threading.Lock()
            _RESYNC_LOCKS[key] = lk
        return lk


def _build_pack_snapshot(pack: AgentPack) -> Dict[str, Any]:
    """Build a monitoring snapshot dict directly from an existing AgentPack."""
    from aniscrape.lead_intel import normalize_domain

    return {
        "canonical_domain": normalize_domain(pack.website or pack.canonical_url),
        "pages": {p.source_url: p.version for p in pack.pages if p.source_url},
        "etags": {p.source_url: p.etag for p in pack.pages if p.source_url and p.etag},
        "last_modified": {p.source_url: p.last_modified for p in pack.pages if p.source_url and p.last_modified},
        "pricing_summary": list(pack.pricing_facts),
        "contacts": list(pack.contacts),
        "leadership": list(pack.leadership),
        "offerings": list(pack.offerings),
        "form_actions": [f.get("action_url", "") for f in pack.forms if isinstance(f, dict) and f.get("action_url")],
    }


def _send_signed_webhook(
    webhook_url: str,
    payload: Dict[str, Any],
    *,
    allow_private: bool = False,
    webhook_secret: Optional[str] = None,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Deliver an outbound signed JSON webhook notification with SSRF & redirect protection."""
    clean_url = (webhook_url or "").strip()
    if not clean_url:
        return {"success": False, "error": "Empty webhook URL"}
    if not is_safe_url(clean_url, allow_private=allow_private):
        return {"success": False, "error": f"Unsafe or blocked webhook URL: {clean_url}"}

    body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "X-Aniscrape-Event": str(payload.get("event", "site.changed")),
    }
    if webhook_secret:
        sig = "sha256=" + hmac.new(webhook_secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
        headers["X-Aniscrape-Signature"] = sig

    pol = NetworkPolicy(
        allow_private_targets=bool(allow_private),
        max_redirects=0,
        respect_robots=False,
        connect_timeout=float(timeout),
        read_timeout=float(timeout),
        max_retries=1,
    )
    try:
        resp = fetch_url_bytes(
            clean_url,
            policy=pol,
            method="POST",
            headers=headers,
            data=body_bytes,
            check_robots=False,
            raise_for_status=True,
        )
        return {"success": True, "status_code": resp.status_code, "url": clean_url}
    except Exception as exc:
        return {"success": False, "error": sanitize_text(f"{type(exc).__name__}: {exc}"), "url": clean_url}


def _verify_webhook_auth(headers: Any, raw_body: bytes, secret: Optional[str]) -> bool:
    """Verify inbound HMAC-SHA256 signature or Bearer token when a webhook secret is configured."""
    if not secret:
        return True
    expected_sig = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    sig_hdr = (headers.get("X-Aniscrape-Signature") or headers.get("X-Hub-Signature-256") or "").strip()
    if sig_hdr and hmac.compare_digest(sig_hdr.lower(), expected_sig.lower()):
        return True
    auth_hdr = (headers.get("Authorization") or "").strip()
    if auth_hdr.lower().startswith("bearer "):
        token = auth_hdr[7:].strip()
        if token and hmac.compare_digest(token, secret):
            return True
    return False


def resync_agent_pack(
    pack: AgentPack,
    *,
    pack_dir: Optional[Path] = None,
    base_url: str = "http://127.0.0.1:8088",
    allow_private: bool = False,
    max_pages: Optional[int] = None,
    force: bool = False,
    sync_rag: bool = False,
    webhook_url: Optional[str] = None,
    webhook_secret: Optional[str] = None,
    bridge_cls: Optional[Any] = None,
    registry: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Re-crawl a pack's website with conditional HTTP headers (ETag/Last-Modified),
    detect changes via compare_snapshots, refresh the AgentPack & disk artifacts,
    and optionally sync to RagBridge and emit a signed webhook notification.
    """
    from aniscrape.lead_intel import build_company_profile
    from aniscrape.monitoring import compare_snapshots, update_agent_pack_incrementally

    target_url = (pack.website or pack.canonical_url or "").strip()
    if not target_url:
        return {"ok": False, "handle": pack.handle, "changed": False, "error": "Pack has no website URL"}

    lock = _get_resync_lock(pack.handle)
    with lock:
        prev_snapshot = _build_pack_snapshot(pack)
        prev_pages_map = {p.source_url: p for p in pack.pages if p.source_url}
        eff_max_pages = max(1, int(max_pages)) if max_pages is not None else max(5, len(pack.pages) or 10)
        pol = NetworkPolicy(allow_private_targets=bool(allow_private))

        outcome = crawl_site(
            target_url,
            max_pages=eff_max_pages,
            network_policy=pol,
            previous_etags=prev_snapshot["etags"],
            previous_last_modified=prev_snapshot["last_modified"],
            previous_pages=prev_pages_map,
            bypass_cache=True,
        )
        if outcome.status == "failed":
            return {
                "ok": False,
                "handle": pack.handle,
                "website": target_url,
                "changed": False,
                "error": outcome.error or "Recrawl failed",
                "warnings": list(outcome.warnings),
            }

        curr_by_norm = {p.source_url.rstrip("/"): p for p in outcome.pages if p.source_url}
        prev_by_norm = {p.source_url.rstrip("/"): p for p in pack.pages if p.source_url}

        changed_pages = [
            p for norm_u, p in curr_by_norm.items()
            if norm_u not in prev_by_norm or p.version != prev_by_norm[norm_u].version
        ]
        removed_urls = (
            [p.source_url for norm_u, p in prev_by_norm.items() if norm_u not in curr_by_norm]
            if outcome.status == "complete"
            else []
        )

        profile = build_company_profile(outcome) if outcome.pages else None
        events = compare_snapshots(prev_snapshot, profile, outcome.pages) if profile else []
        changed = bool(events or changed_pages or removed_urls)

        rag_sync_res: Optional[Dict[str, Any]] = None
        webhook_res: Optional[Dict[str, Any]] = None

        if changed or force:
            update_agent_pack_incrementally(pack, changed_pages, removed_urls=removed_urls)
            if pack_dir is not None:
                save_agent_pack(pack, Path(pack_dir), base_url=base_url)
            if registry is not None:
                registry.register(pack, Path(pack_dir) if pack_dir is not None else None)

            if sync_rag:
                if pack_dir is None:
                    rag_sync_res = {"success": False, "error": "No pack directory configured for RAG sync"}
                else:
                    try:
                        rag_sync_res = sync_pack_to_rag(
                            pack, Path(pack_dir), base_url=base_url, bridge_cls=bridge_cls
                        )
                    except Exception as exc:
                        rag_sync_res = {"success": False, "error": sanitize_text(str(exc))}

            if webhook_url:
                hook_payload = {
                    "event": "site.changed" if changed else "site.resynced",
                    "handle": pack.handle,
                    "website": target_url,
                    "scanned_at": pack.scanned_at,
                    "changed_pages": len(changed_pages),
                    "removed_pages": len(removed_urls),
                    "events": [e.to_dict() for e in events],
                    "rag_sync": rag_sync_res,
                }
                webhook_res = _send_signed_webhook(
                    webhook_url,
                    hook_payload,
                    allow_private=bool(allow_private),
                    webhook_secret=webhook_secret,
                )

        return {
            "ok": True,
            "handle": pack.handle,
            "website": target_url,
            "changed": changed,
            "forced": bool(force),
            "events": [e.to_dict() for e in events],
            "changed_pages": len(changed_pages),
            "removed_pages": len(removed_urls),
            "pages_indexed": len(pack.pages),
            "scanned_at": pack.scanned_at,
            "warnings": list(outcome.warnings),
            "rag_sync": rag_sync_res,
            "webhook_delivery": webhook_res,
        }


class AutoResyncScheduler:
    """Periodic background scheduler that monitors registered AgentPacks and auto-resyncs on change."""

    def __init__(
        self,
        registry: Any,
        *,
        interval_seconds: float,
        base_url: str = "http://127.0.0.1:8088",
        allow_private: bool = False,
        sync_rag: bool = False,
        webhook_url: Optional[str] = None,
        webhook_secret: Optional[str] = None,
        bridge_cls: Optional[Any] = None,
    ) -> None:
        self.registry = registry
        self.interval_seconds = max(0.05, float(interval_seconds))
        self.base_url = base_url
        self.allow_private = bool(allow_private)
        self.sync_rag = bool(sync_rag)
        self.webhook_url = webhook_url
        self.webhook_secret = webhook_secret
        self.bridge_cls = bridge_cls
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._history_lock = threading.Lock()
        self._recent_runs: List[Dict[str, Any]] = []

    def run_cycle(self) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        for p in self.registry.all_packs():
            if self._stop_event.is_set():
                break
            entry = self.registry.get(p.handle)
            target_pack = entry[0] if entry else p
            target_dir = entry[2] if entry else None
            try:
                res = resync_agent_pack(
                    target_pack,
                    pack_dir=target_dir,
                    base_url=self.base_url,
                    allow_private=self.allow_private,
                    sync_rag=self.sync_rag,
                    webhook_url=self.webhook_url,
                    webhook_secret=self.webhook_secret,
                    bridge_cls=self.bridge_cls,
                    registry=self.registry,
                )
            except Exception as exc:
                res = {"ok": False, "handle": target_pack.handle, "changed": False, "error": sanitize_text(str(exc))}
            results.append(res)
            with self._history_lock:
                self._recent_runs.append(res)
                if len(self._recent_runs) > 50:
                    self._recent_runs = self._recent_runs[-50:]
        return results

    def _loop(self) -> None:
        while not self._stop_event.wait(self.interval_seconds):
            self.run_cycle()

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="aniscrape-auto-resync", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)

    def status(self) -> Dict[str, Any]:
        with self._history_lock:
            runs = list(self._recent_runs)
        return {
            "enabled": bool(self._thread and self._thread.is_alive() and not self._stop_event.is_set()),
            "interval_seconds": self.interval_seconds,
            "auto_sync_rag": self.sync_rag,
            "webhook_configured": bool(self.webhook_url),
            "recent_runs": runs,
        }


def build_pack_zip_bytes(pack: AgentPack, base_url: str) -> bytes:
    """Package all client-deployable AI discovery files into an in-memory ZIP."""
    u = _urls(pack.handle, base_url)
    readme = (
        f"# {pack.display_name} (@{pack.handle}) — Agentic Site Pack\n\n"
        f"1. Upload `llms.txt`, `AGENTS.md`, `agent.json`, `guest-agent.json`, and `for-ai.md` "
        f"to the root of {pack.website}.\n"
        f"2. Paste the tags from `head-snippet.html` inside your site's HTML <head>.\n"
        f"3. Optional floating widget snippet:\n"
        f'   <script src="{base_url.rstrip("/")}/embed/widget.js" data-agent-handle="{pack.handle}"></script>\n'
        f"4. Verify live endpoints: {u['human']} | {u['guest_agent_json']}\n"
    )
    buf = io.BytesIO()
    agent_doc = build_agent_json(pack, base_url)
    files = {
        "llms.txt": render_llms_txt(pack, base_url),
        "AGENTS.md": render_agents_md(pack, base_url),
        "agent.json": json.dumps(agent_doc, indent=2, ensure_ascii=False),
        "tobira-card.json": json.dumps(agent_doc, indent=2, ensure_ascii=False),
        "guest-agent.json": json.dumps(build_guest_agent_json(pack, base_url), indent=2, ensure_ascii=False),
        "for-ai.md": render_for_ai_md(pack, base_url),
        "for-ai.json": json.dumps(build_for_ai_json(pack, base_url), indent=2, ensure_ascii=False),
        "for-ai-index.md": render_for_ai_index_md(pack, base_url),
        "for-ai-index.json": json.dumps(build_for_ai_index_json(pack, base_url), indent=2, ensure_ascii=False),
        "openapi.json": json.dumps(build_openapi_json(pack, base_url), indent=2, ensure_ascii=False),
        "head-snippet.html": "\n".join(build_head_tags(pack, base_url)),
        "knowledge.md": render_rag_bundle_md(pack, base_url),
        "README_INSTALL.txt": readme,
    }
    page_entries: Dict[str, bytes] = {}
    for i, p in enumerate(pack.pages):
        slug = sanitize_handle(p.path.strip("/") or "home")[:60]
        page_entries[f"pages/{i:03d}_{slug}.md"] = render_for_ai_page_md(pack, p, base_url).encode("utf-8")

    file_hashes: Dict[str, str] = {
        fname: hashlib.sha256(content.encode("utf-8")).hexdigest()
        for fname, content in files.items()
    }
    for pname, pbytes in page_entries.items():
        file_hashes[pname] = hashlib.sha256(pbytes).hexdigest()

    manifest_obj = pack.to_dict()
    manifest_obj["file_hashes"] = file_hashes
    files["manifest.json"] = json.dumps(manifest_obj, indent=2, ensure_ascii=False)

    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname, content in files.items():
            zf.writestr(fname, content.encode("utf-8"))
        for pname, pbytes in page_entries.items():
            zf.writestr(pname, pbytes)
    return buf.getvalue()


SUPPORTED_SCHEMA_VERSIONS = frozenset({"2026-05-27.stage1", "2026-12-07.v2", "2.5.0", "2.5.1", "2.6.0", "2.6.1", "2.7.0", "2.7.1"})
_WINDOWS_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})


def load_pack_from_zip_bytes(
    zip_bytes: bytes,
    *,
    max_members: int = 200,
    max_total_uncompressed_bytes: int = 25_000_000,
    max_compression_ratio: float = 100.0,
    allow_legacy_schema: bool = True,
    strict_manifest_files: bool = False,
) -> AgentPack:
    """
    Safely load an AgentPack from an in-memory ZIP archive.
    Enforces duplicate-member, normalized-collision, zip-slip, Windows path,
    compression-ratio, byte-budget, schema-version, and declared file-hash checks.
    Note: Integrity verification (hashes) does NOT imply publisher authenticity.
    """
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        infos = zf.infolist()
        if len(infos) > max_members:
            raise ValueError(f"ZIP archive exceeds max_members ({len(infos)} > {max_members})")

        total_size = 0
        seen_raw: set[str] = set()
        seen_norm: set[str] = set()
        member_bytes: Dict[str, bytes] = {}

        for info in infos:
            raw_name = info.filename
            if raw_name in seen_raw:
                raise ValueError(f"Duplicate ZIP member rejected: {raw_name}")
            seen_raw.add(raw_name)

            if any(ord(ch) < 32 for ch in raw_name) or ":" in raw_name or raw_name.startswith(("/", "\\")):
                raise ValueError(f"Unsafe or Windows-restricted ZIP path rejected: {raw_name}")

            norm_name = raw_name.replace("\\", "/").strip("/")
            parts = [p for p in norm_name.split("/") if p]
            if not parts or any(p in (".", "..") for p in parts):
                raise ValueError(f"Unsafe ZIP traversal path rejected: {raw_name}")
            if any(p.split(".")[0].upper() in _WINDOWS_RESERVED_NAMES for p in parts):
                raise ValueError(f"Windows reserved device name in ZIP path rejected: {raw_name}")

            norm_key = "/".join(parts).lower()
            if norm_key in seen_norm:
                raise ValueError(f"Normalized ZIP path collision rejected: {raw_name}")
            seen_norm.add(norm_key)

            if info.compress_size > 0 and (info.file_size / info.compress_size) > max_compression_ratio:
                raise ValueError(f"Excessive ZIP compression ratio rejected for {raw_name}")
            if info.compress_size == 0 and info.file_size > 0:
                raise ValueError(f"Suspicious zero-compressed-size member rejected: {raw_name}")

            total_size += info.file_size
            if total_size > max_total_uncompressed_bytes:
                raise ValueError("ZIP archive exceeds uncompressed byte limit")

            data_bytes = zf.read(info)
            if len(data_bytes) != info.file_size:
                raise ValueError(f"ZIP member size mismatch for {raw_name}")
            member_bytes["/".join(parts)] = data_bytes

        if "manifest.json" not in member_bytes:
            raise ValueError("ZIP archive does not contain manifest.json")
        data = json.loads(member_bytes["manifest.json"].decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Invalid manifest.json structure")

        schema_ver = str(data.get("schema_version") or "").strip()
        if schema_ver and schema_ver not in SUPPORTED_SCHEMA_VERSIONS:
            if not (allow_legacy_schema and schema_ver.startswith("2026-")):
                raise ValueError(f"Unsupported AgentPack schema_version: {schema_ver}")

        declared_hashes = data.get("file_hashes")
        if isinstance(declared_hashes, dict):
            for fname, expected_sha in declared_hashes.items():
                if fname not in member_bytes:
                    raise ValueError(f"Missing declared file in AgentPack ZIP: {fname}")
                actual_sha = hashlib.sha256(member_bytes[fname]).hexdigest()
                if actual_sha != str(expected_sha).lower():
                    raise ValueError(f"File hash mismatch for {fname}")
            if strict_manifest_files:
                allowed = set(declared_hashes.keys()) | {"manifest.json"}
                unexpected = set(member_bytes.keys()) - allowed
                if unexpected:
                    raise ValueError(f"Unexpected files in AgentPack ZIP: {sorted(unexpected)}")

        return AgentPack.from_dict(data)


def validate_agent_pack(pack: AgentPack) -> Dict[str, Any]:
    """Validate AgentPack quality: detect missing core info, heading leakage, and pricing anomalies."""
    issues: List[str] = []
    warnings: List[str] = []
    if not pack.display_name or not pack.website:
        issues.append("missing_display_name_or_website")
    if pack.schema_version and pack.schema_version not in SUPPORTED_SCHEMA_VERSIONS and not str(pack.schema_version).startswith("2026-"):
        issues.append(f"unsupported_schema_version:{pack.schema_version}")
    if not pack.pages:
        issues.append("no_crawled_pages")
    if not pack.contacts:
        warnings.append("no_public_contacts_found")
    if not pack.services and not pack.offerings:
        warnings.append("no_services_or_offerings_extracted")
    for svc in pack.services:
        if "?" in svc or svc.lower().endswith((" pricing", " plans")):
            warnings.append(f"possible_heading_in_services:{svc}")
    for ld in pack.leadership:
        if re.search(r"\b[0-9a-f]{6,}\b", ld.get("name", ""), re.I):
            warnings.append(f"malformed_leader_name:{ld.get('name')}")
    score = max(0.0, round(1.0 - (len(issues) * 0.25) - (len(warnings) * 0.08), 2))
    return {"valid": len(issues) == 0, "quality_score": score, "issues": issues, "warnings": warnings}


def compile_all_outputs(outcome: CrawlOutcome) -> Dict[str, Any]:
    """Single-crawl multi-output compiler: AgentPack + CompanyProfile + Catalog + RAG pages."""
    from aniscrape.lead_intel import build_company_profile

    profile = build_company_profile(outcome) if outcome.pages else None
    return {
        "agent_pack": outcome.pack.to_dict() if outcome.pack else None,
        "pack_validation": validate_agent_pack(outcome.pack) if outcome.pack else None,
        "company_profile": profile.to_dict() if profile else None,
        "catalog": {
            "offerings": outcome.pack.offerings if outcome.pack else [],
            "pricing_plans": outcome.pack.pricing_plans if outcome.pack else [],
        },
        "rag_pages": [
            {
                "url": p.source_url,
                "path": p.path,
                "title": p.title,
                "content_hash": p.version,
                "markdown": p.clean_markdown or p.clean_text,
            }
            for p in outcome.pages
        ],
    }


def render_setup_html(pack: AgentPack, base_url: str, pack_dir: Optional[Path] = None) -> str:
    """Render Owner Setup Studio covering Client Export, RAG Sync, Website Embed, and Bot API."""
    esc = html_lib.escape
    u = _urls(pack.handle, base_url)
    head_block = "\n".join(build_head_tags(pack, base_url))
    embed_code = f'<script src="{base_url.rstrip("/")}/embed/widget.js" data-agent-handle="{pack.handle}"></script>'
    bot_curl = (
        f"# 1) Quick read-only ask\n"
        f'curl "{u["ask"]}?q=What+services+do+you+offer"\n\n'
        f"# 2) Multi-turn Guest JSON API\n"
        f'curl -X POST "{u["session"]}" -H "Content-Type: application/json" '
        f'-d \'{{"handle":"{pack.handle}","visitor_type":"visitor_ai_agent","transport":"json_guest_api","source":"site_agent"}}\''
    )
    leads_count = 0
    if pack_dir and (pack_dir / "leads.jsonl").exists():
        leads_count = sum(1 for ln in (pack_dir / "leads.jsonl").read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip())

    wb_text = "\n".join(pack.welcome_bubbles or [f"Welcome to {pack.display_name}. Tell me what you're looking for, and I'll answer from published pages."])
    svc_text = "\n".join(pack.services)
    price_text = "\n".join(pack.pricing_facts)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Setup Studio · @{esc(pack.handle)}</title>
  <style>
    body{{font-family:system-ui,-apple-system,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#0f172a;background:#f8fafc;line-height:1.5}}
    .card{{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:1.25rem;margin-bottom:1.2rem}}
    label{{display:block;font-weight:600;margin:.7rem 0 .25rem;font-size:.9rem}}
    input,textarea{{width:100%;box-sizing:border-box;padding:.55rem .7rem;border:1px solid #cbd5e1;border-radius:8px;font-family:inherit;font-size:.9rem}}
    textarea{{min-height:92px}} pre{{background:#0f172a;color:#e2e8f0;padding:.8rem;border-radius:8px;overflow:auto;font-size:.8rem}}
    .btn{{display:inline-block;padding:.55rem 1rem;border-radius:8px;border:0;background:#111827;color:#fff;text-decoration:none;cursor:pointer;font-size:.9rem;font-weight:600}}
    .btn-sec{{background:#2563eb}} .row{{display:flex;flex-wrap:wrap;gap:.6rem;align-items:center}}
    .muted{{color:#475569;font-size:.88rem}} .ok{{color:#047857;font-weight:600}}
  </style>
</head>
<body>
  <div class="row" style="justify-content:space-between;margin-bottom:1rem">
    <div><a href="/" class="muted">← All Sites (Hub)</a><h1 style="margin:.2rem 0">Setup Studio · @{esc(pack.handle)}</h1></div>
    <div class="row">
      <a class="btn btn-sec" href="/@{esc(pack.handle)}/pack.zip">Download Deploy Pack (.zip)</a>
      <a class="btn" href="/@{esc(pack.handle)}" target="_blank">Open Live Widget & UI ↗</a>
    </div>
  </div>

  <div class="card">
    <h2 style="margin-top:0">1. Customize Client Profile & Approved Knowledge</h2>
    <p class="muted">Edits save to <code>manifest.json</code> and immediately update <code>llms.txt</code>, <code>AGENTS.md</code>, <code>agent.json</code>, and <code>/for-ai</code>.</p>
    <label>Display Name</label><input id="fName" value="{esc(pack.display_name)}" />
    <label>Description</label><textarea id="fDesc" style="min-height:68px">{esc(pack.description)}</textarea>
    <label>Welcome Greeting Bubble</label><textarea id="fWelcome" style="min-height:56px">{esc(wb_text)}</textarea>
    <label>Services (one per line)</label><textarea id="fServices">{esc(svc_text)}</textarea>
    <label>Pricing & Verified Facts (one per line)</label><textarea id="fPrices">{esc(price_text)}</textarea>
    <div class="row" style="margin-top:.9rem">
      <button id="saveBtn" class="btn" type="button">Save & Rebuild Pack</button>
      <span id="saveStatus" class="muted"></span>
    </div>
  </div>

  <div class="card">
    <h2 style="margin-top:0">2. Sync Clean Knowledge to RAG (<code>ragdemo1</code>)</h2>
    <p class="muted">Exports deduplicated Markdown (<code>{esc(pack.handle)}_knowledge.md</code>) and uploads it via <code>RagBridge</code>. Requires <code>RAG_INGEST_ACCESS_TOKEN</code> &amp; <code>RAG_INGEST_DEPARTMENT_CODE</code>.</p>
    <div class="row">
      <button id="resyncBtn" class="btn" type="button">Re-crawl &amp; Re-sync Site</button>
      <button id="ragBtn" class="btn btn-sec" type="button">Sync to RAG Now</button>
      <a class="btn" href="/@{esc(pack.handle)}/knowledge.md">Download Clean Knowledge (.md)</a>
      <span id="ragStatus" class="muted"></span>
    </div>
    <p class="muted" style="margin-top:.55rem">Last scanned: <code>{esc(pack.scanned_at)}</code> · Webhook endpoint: <code>POST /api/v1/webhooks/recrawl</code></p>
  </div>

  <div class="card">
    <h2 style="margin-top:0">3. Embed on Your Site &amp; Authorized Leads ({leads_count} captured)</h2>
    <p class="muted">Paste the floating widget script before <code>&lt;/body&gt;</code>, and discovery tags inside <code>&lt;head&gt;</code>. Leads are stored privately in <code>agent_packs/{esc(pack.handle)}/leads.jsonl</code>.</p>
    <label>Floating Chat Widget Snippet</label>
    <pre>{esc(embed_code)}</pre>
    <label>HTML &lt;head&gt; AI Discovery Tags</label>
    <pre>{esc(head_block)}</pre>
  </div>

  <div class="card">
    <h2 style="margin-top:0">4. Multi-Agent / Bot API Quickstart</h2>
    <pre>{esc(bot_curl)}</pre>
  </div>

  <script>
    document.getElementById('saveBtn').addEventListener('click', async () => {{
      const st = document.getElementById('saveStatus');
      st.textContent = 'Saving...';
      const r = await fetch('/api/v1/agents/{esc(pack.handle)}/config', {{
        method: 'POST',
        headers: {{'Content-Type': 'application/json'}},
        body: JSON.stringify({{
          display_name: document.getElementById('fName').value,
          description: document.getElementById('fDesc').value,
          welcome_bubbles: document.getElementById('fWelcome').value,
          services: document.getElementById('fServices').value,
          pricing_facts: document.getElementById('fPrices').value
        }})
      }}).then(x => x.json());
      st.textContent = r.ok ? 'Saved & rebuilt all pack files!' : ('Error: ' + (r.error || 'failed'));
    }});
    document.getElementById('resyncBtn').addEventListener('click', async () => {{
      const rs = document.getElementById('ragStatus');
      rs.textContent = 'Re-crawling site for changes...';
      const r = await fetch('/api/v1/agents/{esc(pack.handle)}/resync', {{
        method: 'POST',
        headers: {{'Content-Type': 'application/json'}},
        body: JSON.stringify({{sync_rag: false}})
      }}).then(x => x.json());
      if (!r.ok) {{
        rs.textContent = 'Resync error: ' + (r.error || 'failed');
      }} else if (r.changed) {{
        rs.textContent = 'Updated! ' + r.changed_pages + ' page(s) changed, ' + (r.events || []).length + ' event(s).';
      }} else {{
        rs.textContent = 'No website changes detected (304 / hashes unchanged).';
      }}
    }});
    document.getElementById('ragBtn').addEventListener('click', async () => {{
      const rs = document.getElementById('ragStatus');
      rs.textContent = 'Uploading to RAG...';
      const r = await fetch('/api/v1/agents/{esc(pack.handle)}/sync-rag', {{
        method: 'POST',
        headers: {{'Content-Type': 'application/json'}},
        body: JSON.stringify({{}})
      }}).then(x => x.json());
      rs.textContent = r.success ? ('Uploaded! doc_id=' + r.document_id + ' (chunks=' + r.chunks_created + ')') : ('Sync note: ' + (r.error || 'failed'));
    }});
  </script>
</body>
</html>"""


# ---------------------------------------------------------------------------
# Grounded Q&A & Stateful Guest Session Runtime
# ---------------------------------------------------------------------------

def answer_question(pack: AgentPack, question: str) -> Dict[str, Any]:
    """Answer strictly from crawled website snapshots + extracted facts."""
    q = sanitize_text(question)
    q_low = q.lower()
    if not q:
        return {
            "answer": "Please ask a non-empty question.",
            "confidence": "low",
            "sources": [],
            "cannot_verify": ["empty question"],
        }

    # Direct keyword handles for contacts / services / pricing
    tokens = [t for t in re.findall(r"[a-z0-9]{2,}", q_low) if t not in {"what", "does", "the", "are", "you", "your", "for", "and", "how", "can", "with"}]
    scored_pages: List[Tuple[int, CrawledPage]] = []
    for p in pack.pages:
        hay = f"{p.title} {p.description} {p.clean_text}".lower()
        score = sum(hay.count(tok) for tok in tokens) + (4 if any(tok in p.title.lower() for tok in tokens) else 0)
        if score > 0:
            scored_pages.append((score, p))
    scored_pages.sort(key=lambda pair: pair[0], reverse=True)

    snippets: List[str] = []
    sources: List[str] = []
    for _, page in scored_pages[:3]:
        paras = page.paragraphs or [page.clean_text[:600]]
        highlights = extract_micro_highlights(q, paras, num_highlights=2)
        if not highlights and paras:
            highlights = [paras[0][:300]]
        snippets.extend(highlights)
        if page.source_url not in sources:
            sources.append(page.source_url)

    extra_lines: List[str] = []
    if any(w in q_low for w in ("service", "offer", "build", "do")) and pack.services:
        extra_lines.append("Published services: " + ", ".join(pack.services[:10]) + ".")
    if any(w in q_low for w in ("price", "pricing", "cost", "save", "case")) and pack.pricing_facts:
        extra_lines.extend(pack.pricing_facts[:2])
    if any(w in q_low for w in ("contact", "email", "phone", "reach", "call")) and pack.contacts:
        extra_lines.append("Published contacts: " + ", ".join(pack.contacts[:5]) + ".")

    if not snippets and not extra_lines:
        return {
            "answer": (
                f"I could not verify an answer for that from {pack.display_name}'s published pages. "
                + (f"You can reach the team via {pack.contacts[0]}." if pack.contacts else "Please ask the team directly.")
            ),
            "confidence": "low",
            "sources": [pack.website],
            "cannot_verify": [q],
            "suggested_next_step": "Submit your authorized contact email so the team can follow up.",
        }

    combined = " ".join(extra_lines + snippets[:3]).strip()
    confidence = "high" if (scored_pages and scored_pages[0][0] >= 3) or extra_lines else "medium"
    return {
        "answer": combined,
        "confidence": confidence,
        "sources": sources or [pack.website],
        "cannot_verify": [],
        "suggested_next_step": f"Explore more at {pack.website}",
    }


class GuestSessionStore:
    """Thread-safe guest chat & lead capture store enforcing Tobira limits."""

    SOFT_LIMIT = 30
    GRACE = 5
    HARD_CAP = 50

    def __init__(self, pack_dir: Optional[Path] = None) -> None:
        self._lock = threading.Lock()
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._pack_dir = Path(pack_dir) if pack_dir else None

    def create_session(self, payload: Dict[str, Any], pack: AgentPack) -> Dict[str, Any]:
        handle = sanitize_handle(str(payload.get("handle", "")))
        if handle != pack.handle:
            raise ValueError(f"Unknown handle: {handle}")
        visitor_type = payload.get("visitor_type")
        transport = payload.get("transport")
        if visitor_type not in ("visitor_ai_agent", "human"):
            raise ValueError("Invalid visitor_type; expected visitor_ai_agent or human")
        if transport not in ("json_guest_api", "web_chat"):
            raise ValueError("Invalid transport; expected json_guest_api or web_chat")

        token = "gst_" + uuid.uuid4().hex
        session_id = str(uuid.uuid4())
        session = {
            "id": session_id,
            "token": token,
            "handle": pack.handle,
            "visitor_type": visitor_type,
            "transport": transport,
            "source": payload.get("source", "site_agent"),
            "response_format": payload.get("response_format", "json_with_structured"),
            "turns": 0,
            "messages": [],
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        with self._lock:
            self._sessions[token] = session

        return {
            "session_id": session_id,
            "token": token,
            "handle": pack.handle,
            "trust_boundary": "guest",
            "turns_remaining": self.HARD_CAP,
            "protocol_state": {
                "turns_used": 0,
                "turns_remaining": self.HARD_CAP,
                "soft_limit": self.SOFT_LIMIT,
                "hard_cap": self.HARD_CAP,
            },
        }

    def add_message(self, payload: Dict[str, Any], pack: AgentPack) -> Tuple[int, Dict[str, Any]]:
        token = str(payload.get("token", "")).strip()
        content = sanitize_text(str(payload.get("content", "")))
        if not content:
            return HTTPStatus.BAD_REQUEST, {"error": "content must be non-empty"}

        with self._lock:
            session = self._sessions.get(token)
            if not session:
                return HTTPStatus.UNAUTHORIZED, {"error": "Invalid guest session token"}
            if session["turns"] >= self.HARD_CAP:
                return HTTPStatus.TOO_MANY_REQUESTS, {"error": "Session hard_cap reached", "turns_remaining": 0}

            user_msg = {
                "id": str(uuid.uuid4()),
                "role": "user",
                "content": content,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            grounded = answer_question(pack, content)
            asst_msg: Dict[str, Any] = {
                "id": str(uuid.uuid4()),
                "role": "assistant",
                "content": grounded["answer"],
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            if session["response_format"] in ("json", "json_with_structured"):
                asst_msg["response"] = {
                    "display_text": grounded["answer"],
                    "structured": grounded,
                }

            session["messages"].extend([user_msg, asst_msg])
            session["turns"] += 1
            remaining = max(0, self.HARD_CAP - session["turns"])
            return HTTPStatus.OK, {
                "ok": True,
                "messages": [user_msg, asst_msg],
                "turns_remaining": remaining,
                "protocol_state": {"turns_used": session["turns"], "turns_remaining": remaining},
            }

    def poll_messages(self, token: str, after: Optional[str] = None) -> Tuple[int, Dict[str, Any]]:
        with self._lock:
            session = self._sessions.get(token)
            if not session:
                return HTTPStatus.UNAUTHORIZED, {"error": "Invalid guest session token"}
            msgs = session["messages"]
            if after:
                idx = next((i for i, m in enumerate(msgs) if m["id"] == after), None)
                msgs = msgs[idx + 1 :] if idx is not None else msgs
            remaining = max(0, self.HARD_CAP - session["turns"])
            return HTTPStatus.OK, {
                "messages": list(msgs),
                "turns_remaining": remaining,
                "protocol_state": {"turns_used": session["turns"], "turns_remaining": remaining},
            }

    def run_action(
        self, token: str, payload: Dict[str, Any], pack: AgentPack, pack_dir: Optional[Path] = None
    ) -> Tuple[int, Dict[str, Any]]:
        action = payload.get("action")
        if action != "submit_authorized_contact":
            return HTTPStatus.BAD_REQUEST, {"ok": False, "code": "unsupported_action"}
        inp = payload.get("input") or {}
        if inp.get("authorized_by_user") is not True:
            return HTTPStatus.BAD_REQUEST, {
                "ok": False,
                "code": "authorization_required",
                "message": "input.authorized_by_user must be true.",
            }
        email = str(inp.get("email", "")).strip()
        if not EMAIL_RE.fullmatch(email):
            return HTTPStatus.BAD_REQUEST, {"ok": False, "code": "invalid_email"}

        with self._lock:
            session = self._sessions.get(token)
            if not session:
                return HTTPStatus.UNAUTHORIZED, {"ok": False, "code": "invalid_token"}
            remaining = max(0, self.HARD_CAP - session["turns"])

        target_dir = pack_dir or self._pack_dir
        if target_dir:
            target_dir.mkdir(parents=True, exist_ok=True)
            lead = {
                "id": str(uuid.uuid4()),
                "handle": pack.handle,
                "session_id": session["id"],
                "email": email,
                "authorized_by_user": True,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            leads_file = target_dir / "leads.jsonl"
            with open(leads_file, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(lead) + "\n")

        return HTTPStatus.OK, {
            "ok": True,
            "action": "submit_authorized_contact",
            "state": "lead_captured",
            "turns_remaining": remaining,
        }

    def get_session_handle(self, token: str) -> Optional[str]:
        with self._lock:
            s = self._sessions.get(token)
            return str(s["handle"]) if s else None


def _pack_discovery_payload(pack: AgentPack, base_url: str, elapsed_ms: int = 0) -> Dict[str, Any]:
    u = _urls(pack.handle, base_url)
    return {
        "ok": True,
        "handle": pack.handle,
        "display_name": pack.display_name,
        "pages_indexed": len(pack.pages),
        "services_count": len(pack.services),
        "contacts_count": len(pack.contacts),
        "pricing_facts_count": len(pack.pricing_facts),
        "elapsed_ms": elapsed_ms or pack.scan_timings.get("total_ms", 0),
        "timings": pack.scan_timings,
        "discovery": {
            "human_url": u["human"],
            "llms_txt_url": u["llms_txt"],
            "agents_md_url": u["agents_md"],
            "agent_json_url": u["agent_json"],
            "guest_agent_json_url": u["guest_agent_json"],
            "for_ai_url": u["for_ai"],
            "for_ai_index_url": u["for_ai_index"],
            "ask_url": f"{u['ask']}?q={{question}}",
        },
    }


def render_hub_html(packs: List[AgentPack], base_url: str) -> str:
    """Render Universal Onboarding Hub HTML with live ticking stopwatch and stage logger."""
    esc = html_lib.escape

    def _card(p: AgentPack) -> str:
        t_ms = p.scan_timings.get("total_ms")
        timing_pill = f'<span class="pill-time">{t_ms / 1000:.2f}s</span>' if t_ms else ""
        return (
            f'<div class="card">'
            f'<div class="row-between"><strong>{esc(p.display_name)}</strong>'
            f'<div>{timing_pill} <span class="badge">@{esc(p.handle)}</span></div></div>'
            f'<p class="muted">{esc((p.description or p.website)[:145])}</p>'
            f'<div class="links">'
            f'<a href="/@{esc(p.handle)}">Human UI</a> · '
            f'<a href="/@{esc(p.handle)}/setup"><strong>Setup Studio</strong></a> · '
            f'<a href="/@{esc(p.handle)}/pack.zip">ZIP</a> · '
            f'<a href="/@{esc(p.handle)}/llms.txt">llms.txt</a> · '
            f'<a href="/@{esc(p.handle)}/AGENTS.md">AGENTS.md</a> · '
            f'<a href="/@{esc(p.handle)}/agent.json">agent.json</a> · '
            f'<a href="/api/v1/agents/{esc(p.handle)}/guest-agent.json">guest-agent.json</a>'
            f'</div></div>'
        )

    cards = "\n".join(_card(p) for p in sorted(packs, key=lambda item: item.scanned_at, reverse=True))
    if not cards:
        cards = '<p class="muted">No sites generated yet. Paste any company URL above to begin.</p>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AniScrape Universal Agentic Site Generator</title>
  <style>
    body{{font-family:system-ui,-apple-system,sans-serif;max-width:940px;margin:2rem auto;padding:0 1rem;color:#0f172a;line-height:1.5;background:#f8fafc}}
    .panel{{background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:1.4rem;margin-bottom:1.5rem;box-shadow:0 1px 3px rgba(0,0,0,.04)}}
    .form-grid{{display:grid;grid-template-columns:2fr 1fr 90px auto;gap:.65rem;margin-top:.85rem}}
    @media(max-width:720px){{.form-grid{{grid-template-columns:1fr}}}}
    input,button{{padding:.65rem .8rem;border-radius:9px;font-size:.95rem}}
    input{{border:1px solid #cbd5e1}} button{{border:0;background:#111827;color:#fff;cursor:pointer;font-weight:600}}
    button:disabled{{opacity:.55;cursor:wait}}
    .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:1rem}}
    .card{{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:1rem}}
    .row-between{{display:flex;justify-content:space-between;align-items:center;gap:.5rem}}
    .badge{{background:#eef2ff;color:#3730a3;padding:.15rem .55rem;border-radius:999px;font-size:.8rem}}
    .pill-time{{background:#dcfce7;color:#166534;padding:.15rem .5rem;border-radius:999px;font-size:.78rem;font-weight:600}}
    .muted{{color:#475569;font-size:.9rem}} .links{{font-size:.86rem;margin-top:.5rem}}
    .links a{{color:#2563eb;text-decoration:none}}
    .timer-bar{{display:none;margin-top:1rem;padding:.9rem;background:#0f172a;color:#e2e8f0;border-radius:10px}}
    .timer-head{{display:flex;justify-content:space-between;font-weight:600;margin-bottom:.45rem}}
    .clock{{font-family:ui-monospace,monospace;color:#38bdf8}}
    #logLines{{font-family:ui-monospace,monospace;font-size:.8rem;color:#cbd5e1;max-height:170px;overflow-y:auto;line-height:1.45;margin:0;white-space:pre-wrap}}
    #status{{margin-top:.85rem;font-size:.94rem}}
  </style>
</head>
<body>
  <div class="panel">
    <h1 style="margin:0 0 .35rem 0">Universal Agentic Site Generator</h1>
    <p class="muted" style="margin:0">Paste any company URL to concurrently crawl it and publish Tobira-compatible <code>llms.txt</code>, <code>AGENTS.md</code>, <code>agent.json</code>, <code>guest-agent.json</code>, <code>/for-ai</code>, and <code>/ask</code> surfaces.</p>
    <form id="genForm" class="form-grid">
      <input id="siteUrl" type="url" required placeholder="https://example.com" />
      <input id="handle" type="text" placeholder="handle (optional)" />
      <input id="pages" type="number" min="1" max="50" value="20" title="Max pages" />
      <button id="goBtn" type="submit">Generate Agent</button>
    </form>
    <div id="timerBox" class="timer-bar">
      <div class="timer-head">
        <span id="stageLabel">Initializing...</span>
        <span id="clock" class="clock">0.0s</span>
      </div>
      <pre id="logLines"></pre>
    </div>
    <div id="status"></div>
  </div>
  <h2>Generated Sites ({len(packs)})</h2>
  <div id="sitesGrid" class="grid">{cards}</div>
  <script>
    const form = document.getElementById('genForm');
    const status = document.getElementById('status');
    const btn = document.getElementById('goBtn');
    const timerBox = document.getElementById('timerBox');
    const stageLabel = document.getElementById('stageLabel');
    const clock = document.getElementById('clock');
    const logLines = document.getElementById('logLines');

    form.addEventListener('submit', async (e) => {{
      e.preventDefault();
      btn.disabled = true;
      status.innerHTML = '';
      timerBox.style.display = 'block';
      stageLabel.textContent = 'Starting parallel scanner...';
      logLines.textContent = '';

      const t0 = performance.now();
      const tick = setInterval(() => {{
        clock.textContent = ((performance.now() - t0) / 1000).toFixed(1) + 's';
      }}, 100);

      try {{
        const payload = {{
          url: document.getElementById('siteUrl').value.trim(),
          handle: document.getElementById('handle').value.trim() || null,
          pages: parseInt(document.getElementById('pages').value || '20', 10)
        }};
        const startRes = await fetch('/api/v1/agentify/start', {{
          method: 'POST',
          headers: {{'Content-Type': 'application/json'}},
          body: JSON.stringify(payload)
        }});
        const started = await startRes.json();
        if (!startRes.ok) throw new Error(started.error || ('HTTP ' + startRes.status));

        let job = started;
        while (job.status === 'running') {{
          await new Promise(r => setTimeout(r, 350));
          const poll = await fetch('/api/v1/agentify/status?job_id=' + encodeURIComponent(started.job_id));
          job = await poll.json();
          stageLabel.textContent = 'Stage: ' + (job.stage || 'working');
          logLines.textContent = (job.logs || []).map(l => '[' + (l.t_ms / 1000).toFixed(2) + 's] ' + l.msg).join('\\n');
          logLines.scrollTop = logLines.scrollHeight;
        }}

        clearInterval(tick);
        logLines.textContent = (job.logs || []).map(l => '[' + (l.t_ms / 1000).toFixed(2) + 's] ' + l.msg).join('\\n');

        if (job.status === 'error') {{
          clock.textContent = ((job.elapsed_ms || (performance.now() - t0)) / 1000).toFixed(2) + 's';
          stageLabel.textContent = 'Blocked / Failed';
          status.textContent = 'Error: ' + (job.error || 'Scan failed');
        }} else {{
          const r = job.result;
          const tm = r.timings || {{}};
          clock.textContent = (r.elapsed_ms / 1000).toFixed(2) + 's';
          stageLabel.textContent = 'Done in ' + (r.elapsed_ms / 1000).toFixed(2) + 's'
            + ' (bootstrap ' + ((tm.bootstrap_ms || 0)/1000).toFixed(2) + 's · crawl '
            + ((tm.crawl_ms || 0)/1000).toFixed(2) + 's)';
          const d = r.discovery;
            status.innerHTML = '<strong>Ready: @' + r.handle + ' (' + r.pages_indexed + ' pages in '
              + (r.elapsed_ms / 1000).toFixed(2) + 's)</strong> — '
              + '<a href="' + d.human_url + '">Open @' + r.handle + '</a> · '
              + '<a href="/@' + r.handle + '/setup">Setup Studio</a> · '
              + '<a href="/@' + r.handle + '/pack.zip">Download ZIP</a> · '
              + '<a href="' + d.llms_txt_url + '">llms.txt</a> · '
              + '<a href="' + d.agents_md_url + '">AGENTS.md</a> · '
              + '<a href="' + d.guest_agent_json_url + '">guest-agent.json</a>';
          setTimeout(() => window.location.reload(), 1500);
        }}
      }} catch (err) {{
        clearInterval(tick);
        status.textContent = 'Failed: ' + err.message;
      }} finally {{
        btn.disabled = false;
      }}
    }});
  </script>
</body>
</html>"""


class _PackRegistry:
    """Thread-safe multi-tenant registry with automatic manifest.json mtime hot-reload."""

    def __init__(
        self,
        default_pack: Optional[AgentPack] = None,
        default_dir: Optional[Path] = None,
        packs_root: Optional[Path] = None,
    ) -> None:
        self._lock = threading.Lock()
        self._packs_root = packs_root
        self._entries: Dict[str, Tuple[AgentPack, Dict[str, CrawledPage], Optional[Path], float]] = {}
        if default_pack is not None:
            self.register(default_pack, default_dir)

    @staticmethod
    def _build_index(pack: AgentPack) -> Dict[str, CrawledPage]:
        idx: Dict[str, CrawledPage] = {}
        for p in pack.pages:
            idx[p.path] = p
            idx.setdefault(p.path.rstrip("/") or "/", p)
        return idx

    def register(self, pack: AgentPack, pack_dir: Optional[Path]) -> None:
        manifest_mtime = 0.0
        if pack_dir and (pack_dir / "manifest.json").exists():
            manifest_mtime = (pack_dir / "manifest.json").stat().st_mtime
        idx = self._build_index(pack)
        with self._lock:
            self._entries[pack.handle] = (pack, idx, pack_dir, manifest_mtime)

    def get(self, handle: str) -> Optional[Tuple[AgentPack, Dict[str, CrawledPage], Optional[Path]]]:
        norm = sanitize_handle(handle)
        with self._lock:
            entry = self._entries.get(norm)
            if entry is not None:
                pack, idx, pack_dir, cached_mtime = entry
                if pack_dir and (pack_dir / "manifest.json").exists():
                    cur_mtime = (pack_dir / "manifest.json").stat().st_mtime
                    if cur_mtime > cached_mtime:
                        try:
                            reloaded = load_agent_pack(pack_dir)
                            idx = self._build_index(reloaded)
                            self._entries[norm] = (reloaded, idx, pack_dir, cur_mtime)
                            return reloaded, idx, pack_dir
                        except Exception:
                            pass
                return pack, idx, pack_dir

        if self._packs_root and (self._packs_root / norm / "manifest.json").exists():
            try:
                pdir = self._packs_root / norm
                loaded = load_agent_pack(pdir)
                self.register(loaded, pdir)
                with self._lock:
                    e = self._entries.get(norm)
                    return (e[0], e[1], e[2]) if e else None
            except Exception:
                return None
        return None

    def all_packs(self) -> List[AgentPack]:
        with self._lock:
            return [entry[0] for entry in self._entries.values()]


class _ScanJobStore:
    """Thread-safe store tracking async onboarding jobs with real-time stage timings."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: Dict[str, Dict[str, Any]] = {}

    def start_job(
        self,
        url: str,
        req_handle: Optional[str],
        pages_limit: int,
        root_dir: Path,
        base_url: str,
        registry: _PackRegistry,
        allow_private: bool,
    ) -> Dict[str, Any]:
        job_id = uuid.uuid4().hex[:12]
        t0 = time.perf_counter()
        job: Dict[str, Any] = {
            "job_id": job_id,
            "status": "running",
            "stage": "starting",
            "elapsed_ms": 0,
            "logs": [{"t_ms": 0, "stage": "starting", "msg": f"Queued scan for {url} (max {pages_limit} pages)"}],
            "result": None,
            "error": None,
        }
        with self._lock:
            self._jobs[job_id] = job

        def _progress(stage: str, ms: int, msg: str) -> None:
            with self._lock:
                j = self._jobs[job_id]
                j["stage"] = stage
                j["elapsed_ms"] = ms
                j["logs"].append({"t_ms": ms, "stage": stage, "msg": msg})

        def _worker() -> None:
            try:
                new_pack = scan_site(
                    url,
                    handle=req_handle,
                    max_pages=pages_limit,
                    allow_private=allow_private,
                    progress_cb=_progress,
                )
                target_dir = root_dir / new_pack.handle
                save_agent_pack(new_pack, target_dir, base_url=base_url)
                registry.register(new_pack, target_dir)
                total_ms = int((time.perf_counter() - t0) * 1000)
                payload = _pack_discovery_payload(new_pack, base_url, elapsed_ms=total_ms)
                with self._lock:
                    j = self._jobs[job_id]
                    j["status"] = "done"
                    j["stage"] = "done"
                    j["elapsed_ms"] = total_ms
                    j["result"] = payload
            except Exception as exc:
                total_ms = int((time.perf_counter() - t0) * 1000)
                with self._lock:
                    j = self._jobs[job_id]
                    j["status"] = "error"
                    j["stage"] = "error"
                    j["elapsed_ms"] = total_ms
                    j["error"] = str(exc)
                    j["logs"].append({"t_ms": total_ms, "stage": "error", "msg": str(exc)})

        threading.Thread(target=_worker, daemon=True).start()
        return {"job_id": job_id, "status": "running", "stage": "starting"}

    def get_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            j = self._jobs.get(job_id)
            if not j:
                return None
            return {
                "job_id": j["job_id"],
                "status": j["status"],
                "stage": j["stage"],
                "elapsed_ms": j["elapsed_ms"],
                "logs": list(j["logs"]),
                "result": j["result"],
                "error": j["error"],
            }


# ---------------------------------------------------------------------------
# HTTP Server (ThreadingHTTPServer)
# ---------------------------------------------------------------------------

def create_agent_server(
    pack: Optional[AgentPack] = None,
    host: str = "127.0.0.1",
    port: int = 8088,
    public_base_url: Optional[str] = None,
    pack_dir: Optional[Path] = None,
    packs_root: Optional[Path] = None,
    allow_private: bool = False,
    auto_resync_interval_seconds: Optional[float] = None,
    auto_sync_rag: Optional[bool] = None,
    webhook_url: Optional[str] = None,
    webhook_secret: Optional[str] = None,
    bridge_cls: Optional[Any] = None,
) -> ThreadingHTTPServer:
    """Create HTTP server for a single AgentPack OR multi-tenant Universal Hub (when pack=None)."""
    base_url = (public_base_url or f"http://{host}:{port}").rstrip("/")
    root_dir = Path(packs_root) if packs_root else (DEFAULT_PACKS_DIR if pack is None else None)
    eff_webhook_url = webhook_url if webhook_url is not None else (os.environ.get("ANISCRAPE_WEBHOOK_URL") or None)
    eff_webhook_secret = webhook_secret if webhook_secret is not None else (os.environ.get("ANISCRAPE_WEBHOOK_SECRET") or None)
    if auto_resync_interval_seconds is None:
        try:
            eff_interval = float(os.environ.get("ANISCRAPE_AUTO_RESYNC_SECONDS", "0") or "0")
        except ValueError:
            eff_interval = 0.0
    else:
        eff_interval = float(auto_resync_interval_seconds)
    eff_auto_sync_rag = (
        bool(auto_sync_rag)
        if auto_sync_rag is not None
        else os.environ.get("ANISCRAPE_AUTO_SYNC_RAG", "").strip().lower() in ("1", "true", "yes")
    )
    registry = _PackRegistry(default_pack=pack, default_dir=pack_dir, packs_root=root_dir)
    if root_dir and root_dir.exists():
        for child in root_dir.iterdir():
            if child.is_dir() and (child / "manifest.json").exists():
                try:
                    registry.register(load_agent_pack(child), child)
                except Exception as exc:
                    logger.warning("Skipping corrupt pack %s: %s", child, exc)

    from aniscrape.onboarding import OnboardingStore

    store = GuestSessionStore(pack_dir=pack_dir)
    job_store = _ScanJobStore()
    onboarding_store = OnboardingStore(previews_dir=(root_dir / "_previews") if root_dir else None)
    resync_scheduler: Optional[AutoResyncScheduler] = None
    if eff_interval > 0:
        resync_scheduler = AutoResyncScheduler(
            registry,
            interval_seconds=eff_interval,
            base_url=base_url,
            allow_private=allow_private,
            sync_rag=eff_auto_sync_rag,
            webhook_url=eff_webhook_url,
            webhook_secret=eff_webhook_secret,
            bridge_cls=bridge_cls,
        )

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            logger.info("%s - %s", self.address_string(), format % args)

        def _send_bytes(
            self, status: int, body: bytes, content_type: str, extra_headers: Optional[Dict[str, str]] = None
        ) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                logger.debug("Client closed connection before response completed")

        def _send_json(self, status: int, data: Any, link_header: Optional[str] = None) -> None:
            headers = {"Link": link_header} if link_header else None
            self._send_bytes(
                status,
                json.dumps(data, ensure_ascii=False).encode("utf-8"),
                "application/json; charset=utf-8",
                headers,
            )

        def _send_text(self, status: int, text: str, ctype: str = "text/plain; charset=utf-8") -> None:
            self._send_bytes(status, text.encode("utf-8"), ctype)

        def _send_sse(self, byte_iter: Any) -> None:
            self.close_connection = True
            try:
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                for chunk in byte_iter:
                    self.wfile.write(chunk)
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                logger.debug("SSE client closed connection")

        def _read_raw_and_json_body(self) -> Tuple[bytes, Optional[Dict[str, Any]], Optional[str]]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return b"", None, "Invalid Content-Length"
            if length <= 0 or length > MAX_REQUEST_BODY_BYTES:
                return b"", None, f"Body size must be between 1 and {MAX_REQUEST_BODY_BYTES} bytes"
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return raw, None, "Invalid JSON payload"
            if not isinstance(data, dict):
                return raw, None, "JSON root must be an object"
            return raw, data, None

        def _read_json_body(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
            _, data, err = self._read_raw_and_json_body()
            return data, err

        def _serve_handle_subpath(
            self, req_pack: AgentPack, page_by_path: Dict[str, CrawledPage], subpath: str, qs: Dict[str, List[str]],
            req_pack_dir: Optional[Path] = None,
        ) -> bool:
            link_hdr = build_link_header(req_pack.handle, base_url)
            if subpath == "":
                self._send_bytes(
                    HTTPStatus.OK,
                    render_profile_html(req_pack, base_url).encode("utf-8"),
                    "text/html; charset=utf-8",
                    {"Link": link_hdr},
                )
            elif subpath == "/setup":
                self._send_bytes(
                    HTTPStatus.OK,
                    render_setup_html(req_pack, base_url, pack_dir=req_pack_dir).encode("utf-8"),
                    "text/html; charset=utf-8",
                )
            elif subpath == "/pack.zip":
                zip_bytes = build_pack_zip_bytes(req_pack, base_url)
                self._send_bytes(
                    HTTPStatus.OK,
                    zip_bytes,
                    "application/zip",
                    {"Content-Disposition": f'attachment; filename="{req_pack.handle}-agent-pack.zip"'},
                )
            elif subpath == "/knowledge.md":
                self._send_text(HTTPStatus.OK, render_rag_bundle_md(req_pack, base_url), "text/markdown; charset=utf-8")
            elif subpath == "/llms.txt":
                self._send_text(HTTPStatus.OK, render_llms_txt(req_pack, base_url), "text/plain; charset=utf-8")
            elif subpath == "/AGENTS.md":
                self._send_text(HTTPStatus.OK, render_agents_md(req_pack, base_url), "text/markdown; charset=utf-8")
            elif subpath in ("/agent.json", "/tobira-card.json", ".json"):
                self._send_json(HTTPStatus.OK, build_agent_json(req_pack, base_url), link_header=link_hdr)
            elif subpath == "/openapi.json":
                self._send_json(HTTPStatus.OK, build_openapi_json(req_pack, base_url))
            elif subpath == "/for-ai.json":
                self._send_json(HTTPStatus.OK, build_for_ai_json(req_pack, base_url))
            elif subpath == "/for-ai/index.json":
                self._send_json(HTTPStatus.OK, build_for_ai_index_json(req_pack, base_url))
            elif subpath == "/for-ai/index":
                self._send_text(HTTPStatus.OK, render_for_ai_index_md(req_pack, base_url), "text/markdown; charset=utf-8")
            elif subpath == "/for-ai":
                req_path = (qs.get("path") or [None])[0]
                view = (qs.get("view") or [None])[0]
                if req_path and view == "page":
                    if ".." in req_path or "\x00" in req_path:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid path"})
                        return True
                    norm = "/" + req_path.lstrip("/")
                    page = page_by_path.get(norm) or page_by_path.get(norm.rstrip("/") or "/")
                    if not page:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Page not found"})
                        return True
                    self._send_text(
                        HTTPStatus.OK, render_for_ai_page_md(req_pack, page, base_url), "text/markdown; charset=utf-8"
                    )
                else:
                    self._send_text(HTTPStatus.OK, render_for_ai_md(req_pack, base_url), "text/markdown; charset=utf-8")
            elif subpath == "/ask":
                question = (qs.get("q") or [""])[0]
                if not question.strip():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing q query parameter"})
                    return True
                ans = answer_question(req_pack, question)
                accept = (self.headers.get("Accept") or "").lower()
                if "application/json" in accept:
                    self._send_json(HTTPStatus.OK, ans)
                else:
                    src_line = ", ".join(ans["sources"])
                    self._send_text(
                        HTTPStatus.OK,
                        f"{ans['answer']}\n\nSources: {src_line}\n",
                        "text/plain; charset=utf-8",
                    )
            else:
                return False
            return True

        def _parse_agentify_request(self, body: Dict[str, Any]) -> Tuple[Optional[Tuple[str, Optional[str], int]], Optional[str]]:
            if root_dir is None:
                return None, "Universal onboarding disabled in single-pack mode"
            raw_url = str(body.get("url", "")).strip()
            if not raw_url:
                return None, "url is required"
            req_handle = str(body["handle"]) if body.get("handle") else None
            try:
                pages_limit = max(1, min(50, int(body.get("pages", 20))))
            except (TypeError, ValueError):
                return None, "pages must be an integer"
            return (raw_url, req_handle, pages_limit), None

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/":
                if pack is not None:
                    entry = registry.get(pack.handle)
                    if entry and self._serve_handle_subpath(entry[0], entry[1], "", qs):
                        return
                self._send_bytes(
                    HTTPStatus.OK,
                    render_hub_html(registry.all_packs(), base_url).encode("utf-8"),
                    "text/html; charset=utf-8",
                )
                return

            if path == "/api/v1/agentify":
                self._send_bytes(HTTPStatus.FOUND, b"", "text/plain", {"Location": "/"})
                return

            if path == "/api/v1/agentify/status":
                job_id = (qs.get("job_id") or [""])[0]
                job = job_store.get_job(job_id)
                if not job:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Job not found"})
                    return
                self._send_json(HTTPStatus.OK, job)
                return

            if path == "/api/v1/resync/status":
                status_payload = (
                    resync_scheduler.status()
                    if resync_scheduler is not None
                    else {
                        "enabled": False,
                        "interval_seconds": eff_interval,
                        "auto_sync_rag": eff_auto_sync_rag,
                        "webhook_configured": bool(eff_webhook_url),
                        "recent_runs": [],
                    }
                )
                self._send_json(HTTPStatus.OK, status_payload)
                return

            if path == "/api/v1/agents":
                items = [
                    {
                        "handle": p.handle,
                        "display_name": p.display_name,
                        "website": p.website,
                        "pages": len(p.pages),
                        "timings": p.scan_timings,
                        "human_url": f"{base_url}/@{p.handle}",
                        "guest_agent_json": f"{base_url}/api/v1/agents/{p.handle}/guest-agent.json",
                    }
                    for p in registry.all_packs()
                ]
                self._send_json(HTTPStatus.OK, {"agents": items})
                return

            guest_match = re.fullmatch(r"/api/v1/agents/([a-z0-9-]+)/guest-agent\.json", path)
            if guest_match:
                entry = registry.get(guest_match.group(1))
                if not entry:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Agent handle not found"})
                    return
                self._send_json(HTTPStatus.OK, build_guest_agent_json(entry[0], base_url))
                return

            handle_match = re.fullmatch(r"/@([a-z0-9-]+)((?:/.*|\.(?:json))?)", path)
            if handle_match:
                req_handle, subpath = handle_match.group(1), handle_match.group(2)
                entry = registry.get(req_handle)
                if not entry:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Agent @{req_handle} not found"})
                    return
                if self._serve_handle_subpath(entry[0], entry[1], subpath, qs, req_pack_dir=entry[2]):
                    return

            if pack is not None and path in ("/llms.txt", "/AGENTS.md", "/agent.json", "/guest-agent.json", "/for-ai"):
                entry = registry.get(pack.handle)
                if entry:
                    if path == "/guest-agent.json":
                        self._send_json(HTTPStatus.OK, build_guest_agent_json(entry[0], base_url))
                        return
                    if self._serve_handle_subpath(entry[0], entry[1], path, qs):
                        return

            if path == "/api/v1/guest/messages":
                token = (qs.get("token") or [""])[0]
                after = (qs.get("after") or [None])[0]
                status, data = store.poll_messages(token, after=after)
                self._send_json(status, data)
            elif path.startswith("/api/v1/onboarding/"):
                ev_match = re.fullmatch(r"/api/v1/onboarding/([^/]+)/events", path)
                if ev_match:
                    after_raw = (qs.get("after") or ["0"])[0]
                    try:
                        after_seq = int(after_raw)
                    except ValueError:
                        after_seq = 0
                    status, stream, err_data = onboarding_store.iter_sse_events(
                        ev_match.group(1), after_seq=after_seq
                    )
                    if stream is None:
                        self._send_json(status, err_data or {"error": "Not found"})
                        return
                    self._send_sse(stream)
                    return
                snap_match = re.fullmatch(r"/api/v1/onboarding/([^/]+)", path)
                if snap_match:
                    status, data = onboarding_store.get_snapshot(snap_match.group(1), base_url=base_url)
                    self._send_json(status, data)
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            elif path == "/embed/widget.js":
                self._send_text(HTTPStatus.OK, render_embed_widget_js(), "application/javascript; charset=utf-8")
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:
            path = urllib.parse.urlparse(self.path).path.rstrip("/")
            raw_body, body, err = self._read_raw_and_json_body()
            if err or body is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": err or "Bad request"})
                return

            if path == "/api/v1/agentify/start":
                parsed_req, perr = self._parse_agentify_request(body)
                if perr or parsed_req is None:
                    self._send_json(HTTPStatus.BAD_REQUEST if root_dir else HTTPStatus.FORBIDDEN, {"error": perr})
                    return
                raw_url, req_handle, pages_limit = parsed_req
                if not is_safe_url(raw_url if "://" in raw_url else "https://" + raw_url, allow_private=allow_private):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Unsafe or unsupported start URL: {raw_url}"})
                    return
                assert root_dir is not None
                started = job_store.start_job(
                    raw_url, req_handle, pages_limit, root_dir, base_url, registry, allow_private
                )
                self._send_json(HTTPStatus.ACCEPTED, started)
            elif path == "/api/v1/agentify":
                parsed_req, perr = self._parse_agentify_request(body)
                if perr or parsed_req is None:
                    self._send_json(HTTPStatus.BAD_REQUEST if root_dir else HTTPStatus.FORBIDDEN, {"error": perr})
                    return
                raw_url, req_handle, pages_limit = parsed_req
                assert root_dir is not None
                logs: List[Dict[str, Any]] = []
                t0 = time.perf_counter()
                try:
                    new_pack = scan_site(
                        raw_url,
                        handle=req_handle,
                        max_pages=pages_limit,
                        allow_private=allow_private,
                        progress_cb=lambda s, ms, m: logs.append({"t_ms": ms, "stage": s, "msg": m}),
                    )
                    target_dir = root_dir / new_pack.handle
                    save_agent_pack(new_pack, target_dir, base_url=base_url)
                    registry.register(new_pack, target_dir)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"error": f"Scan failed: {exc}", "logs": logs})
                    return

                payload = _pack_discovery_payload(new_pack, base_url, elapsed_ms=int((time.perf_counter() - t0) * 1000))
                payload["logs"] = logs
                self._send_json(HTTPStatus.CREATED, payload)
            elif path == "/api/v1/webhooks/recrawl":
                if not _verify_webhook_auth(self.headers, raw_body, eff_webhook_secret):
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Invalid webhook signature or token"})
                    return
                req_handle = str(body.get("handle") or "").strip()
                raw_target_url = str(body.get("url") or body.get("website") or "").strip()
                entry = registry.get(sanitize_handle(req_handle)) if req_handle else None
                if entry is None and raw_target_url:
                    parsed_tgt = urllib.parse.urlparse(raw_target_url if "://" in raw_target_url else "https://" + raw_target_url)
                    tgt_host = parsed_tgt.netloc.lower().removeprefix("www.")
                    tgt_norm = raw_target_url.rstrip("/").lower()
                    for cand in registry.all_packs():
                        cand_url = (cand.website or cand.canonical_url or "").rstrip("/").lower()
                        cand_host = urllib.parse.urlparse(cand_url).netloc.lower().removeprefix("www.")
                        if cand_url == tgt_norm or (tgt_host and cand_host == tgt_host):
                            entry = registry.get(cand.handle)
                            break
                if entry is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Matching agent pack not found"})
                    return
                target_pack, _, target_dir = entry
                effective_dir = target_dir or ((root_dir / target_pack.handle) if root_dir else None)
                do_sync_rag = bool(body.get("sync_rag", eff_auto_sync_rag))
                do_force = bool(body.get("force", False))
                hook_target = str(body.get("webhook_url") or "").strip() or eff_webhook_url
                try:
                    req_max_pages = int(body["max_pages"]) if body.get("max_pages") is not None else None
                except (TypeError, ValueError):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "max_pages must be an integer"})
                    return
                res = resync_agent_pack(
                    target_pack,
                    pack_dir=effective_dir,
                    base_url=base_url,
                    allow_private=allow_private,
                    max_pages=req_max_pages,
                    force=do_force,
                    sync_rag=do_sync_rag,
                    webhook_url=hook_target,
                    webhook_secret=eff_webhook_secret,
                    bridge_cls=bridge_cls,
                    registry=registry,
                )
                self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_GATEWAY, res)
            elif path.startswith("/api/v1/agents/"):
                cfg_match = re.fullmatch(r"/api/v1/agents/([a-z0-9-]+)/(config|sync-rag|resync)", path)
                if not cfg_match:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                    return
                req_handle, op = cfg_match.group(1), cfg_match.group(2)
                entry = registry.get(req_handle)
                if not entry:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Agent @{req_handle} not found"})
                    return
                target_pack, _, target_dir = entry
                effective_dir = target_dir or ((root_dir / target_pack.handle) if root_dir else None)
                if op == "config":
                    updated = apply_pack_config(target_pack, body)
                    if effective_dir:
                        save_agent_pack(updated, effective_dir, base_url=base_url)
                    registry.register(updated, effective_dir)
                    self._send_json(HTTPStatus.OK, _pack_discovery_payload(updated, base_url))
                elif op == "resync":
                    do_sync_rag = bool(body.get("sync_rag", eff_auto_sync_rag))
                    do_force = bool(body.get("force", False))
                    hook_target = str(body.get("webhook_url") or "").strip() or eff_webhook_url
                    res = resync_agent_pack(
                        target_pack,
                        pack_dir=effective_dir,
                        base_url=base_url,
                        allow_private=allow_private,
                        force=do_force,
                        sync_rag=do_sync_rag,
                        webhook_url=hook_target,
                        webhook_secret=eff_webhook_secret,
                        bridge_cls=bridge_cls,
                        registry=registry,
                    )
                    self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_GATEWAY, res)
                else:
                    if not effective_dir:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"success": False, "error": "No pack directory configured"})
                        return
                    try:
                        res = sync_pack_to_rag(target_pack, effective_dir, base_url=base_url, bridge_cls=bridge_cls)
                        self._send_json(HTTPStatus.OK, res)
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"success": False, "error": str(exc)})
                    except Exception as exc:
                        self._send_json(HTTPStatus.BAD_GATEWAY, {"success": False, "error": str(exc)})
            elif path == "/api/v1/guest/session":
                req_handle = sanitize_handle(str(body.get("handle", "")))
                entry = registry.get(req_handle)
                if not entry:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Unknown handle: {req_handle}"})
                    return
                try:
                    created = store.create_session(body, entry[0])
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.CREATED, created)
            elif path == "/api/v1/guest/message":
                tok = str(body.get("token", "")).strip()
                shandle = store.get_session_handle(tok)
                entry = registry.get(shandle) if shandle else None
                target_pack = entry[0] if entry else pack
                if not target_pack:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid guest session token"})
                    return
                status, data = store.add_message(body, target_pack)
                self._send_json(status, data)
            elif path == "/api/v1/guest/action":
                auth_hdr = self.headers.get("Authorization", "")
                bearer = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
                token = str(body.get("token") or bearer).strip()
                shandle = store.get_session_handle(token)
                entry = registry.get(shandle) if shandle else None
                if not entry:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "invalid_token"})
                    return
                status, data = store.run_action(token, body, entry[0], pack_dir=entry[2])
                self._send_json(status, data)
            elif path == "/api/v1/onboarding/start":
                raw_url = str(body.get("url") or body.get("website") or "").strip()
                req_handle = body.get("handle")
                try:
                    pages_limit = int(body.get("max_pages", 12))
                except (TypeError, ValueError):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "max_pages must be an integer"})
                    return
                status, data = onboarding_store.start_preview(
                    raw_url,
                    requested_handle=str(req_handle) if req_handle is not None else None,
                    max_pages=pages_limit,
                    allow_private=allow_private,
                    base_url=base_url,
                    sync_wait=bool(body.get("sync_wait", False)),
                )
                self._send_json(status, data)
            elif path.startswith("/api/v1/onboarding/"):
                onb_match = re.fullmatch(r"/api/v1/onboarding/([^/]+)/(progress|materials|claim)", path)
                if not onb_match:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                    return
                tok, op = onb_match.group(1), onb_match.group(2)
                if op == "progress":
                    status, data = onboarding_store.save_progress(tok, body, base_url=base_url)
                elif op == "materials":
                    status, data = onboarding_store.submit_materials(tok, body, base_url=base_url)
                else:
                    status, data = onboarding_store.claim_preview(
                        tok, body, packs_root=root_dir, registry=registry, base_url=base_url
                    )
                self._send_json(status, data)
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_PATCH(self) -> None:
            path = urllib.parse.urlparse(self.path).path.rstrip("/")
            body, err = self._read_json_body()
            if err or body is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": err or "Bad request"})
                return
            prog_match = re.fullmatch(r"/api/v1/onboarding/([^/]+)/progress", path)
            if not prog_match:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            status, data = onboarding_store.save_progress(prog_match.group(1), body, base_url=base_url)
            self._send_json(status, data)

    class _AgentHTTPServer(ThreadingHTTPServer):
        def __init__(self, server_address: Tuple[str, int], RequestHandlerClass: Any) -> None:
            super().__init__(server_address, RequestHandlerClass)
            self.resync_scheduler = resync_scheduler

        def server_close(self) -> None:
            if self.resync_scheduler is not None:
                self.resync_scheduler.stop()
            super().server_close()

    srv = _AgentHTTPServer((host, port), Handler)
    if resync_scheduler is not None:
        resync_scheduler.start()
    return srv


def create_hub_server(
    host: str = "127.0.0.1",
    port: int = 8088,
    public_base_url: Optional[str] = None,
    packs_root: Optional[Path] = None,
    allow_private: bool = False,
    auto_resync_interval_seconds: Optional[float] = None,
    auto_sync_rag: Optional[bool] = None,
    webhook_url: Optional[str] = None,
    webhook_secret: Optional[str] = None,
    bridge_cls: Optional[Any] = None,
) -> ThreadingHTTPServer:
    """Create Universal Multi-Tenant Hub serving all packs and live URL onboarding at /."""
    return create_agent_server(
        pack=None,
        host=host,
        port=port,
        public_base_url=public_base_url,
        pack_dir=None,
        packs_root=packs_root or DEFAULT_PACKS_DIR,
        allow_private=allow_private,
        auto_resync_interval_seconds=auto_resync_interval_seconds,
        auto_sync_rag=auto_sync_rag,
        webhook_url=webhook_url,
        webhook_secret=webhook_secret,
        bridge_cls=bridge_cls,
    )
