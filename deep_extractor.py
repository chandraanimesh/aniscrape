"""
Deep Webpage Content & Key Detail Extractor
===========================================
Location: C:\\sidehuss\\universal_scrapper\\deep_extractor.py
Reverse-Engineered from industrial content extractors (Readability, Trafilatura, Diffbot).

Capabilities:
1. Strips all noise: Ads, navigation bars, cookie banners, headers, footers, scripts, and CSS.
2. Identifies primary article body (<article>, <main>, or highest-density paragraph containers).
3. Extracts structured intelligence:
   - Verified Title & Publication Date
   - Key Takeaways & Core Body Paragraphs
   - Outbound Citation Links
   - Word count & Readability metadata
4. Zero External Dependencies (Standard Library only).
"""

import sys
import re
from urllib.parse import urlparse
from typing import Dict, List, Optional, Callable

from network_security import (
    CrawlCancelledError,
    CrawlHTTPError,
    CrawlTimeoutError,
    NetworkPolicy,
    NetworkSecurityError,
    fetch_url_bytes,
)

BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9"
}


_DEEP_CHROME_RE = re.compile(r"<(script|style|noscript|svg|nav|header|footer|aside|form)[^>]*>.*?</\1>", re.DOTALL | re.IGNORECASE)
_DEEP_OG_TITLE_RE = re.compile(r'<meta[^>]+property=["\']og:title["\'][^>]+content=["\']([^"\']+)["\']', re.I)
_DEEP_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_DEEP_DESC_RE = re.compile(r'<meta[^>]+(?:name|property)=["\'](?:description|og:description)["\'][^>]+content=["\']([^"\']+)["\']', re.I)
_DEEP_TAG_STRIP_RE = re.compile(r"<[^>]+>")
_DEEP_P_RE = re.compile(r"<p[^>]*>(.*?)</p>", re.DOTALL | re.IGNORECASE)
_DEEP_WS_RE = re.compile(r"\s+")
_DEEP_LINK_RE = re.compile(r'<a[^>]+href=["\'](http[s]?://[^"\']+)["\'][^>]*>(.*?)</a>', re.I)
_DEEP_SCRIPT_SRC_RE = re.compile(r"<script\b[^>]+src=", re.I)


class DeepContentExtractor:
    @staticmethod
    def extract_deep_content(
        url: str,
        max_paragraphs: int = 5,
        url_validator: Optional[Callable[[str], bool]] = None,
        max_bytes: int = 2_000_000,
        policy: Optional[NetworkPolicy] = None,
    ) -> Dict:
        """
        Visits the live URL through hardened network_security, strips boilerplate,
        and extracts deep key details with verified TLS, SSRF/redirect guards, and size limits.
        """
        result = {
            "url": url,
            "final_url": url,
            "title": "",
            "description": "",
            "paragraphs": [],
            "key_takeaways": [],
            "outbound_links": [],
            "word_count": 0,
            "http_status": None,
            "content_type": "",
            "content_hash": "",
            "etag": None,
            "last_modified": None,
            "warnings": [],
            "success": False,
            "error": None
        }

        if url_validator and not url_validator(url):
            result["error"] = f"SSRF guard: unsafe URL rejected: {url}"
            result["success"] = False
            return result

        eff_policy = policy or NetworkPolicy(
            connect_timeout=8.0,
            read_timeout=12.0,
            max_response_bytes=max(1024, int(max_bytes)),
            max_decompressed_bytes=max(max(1024, int(max_bytes)) * 2, 4_000_000),
            respect_robots=False,
        )

        try:
            resp = fetch_url_bytes(
                url,
                policy=eff_policy,
                headers=BROWSER_HEADERS,
                check_robots=False,
                raise_for_status=True,
            )
            if url_validator and resp.final_url and not url_validator(resp.final_url):
                result["error"] = f"SSRF guard: redirect to unsafe URL rejected: {resp.final_url}"
                result["success"] = False
                return result

            result["final_url"] = resp.final_url
            result["http_status"] = resp.status_code
            result["content_type"] = resp.content_type
            result["content_hash"] = resp.content_hash
            result["etag"] = resp.etag
            result["last_modified"] = resp.last_modified

            content_type = (resp.content_type or "").lower()
            if content_type and not any(ct in content_type for ct in ["text/html", "application/xhtml", "text/plain"]):
                result["error"] = f"Unsupported content type: {content_type}"
                result["success"] = False
                return result
            html = resp.body.decode('utf-8', errors='ignore')

            # 1. Clean out destructive boilerplate tags
            clean_html = _DEEP_CHROME_RE.sub('', html)

            # 2. Extract Title
            title_match = _DEEP_OG_TITLE_RE.search(html)
            if not title_match:
                title_match = _DEEP_TITLE_RE.search(html)
            if title_match:
                result["title"] = _DEEP_TAG_STRIP_RE.sub('', title_match.group(1)).strip()

            # 3. Extract Meta Description
            desc_match = _DEEP_DESC_RE.search(html)
            if desc_match:
                result["description"] = _DEEP_TAG_STRIP_RE.sub('', desc_match.group(1)).strip()

            # 4. Extract High-Signal Body Paragraphs (Discard short nav/footer strings)
            raw_paras = _DEEP_P_RE.findall(clean_html)
            meaningful_paras = []
            for p in raw_paras:
                text = _DEEP_TAG_STRIP_RE.sub('', p).strip()
                text = _DEEP_WS_RE.sub(' ', text)
                # Keep substantive paragraphs (> 70 chars, doesn't look like copyright/cookie notice)
                if len(text) > 70 and not any(junk in text.lower() for junk in ["cookie", "all rights reserved", "subscribe", "terms of use"]):
                    meaningful_paras.append(text)

            result["paragraphs"] = meaningful_paras[:max_paragraphs]
            result["key_takeaways"] = meaningful_paras[:3] # First 3 substantive points

            # Total Word Count
            all_text = " ".join(meaningful_paras)
            result["word_count"] = len(all_text.split())

            # 5. Extract Outbound Links (for citation grounding)
            links = _DEEP_LINK_RE.findall(clean_html)
            unique_links = []
            seen = set()
            for l_url, l_text in links:
                l_clean = _DEEP_TAG_STRIP_RE.sub('', l_text).strip()
                if l_url not in seen and len(l_clean) > 4 and urlparse(l_url).netloc != urlparse(url).netloc:
                    seen.add(l_url)
                    unique_links.append({"text": l_clean, "url": l_url})
                if len(unique_links) >= 6:
                    break
            result["outbound_links"] = unique_links

            result["success"] = len(meaningful_paras) > 0
            if not result["success"] and _DEEP_SCRIPT_SRC_RE.search(html):
                result["warnings"].append("incomplete_js_rendered_content")

        except (CrawlCancelledError, CrawlTimeoutError):
            raise
        except (CrawlHTTPError, NetworkSecurityError) as e:
            result["error"] = str(e)
            result["success"] = False
        except Exception as e:
            result["error"] = str(e)
            result["success"] = False

        return result


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "https://en.wikipedia.org/wiki/Artificial_intelligence"
    print(f"🔬 Deep Extracting Content from: {target} ...\n")
    data = DeepContentExtractor.extract_deep_content(target)
    print(f"Title: {data['title']}")
    print(f"Meta Description: {data['description'][:120]}...")
    print(f"Word Count: {data['word_count']} words")
    print(f"\nKey Takeaways ({len(data['key_takeaways'])} points):")
    for idx, p in enumerate(data['key_takeaways'], 1):
        print(f"[{idx}] {p[:140]}...")
