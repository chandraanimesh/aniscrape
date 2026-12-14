"""Replaceable HTML/text extraction backend contract (Python default + optional native Rust PyO3 plugin)."""

from __future__ import annotations

import hashlib
import importlib
import json
import re
import urllib.parse
from typing import Any, Dict, List, Optional, Protocol, Tuple, runtime_checkable


@runtime_checkable
class ExtractionBackendProtocol(Protocol):
    """Port interface for single-pass HTML & structured extraction backends."""

    name: str

    def is_available(self) -> bool:
        ...

    def extract_page(self, html_text: str, base_url: str) -> Dict[str, Any]:
        ...

    def strip_html_for_verify(self, html_text: str) -> Tuple[str, str, List[str]]:
        ...

    def normalize_text(self, text: str) -> str:
        ...

    def extract_links(self, html_text: str, base_url: str) -> List[Dict[str, str]]:
        ...

    def content_fingerprint(self, text: str) -> str:
        ...

    def extract_entity_candidates(self, text: str) -> List[str]:
        ...

    def batch_match_and_dedupe(self, items: List[Dict[str, Any]], key_fields: Tuple[str, ...] = ("domain", "name")) -> List[Dict[str, Any]]:
        ...


_VERIFY_SCRIPT_RE = re.compile(r"<(?:script|style|noscript)[^>]*>.*?</(?:script|style|noscript)>", re.I | re.S)
_VERIFY_TAG_RE = re.compile(r"<[^>]+>")
_VERIFY_WS_RE = re.compile(r"\s+")
_VERIFY_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_VERIFY_META_RE = re.compile(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']+)["\']', re.I)
_VERIFY_LOC_RE = re.compile(r"(?:Gujarat|Ahmedabad|Naroda|Vatva|Odhav|Changodar|Sanand|India)[^.|\n]{0,90}", re.I)
_LINK_RE = re.compile(r'<a\b[^>]*\bhref\s*=\s*["\']([^"\']+)["\'][^>]*>(.*?)</a>', re.I | re.S)
_ENTITY_CAND_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9&.\-]{1,40}(?:\s+[A-Z][A-Za-z0-9&.\-]{1,30}){0,4}"
    r"(?:\s+(?:Inc|LLC|Ltd|Pvt|Corp|Technologies|Tech|Systems|Labs|AI|Software|Solutions|Industries))?)\b"
)


class PythonExtractionBackend:
    """Zero-dependency optimized single-pass Python extraction backend."""

    name = "python"

    @staticmethod
    def is_available() -> bool:
        return True

    def extract_page(self, html_text: str, base_url: str) -> Dict[str, Any]:
        from agentic_site import _RichHTMLParser

        parser = _RichHTMLParser(base_url)
        parser.feed(html_text or "")
        parser.close()
        return {
            "language": parser.language,
            "title": parser.title,
            "meta_description": parser.meta_description,
            "og_site_name": parser.og_site_name,
            "og_title": parser.og_title,
            "og_description": parser.og_description,
            "icon_url": parser.icon_url,
            "canonical_url": parser.canonical_url,
            "headings": parser.headings,
            "list_items": parser.list_items,
            "links": parser.links,
            "script_urls": parser.script_urls,
            "mailto_links": parser.mailto_links,
            "tel_links": parser.tel_links,
            "social_urls": parser.social_urls,
            "paragraphs": parser.paragraphs,
            "jsonld_blocks": parser.jsonld_blocks,
            "microdata_items": [it for it in parser.microdata_items if it.get("properties")],
            "forms": parser.forms,
            "hreflangs": parser.hreflangs,
            "footer_text": parser.footer_text,
            "clean_text": parser.clean_text,
            "clean_markdown": parser.clean_markdown,
            "backend": self.name,
        }

    def strip_html_for_verify(self, html_text: str) -> Tuple[str, str, List[str]]:
        t_m = _VERIFY_TITLE_RE.search(html_text)
        title = _VERIFY_WS_RE.sub(" ", _VERIFY_TAG_RE.sub("", t_m.group(1))).strip() if t_m else ""
        m_m = _VERIFY_META_RE.search(html_text)
        meta = m_m.group(1).strip() if m_m else ""
        cleaned = _VERIFY_WS_RE.sub(" ", _VERIFY_TAG_RE.sub(" ", _VERIFY_SCRIPT_RE.sub(" ", html_text))).strip()
        locs = _VERIFY_LOC_RE.findall(cleaned)[:3]
        return title, f"{title} {meta} {cleaned[:5000]}".strip(), locs

    def normalize_text(self, text: str) -> str:
        return _VERIFY_WS_RE.sub(" ", (text or "").strip())

    def extract_links(self, html_text: str, base_url: str) -> List[Dict[str, str]]:
        out: List[Dict[str, str]] = []
        seen: set[str] = set()
        for href, raw_label in _LINK_RE.findall(html_text or ""):
            href = href.strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                continue
            abs_url = urllib.parse.urljoin(base_url, href)
            if abs_url in seen:
                continue
            seen.add(abs_url)
            label = _VERIFY_WS_RE.sub(" ", _VERIFY_TAG_RE.sub(" ", raw_label)).strip()
            out.append({"url": abs_url, "text": label})
        return out

    def content_fingerprint(self, text: str) -> str:
        norm = self.normalize_text(text).lower()
        return hashlib.sha256(norm.encode("utf-8", errors="ignore")).hexdigest()

    def extract_entity_candidates(self, text: str) -> List[str]:
        norm = self.normalize_text(text)
        seen: set[str] = set()
        out: List[str] = []
        for cand in _ENTITY_CAND_RE.findall(norm):
            c = cand.strip()
            if len(c) >= 3 and c.lower() not in seen:
                seen.add(c.lower())
                out.append(c)
        return out

    def batch_match_and_dedupe(
        self, items: List[Dict[str, Any]], key_fields: Tuple[str, ...] = ("domain", "name")
    ) -> List[Dict[str, Any]]:
        seen: set[str] = set()
        out: List[Dict[str, Any]] = []
        for it in items:
            key = ""
            for k in key_fields:
                val = str(it.get(k) or "").strip().lower()
                if val:
                    key = f"{k}:{val}"
                    break
            if not key or key not in seen:
                if key:
                    seen.add(key)
                out.append(it)
        return out


class NativeRustExtractionBackend:
    """Optional PyO3 native Rust backend wrapping aniscrape_native with seamless Python fallback."""

    name = "rust_native"

    def __init__(self, module_name: str = "aniscrape_native") -> None:
        self._module_name = module_name
        self._mod: Optional[Any] = None
        self._checked = False

    def _load(self) -> Optional[Any]:
        if not self._checked:
            self._checked = True
            try:
                self._mod = importlib.import_module(self._module_name)
            except ImportError:
                self._mod = None
        return self._mod

    def is_available(self) -> bool:
        mod = self._load()
        return mod is not None and hasattr(mod, "extract_html_fast")

    def extract_page(self, html_text: str, base_url: str) -> Dict[str, Any]:
        mod = self._load()
        if mod is None or not hasattr(mod, "extract_html_fast"):
            raise RuntimeError("Native Rust extraction backend (aniscrape_native) is not installed")
        res = mod.extract_html_fast(html_text or "", base_url)
        raw_jld = res.pop("jsonld_raw", None) or []
        jsonld_blocks: List[Any] = []
        for item in raw_jld:
            try:
                jsonld_blocks.append(json.loads(item))
            except Exception:
                pass
        res["jsonld_blocks"] = jsonld_blocks
        res.setdefault("microdata_items", [])
        res.setdefault("forms", [])
        res.setdefault("hreflangs", [])
        res["backend"] = self.name
        return res

    def strip_html_for_verify(self, html_text: str) -> Tuple[str, str, List[str]]:
        mod = self._load()
        if mod is not None and hasattr(mod, "strip_html_verify"):
            return tuple(mod.strip_html_verify(html_text or ""))  # type: ignore[return-value]
        return PythonExtractionBackend().strip_html_for_verify(html_text)

    def normalize_text(self, text: str) -> str:
        mod = self._load()
        if mod is not None and hasattr(mod, "normalize_text_fast"):
            return str(mod.normalize_text_fast(text or ""))
        return PythonExtractionBackend().normalize_text(text)

    def extract_links(self, html_text: str, base_url: str) -> List[Dict[str, str]]:
        mod = self._load()
        if mod is not None and hasattr(mod, "extract_links_fast"):
            return list(mod.extract_links_fast(html_text or "", base_url))
        return PythonExtractionBackend().extract_links(html_text, base_url)

    def content_fingerprint(self, text: str) -> str:
        mod = self._load()
        if mod is not None and hasattr(mod, "content_fingerprint_fast"):
            return str(mod.content_fingerprint_fast(text or ""))
        return PythonExtractionBackend().content_fingerprint(text)

    def extract_entity_candidates(self, text: str) -> List[str]:
        mod = self._load()
        if mod is not None and hasattr(mod, "extract_entity_candidates_fast"):
            return list(mod.extract_entity_candidates_fast(text or ""))
        return PythonExtractionBackend().extract_entity_candidates(text)

    def batch_match_and_dedupe(
        self, items: List[Dict[str, Any]], key_fields: Tuple[str, ...] = ("domain", "name")
    ) -> List[Dict[str, Any]]:
        mod = self._load()
        if mod is not None and hasattr(mod, "batch_dedupe_fast"):
            return list(mod.batch_dedupe_fast(items, list(key_fields)))
        return PythonExtractionBackend().batch_match_and_dedupe(items, key_fields)


_BACKENDS: Dict[str, ExtractionBackendProtocol] = {
    "python": PythonExtractionBackend(),
    "rust_native": NativeRustExtractionBackend(),
}


def register_extraction_backend(name: str, backend: ExtractionBackendProtocol) -> None:
    """Register or replace an extraction backend implementation by name."""
    _BACKENDS[str(name).strip().lower()] = backend


def get_extraction_backend(name: str = "python") -> ExtractionBackendProtocol:
    """
    Resolve an extraction backend ('python', 'rust_native', or 'auto').
    'auto' selects native Rust ONLY if installed and verified available; always falls back safely to Python.
    """
    key = (name or "python").strip().lower()
    if key == "auto":
        rust_b = _BACKENDS.get("rust_native")
        if rust_b is not None and rust_b.is_available():
            return rust_b
        return _BACKENDS["python"]
    b = _BACKENDS.get(key)
    if b is not None and b.is_available():
        return b
    return _BACKENDS["python"]


__all__ = [
    "ExtractionBackendProtocol",
    "NativeRustExtractionBackend",
    "PythonExtractionBackend",
    "get_extraction_backend",
    "register_extraction_backend",
]
