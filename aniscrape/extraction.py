"""Advanced HTML, Microdata/RDFa, form, multilingual, and document extraction + page classification."""

from __future__ import annotations

import csv
import io
import re
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile
import zlib
from html.parser import HTMLParser
from typing import Any, Callable, Dict, List, Optional, Tuple

from aniscrape.contracts import FormDescriptor, PageClassification
from network_security import NetworkPolicy, fetch_url_bytes, normalize_url


_CATEGORY_RULES: List[Tuple[str, Tuple[str, ...], Tuple[str, ...]]] = [
    ("pricing", ("/pricing", "/plans", "/billing", "/packages", "/quote"), ("pricing", "plans", "per month", "enterprise plan")),
    ("contact", ("/contact", "/reach-us", "/get-in-touch", "/support", "/demo", "/book"), ("contact us", "get in touch", "book a demo", "office")),
    ("careers", ("/careers", "/jobs", "/hiring", "/join-us", "/work-with-us"), ("open positions", "join our team", "we are hiring", "careers")),
    ("security_compliance", ("/security", "/trust", "/compliance", "/soc2", "/gdpr", "/privacy", "/terms"), ("soc 2", "iso 27001", "gdpr", "hipaa", "security")),
    ("about", ("/about", "/company", "/who-we-are", "/team", "/leadership", "/mission"), ("about us", "our mission", "founded", "leadership")),
    ("product", ("/product", "/products", "/platform", "/features", "/solutions", "/services", "/integrations"), ("features", "platform", "integrations", "solutions")),
    ("news", ("/news", "/press", "/newsroom", "/announcements", "/releases", "/changelog"), ("press release", "announces", "funding", "series ")),
    ("docs", ("/docs", "/documentation", "/api", "/developers", "/reference", "/guides"), ("api reference", "sdk", "documentation", "quickstart")),
    ("blog", ("/blog", "/insights", "/articles", "/resources", "/case-studies"), ("case study", "read more", "posted on")),
]


def classify_page(
    url: str,
    title: str = "",
    headings: Optional[List[str]] = None,
    text: str = "",
) -> PageClassification:
    """Classify a web page into a B2B intelligence category."""
    parsed = urllib.parse.urlparse(url)
    path = (parsed.path or "/").lower()
    if path in ("/", "/index.html", "/index.htm"):
        return PageClassification(url=url, category="home", confidence=0.95, matched_signals=["root_path"])

    haystack = " ".join([title.lower(), " ".join((headings or [])[:8]).lower(), text[:800].lower()])
    best_cat = "other"
    best_score = 0.0
    best_signals: List[str] = []

    for cat, path_markers, text_markers in _CATEGORY_RULES:
        signals: List[str] = []
        score = 0.0
        for pm in path_markers:
            if pm in path:
                score += 0.55
                signals.append(f"path:{pm}")
                break
        for tm in text_markers:
            if tm in haystack:
                score += 0.2
                signals.append(f"text:{tm}")
        if score > best_score:
            best_score = score
            best_cat = cat
            best_signals = signals

    return PageClassification(
        url=url,
        category=best_cat,
        confidence=round(min(0.98, best_score if best_score > 0 else 0.2), 2),
        matched_signals=best_signals,
    )


def score_url_for_goal(url: str, target_categories: Optional[List[str]] = None) -> float:
    """Return additive priority boost [0.0, 0.5] when URL path matches target research categories."""
    if not target_categories:
        return 0.0
    cls = classify_page(url)
    if cls.category in target_categories:
        return 0.45
    return 0.0


class _MicrodataRDFaParser(HTMLParser):
    """Lightweight stdlib parser for Schema.org Microdata (itemscope/itemprop) and RDFa (typeof/property)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.items: List[Dict[str, Any]] = []
        self._stack: List[Tuple[str, Optional[Dict[str, Any]]]] = []
        self._prop_buf: Optional[Tuple[Dict[str, Any], str, List[str]]] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        amap = {k.lower(): (v or "").strip() for k, v in attrs}
        item_ctx: Optional[Dict[str, Any]] = None

        if "itemscope" in amap or amap.get("typeof"):
            itype = amap.get("itemtype") or amap.get("typeof") or "Thing"
            item_ctx = {"@type": itype, "properties": {}}
            self.items.append(item_ctx)
        self._stack.append((tag.lower(), item_ctx))

        prop_name = amap.get("itemprop") or amap.get("property")
        if prop_name:
            owner = self._current_item()
            if owner is not None:
                direct_val = amap.get("content") or amap.get("href") or amap.get("src") or amap.get("datetime")
                if direct_val:
                    owner["properties"].setdefault(prop_name, []).append(direct_val)
                else:
                    self._prop_buf = (owner, prop_name, [])

    def handle_data(self, data: str) -> None:
        if self._prop_buf is not None and data:
            self._prop_buf[2].append(data)

    def handle_endtag(self, tag: str) -> None:
        if self._prop_buf is not None:
            owner, pname, chunks = self._prop_buf
            val = re.sub(r"\s+", " ", "".join(chunks)).strip()
            if val:
                owner["properties"].setdefault(pname, []).append(val)
            self._prop_buf = None
        if self._stack:
            self._stack.pop()

    def _current_item(self) -> Optional[Dict[str, Any]]:
        for _, ctx in reversed(self._stack):
            if ctx is not None:
                return ctx
        return None


def extract_microdata_and_rdfa(html_text: str) -> List[Dict[str, Any]]:
    """Extract Schema.org Microdata and RDFa entities from HTML."""
    parser = _MicrodataRDFaParser()
    try:
        parser.feed(html_text or "")
        parser.close()
    except Exception:
        pass
    return [item for item in parser.items if item.get("properties")]


class _FormAndLangParser(HTMLParser):
    """Extract passive HTML form descriptors and multilingual hreflang/lang hints."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.forms: List[FormDescriptor] = []
        self.languages: List[str] = []
        self.hreflangs: List[Dict[str, str]] = []
        self._cur_form: Optional[Dict[str, Any]] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tl = tag.lower()
        amap = {k.lower(): (v or "").strip() for k, v in attrs}
        if tl == "html" and amap.get("lang"):
            lang = amap["lang"].split("-")[0].lower()
            if lang and lang not in self.languages:
                self.languages.append(lang)
        elif tl == "meta" and amap.get("property", "").lower() == "og:locale" and amap.get("content"):
            lang = amap["content"].split("_")[0].split("-")[0].lower()
            if lang and lang not in self.languages:
                self.languages.append(lang)
        elif tl == "link" and "alternate" in amap.get("rel", "").lower() and amap.get("hreflang"):
            href = urllib.parse.urljoin(self.base_url, amap.get("href", ""))
            self.hreflangs.append({"hreflang": amap["hreflang"], "url": href})
        elif tl == "form":
            action = urllib.parse.urljoin(self.base_url, amap.get("action", "") or self.base_url)
            method = (amap.get("method") or "GET").upper()
            self._cur_form = {"action": action, "method": method, "fields": [], "hint": amap.get("id", "") + " " + amap.get("class", "")}
        elif self._cur_form is not None and tl in ("input", "textarea", "select"):
            ftype = (amap.get("type") or tl).lower()
            if ftype in ("hidden", "submit", "button", "reset"):
                return
            fname = amap.get("name") or amap.get("id") or amap.get("placeholder") or ftype
            self._cur_form["fields"].append({"name": fname[:80], "type": ftype[:30]})

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._cur_form is not None:
            fields = self._cur_form["fields"]
            fnames = " ".join(f["name"].lower() for f in fields) + " " + self._cur_form["hint"].lower()
            if any(k in fnames for k in ("password", "login", "signin")):
                purpose = "login"
            elif any(k in fnames for k in ("demo", "company", "phone", "message", "inquiry")):
                purpose = "demo_request" if "demo" in fnames or "company" in fnames else "contact"
            elif "email" in fnames and len(fields) <= 2:
                purpose = "newsletter"
            elif any(f["type"] == "search" or "query" in f["name"].lower() or f["name"] == "q" for f in fields):
                purpose = "search"
            else:
                purpose = "other"
            if fields:
                self.forms.append(
                    FormDescriptor(
                        action_url=self._cur_form["action"],
                        method=self._cur_form["method"],
                        purpose=purpose,
                        fields=fields[:15],
                        source_url=self.base_url,
                    )
                )
            self._cur_form = None


def extract_forms_and_languages(html_text: str, base_url: str) -> Dict[str, Any]:
    """Extract passive FormDescriptors and multilingual language/hreflang hints."""
    parser = _FormAndLangParser(base_url)
    try:
        parser.feed(html_text or "")
        parser.close()
    except Exception:
        pass
    return {
        "forms": parser.forms,
        "languages": parser.languages,
        "hreflangs": parser.hreflangs,
    }


def classify_document(url: str, title: str = "", text: str = "") -> str:
    """Classify a downloadable business document into brochure, pricing_sheet, manual, report, catalog, or other."""
    hay = f"{url} {title} {text[:600]}".lower()
    if any(k in hay for k in ("price", "pricing", "rate-card", "ratecard", "tariff", "quote", "plans")):
        return "pricing_sheet"
    if any(k in hay for k in ("catalog", "catalogue", "datasheet", "spec", "sku", "product-list")):
        return "catalog"
    if any(k in hay for k in ("manual", "guide", "handbook", "installation", "user-guide", "quickstart")):
        return "manual"
    if any(k in hay for k in ("annual-report", "whitepaper", "report", "case-study", "research", "financial")):
        return "report"
    if any(k in hay for k in ("brochure", "overview", "profile", "company-deck", "deck", "flyer")):
        return "brochure"
    return "other"


def discover_linked_documents(links: List[str], base_url: str = "") -> List[Dict[str, str]]:
    """Discover and classify linked downloadable business documents (.pdf, .docx, .xlsx, .csv)."""
    docs: List[Dict[str, str]] = []
    seen: set[str] = set()
    exts = (".pdf", ".docx", ".xlsx", ".csv")
    for raw in links:
        abs_u = normalize_url(urllib.parse.urljoin(base_url, raw) if base_url else raw)
        path_l = urllib.parse.urlsplit(abs_u).path.lower()
        matched_ext = next((e for e in exts if path_l.endswith(e)), None)
        if not matched_ext or abs_u in seen:
            continue
        seen.add(abs_u)
        docs.append({
            "url": abs_u,
            "extension": matched_ext.lstrip("."),
            "document_type": classify_document(abs_u),
        })
    return docs


def _extract_tables_from_lines(lines: List[str]) -> List[List[List[str]]]:
    """Heuristic table detector for aligned multi-column lines in PDFs/text."""
    tables: List[List[List[str]]] = []
    cur_rows: List[List[str]] = []
    for ln in lines:
        raw_ln = ln.strip()
        if not raw_ln or set(raw_ln) <= set("-=_|+ "):
            if len(cur_rows) >= 2:
                tables.append(cur_rows)
            cur_rows = []
            continue
        cols = [c.strip() for c in re.split(r"\s{2,}|\t|\|", raw_ln) if c.strip()]
        if len(cols) >= 2:
            cur_rows.append(cols)
        else:
            if len(cur_rows) >= 2:
                tables.append(cur_rows)
            cur_rows = []
    if len(cur_rows) >= 2:
        tables.append(cur_rows)
    return tables


def _stdlib_extract_pdf_pages(raw_bytes: bytes, max_pages: int = 25) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Lightweight stdlib PDF text/FlateDecode extractor fallback when pypdf/pypdfium2 are unavailable."""
    if not raw_bytes.startswith(b"%PDF"):
        return [], ["invalid_pdf_header"]
    streams: List[bytes] = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw_bytes, re.DOTALL):
        blob = m.group(1)
        try:
            streams.append(zlib.decompress(blob))
        except Exception:
            streams.append(blob)
        if len(streams) >= max_pages * 3:
            break

    if not streams:
        streams = [raw_bytes]

    pages_out: List[Dict[str, Any]] = []
    for idx, st in enumerate(streams[:max_pages], 1):
        txt_chunks: List[str] = []
        for bt in re.findall(rb"BT(.*?)ET", st, re.DOTALL):
            for lit in re.findall(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj", bt):
                txt_chunks.append(lit.decode("latin-1", errors="ignore"))
            for arr in re.findall(rb"\[(.*?)\]\s*TJ", bt, re.DOTALL):
                parts = re.findall(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)", arr)
                if parts:
                    txt_chunks.append("".join(p.decode("latin-1", errors="ignore") for p in parts))
        joined = "\n".join(x.strip() for x in txt_chunks if x.strip())
        if joined:
            tables = _extract_tables_from_lines(joined.splitlines())
            pages_out.append({"page": idx, "text": joined, "tables": tables})
    return pages_out, []


def extract_document_text(
    raw_bytes: bytes,
    content_type: str,
    url: str = "",
    *,
    max_bytes: int = 10_000_000,
    max_pages: int = 25,
    ocr_fn: Optional[Callable[[bytes], str]] = None,
) -> Dict[str, Any]:
    """
    Extract text, structured tables, document classification, and page citations from:
    DOCX (stdlib ZIP/XML), XLSX (stdlib ZIP/XML), CSV (stdlib csv), and PDF (pypdf/pypdfium2/stdlib + optional OCR).
    Never executes macros or external references.
    """
    if len(raw_bytes) > max_bytes:
        return {"success": False, "text": "", "method": "bounded_reject", "warnings": [f"document_exceeds_max_bytes:{len(raw_bytes)}"]}

    ctype = (content_type or "").lower()
    low_url = url.lower()

    # 1. CSV
    if "text/csv" in ctype or low_url.endswith(".csv"):
        try:
            text_str = raw_bytes.decode("utf-8", errors="ignore")
            rows = list(csv.reader(io.StringIO(text_str)))[:500]
            lines = [" | ".join(r) for r in rows if any(c.strip() for c in r)]
            return {
                "success": bool(lines),
                "text": "\n".join(lines),
                "paragraphs": lines[:50],
                "tables": [rows] if rows else [],
                "pages": [{"page": 1, "text": "\n".join(lines), "source_url": url}],
                "document_type": classify_document(url, text="\n".join(lines[:10])),
                "method": "csv",
                "warnings": [],
            }
        except Exception as exc:
            return {"success": False, "text": "", "method": "csv", "warnings": [f"csv_parse_error:{exc}"]}

    # 2. XLSX (stdlib ZIP/XML)
    if "spreadsheetml" in ctype or low_url.endswith(".xlsx"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                shared: List[str] = []
                if "xl/sharedStrings.xml" in zf.namelist():
                    sroot = ET.fromstring(zf.read("xl/sharedStrings.xml"))
                    for si in sroot.iter():
                        if si.tag.endswith("}si"):
                            shared.append("".join(t.text or "" for t in si.iter() if t.tag.endswith("}t")))
                sheet_names = sorted(n for n in zf.namelist() if n.startswith("xl/worksheets/sheet") and n.endswith(".xml"))
                tables: List[List[List[str]]] = []
                all_lines: List[str] = []
                for sname in sheet_names[:10]:
                    wroot = ET.fromstring(zf.read(sname))
                    s_rows: List[List[str]] = []
                    for row in wroot.iter():
                        if not row.tag.endswith("}row"):
                            continue
                        r_vals: List[str] = []
                        for cell in row:
                            if not cell.tag.endswith("}c"):
                                continue
                            t_attr = cell.attrib.get("t", "")
                            v_el = next((c for c in cell if c.tag.endswith("}v")), None)
                            is_el = next((c for c in cell if c.tag.endswith("}is")), None)
                            val = ""
                            if t_attr == "s" and v_el is not None and (v_el.text or "").isdigit():
                                idx = int(v_el.text)
                                val = shared[idx] if idx < len(shared) else ""
                            elif t_attr == "inlineStr" and is_el is not None:
                                val = "".join(t.text or "" for t in is_el.iter() if t.tag.endswith("}t"))
                            elif v_el is not None and v_el.text is not None:
                                val = v_el.text
                            r_vals.append(val.strip())
                        if any(r_vals):
                            s_rows.append(r_vals)
                            all_lines.append(" | ".join(r_vals))
                    if s_rows:
                        tables.append(s_rows[:200])
            return {
                "success": bool(all_lines),
                "text": "\n".join(all_lines),
                "paragraphs": all_lines[:50],
                "tables": tables,
                "pages": [{"page": i + 1, "text": "\n".join(" | ".join(r) for r in tbl), "source_url": url} for i, tbl in enumerate(tables)],
                "document_type": classify_document(url, text="\n".join(all_lines[:10])),
                "method": "xlsx_stdlib",
                "warnings": [],
            }
        except Exception as exc:
            return {"success": False, "text": "", "method": "xlsx", "warnings": [f"xlsx_parse_error:{exc}"]}

    # 3. DOCX (stdlib ZIP/XML)
    if "wordprocessingml" in ctype or low_url.endswith(".docx"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                if "word/document.xml" not in zf.namelist():
                    return {"success": False, "text": "", "method": "docx", "warnings": ["missing_word_document_xml"]}
                xml_bytes = zf.read("word/document.xml")
            root = ET.fromstring(xml_bytes)
            paras: List[str] = []
            for p in root.iter():
                if p.tag.endswith("}p"):
                    texts = [t.text for t in p.iter() if t.tag.endswith("}t") and t.text]
                    line = "".join(texts).strip()
                    if line:
                        paras.append(line)
            full_txt = "\n\n".join(paras)
            return {
                "success": bool(paras),
                "text": full_txt,
                "paragraphs": paras,
                "tables": _extract_tables_from_lines(paras),
                "pages": [{"page": 1, "text": full_txt, "source_url": url}] if paras else [],
                "document_type": classify_document(url, text=full_txt),
                "method": "docx",
                "warnings": [],
            }
        except Exception as exc:
            return {"success": False, "text": "", "method": "docx", "warnings": [f"docx_parse_error:{exc}"]}

    # 4. PDF (pypdf -> pypdfium2 -> stdlib FlateDecode fallback + optional OCR)
    if "application/pdf" in ctype or low_url.endswith(".pdf"):
        warnings: List[str] = []
        pages_out: List[Dict[str, Any]] = []
        method = "pdf"

        try:
            import pypdf  # type: ignore

            reader = pypdf.PdfReader(io.BytesIO(raw_bytes))
            for idx, pg in enumerate(reader.pages[:max_pages], 1):
                try:
                    txt_layout = pg.extract_text(extraction_mode="layout") or ""
                except TypeError:
                    txt_layout = ""
                txt_plain = pg.extract_text() or ""
                txt = (txt_layout or txt_plain).strip()
                tables = _extract_tables_from_lines((txt_layout or txt_plain).splitlines())
                pages_out.append({"page": idx, "text": txt, "tables": tables, "source_url": url})
            method = "pdf_pypdf"
        except ImportError:
            try:
                import pypdfium2 as pdfium  # type: ignore

                pdf_doc = pdfium.PdfDocument(raw_bytes)
                for idx in range(min(len(pdf_doc), max_pages)):
                    tp = pdf_doc[idx].get_textpage()
                    txt = (tp.get_text_range() or "").strip()
                    pages_out.append({"page": idx + 1, "text": txt, "tables": _extract_tables_from_lines(txt.splitlines()), "source_url": url})
                method = "pdf_pypdfium2"
            except ImportError:
                pages_out, std_warn = _stdlib_extract_pdf_pages(raw_bytes, max_pages=max_pages)
                warnings.extend(std_warn)
                method = "pdf_stdlib"
        except Exception as exc:
            pages_out, std_warn = _stdlib_extract_pdf_pages(raw_bytes, max_pages=max_pages)
            if pages_out:
                warnings.extend(std_warn)
                method = "pdf_stdlib_fallback"
            elif ocr_fn is not None:
                warnings.append(f"pdf_parse_error:{exc}")
                method = "pdf"
            else:
                return {"success": False, "text": "", "method": "pdf", "warnings": [f"pdf_parse_error:{exc}"]}

        all_text = "\n\n".join(p["text"] for p in pages_out if p.get("text"))
        if not all_text and ocr_fn is not None:
            try:
                ocr_txt = (ocr_fn(raw_bytes) or "").strip()
                if ocr_txt:
                    all_text = ocr_txt
                    pages_out = [{"page": 1, "text": ocr_txt, "tables": _extract_tables_from_lines(ocr_txt.splitlines()), "source_url": url}]
                    method = f"{method}+ocr"
            except Exception as exc:
                warnings.append(f"ocr_failed:{exc}")
        elif not all_text and not warnings:
            warnings.append("scanned_or_empty_pdf_ocr_unavailable")

        all_tables = [tbl for p in pages_out for tbl in p.get("tables", [])]
        return {
            "success": bool(all_text),
            "text": all_text,
            "paragraphs": [p["text"] for p in pages_out if p.get("text")],
            "tables": all_tables,
            "pages": pages_out,
            "document_type": classify_document(url, text=all_text),
            "method": method,
            "warnings": warnings,
        }

    return {"success": False, "text": "", "method": "unsupported", "warnings": [f"unsupported_document_type:{ctype}"]}


def fetch_and_extract_document(
    url: str,
    *,
    policy: Optional[NetworkPolicy] = None,
    max_bytes: int = 10_000_000,
    max_pages: int = 25,
    ocr_fn: Optional[Callable[[bytes], str]] = None,
) -> Dict[str, Any]:
    """
    Fetch a remote PDF, DOCX, XLSX, or CSV document through the hardened network_security boundary
    and extract text, tables, classification, and source provenance.
    """
    eff_policy = policy or NetworkPolicy(
        connect_timeout=10.0,
        read_timeout=15.0,
        max_response_bytes=max_bytes,
        max_decompressed_bytes=max_bytes * 2,
        respect_robots=False,
    )
    resp = fetch_url_bytes(normalize_url(url), policy=eff_policy, check_robots=eff_policy.respect_robots, raise_for_status=True)
    extracted = extract_document_text(
        resp.body,
        resp.content_type,
        resp.final_url or url,
        max_bytes=max_bytes,
        max_pages=max_pages,
        ocr_fn=ocr_fn,
    )
    extracted["source_url"] = normalize_url(url)
    extracted["final_url"] = normalize_url(resp.final_url or url)
    extracted["content_hash"] = resp.content_hash
    extracted["content_type"] = resp.content_type
    extracted["bytes_downloaded"] = len(resp.body)
    return extracted


def extract_all_from_html(
    html_text: str,
    base_url: str,
    *,
    backend: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Single-pass HTML extraction returning metadata, clean text/markdown, links, scripts,
    JSON-LD, Microdata/RDFa, forms, and languages via the configured extraction backend.
    Eliminates triple HTML parsing overhead.
    """
    from aniscrape.extraction_backend import get_extraction_backend

    eff_backend = backend if (backend is not None and hasattr(backend, "extract_page")) else get_extraction_backend("auto")
    return eff_backend.extract_page(html_text or "", base_url)


__all__ = [
    "classify_document",
    "classify_page",
    "discover_linked_documents",
    "extract_all_from_html",
    "extract_document_text",
    "extract_forms_and_languages",
    "extract_microdata_and_rdfa",
    "fetch_and_extract_document",
    "score_url_for_goal",
]
