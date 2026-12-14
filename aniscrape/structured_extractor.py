"""Universal schema-driven structured extraction, structure-aware chunking, multi-hop resolution, and field provenance."""

from __future__ import annotations

import hashlib
import re
import urllib.parse
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from aniscrape.contracts import ResearchEvidence, utc_now_iso
from aniscrape.dom_intel import (
    AGGREGATOR_ROLES,
    detect_repeated_dom_structures,
    extract_link_preserving_records,
    is_irrelevant_navigation_link,
)
from aniscrape.lead_intel import normalize_company_name, normalize_domain
from network_security import NetworkPolicy, fetch_url_bytes


SUPPORTED_ENTITY_TYPES = (
    "company",
    "product",
    "supplier",
    "competitor",
    "research_paper",
    "institution",
    "technology",
    "event",
)

_PRICE_RE = re.compile(r"(?:USD|INR|EUR|\$|₹|€)\s?\d[\d,]*(?:\.\d{1,2})?(?:\s*/\s*(?:mo|month|yr|year|seat|unit))?", re.I)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_YEAR_RE = re.compile(r"\b(?:19|20)\d{2}\b")


@dataclass
class FieldProvenance:
    """Traceable field-level provenance with conflict tracking."""

    source_url: str
    source_excerpt: str
    extraction_method: str  # structured_metadata, dom_pattern, deterministic_text, llm_chunk, multi_hop_official
    observed_at: str = field(default_factory=utc_now_iso)
    verification_status: str = "OBSERVED"  # VERIFIED, OBSERVED, INFERRED, CONFLICTING, MISSING
    conflicting_values: List[Any] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def structure_aware_chunk_html(html: str, base_url: str, *, max_chunk_chars: int = 3500) -> List[Dict[str, Any]]:
    """
    Split HTML into structure-aware chunks using sections, repeated cards, and table boundaries
    instead of blind fixed-length character slicing.
    """
    dom = detect_repeated_dom_structures(html, base_url)
    chunks: List[Dict[str, Any]] = []

    # 1. Repeated cards grouped by section
    if dom["all_repeated_cards"]:
        buf: List[str] = []
        cur_len = 0
        cur_sec = dom["all_repeated_cards"][0].get("section", "")
        for c in dom["all_repeated_cards"]:
            links_str = " ".join(f"[{lk['text']}]({lk['url']})" for lk in c.get("links", [])[:4])
            line = f"{c['text']} {links_str}".strip()
            if cur_len + len(line) > max_chunk_chars and buf:
                chunks.append({"kind": "cards", "section": cur_sec, "text": "\n".join(buf)})
                buf = []
                cur_len = 0
                cur_sec = c.get("section", "")
            buf.append(line)
            cur_len += len(line) + 1
        if buf:
            chunks.append({"kind": "cards", "section": cur_sec, "text": "\n".join(buf)})

    # 2. Tables as intact table chunks
    for idx, tbl in enumerate(dom["tables"]):
        headers = tbl.get("headers", [])
        rows = [" | ".join(r) for r in tbl.get("rows", [])]
        tbl_txt = ((" | ".join(headers) + "\n") if headers else "") + "\n".join(rows)
        if tbl_txt.strip():
            chunks.append({"kind": "table", "section": f"table_{idx + 1}", "text": tbl_txt[:max_chunk_chars * 2]})

    # 3. Fallback section-based split on headings if no cards/tables captured
    if not chunks:
        cleaned = re.sub(r"<(?:script|style|noscript)[^>]*>.*?</(?:script|style|noscript)>", " ", html or "", flags=re.I | re.S)
        parts = re.split(r"(?=<h[1-4]\b)", cleaned, flags=re.I)
        for p in parts:
            txt = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", p)).strip()
            if txt:
                if len(txt) <= max_chunk_chars:
                    chunks.append({"kind": "section", "section": "", "text": txt})
                else:
                    for i in range(0, len(txt), max_chunk_chars - 300):
                        chunks.append({"kind": "section", "section": "", "text": txt[i : i + max_chunk_chars]})
    return chunks


def _extract_from_jsonld(jsonld_blocks: List[Any], entity_type: str, source_url: str) -> List[Dict[str, Any]]:
    """Extract entities from Schema.org JSON-LD blocks (priority 1)."""
    out: List[Dict[str, Any]] = []

    def _walk(node: Any) -> None:
        if isinstance(node, list):
            for it in node:
                _walk(it)
            return
        if not isinstance(node, dict):
            return
        if "@graph" in node:
            _walk(node["@graph"])
        if "itemListElement" in node:
            _walk(node["itemListElement"])
        if "item" in node and isinstance(node["item"], dict):
            _walk(node["item"])

        name = node.get("name") or node.get("headline")
        if isinstance(name, str) and name.strip():
            at_type = str(node.get("@type") or "").lower()
            rec: Dict[str, Any] = {
                "entity_type": entity_type,
                "name": name.strip(),
                "description": str(node.get("description") or "").strip() or None,
                "url": node.get("url") or node.get("sameAs") if isinstance(node.get("url"), str) else None,
                "price": None,
                "year": None,
                "_provenance": {
                    "name": FieldProvenance(source_url, name.strip()[:160], "structured_metadata", verification_status="VERIFIED").to_dict()
                },
            }
            offers = node.get("offers")
            if isinstance(offers, dict) and offers.get("price") is not None:
                cur = offers.get("priceCurrency", "")
                rec["price"] = f"{cur} {offers['price']}".strip()
            if node.get("datePublished"):
                ym = _YEAR_RE.search(str(node["datePublished"]))
                if ym:
                    rec["year"] = ym.group(0)
            if at_type or rec["url"] or rec["description"]:
                out.append(rec)

    _walk(jsonld_blocks)
    return out


def validate_record_against_schema(
    record: Dict[str, Any],
    schema: Optional[Dict[str, Any]],
) -> Tuple[Dict[str, Any], List[str]]:
    """
    Validate a record against a JSON-Schema-like dict.
    Missing optional/required fields are explicitly set to None (never fabricated).
    """
    if not schema:
        return dict(record), []
    props = schema.get("properties") or {}
    required = list(schema.get("required") or [])
    validated: Dict[str, Any] = {}
    missing_required: List[str] = []

    for field_name, spec in props.items():
        val = record.get(field_name)
        if val is None or val == "":
            validated[field_name] = None
            if field_name in required:
                missing_required.append(field_name)
        else:
            expected_t = (spec or {}).get("type")
            if expected_t == "array" and not isinstance(val, list):
                val = [val]
            elif expected_t == "string" and not isinstance(val, str):
                val = str(val)
            validated[field_name] = val

    # Preserve provenance & metadata keys if present
    for meta_k in ("_provenance", "entity_type", "official_domain", "official_url", "verification_status"):
        if meta_k in record:
            validated[meta_k] = record[meta_k]
    return validated, missing_required


def progressive_extract_entities(
    html: str,
    base_url: str,
    *,
    entity_type: str = "company",
    schema: Optional[Dict[str, Any]] = None,
    llm_chunk_extractor: Optional[Callable[[str, Dict[str, Any]], List[Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """
    Progressive extraction priority (C2-C5):
    1. Structured metadata (JSON-LD)
    2. DOM patterns (repeated cards, tables, lists)
    3. Deterministic text extraction (price/email/year enrichment)
    4. Optional LLM chunked map-reduce extraction ONLY on unresolved/ambiguous chunks.
    """
    dom = detect_repeated_dom_structures(html, base_url)
    records: List[Dict[str, Any]] = []
    methods_used: List[str] = []

    # Priority 1: Structured metadata
    jl = _extract_from_jsonld(dom["structured_metadata"], entity_type, base_url)
    if jl:
        records.extend(jl)
        methods_used.append("structured_metadata")

    # Priority 2: DOM patterns (link-preserving)
    dom_recs = extract_link_preserving_records(html, base_url)
    if dom_recs:
        methods_used.append("dom_pattern")
        for r in dom_recs:
            desc = r.get("description") or ""
            price_m = _PRICE_RE.search(desc)
            email_m = _EMAIL_RE.search(desc)
            year_m = _YEAR_RE.search(desc)
            prov: Dict[str, Any] = {
                "name": FieldProvenance(base_url, r["name"][:120], r["extraction_method"], verification_status="OBSERVED").to_dict(),
            }
            if r.get("primary_link"):
                prov["url"] = FieldProvenance(base_url, str(r["primary_link"]), r["extraction_method"], verification_status="OBSERVED").to_dict()
            records.append({
                "entity_type": entity_type,
                "name": r["name"],
                "description": desc or None,
                "url": r.get("primary_link"),
                "external_links": r.get("external_links", []),
                "internal_links": r.get("internal_links", []),
                "locations": r.get("locations", []),
                "price": price_m.group(0) if price_m else None,
                "contact_email": email_m.group(0) if email_m else None,
                "year": year_m.group(0) if year_m else None,
                "section": r.get("section") or None,
                "_provenance": prov,
            })

    # Priority 4 (Optional): LLM chunked map-reduce only if deterministic stages yielded nothing or ambiguous chunks exist
    if llm_chunk_extractor is not None and len(records) == 0:
        methods_used.append("llm_chunk")
        for ch in structure_aware_chunk_html(html, base_url):
            try:
                llm_items = llm_chunk_extractor(ch["text"], schema or {})
                for item in llm_items or []:
                    if isinstance(item, dict) and item.get("name"):
                        item.setdefault("entity_type", entity_type)
                        item.setdefault("_provenance", {
                            "name": FieldProvenance(base_url, ch["text"][:160], "llm_chunk", verification_status="INFERRED").to_dict()
                        })
                        records.append(item)
            except Exception:
                continue

    deduped = dedupe_canonical_entities(records)
    validated_rows: List[Dict[str, Any]] = []
    missing_counts = 0
    for rec in deduped:
        v, missing = validate_record_against_schema(rec, schema)
        missing_counts += len(missing)
        validated_rows.append(v)

    return {
        "entity_type": entity_type,
        "methods_used": methods_used,
        "entities": validated_rows,
        "schema_compliant": missing_counts == 0 if schema else True,
        "missing_required_count": missing_counts,
    }


def dedupe_canonical_entities(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Canonical entity matching & evidence-aware deduplication (C8-C9).
    Never merges distinct companies solely because names/domains look similar;
    merges only on exact canonical domain OR exact normalized name when domain is absent/matching.
    Records conflicting field values explicitly.
    """
    merged: List[Dict[str, Any]] = []
    by_domain: Dict[str, int] = {}
    by_name: Dict[str, int] = {}

    for rec in records:
        name = str(rec.get("name") or "").strip()
        if not name:
            continue
        norm_name = normalize_company_name(name).lower()
        dom = normalize_domain(str(rec.get("official_domain") or rec.get("official_url") or rec.get("url") or ""))
        idx: Optional[int] = None
        if dom and dom in by_domain:
            idx = by_domain[dom]
        elif norm_name and norm_name in by_name:
            existing_dom = normalize_domain(str(merged[by_name[norm_name]].get("official_domain") or merged[by_name[norm_name]].get("url") or ""))
            # Only merge by name if neither has a conflicting distinct domain
            if not dom or not existing_dom or dom == existing_dom:
                idx = by_name[norm_name]

        if idx is None:
            pos = len(merged)
            copy_rec = dict(rec)
            copy_rec.setdefault("conflicts", [])
            merged.append(copy_rec)
            if dom:
                by_domain[dom] = pos
            if norm_name:
                by_name[norm_name] = pos
        else:
            cur = merged[idx]
            cur_prov = dict(cur.get("_provenance") or {})
            for k, v in rec.items():
                if k in ("_provenance", "conflicts", "entity_type"):
                    continue
                if v and not cur.get(k):
                    cur[k] = v
                elif v and cur.get(k) and k in ("price", "url", "official_url") and str(v) != str(cur[k]):
                    cur.setdefault("conflicts", []).append({"field": k, "existing": cur[k], "incoming": v})
                    if k in cur_prov and isinstance(cur_prov[k], dict):
                        cur_prov[k]["verification_status"] = "CONFLICTING"
                        cur_prov[k].setdefault("conflicting_values", []).append(v)
            for pk, pv in (rec.get("_provenance") or {}).items():
                cur_prov.setdefault(pk, pv)
            cur["_provenance"] = cur_prov

    return merged


def resolve_entities_multi_hop(
    entities: List[Dict[str, Any]],
    *,
    source_url: str,
    policy: Optional[NetworkPolicy] = None,
    search_fn: Optional[Callable[[str], List[str]]] = None,
    max_hops_per_entity: int = 2,
) -> List[Dict[str, Any]]:
    """
    Multi-hop entity resolution (C6-C7):
    Source mention -> Profile page (if internal link) -> Official website -> Evidence verification.
    Falls back to bounded search_fn for unlinked entities.
    """
    eff_policy = policy or NetworkPolicy()
    source_host = normalize_domain(source_url)
    resolved: List[Dict[str, Any]] = []

    for ent in entities:
        item = dict(ent)
        prov = dict(item.get("_provenance") or {})
        cand_url = item.get("url")
        official_url: Optional[str] = None
        official_domain: Optional[str] = None

        # Hop 1: Check external links already present
        for ext in item.get("external_links") or []:
            d = normalize_domain(ext)
            if d and d != source_host:
                official_url = f"https://{d}"
                official_domain = d
                break

        # Hop 2: If only internal directory/profile link exists, fetch profile page to unwrap official link
        if not official_url and cand_url and max_hops_per_entity >= 1:
            cand_dom = normalize_domain(cand_url)
            if cand_dom == source_host:
                try:
                    eff_policy.check_cancelled_or_expired()
                    resp = fetch_url_bytes(cand_url, policy=eff_policy)
                    prof_html = resp.body.decode("utf-8", errors="ignore")
                    prof_links = extract_link_preserving_records(prof_html, resp.final_url)
                    # Also scan raw anchors on profile page
                    for m in re.finditer(r'href=["\'](https?://[^"\']+)["\']', prof_html, re.I):
                        u = m.group(1)
                        d = normalize_domain(u)
                        if d and d != source_host and not is_irrelevant_navigation_link(u):
                            official_url = f"https://{d}"
                            official_domain = d
                            prov["official_url"] = FieldProvenance(
                                resp.final_url,
                                u,
                                "multi_hop_profile_unwrap",
                                verification_status="VERIFIED",
                            ).to_dict()
                            break
                except Exception:
                    pass
            elif cand_dom:
                official_url = cand_url
                official_domain = cand_dom

        # Hop 3: Unlinked entity -> bounded search_fn
        if not official_url and search_fn is not None and item.get("name"):
            try:
                hits = search_fn(f'"{item["name"]}" official website')
                for hit in hits or []:
                    d = normalize_domain(hit)
                    if d and d != source_host:
                        official_url = f"https://{d}"
                        official_domain = d
                        prov["official_url"] = FieldProvenance(
                            hit,
                            f"Resolved via bounded search for {item['name']}",
                            "bounded_web_search",
                            verification_status="INFERRED",
                        ).to_dict()
                        break
            except Exception:
                pass

        item["official_url"] = official_url
        item["official_domain"] = official_domain
        item["verification_status"] = "VERIFIED" if official_domain else "UNVERIFIED"
        item["_provenance"] = prov
        resolved.append(item)

    return dedupe_canonical_entities(resolved)


__all__ = [
    "FieldProvenance",
    "SUPPORTED_ENTITY_TYPES",
    "dedupe_canonical_entities",
    "progressive_extract_entities",
    "resolve_entities_multi_hop",
    "structure_aware_chunk_html",
    "validate_record_against_schema",
]
