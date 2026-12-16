"""Snapshot diffing (BusinessChangeEvent) and resumable bounded BatchResearchRunner."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from aniscrape.contracts import BusinessChangeEvent, ResearchEvidence, utc_now_iso
from aniscrape.lead_intel import normalize_domain


def _event_id(domain: str, change_type: str, key: str) -> str:
    return "chg_" + hashlib.sha256(f"{domain}|{change_type}|{key}".encode("utf-8")).hexdigest()[:16]


def compare_snapshots(
    previous_snapshot: Dict[str, Any],
    current_profile: Any,
    current_pages: List[Any],
) -> List[BusinessChangeEvent]:
    """
    Compare a previous snapshot dict ({pages: {url: hash}, pricing_summary: [...], contacts: [...], leadership: [...]})
    against the current CompanyProfile and CrawledPages to emit structured BusinessChangeEvents.
    """
    domain = getattr(current_profile, "canonical_domain", "") or normalize_domain(previous_snapshot.get("canonical_domain", ""))
    events: List[BusinessChangeEvent] = []
    now = utc_now_iso()

    prev_pages: Dict[str, str] = {u.rstrip("/"): h for u, h in previous_snapshot.get("pages", {}).items()}
    curr_pages: Dict[str, str] = {
        getattr(p, "source_url", "").rstrip("/"): getattr(p, "version", "")
        for p in current_pages
        if getattr(p, "source_url", "")
    }

    for url, h in curr_pages.items():
        if url not in prev_pages:
            ev = ResearchEvidence(
                evidence_id=_event_id(domain, "ev_add", url),
                source_url=url,
                source_type="html",
                snippet=f"New page discovered: {url}",
                extracted_at=now,
                content_hash=h,
                verification_status="OBSERVED",
                confidence=0.95,
            )
            events.append(
                BusinessChangeEvent(
                    event_id=_event_id(domain, "page_added", url),
                    canonical_domain=domain,
                    change_type="page_added",
                    summary=f"New page added: {url}",
                    previous_hash=None,
                    current_hash=h,
                    current_value=url,
                    detected_at=now,
                    evidence=[ev],
                )
            )
        elif prev_pages[url] and h and prev_pages[url] != h:
            ev = ResearchEvidence(
                evidence_id=_event_id(domain, "ev_mod", url),
                source_url=url,
                source_type="html",
                snippet=f"Page content hash changed at {url}",
                extracted_at=now,
                content_hash=h,
                verification_status="OBSERVED",
                confidence=0.95,
            )
            events.append(
                BusinessChangeEvent(
                    event_id=_event_id(domain, "page_modified", url),
                    canonical_domain=domain,
                    change_type="page_modified",
                    summary=f"Page content modified: {url}",
                    previous_hash=prev_pages[url],
                    current_hash=h,
                    detected_at=now,
                    evidence=[ev],
                )
            )

    for url, old_h in prev_pages.items():
        if url not in curr_pages:
            events.append(
                BusinessChangeEvent(
                    event_id=_event_id(domain, "page_removed", url),
                    canonical_domain=domain,
                    change_type="page_removed",
                    summary=f"Previously indexed page not present in current crawl: {url}",
                    previous_hash=old_h,
                    current_hash=None,
                    previous_value=url,
                    detected_at=now,
                )
            )

    prev_pricing = set(previous_snapshot.get("pricing_summary", []))
    curr_pricing = set(getattr(current_profile, "pricing_summary", []) or [])
    if prev_pricing != curr_pricing and (prev_pricing or curr_pricing):
        events.append(
            BusinessChangeEvent(
                event_id=_event_id(domain, "pricing_changed", str(len(curr_pricing))),
                canonical_domain=domain,
                change_type="pricing_changed",
                summary="Pricing facts changed between snapshots",
                previous_value=sorted(prev_pricing),
                current_value=sorted(curr_pricing),
                detected_at=now,
            )
        )

    prev_contacts = set(previous_snapshot.get("contacts", []))
    curr_contacts = {c.value for c in (getattr(current_profile, "contacts", []) or [])}
    if prev_contacts != curr_contacts and (prev_contacts or curr_contacts):
        events.append(
            BusinessChangeEvent(
                event_id=_event_id(domain, "contact_changed", str(len(curr_contacts))),
                canonical_domain=domain,
                change_type="contact_changed",
                summary="Public business contacts changed between snapshots",
                previous_value=sorted(prev_contacts),
                current_value=sorted(curr_contacts),
                detected_at=now,
            )
        )

    prev_leaders = {l.get("name", "") for l in previous_snapshot.get("leadership", []) if isinstance(l, dict)}
    curr_leaders = {l.get("name", "") for l in (getattr(current_profile, "leadership", []) or []) if isinstance(l, dict)}
    if prev_leaders != curr_leaders and (prev_leaders or curr_leaders):
        events.append(
            BusinessChangeEvent(
                event_id=_event_id(domain, "leadership_changed", str(len(curr_leaders))),
                canonical_domain=domain,
                change_type="leadership_changed",
                summary="Leadership/key people list changed between snapshots",
                previous_value=sorted(prev_leaders),
                current_value=sorted(curr_leaders),
                detected_at=now,
            )
        )

    prev_offerings = {o.get("name", "") if isinstance(o, dict) else getattr(o, "name", "") for o in previous_snapshot.get("offerings", [])}
    curr_offerings = {getattr(o, "name", "") for o in (getattr(current_profile, "offerings", []) or [])}
    if prev_offerings != curr_offerings and (prev_offerings or curr_offerings):
        events.append(
            BusinessChangeEvent(
                event_id=_event_id(domain, "product_changed", str(len(curr_offerings))),
                canonical_domain=domain,
                change_type="product_changed",
                summary="Offerings/products changed between snapshots",
                previous_value=sorted(prev_offerings),
                current_value=sorted(curr_offerings),
                detected_at=now,
            )
        )

    prev_techs = set(previous_snapshot.get("technologies", []))
    curr_techs = {t.name for t in (getattr(current_profile, "technologies", []) or [])}
    added_techs = curr_techs - prev_techs
    if added_techs:
        events.append(
            BusinessChangeEvent(
                event_id=_event_id(domain, "technology_added", ",".join(sorted(added_techs))),
                canonical_domain=domain,
                change_type="technology_added",
                summary=f"Newly detected technologies: {', '.join(sorted(added_techs))}",
                previous_value=sorted(prev_techs),
                current_value=sorted(curr_techs),
                detected_at=now,
            )
        )

    prev_forms = set(previous_snapshot.get("form_actions", []))
    curr_forms = {f.action_url for f in (getattr(current_profile, "forms", []) or [])}
    if prev_forms != curr_forms and (prev_forms or curr_forms):
        events.append(
            BusinessChangeEvent(
                event_id=_event_id(domain, "form_changed", str(len(curr_forms))),
                canonical_domain=domain,
                change_type="form_changed",
                summary="Website forms changed between snapshots",
                previous_value=sorted(prev_forms),
                current_value=sorted(curr_forms),
                detected_at=now,
            )
        )

    prev_agents = set(previous_snapshot.get("agent_surfaces", []))
    curr_agents = set(getattr(current_profile, "agent_surfaces", []) or [])
    if prev_agents != curr_agents and (prev_agents or curr_agents):
        events.append(
            BusinessChangeEvent(
                event_id=_event_id(domain, "agent_capability_changed", str(len(curr_agents))),
                canonical_domain=domain,
                change_type="agent_capability_changed",
                summary="AI/agentic surfaces changed between snapshots",
                previous_value=sorted(prev_agents),
                current_value=sorted(curr_agents),
                detected_at=now,
            )
        )

    return events


def update_agent_pack_incrementally(
    prev_pack: Any,
    refreshed_pages: List[Any],
    *,
    removed_urls: Optional[List[str]] = None,
) -> Any:
    """Selectively merge changed/removed pages into an existing AgentPack and refresh derived facts."""
    by_url = {p.source_url.rstrip("/"): p for p in getattr(prev_pack, "pages", []) if getattr(p, "source_url", "")}
    for rem in removed_urls or []:
        by_url.pop(str(rem).rstrip("/"), None)
    for rp in refreshed_pages:
        if getattr(rp, "source_url", ""):
            by_url[rp.source_url.rstrip("/")] = rp
    merged_pages = list(by_url.values())
    prev_pack.pages = merged_pages
    prev_pack.scanned_at = utc_now_iso()

    if merged_pages and hasattr(prev_pack, "pricing_facts"):
        try:
            import agentic_site as core
            from aniscrape.extraction import classify_page

            pricing_facts = list(dict.fromkeys(core._extract_pricing_facts(merged_pages)))[:12]
            prev_pack.pricing_facts = pricing_facts
            if hasattr(prev_pack, "pricing_plans"):
                prev_pack.pricing_plans = core._extract_pricing_plans(pricing_facts)
            services = core._extract_services(
                merged_pages,
                [],
                display_name=getattr(prev_pack, "display_name", ""),
            )
            if hasattr(prev_pack, "services"):
                prev_pack.services = services
            if hasattr(prev_pack, "offerings"):
                prev_pack.offerings = core._build_offerings(
                    getattr(prev_pack, "handle", "site"),
                    getattr(prev_pack, "display_name", ""),
                    services,
                    merged_pages,
                    getattr(prev_pack, "description", ""),
                )
            if hasattr(prev_pack, "contacts"):
                prev_pack.contacts = core._extract_contacts(merged_pages)
            if hasattr(prev_pack, "key_pages"):
                prev_pack.key_pages = core._rank_key_pages(merged_pages)
            if hasattr(prev_pack, "page_categories"):
                prev_pack.page_categories = {
                    p.source_url: classify_page(p.source_url, p.title, p.headings, p.clean_text).category
                    for p in merged_pages
                }
            if hasattr(prev_pack, "forms"):
                forms: List[Dict[str, Any]] = []
                for p in merged_pages:
                    for fm in getattr(p, "forms", []) or []:
                        if fm not in forms:
                            forms.append(fm)
                prev_pack.forms = forms[:12]
        except Exception:
            pass
    return prev_pack


class CrossJobDeduplicator:
    """Thread-safe cross-job cache avoiding redundant research of identical domains within a TTL."""

    def __init__(self, ttl_seconds: float = 3600.0) -> None:
        self._ttl = max(1.0, float(ttl_seconds))
        self._lock = threading.Lock()
        self._seen: Dict[str, Any] = {}

    def get(self, key: str) -> Optional[Any]:
        now = time.monotonic()
        with self._lock:
            entry = self._seen.get(key.lower())
            if entry and (now - entry[1]) < self._ttl:
                return entry[0]
            return None

    def put(self, key: str, result: Any) -> None:
        with self._lock:
            self._seen[key.lower()] = (result, time.monotonic())


class BatchResearchRunner:
    """Bounded, resumable batch executor with atomic JSON checkpoints and partial-failure isolation."""

    def __init__(
        self,
        *,
        max_workers: int = 4,
        checkpoint_path: Optional[str] = None,
        cancel_event: Optional[threading.Event] = None,
        max_duration_seconds: Optional[float] = 180.0,
    ) -> None:
        self.max_workers = max(1, min(int(max_workers), 6))
        self.checkpoint_path = Path(checkpoint_path) if checkpoint_path else None
        self.cancel_event = cancel_event or threading.Event()
        self.max_duration_seconds = max_duration_seconds
        self._lock = threading.Lock()

    def _load_checkpoint(self) -> Dict[str, Any]:
        if self.checkpoint_path and self.checkpoint_path.exists():
            try:
                data = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
        return {"completed": {}, "failed": {}}

    def _save_checkpoint(self, state: Dict[str, Any]) -> None:
        if not self.checkpoint_path:
            return
        self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.checkpoint_path.with_suffix(f".tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}")
        tmp.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.checkpoint_path)

    def run_batch(
        self,
        targets: List[str],
        worker_fn: Callable[[str], Dict[str, Any]],
        *,
        progress_cb: Optional[Callable[[str, str, int, int], None]] = None,
    ) -> Dict[str, Any]:
        """Execute worker_fn over targets with checkpoint resume, cancellation, and error isolation."""
        t0 = time.perf_counter()
        deadline = (time.monotonic() + float(self.max_duration_seconds)) if self.max_duration_seconds else None
        state = self._load_checkpoint()
        completed: Dict[str, Any] = dict(state.get("completed", {}))
        failed: Dict[str, str] = dict(state.get("failed", {}))

        pending = [t for t in targets if t not in completed]
        total = len(targets)
        status = "complete"

        if pending:
            pool = ThreadPoolExecutor(max_workers=self.max_workers)
            try:
                futures = {pool.submit(worker_fn, tgt): tgt for tgt in pending}
                for fut in as_completed(futures):
                    tgt = futures[fut]
                    if self.cancel_event.is_set():
                        status = "cancelled"
                        break
                    if deadline is not None and time.monotonic() >= deadline:
                        status = "partial"
                        break
                    try:
                        res = fut.result()
                        with self._lock:
                            completed[tgt] = res
                            failed.pop(tgt, None)
                            self._save_checkpoint({"completed": completed, "failed": failed})
                        if progress_cb:
                            progress_cb(tgt, "completed", len(completed), total)
                    except Exception as exc:
                        with self._lock:
                            failed[tgt] = f"{type(exc).__name__}: {exc}"
                            self._save_checkpoint({"completed": completed, "failed": failed})
                        if progress_cb:
                            progress_cb(tgt, "failed", len(completed), total)
            finally:
                pool.shutdown(wait=False, cancel_futures=True)

        if status == "complete" and failed:
            status = "partial"
        return {
            "status": status,
            "total_targets": total,
            "completed_count": len(completed),
            "failed_count": len(failed),
            "completed": completed,
            "failed": failed,
            "elapsed_ms": int((time.perf_counter() - t0) * 1000),
        }


__all__ = [
    "BatchResearchRunner",
    "CrossJobDeduplicator",
    "compare_snapshots",
    "update_agent_pack_incrementally",
]
