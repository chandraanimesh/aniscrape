"""Tobira-style multi-step API onboarding engine for Aniscrape (zero-LLM core)."""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http import HTTPStatus
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

TOKEN_RE = re.compile(r"^[a-f0-9]{16,64}$")
HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
VALID_LOOK_STYLES = frozenset({"paper", "glass", "capsule", "strict"})
VALID_LOOK_LAYOUTS = frozenset({"closed", "open", "wide"})
TERMINAL_STATUSES = frozenset({"ready", "blocked_fallback", "claimed", "failed", "expired"})

DEFAULT_TTL_SECONDS = 86_400.0
MAX_ACTIVE_SESSIONS = 200
MAX_PREVIEW_PAGES = 25


def _core():
    """Lazy import of agentic_site primitives to avoid package/module circular imports."""
    import agentic_site as core

    return core


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_target_url(raw_url: str) -> str:
    url = (raw_url or "").strip()
    if not url:
        return ""
    parsed = urllib.parse.urlparse(url)
    if not parsed.scheme:
        url = "https://" + url
    return url


def compute_speedup_metrics(pack: Any, llms_txt: str) -> Dict[str, Any]:
    """Deterministic Tobira-style AI readability speedup estimate."""
    pages = getattr(pack, "pages", None) or []
    n = max(1, len(pages))
    total_page_chars = sum(len(getattr(p, "clean_text", "") or "") for p in pages)
    avg_page_chars = total_page_chars / n
    guide_chars = len(llms_txt or "")
    raw_cost = n * (1.0 + avg_page_chars / 1000.0)
    guide_cost = 1.0 + guide_chars / 1000.0
    ratio = round(raw_cost / max(guide_cost, 0.1), 2)
    return {
        "pages_count": len(pages),
        "total_page_chars": total_page_chars,
        "guide_chars": guide_chars,
        "speedup_ratio": ratio,
    }


def build_service_evidence(pack: Any) -> List[Dict[str, Any]]:
    """Bind services to pricing/page evidence strictly via deterministic structural matching."""
    pages = getattr(pack, "pages", None) or []
    pricing_facts = list(getattr(pack, "pricing_facts", None) or [])
    services = list(getattr(pack, "services", None) or [])
    evidence: List[Dict[str, Any]] = []

    for svc in services[:20]:
        svc_clean = str(svc).strip()
        if not svc_clean:
            continue
        svc_low = svc_clean.lower()
        svc_tokens = [t for t in re.findall(r"[a-z0-9]{3,}", svc_low)]

        matched_price: Optional[str] = None
        source_url = getattr(pack, "website", "")
        quote = ""

        # 1. Exact or multi-token overlap with an extracted pricing fact (never guess unrelated prices)
        for fact in pricing_facts:
            fact_low = fact.lower()
            if svc_low in fact_low or (svc_tokens and sum(1 for t in svc_tokens if t in fact_low) >= min(2, len(svc_tokens))):
                matched_price = fact
                quote = fact
                break

        # 2. Single-service + single-price structural page match
        if matched_price is None:
            for page in pages:
                hay = f"{page.title} {page.clean_text}".lower()
                if svc_low in hay:
                    source_url = page.source_url
                    if page.paragraphs:
                        for para in page.paragraphs:
                            if svc_low in para.lower():
                                quote = para[:240]
                                break
                    if len(services) == 1 and len(pricing_facts) == 1:
                        matched_price = pricing_facts[0]
                    break

        evidence.append(
            {
                "service": svc_clean,
                "matched_price": matched_price,
                "source_url": source_url,
                "quote": quote,
            }
        )
    return evidence


def build_prepared_examples(pack: Any, max_examples: int = 3) -> List[Dict[str, Any]]:
    """Pre-compute zero-LLM Q&A replay examples strictly from extracted AgentPack facts."""
    core = _core()
    candidates: List[str] = [f"What does {pack.display_name} offer?"]
    if pack.pricing_facts:
        candidates.append("What is the pricing or plan information?")
    elif pack.services:
        candidates.append(f"Tell me about {pack.services[0]}")
    if pack.contacts:
        candidates.append(f"How can I contact {pack.display_name}?")
    elif len(pack.key_pages) > 1:
        candidates.append(f"What is covered on {pack.key_pages[1].get('title', 'your pages')}?")

    examples: List[Dict[str, Any]] = []
    for q in candidates[: max(1, max_examples)]:
        ans = core.answer_question(pack, q)
        examples.append(
            {
                "question": q,
                "answer": ans.get("answer", ""),
                "confidence": ans.get("confidence", "low"),
                "sources": ans.get("sources", []),
                "suggested_next_step": ans.get("suggested_next_step", ""),
            }
        )
    return examples


def build_ai_files_preview(pack: Any, base_url: str) -> Dict[str, Any]:
    """Compile machine-readable preview artifacts in memory before permanent claim."""
    core = _core()
    llms_txt = core.render_llms_txt(pack, base_url)
    agents_md = core.render_agents_md(pack, base_url)
    agent_json = core.build_agent_json(pack, base_url)
    guest_agent_json = core.build_guest_agent_json(pack, base_url)
    for_ai_md = core.render_for_ai_md(pack, base_url)
    head_tags = core.build_head_tags(pack, base_url)
    b = base_url.rstrip("/")
    widget_tag = f'<script src="{b}/embed/widget.js" data-handle="{pack.handle}" async></script>'
    install_prompt = (
        f"Install Aniscrape agent @{pack.handle} on {pack.website}:\n"
        f"1. Add these tags inside <head>:\n" + "\n".join(head_tags[:4]) + "\n"
        f"2. Host /llms.txt and /AGENTS.md generated by Aniscrape, or embed:\n{widget_tag}"
    )
    return {
        "llms_txt": llms_txt,
        "agents_md": agents_md,
        "for_ai_md": for_ai_md,
        "agent_json": agent_json,
        "guest_agent_json": guest_agent_json,
        "head_tags": head_tags,
        "install_snippet": {"head_tags": head_tags, "widget_script": widget_tag},
        "ai_agent_install_prompt": install_prompt,
        "speedup": compute_speedup_metrics(pack, llms_txt),
    }


def detect_blocked_diagnostics(url: str, outcome: Any) -> Dict[str, Any]:
    """Build actionable blocked-site diagnostics when target blocks crawlers or returns an empty JS shell."""
    warnings = list(getattr(outcome, "warnings", None) or [])
    error = str(getattr(outcome, "error", None) or "Target site could not be read.")
    err_low = error.lower()

    failure_code = "fetch_failed"
    if "empty_or_non_html_homepage" in warnings or "js-only" in err_low or "js rendering" in err_low:
        failure_code = "blocked_or_js_shell"
    if any(code in err_low for code in ("401", "403", "429", "503", "cloudflare", "forbidden", "waf")):
        failure_code = "blocked"
    elif "robots_disallowed" in warnings:
        failure_code = "robots_disallowed"

    return {
        "failure_code": failure_code,
        "reason": error,
        "warnings": warnings,
        "recovery_options": [
            "submit_materials",
            "allowlist_user_agent",
            "retry_with_browser",
        ],
        "diagnostic_curl": f"curl -i -A 'UniversalSpider/1.0' '{url}'",
    }


def _default_widget_look() -> Dict[str, Any]:
    return {"layout": "closed", "style": "paper", "accent_color": "#2563eb", "voice": False}


def _normalize_widget_look(current: Dict[str, Any], patch: Dict[str, Any]) -> Dict[str, Any]:
    updated = dict(current)
    if isinstance(patch.get("layout"), str) and patch["layout"].lower() in VALID_LOOK_LAYOUTS:
        updated["layout"] = patch["layout"].lower()
    if isinstance(patch.get("style"), str) and patch["style"].lower() in VALID_LOOK_STYLES:
        updated["style"] = patch["style"].lower()
    if isinstance(patch.get("accent_color"), str) and HEX_COLOR_RE.match(patch["accent_color"].strip()):
        updated["accent_color"] = patch["accent_color"].strip().lower()
    if isinstance(patch.get("voice"), bool):
        updated["voice"] = patch["voice"]
    return updated


@dataclass
class PreviewSession:
    """In-memory state for a single anonymous onboarding preview flow."""

    token: str
    url: str
    requested_handle: Optional[str]
    max_pages: int
    allow_private: bool
    created_monotonic: float
    expires_monotonic: float
    created_at: str
    expires_at: str
    status: str = "created"  # created -> scanning -> ready | blocked_fallback | failed -> claimed | expired
    phase: str = "starting"
    materials_only: bool = False
    stats: Dict[str, Any] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    error: Optional[str] = None
    blocked_diagnostics: Optional[Dict[str, Any]] = None
    pack: Optional[Any] = None
    ai_files: Optional[Dict[str, Any]] = None
    service_evidence: List[Dict[str, Any]] = field(default_factory=list)
    prepared_examples: List[Dict[str, Any]] = field(default_factory=list)
    widget_look: Dict[str, Any] = field(default_factory=_default_widget_look)
    custom_rules: List[Dict[str, str]] = field(default_factory=list)
    edits: Dict[str, Any] = field(default_factory=dict)
    claimed_handle: Optional[str] = None
    claimed_at: Optional[str] = None
    discovery: Optional[Dict[str, Any]] = None
    events: List[Dict[str, Any]] = field(default_factory=list)


class OnboardingStore:
    """Thread-safe stateful manager for Tobira-style onboarding previews and atomic claim."""

    def __init__(
        self,
        *,
        previews_dir: Optional[Path] = None,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        max_sessions: int = MAX_ACTIVE_SESSIONS,
        scan_fn: Optional[Any] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._sessions: Dict[str, PreviewSession] = {}
        self._previews_dir = Path(previews_dir) if previews_dir else None
        self._ttl_seconds = max(0.01, float(ttl_seconds))
        self._max_sessions = max(1, int(max_sessions))
        self._scan_fn = scan_fn

    def _emit_event(self, session: PreviewSession, event_name: str, data: Dict[str, Any], t_ms: int) -> None:
        seq = len(session.events) + 1
        session.events.append({"seq": seq, "t_ms": max(0, int(t_ms)), "event": event_name, "data": data})
        self._cond.notify_all()

    def _persist_session(self, session: PreviewSession) -> None:
        if self._previews_dir is None or not TOKEN_RE.fullmatch(session.token):
            return
        try:
            self._previews_dir.mkdir(parents=True, exist_ok=True)
            path = self._previews_dir / f"{session.token}.json"
            payload = self._serialize_snapshot(session, base_url="http://127.0.0.1:8088", include_files=False)
            path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        except OSError:
            pass

    def _prune_locked(self, now_mono: float) -> None:
        expired_tokens = [
            tok for tok, s in self._sessions.items()
            if s.status != "claimed" and now_mono >= s.expires_monotonic
        ]
        for tok in expired_tokens:
            self._sessions[tok].status = "expired"
            self._sessions[tok].phase = "expired"
            del self._sessions[tok]

        if len(self._sessions) >= self._max_sessions:
            # Evict oldest non-scanning sessions first to maintain strict memory bound
            victims = sorted(
                (s for s in self._sessions.values() if s.status != "scanning"),
                key=lambda s: s.created_monotonic,
            )
            for s in victims[: max(1, len(self._sessions) - self._max_sessions + 1)]:
                del self._sessions[s.token]

    def _get_valid_session_locked(self, token: str) -> Tuple[Optional[PreviewSession], Optional[Tuple[int, Dict[str, Any]]]]:
        clean = (token or "").strip()
        if not TOKEN_RE.fullmatch(clean):
            return None, (int(HTTPStatus.BAD_REQUEST), {"error": "Invalid preview token format"})
        session = self._sessions.get(clean)
        if session is None:
            return None, (int(HTTPStatus.NOT_FOUND), {"error": "Preview session not found"})
        if session.status != "claimed" and time.monotonic() >= session.expires_monotonic:
            session.status = "expired"
            session.phase = "expired"
            self._cond.notify_all()
            return None, (int(HTTPStatus.GONE), {"error": "Preview session expired"})
        return session, None

    def _refresh_derived_locked(self, session: PreviewSession, base_url: str) -> None:
        if session.pack is None:
            return
        session.ai_files = build_ai_files_preview(session.pack, base_url)
        session.service_evidence = build_service_evidence(session.pack)
        session.prepared_examples = build_prepared_examples(session.pack)
        speedup = session.ai_files.get("speedup", {})
        session.stats["speedup_ratio"] = speedup.get("speedup_ratio", 1.0)

    def _serialize_snapshot(
        self, session: PreviewSession, *, base_url: str, include_files: bool = True
    ) -> Dict[str, Any]:
        pack = session.pack
        facts: Optional[Dict[str, Any]] = None
        if pack is not None:
            facts = {
                "handle": pack.handle,
                "display_name": pack.display_name,
                "description": pack.description,
                "website": pack.website,
                "canonical_url": pack.canonical_url,
                "language": pack.language,
                "services": list(pack.services),
                "pricing_facts": list(pack.pricing_facts),
                "contacts": list(pack.contacts),
                "social_links": list(pack.social_links),
                "leadership": list(pack.leadership),
                "key_pages": list(pack.key_pages),
                "welcome_bubbles": list(pack.welcome_bubbles),
            }

        ai_files_out: Optional[Dict[str, Any]] = None
        if session.ai_files is not None:
            if include_files:
                ai_files_out = session.ai_files
            else:
                ai_files_out = {"speedup": session.ai_files.get("speedup", {})}

        return {
            "token": session.token,
            "url": session.url,
            "status": session.status,
            "phase": session.phase,
            "materials_only": session.materials_only,
            "stats": dict(session.stats),
            "facts": facts,
            "service_evidence": list(session.service_evidence),
            "prepared_examples": list(session.prepared_examples),
            "ai_files": ai_files_out,
            "widget_look": dict(session.widget_look),
            "custom_rules": list(session.custom_rules),
            "edits": dict(session.edits),
            "blocked_diagnostics": session.blocked_diagnostics,
            "warnings": list(session.warnings),
            "error": session.error,
            "claimed_handle": session.claimed_handle,
            "claimed_at": session.claimed_at,
            "discovery": session.discovery,
            "events_count": len(session.events),
            "created_at": session.created_at,
            "expires_at": session.expires_at,
        }

    def start_preview(
        self,
        raw_url: str,
        *,
        requested_handle: Optional[str] = None,
        max_pages: int = 12,
        allow_private: bool = False,
        base_url: str = "http://127.0.0.1:8088",
        sync_wait: bool = False,
    ) -> Tuple[int, Dict[str, Any]]:
        """Validate target URL, create bounded preview session, and start background crawl."""
        core = _core()
        norm_url = _normalize_target_url(raw_url)
        if not norm_url or not core.is_safe_url(norm_url, allow_private=allow_private):
            return int(HTTPStatus.BAD_REQUEST), {"error": f"Unsafe or unsupported start URL: {raw_url}"}

        clean_handle: Optional[str] = None
        if requested_handle and str(requested_handle).strip():
            clean_handle = core.sanitize_handle(str(requested_handle))

        eff_pages = max(1, min(int(max_pages), MAX_PREVIEW_PAGES))
        now_mono = time.monotonic()
        now_dt = datetime.now(timezone.utc)
        expires_dt = datetime.fromtimestamp(now_dt.timestamp() + self._ttl_seconds, tz=timezone.utc)
        token = uuid.uuid4().hex

        session = PreviewSession(
            token=token,
            url=norm_url,
            requested_handle=clean_handle,
            max_pages=eff_pages,
            allow_private=bool(allow_private),
            created_monotonic=now_mono,
            expires_monotonic=now_mono + self._ttl_seconds,
            created_at=now_dt.isoformat(),
            expires_at=expires_dt.isoformat(),
            status="scanning",
            phase="starting",
            stats={
                "pages_discovered": 0,
                "pages_fetched": 0,
                "pages_failed": 0,
                "total_bytes_downloaded": 0,
                "elapsed_ms": 0,
            },
        )

        with self._lock:
            self._prune_locked(now_mono)
            self._sessions[token] = session
            self._emit_event(
                session,
                "phase",
                {"status": "scanning", "phase": "starting", "url": norm_url},
                0,
            )
            self._persist_session(session)

        t0 = time.perf_counter()

        def _progress(stage: str, ms: int, msg: str) -> None:
            with self._lock:
                s = self._sessions.get(token)
                if s is None or s.status in TERMINAL_STATUSES:
                    return
                s.phase = stage
                s.stats["elapsed_ms"] = ms
                self._emit_event(s, "read" if stage == "crawl" else "phase", {"phase": stage, "msg": msg}, ms)

        def _worker() -> None:
            try:
                scan_callable = self._scan_fn or core._scan_and_build_outcome
                outcome = scan_callable(
                    norm_url,
                    handle=clean_handle,
                    max_pages=eff_pages,
                    allow_private=allow_private,
                    progress_cb=_progress,
                    raise_on_unsafe_start=False,
                )
            except Exception as exc:
                elapsed_ms = int((time.perf_counter() - t0) * 1000)
                with self._lock:
                    s = self._sessions.get(token)
                    if s is None or s.status == "expired":
                        return
                    s.status = "blocked_fallback"
                    s.phase = "blocked"
                    s.error = str(exc)
                    s.stats["elapsed_ms"] = elapsed_ms
                    s.blocked_diagnostics = {
                        "failure_code": "scan_exception",
                        "reason": str(exc),
                        "warnings": [],
                        "recovery_options": ["submit_materials", "retry_with_browser"],
                        "diagnostic_curl": f"curl -i -A 'UniversalSpider/1.0' '{norm_url}'",
                    }
                    self._emit_event(s, "blocked", s.blocked_diagnostics, elapsed_ms)
                    self._persist_session(s)
                return

            elapsed_ms = int((time.perf_counter() - t0) * 1000)
            with self._lock:
                s = self._sessions.get(token)
                if s is None or s.status == "expired":
                    return
                s.warnings = list(getattr(outcome, "warnings", None) or [])
                s.stats.update(
                    {
                        "pages_discovered": getattr(outcome, "pages_discovered", 0),
                        "pages_fetched": getattr(outcome, "pages_fetched", 0),
                        "pages_failed": getattr(outcome, "pages_failed", 0),
                        "total_bytes_downloaded": getattr(outcome, "total_bytes_downloaded", 0),
                        "elapsed_ms": getattr(outcome, "elapsed_ms", elapsed_ms) or elapsed_ms,
                    }
                )
                pack = getattr(outcome, "pack", None)
                if pack is not None:
                    if s.edits:
                        core.apply_pack_config(pack, s.edits)
                    s.pack = pack
                    s.status = "ready"
                    s.phase = "done"
                    self._refresh_derived_locked(s, base_url)
                    self._emit_event(
                        s,
                        "done",
                        {
                            "status": "ready",
                            "handle": pack.handle,
                            "pages_fetched": len(pack.pages),
                            "services_count": len(pack.services),
                        },
                        elapsed_ms,
                    )
                else:
                    s.status = "blocked_fallback"
                    s.phase = "blocked"
                    s.error = getattr(outcome, "error", None)
                    s.blocked_diagnostics = detect_blocked_diagnostics(norm_url, outcome)
                    self._emit_event(s, "blocked", s.blocked_diagnostics, elapsed_ms)
                self._persist_session(s)

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        if sync_wait:
            thread.join(timeout=30.0)
            return self.get_snapshot(token, base_url=base_url)

        with self._lock:
            return int(HTTPStatus.ACCEPTED), {
                "token": token,
                "url": norm_url,
                "status": session.status,
                "phase": session.phase,
                "events_url": f"{base_url.rstrip('/')}/api/v1/onboarding/{token}/events",
                "snapshot_url": f"{base_url.rstrip('/')}/api/v1/onboarding/{token}",
                "expires_at": session.expires_at,
            }

    def get_snapshot(self, token: str, *, base_url: str = "http://127.0.0.1:8088") -> Tuple[int, Dict[str, Any]]:
        with self._lock:
            session, err = self._get_valid_session_locked(token)
            if err is not None or session is None:
                return err or (int(HTTPStatus.NOT_FOUND), {"error": "Not found"})
            return int(HTTPStatus.OK), self._serialize_snapshot(session, base_url=base_url, include_files=True)

    def save_progress(
        self, token: str, patch: Dict[str, Any], *, base_url: str = "http://127.0.0.1:8088"
    ) -> Tuple[int, Dict[str, Any]]:
        """Persist owner inline edits (services, pricing, widget look, custom rules) before claim."""
        core = _core()
        if not isinstance(patch, dict):
            return int(HTTPStatus.BAD_REQUEST), {"error": "Progress payload must be a JSON object"}

        with self._lock:
            session, err = self._get_valid_session_locked(token)
            if err is not None or session is None:
                return err or (int(HTTPStatus.NOT_FOUND), {"error": "Not found"})
            if session.status == "claimed":
                return int(HTTPStatus.CONFLICT), {"error": "Preview session already claimed"}

            if isinstance(patch.get("widget_look"), dict):
                session.widget_look = _normalize_widget_look(session.widget_look, patch["widget_look"])

            if isinstance(patch.get("custom_rules"), list):
                rules: List[Dict[str, str]] = []
                for item in patch["custom_rules"][:25]:
                    if isinstance(item, dict):
                        when = core.sanitize_text(str(item.get("when", ""))).strip()[:200]
                        then = core.sanitize_text(str(item.get("then", ""))).strip()[:400]
                        if when and then:
                            rules.append({"when": when, "then": then})
                session.custom_rules = rules

            for key in ("display_name", "description", "services", "pricing_facts", "welcome_bubbles"):
                if key in patch:
                    session.edits[key] = patch[key]

            if session.pack is not None and session.edits:
                core.apply_pack_config(session.pack, session.edits)
                self._refresh_derived_locked(session, base_url)

            self._emit_event(session, "progress", {"updated_keys": sorted(patch.keys())}, int((time.monotonic() - session.created_monotonic) * 1000))
            self._persist_session(session)
            return int(HTTPStatus.OK), self._serialize_snapshot(session, base_url=base_url, include_files=True)

    def submit_materials(
        self, token: str, payload: Dict[str, Any], *, base_url: str = "http://127.0.0.1:8088"
    ) -> Tuple[int, Dict[str, Any]]:
        """Build an AgentPack directly from caller-supplied materials (blocked-site fallback)."""
        core = _core()
        if not isinstance(payload, dict):
            return int(HTTPStatus.BAD_REQUEST), {"error": "Materials payload must be a JSON object"}

        with self._lock:
            session, err = self._get_valid_session_locked(token)
            if err is not None or session is None:
                return err or (int(HTTPStatus.NOT_FOUND), {"error": "Not found"})
            if session.status == "claimed":
                return int(HTTPStatus.CONFLICT), {"error": "Preview session already claimed"}
            if session.status == "scanning":
                return int(HTTPStatus.CONFLICT), {"error": "Scan is still running; wait before submitting materials"}

            raw_items = payload.get("materials")
            pages: List[Any] = []
            if isinstance(raw_items, list):
                for idx, item in enumerate(raw_items[:20]):
                    if isinstance(item, dict):
                        title = core.sanitize_text(str(item.get("title") or f"Material {idx + 1}"))[:120]
                        body = core.sanitize_text(str(item.get("content") or item.get("text") or ""))[:20_000]
                    else:
                        title = f"Material {idx + 1}"
                        body = core.sanitize_text(str(item))[:20_000]
                    if not body:
                        continue
                    path = "/" if idx == 0 else f"/materials/{idx}"
                    pages.append(
                        core.CrawledPage(
                            path=path,
                            source_url=urllib.parse.urljoin(session.url, path),
                            title=title,
                            description=body[:200],
                            summary=body[:320],
                            version=hashlib.sha256(body.encode("utf-8")).hexdigest()[:16],
                            clean_text=body,
                            paragraphs=[p.strip() for p in re.split(r"\n{2,}", body) if p.strip()][:20],
                            clean_markdown=body,
                            extraction_method="materials_only",
                        )
                    )
            elif any(isinstance(payload.get(k), str) and payload.get(k).strip() for k in ("llms_txt", "agents_md", "text", "markdown")):
                for key_name, path_suffix, label in (
                    ("llms_txt", "/llms.txt", "llms.txt Guide"),
                    ("agents_md", "/AGENTS.md", "AGENTS.md Instructions"),
                    ("markdown", "/", "Submitted Markdown"),
                    ("text", "/", "Submitted Text"),
                ):
                    raw_val = payload.get(key_name)
                    if not isinstance(raw_val, str) or not raw_val.strip():
                        continue
                    body = core.sanitize_text(raw_val)[:20_000]
                    if not body:
                        continue
                    title = core.sanitize_text(str(payload.get("display_name") or label))[:120]
                    page_path = "/" if not pages else path_suffix
                    pages.append(
                        core.CrawledPage(
                            path=page_path,
                            source_url=urllib.parse.urljoin(session.url, page_path),
                            title=title,
                            description=body[:200],
                            summary=body[:320],
                            version=hashlib.sha256(body.encode("utf-8")).hexdigest()[:16],
                            clean_text=body,
                            paragraphs=[p.strip() for p in re.split(r"\n{2,}", body) if p.strip()][:20],
                            clean_markdown=body,
                            extraction_method="materials_only",
                        )
                    )

            if not pages:
                return int(HTTPStatus.BAD_REQUEST), {
                    "error": "Provide non-empty 'materials', 'llms_txt', 'agents_md', 'markdown', or 'text'"
                }

            parsed_url = urllib.parse.urlparse(session.url)
            domain = parsed_url.netloc.lower()
            raw_handle = str(
                payload.get("handle")
                or session.requested_handle
                or domain.split(":")[0].removeprefix("www.").split(".")[0]
                or "site"
            )
            handle = core.sanitize_handle(raw_handle)
            display_name = core.sanitize_text(str(payload.get("display_name") or pages[0].title or handle))[:80]
            description = core.sanitize_text(str(payload.get("description") or pages[0].description))[:600]
            services = [core.sanitize_text(str(s)).strip() for s in (payload.get("services") or []) if core.sanitize_text(str(s)).strip()][:30]
            pricing_facts = [core.sanitize_text(str(p)).strip() for p in (payload.get("pricing_facts") or []) if core.sanitize_text(str(p)).strip()][:20]
            contacts = [core.sanitize_text(str(c)).strip() for c in (payload.get("contacts") or []) if core.sanitize_text(str(c)).strip()][:10]

            pack = core.AgentPack(
                handle=handle,
                display_name=display_name,
                website=session.url,
                canonical_url=session.url,
                description=description,
                language="en",
                photo_url="",
                services=services,
                offerings=core._build_offerings(handle, display_name, services, pages, description),
                contacts=contacts,
                pricing_facts=pricing_facts,
                key_pages=[{"title": p.title, "url": p.source_url} for p in pages[:10]],
                pages=pages,
                scanned_at=_now_iso(),
                scan_timings={"total_ms": session.stats.get("elapsed_ms", 0)},
                schema_version=core.SCHEMA_VERSION,
            )
            if session.edits:
                core.apply_pack_config(pack, session.edits)

            session.pack = pack
            session.materials_only = True
            session.status = "ready"
            session.phase = "materials_ready"
            session.error = None
            session.stats["pages_fetched"] = len(pages)
            self._refresh_derived_locked(session, base_url)
            self._emit_event(
                session,
                "done",
                {"status": "ready", "materials_only": True, "handle": pack.handle, "pages_fetched": len(pages)},
                int((time.monotonic() - session.created_monotonic) * 1000),
            )
            self._persist_session(session)
            return int(HTTPStatus.OK), self._serialize_snapshot(session, base_url=base_url, include_files=True)

    def claim_preview(
        self,
        token: str,
        payload: Dict[str, Any],
        *,
        packs_root: Optional[Path],
        registry: Any,
        base_url: str,
    ) -> Tuple[int, Dict[str, Any]]:
        """Atomically commit a ready preview session into a permanent served AgentPack."""
        core = _core()
        if packs_root is None:
            return int(HTTPStatus.FORBIDDEN), {"error": "Hub mode with writable packs_root required to claim previews"}
        if not isinstance(payload, dict):
            return int(HTTPStatus.BAD_REQUEST), {"error": "Claim payload must be a JSON object"}

        with self._lock:
            session, err = self._get_valid_session_locked(token)
            if err is not None or session is None:
                return err or (int(HTTPStatus.NOT_FOUND), {"error": "Not found"})
            if session.status == "claimed":
                return int(HTTPStatus.CONFLICT), {"error": "Preview session already claimed"}
            if session.status != "ready" or session.pack is None:
                return int(HTTPStatus.CONFLICT), {
                    "error": f"Preview session not claimable in status '{session.status}'",
                    "status": session.status,
                }

            requested = payload.get("handle") or session.requested_handle or session.pack.handle
            target_handle = core.sanitize_handle(str(requested))
            overwrite = bool(payload.get("overwrite", False))
            if registry.get(target_handle) is not None and not overwrite:
                return int(HTTPStatus.CONFLICT), {"error": f"Handle @{target_handle} already exists"}

            pack = session.pack
            pack.handle = target_handle
            pack.offerings = core._build_offerings(
                pack.handle, pack.display_name, pack.services, pack.pages, pack.description
            )
            target_dir = Path(packs_root) / target_handle
            core.save_agent_pack(pack, target_dir, base_url=base_url)

            # Store onboarding metadata separately without changing manifest.json contract
            meta_path = target_dir / "onboarding_meta.json"
            meta_path.write_text(
                json.dumps(
                    {
                        "onboarding_token": session.token,
                        "materials_only": session.materials_only,
                        "widget_look": session.widget_look,
                        "custom_rules": session.custom_rules,
                        "claimed_at": _now_iso(),
                    },
                    indent=2,
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            registry.register(pack, target_dir)

            session.status = "claimed"
            session.phase = "claimed"
            session.claimed_handle = target_handle
            session.claimed_at = _now_iso()
            session.discovery = core._pack_discovery_payload(
                pack, base_url, elapsed_ms=int(session.stats.get("elapsed_ms", 0))
            )
            self._refresh_derived_locked(session, base_url)
            self._emit_event(
                session,
                "claimed",
                {"handle": target_handle, "discovery": session.discovery},
                int((time.monotonic() - session.created_monotonic) * 1000),
            )
            self._persist_session(session)
            return int(HTTPStatus.CREATED), self._serialize_snapshot(session, base_url=base_url, include_files=True)

    def iter_sse_events(
        self,
        token: str,
        *,
        after_seq: int = 0,
        heartbeat_seconds: float = 15.0,
        max_wait_seconds: float = 60.0,
    ) -> Tuple[int, Optional[Iterator[bytes]], Optional[Dict[str, Any]]]:
        """Return an SSE byte iterator streaming onboarding progress until terminal state."""
        with self._lock:
            session, err = self._get_valid_session_locked(token)
            if err is not None or session is None:
                return err[0], None, err[1]

        def _stream() -> Iterator[bytes]:
            cursor = max(0, int(after_seq))
            deadline = time.monotonic() + max(0.5, float(max_wait_seconds))
            while True:
                pending: List[Dict[str, Any]] = []
                is_terminal = False
                with self._lock:
                    s = self._sessions.get(token)
                    if s is None:
                        break
                    pending = [ev for ev in s.events if ev["seq"] > cursor]
                    if pending:
                        cursor = pending[-1]["seq"]
                    is_terminal = s.status in TERMINAL_STATUSES
                    if not pending and not is_terminal:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        self._cond.wait(timeout=min(heartbeat_seconds, remaining))
                        s = self._sessions.get(token)
                        if s is None:
                            break
                        pending = [ev for ev in s.events if ev["seq"] > cursor]
                        if pending:
                            cursor = pending[-1]["seq"]
                        is_terminal = s.status in TERMINAL_STATUSES

                if pending:
                    for ev in pending:
                        chunk = (
                            f"id: {ev['seq']}\n"
                            f"event: {ev['event']}\n"
                            f"data: {json.dumps(ev['data'], ensure_ascii=False)}\n\n"
                        )
                        yield chunk.encode("utf-8")
                elif not is_terminal:
                    yield b": keepalive\n\n"

                if is_terminal:
                    break

        return int(HTTPStatus.OK), _stream(), None
