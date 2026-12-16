"""Unified 8-mode ResearchEngine, optional browser/LLM hooks, and governed MCP/A2A descriptors."""

from __future__ import annotations

import copy
import json
import time
import urllib.parse
import uuid
from typing import Any, Callable, Dict, List, Optional, Protocol

from aniscrape.contracts import (
    CONTRACT_VERSION,
    CompanyDiscoveryResult,
    ResearchEvidence,
    ResearchJobResult,
    ResearchMode,
    utc_now_iso,
)
from aniscrape.lead_intel import build_company_profile, normalize_domain
from aniscrape.monitoring import CrossJobDeduplicator, compare_snapshots
from aniscrape.providers import ProviderCapability, ProviderPolicy, ProviderRegistry
from aniscrape.router import EscalationStage, ExecutionProfile, ExecutionRouter, ResearchBudget
from network_security import NetworkPolicy, fetch_url_bytes, validate_url_and_resolve


class BrowserRendererProtocol(Protocol):
    """Optional headless browser rendering port (must respect SSRF and never bypass CAPTCHA/auth)."""

    def render_html(self, url: str, *, timeout: float = 10.0) -> str:
        ...


class ResearchPlannerProtocol(Protocol):
    """Provider-independent optional LLM planning hook for goal-directed query/URL suggestions."""

    def suggest_queries(self, mode: str, target: str, context: Dict[str, Any]) -> List[str]:
        ...


class ResearchEngine:
    """
    Unified execution engine across all 8 ResearchModes, reusing aniscrape's existing
    network_security, search_engine, unified_retriever, and agentic_site pipelines.
    """

    def __init__(
        self,
        *,
        policy: Optional[NetworkPolicy] = None,
        browser_renderer: Optional[BrowserRendererProtocol] = None,
        planner: Optional[ResearchPlannerProtocol] = None,
        parsed_cache: Optional[Any] = None,
        research_cache: Optional[CrossJobDeduplicator] = None,
        enable_research_cache: bool = True,
        router: Optional[ExecutionRouter] = None,
        provider_registry: Optional[ProviderRegistry] = None,
        network_backend: str = "auto",
        extraction_backend: str = "auto",
    ) -> None:
        self.policy = policy
        self.browser_renderer = browser_renderer
        self.planner = planner
        self.parsed_cache = parsed_cache
        self.router = router or ExecutionRouter()
        self.provider_registry = provider_registry
        self.network_backend = network_backend
        self.extraction_backend = extraction_backend
        self.research_cache: Optional[CrossJobDeduplicator] = (
            research_cache
            if research_cache is not None
            else (CrossJobDeduplicator(ttl_seconds=300.0) if enable_research_cache else None)
        )

    def run(
        self,
        mode: str | ResearchMode,
        target: str,
        *,
        max_pages: int = 12,
        max_results: int = 8,
        check_mx: bool = False,
        previous_snapshot: Optional[Dict[str, Any]] = None,
        goal_categories: Optional[List[str]] = None,
        custom_schema: Optional[Dict[str, Any]] = None,
        progress_cb: Optional[Callable[[Any], None]] = None,
        execution_profile: ExecutionProfile | str = ExecutionProfile.AUTO,
        budget: Optional[ResearchBudget] = None,
        entity_type: Optional[str] = None,
        provider_policy: ProviderPolicy = ProviderPolicy.FREE_FIRST,
        autonomous: bool = False,
    ) -> ResearchJobResult:
        t0 = time.perf_counter()
        mode_str = mode.value if isinstance(mode, ResearchMode) else str(mode).upper()
        job_id = f"res_{uuid.uuid4().hex[:12]}"
        clean_target = (target or "").strip() if isinstance(target, str) else ""
        if not clean_target:
            return ResearchJobResult(
                job_id=job_id,
                mode=mode_str,
                status="failed",
                target=str(target or ""),
                warnings=["empty_or_invalid_target"],
                errors=["Target must be a non-empty URL, domain, company name, or query"],
                elapsed_ms=int((time.perf_counter() - t0) * 1000),
            )
        target = clean_target

        cache_key: Optional[str] = None
        if (
            self.research_cache is not None
            and mode_str != ResearchMode.COMPANY_MONITORING.value
            and previous_snapshot is None
            and custom_schema is None
            and goal_categories is None
        ):
            cache_key = f"{mode_str}|{target.lower()}|{max_pages}|{max_results}|{bool(check_mx)}"
            cached = self.research_cache.get(cache_key)
            if cached is not None:
                hit = copy.copy(cached)
                hit.job_id = job_id
                hit.elapsed_ms = int((time.perf_counter() - t0) * 1000)
                hit.custom_extractions = dict(cached.custom_extractions or {})
                hit.custom_extractions["from_research_cache"] = True
                return hit

        res: ResearchJobResult
        if mode_str == ResearchMode.DOMAIN_RESEARCH.value:
            res = self._run_domain_research(
                job_id, mode_str, target, max_pages=max_pages, check_mx=check_mx,
                goal_categories=goal_categories or ["about", "product", "pricing", "contact", "careers", "security_compliance"],
                custom_schema=custom_schema,
                execution_profile=execution_profile,
                budget=budget,
                entity_type=entity_type,
                t0=t0,
            )
        elif mode_str == ResearchMode.WEBSITE_KNOWLEDGE.value:
            res = self._run_domain_research(
                job_id, mode_str, target, max_pages=max_pages, check_mx=False,
                goal_categories=goal_categories, custom_schema=custom_schema,
                execution_profile=execution_profile, budget=budget, entity_type=entity_type,
                t0=t0, include_raw_pages=True,
            )
        elif mode_str == ResearchMode.COMPANY_DISCOVERY.value:
            res = self._run_company_discovery(
                job_id, mode_str, target, max_results=max_results,
                execution_profile=execution_profile, budget=budget,
                provider_policy=provider_policy, autonomous=autonomous, t0=t0,
            )
        elif mode_str == ResearchMode.PROSPECT_ENRICHMENT.value:
            res = self._run_prospect_enrichment(
                job_id, mode_str, target, max_pages=max_pages, check_mx=check_mx, t0=t0,
            )
        elif mode_str == ResearchMode.SIGNAL_DISCOVERY.value:
            res = self._run_signal_discovery(job_id, mode_str, target, max_pages=max_pages, max_results=max_results, t0=t0)
        elif mode_str == ResearchMode.COMPANY_MONITORING.value:
            res = self._run_company_monitoring(
                job_id, mode_str, target, max_pages=max_pages, previous_snapshot=previous_snapshot or {}, t0=t0,
            )
        elif mode_str == ResearchMode.LIVE_WEB_RESEARCH.value:
            res = self._run_live_web_research(job_id, mode_str, target, max_results=max_results, progress_cb=progress_cb, t0=t0)
        elif mode_str == ResearchMode.AGENT_DISCOVERY.value:
            res = self._run_agent_discovery(job_id, mode_str, target, t0=t0)
        else:
            res = ResearchJobResult(
                job_id=job_id,
                mode=mode_str,
                status="failed",
                target=target,
                errors=[f"Unsupported ResearchMode: {mode_str}"],
                elapsed_ms=int((time.perf_counter() - t0) * 1000),
            )

        if cache_key is not None and self.research_cache is not None and res.status in ("complete", "partial"):
            self.research_cache.put(cache_key, res)
        return res

    @staticmethod
    def _extract_custom_schema(pages: List[Any], custom_schema: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        if not custom_schema or not pages:
            return {}
        import re as _re
        schema_fields = custom_schema.get("properties") if isinstance(custom_schema.get("properties"), dict) else custom_schema
        extracted: Dict[str, Any] = {}
        for field_name, spec in schema_fields.items():
            if not isinstance(spec, dict):
                continue
            kws = [k.lower() for k in (spec.get("keywords") or [field_name])]
            matches: List[Dict[str, Any]] = []
            for p in pages:
                txt = getattr(p, "clean_text", "") or ""
                for sent in _re.split(r"(?<=[.!?])\s+", txt):
                    if any(k in sent.lower() for k in kws):
                        matches.append({"value": sent.strip()[:240], "source_url": getattr(p, "source_url", "")})
                        if len(matches) >= 3:
                            break
                if len(matches) >= 3:
                    break
            extracted[field_name] = matches if matches else None
        return extracted

    def _run_domain_research(
        self,
        job_id: str,
        mode_str: str,
        target: str,
        *,
        max_pages: int,
        check_mx: bool,
        goal_categories: Optional[List[str]],
        t0: float,
        include_raw_pages: bool = False,
        custom_schema: Optional[Dict[str, Any]] = None,
        execution_profile: ExecutionProfile | str = ExecutionProfile.AUTO,
        budget: Optional[ResearchBudget] = None,
        entity_type: Optional[str] = None,
    ) -> ResearchJobResult:
        from agentic_site import crawl_site
        from aniscrape.dom_intel import classify_site_role
        from aniscrape.structured_extractor import progressive_extract_entities

        eff_budget = budget or ResearchBudget(max_pages=max_pages)

        def _stage_http(_ctx: Dict[str, Any]) -> Any:
            return crawl_site(
                target,
                max_pages=max_pages,
                network_policy=self.policy,
                goal_categories=goal_categories,
                browser_renderer=self.browser_renderer,
                parsed_cache=self.parsed_cache,
            )

        def _stage_browser(ctx: Dict[str, Any]) -> Any:
            if self.browser_renderer is not None and hasattr(self.browser_renderer, "extract_dynamic_listing"):
                ctx["dynamic_listing"] = self.browser_renderer.extract_dynamic_listing(
                    target, policy=self.policy, budget=eff_budget, max_pages=min(max_pages, 5),
                )
            return ctx.get("prior_result")

        router = ExecutionRouter({
            EscalationStage.NATIVE_HTTP: _stage_http,
            EscalationStage.DEEP_DETERMINISTIC: lambda ctx: ctx.get("prior_result"),
            EscalationStage.DYNAMIC_BROWSER: _stage_browser,
        })
        routed = router.execute(
            profile=execution_profile,
            budget=eff_budget,
            sufficiency_check=lambda out: bool(out is not None and getattr(out, "pages", None)),
        )
        outcome = routed["result"]
        if outcome is None:
            outcome = _stage_http({})

        profiles = [build_company_profile(outcome, check_mx=check_mx)] if outcome.pages else []
        custom_ext = self._extract_custom_schema(outcome.pages, custom_schema)
        custom_ext["execution_trace"] = routed["trace"]
        custom_ext["resolved_profile"] = routed["resolved_profile"]
        custom_ext["budget"] = routed["budget"]

        if outcome.pages and (entity_type or (custom_schema and "properties" in custom_schema)):
            all_entities: List[Dict[str, Any]] = []
            site_roles: List[Dict[str, Any]] = []
            for p in outcome.pages:
                raw_html = getattr(p, "raw_html", "") or ""
                if not raw_html:
                    try:
                        resp = fetch_url_bytes(p.source_url, policy=self.policy)
                        raw_html = resp.body.decode("utf-8", errors="ignore")
                    except Exception:
                        raw_html = getattr(p, "clean_text", "") or ""
                role = classify_site_role(p.source_url, html=raw_html, title=getattr(p, "title", ""))
                site_roles.append(role.to_dict())
                pe = progressive_extract_entities(
                    raw_html,
                    p.source_url,
                    entity_type=entity_type or "company",
                    schema=custom_schema if (custom_schema and "properties" in custom_schema) else None,
                )
                all_entities.extend(pe.get("entities", []))
            custom_ext["structured_entities"] = all_entities
            custom_ext["site_roles"] = site_roles

        if outcome.pages:
            from aniscrape.extraction import discover_linked_documents

            doc_urls = [u for p in outcome.pages for u in getattr(p, "linked_doc_urls", [])]
            if doc_urls:
                custom_ext["linked_documents"] = discover_linked_documents(doc_urls)
        if profiles:
            custom_ext["information_gaps"] = profiles[0].unknown_fields
            custom_ext["completeness_score"] = profiles[0].completeness_score
        raw_pages = (
            [
                {
                    "url": p.source_url,
                    "final_url": p.final_url or p.source_url,
                    "path": p.path,
                    "title": p.title,
                    "markdown": p.clean_markdown or p.clean_text,
                    "content_hash": p.version,
                    "etag": p.etag,
                    "last_modified": p.last_modified,
                    "is_untrusted_web_content": True,
                }
                for p in outcome.pages
            ]
            if include_raw_pages
            else []
        )
        return ResearchJobResult(
            job_id=job_id,
            mode=mode_str,
            status=outcome.status,
            target=target,
            profiles=profiles,
            raw_pages=raw_pages,
            custom_extractions=custom_ext,
            pages_discovered=outcome.pages_discovered,
            pages_fetched=outcome.pages_fetched,
            pages_failed=outcome.pages_failed,
            total_bytes_downloaded=outcome.total_bytes_downloaded,
            elapsed_ms=int((time.perf_counter() - t0) * 1000),
            warnings=list(outcome.warnings),
            errors=[outcome.error] if outcome.error else [],
        )

    def _run_company_discovery(
        self,
        job_id: str,
        mode_str: str,
        query: str,
        *,
        max_results: int,
        t0: float,
        execution_profile: ExecutionProfile | str = ExecutionProfile.AUTO,
        budget: Optional[ResearchBudget] = None,
        provider_policy: ProviderPolicy = ProviderPolicy.FREE_FIRST,
        autonomous: bool = False,
    ) -> ResearchJobResult:
        from aniscrape.autonomous_research import AutonomousResearchRunner
        from aniscrape.discovery import deep_discover_companies

        eff_budget = budget or ResearchBudget(max_requests=max(30, max_results * 3), max_research_hops=2)
        res_dict = deep_discover_companies(
            goal=query,
            max_results=max_results,
            policy=self.policy,
            budget=eff_budget,
            allow_paid_providers=(provider_policy in (ProviderPolicy.HYBRID, ProviderPolicy.EXTERNAL_ONLY)),
        )
        candidates = list(res_dict.get("candidates", []))
        fallback_used = False

        # Targeted fallback only when free discovery is insufficient and provider_registry is configured
        if (
            self.provider_registry is not None
            and len(candidates) < max_results
            and provider_policy != ProviderPolicy.FREE_ONLY
            and eff_budget.can_afford_external()
        ):
            fb = self.provider_registry.dispatch(
                ProviderCapability.SEARCH,
                {"query": query},
                policy_mode=provider_policy,
                budget=eff_budget,
                network_policy=self.policy,
            )
            if fb.get("items"):
                fallback_used = True
                for it in fb["items"]:
                    u = str(it.get("url") or "")
                    dom = normalize_domain(u)
                    if it.get("name") or dom:
                        candidates.append({
                            "company_name": it.get("name") or dom,
                            "candidate_url": u,
                            "resolved_domain": dom,
                            "is_official_domain": bool(dom),
                            "resolution_status": "provider_fallback",
                            "discovery_source": fb.get("provider") or "external_provider",
                            "snippet": str(it.get("snippet") or ""),
                            "source_url": u,
                        })

        autonomous_report: Optional[Dict[str, Any]] = None
        if autonomous:
            runner = AutonomousResearchRunner(
                discover_fn=lambda q: [
                    {
                        "name": c.get("company_name", ""),
                        "official_domain": c.get("resolved_domain", ""),
                        "description": c.get("snippet", ""),
                        "verification_status": "VERIFIED" if c.get("resolution_status") == "confirmed" else "OBSERVED",
                    }
                    for c in candidates
                ]
            )
            autonomous_report = runner.run(query, target_count=max_results, budget=eff_budget)

        discoveries: List[CompanyDiscoveryResult] = []
        for rank, item in enumerate(candidates, 1):
            url = item.get("candidate_url", "")
            ev = ResearchEvidence(
                evidence_id=f"ev_disc_{rank}",
                source_url=item.get("source_url") or url,
                source_type="search_snippet",
                snippet=f"{item.get('company_name', '')} — {item.get('snippet', '')}"[:280],
                extracted_at=utc_now_iso(),
                verification_status="VERIFIED" if item.get("resolution_status") == "confirmed" else "OBSERVED",
                confidence=0.85 if item.get("is_official_domain") else 0.55,
                confidence_reason=f"Source: {item.get('discovery_source')}; resolution: {item.get('resolution_status')}",
            )
            discoveries.append(
                CompanyDiscoveryResult(
                    query=query,
                    candidate_name=item.get("company_name", ""),
                    candidate_url=url,
                    resolved_domain=item.get("resolved_domain"),
                    is_official_domain=item.get("is_official_domain"),
                    domain_resolution_method=item.get("resolution_status", "unresolved"),
                    snippet=item.get("snippet", ""),
                    search_engine=item.get("discovery_source", "web"),
                    rank=rank,
                    evidence=[ev],
                )
            )

        return ResearchJobResult(
            job_id=job_id,
            mode=mode_str,
            status=res_dict.get("status", "partial"),
            target=query,
            discoveries=discoveries[:max_results],
            custom_extractions={
                "filtered_out_count": res_dict.get("filtered_out_count", 0),
                "directory_urls_inspected": res_dict.get("directory_urls_inspected", []),
                "quality": res_dict.get("quality", {}),
                "provider_fallback_used": fallback_used,
                "autonomous_report": autonomous_report,
                "budget": eff_budget.snapshot(),
            },
            warnings=[] if discoveries else ["no_verified_company_candidates"],
            elapsed_ms=int((time.perf_counter() - t0) * 1000),
        )

    def _run_prospect_enrichment(
        self, job_id: str, mode_str: str, target: str, *, max_pages: int, check_mx: bool, t0: float
    ) -> ResearchJobResult:
        from search_engine import resolve_official_domain

        target_url = target.strip()
        if "://" not in target_url and "." not in target_url.split("/")[0]:
            resolved = resolve_official_domain(target_url, policy=self.policy)
            if not resolved.get("candidate_url"):
                return ResearchJobResult(
                    job_id=job_id,
                    mode=mode_str,
                    status="failed",
                    target=target,
                    errors=[f"Could not resolve official domain for '{target}'"],
                    elapsed_ms=int((time.perf_counter() - t0) * 1000),
                )
            target_url = resolved["candidate_url"]
        elif "://" not in target_url:
            target_url = "https://" + target_url

        return self._run_domain_research(
            job_id, mode_str, target_url, max_pages=max_pages, check_mx=check_mx,
            goal_categories=["about", "product", "pricing", "contact", "careers", "security_compliance"],
            t0=t0,
        )

    def _run_signal_discovery(
        self, job_id: str, mode_str: str, target: str, *, max_pages: int, max_results: int, t0: float
    ) -> ResearchJobResult:
        from agentic_site import crawl_site
        from search_engine import search_web_live

        is_url = "://" in target or "." in target.split("/")[0]
        if is_url:
            url = target if "://" in target else f"https://{target}"
            outcome = crawl_site(
                url,
                max_pages=max_pages,
                network_policy=self.policy,
                goal_categories=["careers", "news", "pricing", "security_compliance"],
            )
            dom = normalize_domain(url)
            news_hits = search_web_live(f"{dom} funding OR hiring OR partnership OR launch", max_results=max_results, policy=self.policy)
            profile = build_company_profile(outcome, search_results=news_hits) if outcome.pages else None
            return ResearchJobResult(
                job_id=job_id,
                mode=mode_str,
                status=outcome.status,
                target=target,
                profiles=[profile] if profile else [],
                pages_discovered=outcome.pages_discovered,
                pages_fetched=outcome.pages_fetched,
                pages_failed=outcome.pages_failed,
                total_bytes_downloaded=outcome.total_bytes_downloaded,
                elapsed_ms=int((time.perf_counter() - t0) * 1000),
                warnings=list(outcome.warnings),
            )

        news_hits = search_web_live(target, max_results=max_results, policy=self.policy)
        ev_list = [
            ResearchEvidence(
                evidence_id=f"ev_sig_{i}",
                source_url=h.get("url", ""),
                source_type="search_snippet",
                snippet=f"{h.get('title', '')}: {h.get('snippet', '')}"[:280],
                verification_status="OBSERVED",
                confidence=0.65,
            )
            for i, h in enumerate(news_hits, 1)
        ]
        return ResearchJobResult(
            job_id=job_id,
            mode=mode_str,
            status="complete",
            target=target,
            web_evidence=ev_list,
            elapsed_ms=int((time.perf_counter() - t0) * 1000),
        )

    def _run_company_monitoring(
        self, job_id: str, mode_str: str, target: str, *, max_pages: int, previous_snapshot: Dict[str, Any], t0: float
    ) -> ResearchJobResult:
        from agentic_site import CrawledPage, crawl_site

        prev_etags = dict(previous_snapshot.get("etags", {}))
        prev_lms = dict(previous_snapshot.get("last_modified", {}))
        prev_pages_objs: Dict[str, CrawledPage] = {}
        for u, h in (previous_snapshot.get("pages") or {}).items():
            prev_pages_objs[u] = CrawledPage(
                path=urllib.parse.urlsplit(u).path or "/",
                source_url=u,
                title=previous_snapshot.get("titles", {}).get(u, u),
                description=previous_snapshot.get("descriptions", {}).get(u, ""),
                summary="",
                version=h,
                clean_text=previous_snapshot.get("texts", {}).get(u, ""),
                clean_markdown=previous_snapshot.get("markdowns", {}).get(u, ""),
                etag=prev_etags.get(u),
                last_modified=prev_lms.get(u),
            )

        outcome = crawl_site(
            target,
            max_pages=max_pages,
            network_policy=self.policy,
            previous_etags=prev_etags,
            previous_last_modified=prev_lms,
            previous_pages=prev_pages_objs,
            bypass_cache=True,
        )
        profile = build_company_profile(outcome) if outcome.pages else None
        norm_prev = {u.rstrip("/"): h for u, h in (previous_snapshot.get("pages") or {}).items()}
        norm_curr = {p.source_url.rstrip("/"): p.version for p in outcome.pages}
        all_pages_unchanged = bool(norm_prev) and (norm_prev == norm_curr)
        events = (
            []
            if all_pages_unchanged
            else (compare_snapshots(previous_snapshot, profile, outcome.pages) if (profile and outcome.status != "failed") else [])
        )
        current_snapshot: Dict[str, Any] = {
            "pages": {p.source_url: p.version for p in outcome.pages},
            "titles": {p.source_url: p.title for p in outcome.pages},
            "descriptions": {p.source_url: p.description for p in outcome.pages},
            "texts": {p.source_url: p.clean_text for p in outcome.pages},
            "markdowns": {p.source_url: p.clean_markdown for p in outcome.pages},
            "etags": {p.source_url: p.etag for p in outcome.pages if p.etag},
            "last_modified": {p.source_url: p.last_modified for p in outcome.pages if p.last_modified},
            "pricing_facts": list(outcome.pack.pricing_facts) if outcome.pack else [],
            "contacts": list(outcome.pack.contacts) if outcome.pack else [],
        }
        return ResearchJobResult(
            job_id=job_id,
            mode=mode_str,
            status=outcome.status,
            target=target,
            profiles=[profile] if profile else [],
            change_events=events,
            custom_extractions={"snapshot": current_snapshot},
            pages_discovered=outcome.pages_discovered,
            pages_fetched=outcome.pages_fetched,
            pages_failed=outcome.pages_failed,
            pages_not_modified=1 if "homepage_not_modified_304" in outcome.warnings else 0,
            total_bytes_downloaded=outcome.total_bytes_downloaded,
            elapsed_ms=int((time.perf_counter() - t0) * 1000),
            warnings=list(outcome.warnings),
            errors=[outcome.error] if outcome.error else [],
        )

    def _run_live_web_research(
        self, job_id: str, mode_str: str, query: str, *, max_results: int, progress_cb: Optional[Callable[[Any], None]], t0: float
    ) -> ResearchJobResult:
        from unified_retriever import live_web_research

        res = live_web_research(
            query,
            mode="deep" if max_results > 5 else "fast",
            num_results=max_results,
            policy=self.policy,
            progress_cb=progress_cb,
        )
        evidence: List[ResearchEvidence] = []
        for idx, item in enumerate(res.get("results", []), 1):
            snippet = " | ".join(item.get("highlights") or []) or item.get("meta_description") or ""
            evidence.append(
                ResearchEvidence(
                    evidence_id=f"ev_web_{idx}",
                    source_url=item.get("url", ""),
                    final_url=item.get("final_url"),
                    source_type="html",
                    snippet=snippet[:300],
                    content_hash=item.get("content_hash"),
                    verification_status="OBSERVED",
                    confidence=0.8 if item.get("success") else 0.5,
                )
            )
        return ResearchJobResult(
            job_id=job_id,
            mode=mode_str,
            status="complete" if evidence else "partial",
            target=query,
            web_evidence=evidence,
            raw_pages=res.get("results", []),
            pages_fetched=len(evidence),
            elapsed_ms=int((time.perf_counter() - t0) * 1000),
        )

    def _run_agent_discovery(self, job_id: str, mode_str: str, target: str, *, t0: float) -> ResearchJobResult:
        """Passively discover and validate published AI/agentic surfaces (A2A, OpenAPI, MCP, llms.txt, AGENTS.md)."""
        from aniscrape.ai_interop import discover_and_validate_ai_surfaces

        eff_policy = self.policy or NetworkPolicy()
        info = discover_and_validate_ai_surfaces(target, policy=eff_policy)
        discovered = info["discovered_agent_surfaces"]
        evidence = [
            ResearchEvidence(
                evidence_id=f"ev_agent_{path.strip('/.')}",
                source_url=meta["url"],
                source_type="llms_txt" if path.endswith(".txt") else "html",
                snippet=meta.get("preview", "")[:240],
                content_hash=meta.get("content_hash"),
                verification_status="OBSERVED",
                confidence=0.9,
            )
            for path, meta in discovered.items()
        ]
        return ResearchJobResult(
            job_id=job_id,
            mode=mode_str,
            status="complete" if discovered else "partial",
            target=info["base_url"],
            web_evidence=evidence,
            custom_extractions=info,
            pages_fetched=len(discovered),
            elapsed_ms=int((time.perf_counter() - t0) * 1000),
        )


def build_mcp_tool_manifest() -> Dict[str, Any]:
    """Return governed read-only MCP tool descriptors for aniscrape capabilities."""
    return {
        "schema_version": CONTRACT_VERSION,
        "server_name": "aniscrape-intel",
        "read_only": True,
        "tools": [
            {
                "name": "aniscrape_research",
                "description": "Execute bounded web/company research across 8 modes with SSRF protection.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "mode": {"type": "string", "enum": [m.value for m in ResearchMode]},
                        "target": {"type": "string"},
                        "max_pages": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10},
                        "max_results": {"type": "integer", "minimum": 1, "maximum": 20, "default": 5},
                    },
                    "required": ["mode", "target"],
                },
            }
        ],
    }


def build_a2a_agent_card(base_url: str = "http://127.0.0.1:8088") -> Dict[str, Any]:
    """Return an A2A-compatible capability card for aniscrape."""
    return {
        "name": "aniscrape",
        "version": CONTRACT_VERSION,
        "url": base_url.rstrip("/"),
        "capabilities": {"streaming": False, "pushNotifications": False, "readOnly": True},
        "skills": [
            {"id": m.value.lower(), "name": m.value, "description": f"Execute {m.value} safely."}
            for m in ResearchMode
        ],
    }


__all__ = [
    "BrowserRendererProtocol",
    "ResearchEngine",
    "ResearchPlannerProtocol",
    "build_a2a_agent_card",
    "build_mcp_tool_manifest",
]
