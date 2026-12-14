"""Autonomous research loop, 6-dimension evidence quality engine, mandatory gates, gap detection, and lightweight evidence graph."""

from __future__ import annotations

import re
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Tuple

from aniscrape.router import BudgetExhaustedError, ResearchBudget
from aniscrape.structured_extractor import dedupe_canonical_entities


class TerminationReason(str, Enum):
    GOAL_SATISFIED = "GOAL_SATISFIED"
    PARTIAL_RESULTS = "PARTIAL_RESULTS"
    NO_PROGRESS = "NO_PROGRESS"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    DEADLINE_EXCEEDED = "DEADLINE_EXCEEDED"
    CANCELLED = "CANCELLED"
    ACCESS_BLOCKED = "ACCESS_BLOCKED"


@dataclass
class QualityAssessment:
    """Six independent quality dimensions plus mandatory identity & relevance gates."""

    entity_identity: float
    goal_relevance: float
    evidence_strength: float
    completeness: float
    freshness: float
    source_reliability: float
    identity_gate_passed: bool
    relevance_gate_passed: bool
    overall_score: float
    passed: bool
    failure_reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def evaluate_evidence_quality(
    entity: Dict[str, Any],
    goal: str,
    *,
    required_fields: Optional[List[str]] = None,
) -> QualityAssessment:
    """
    Evaluate 6 independent quality dimensions with mandatory identity & relevance gates.
    A high aggregate score never overrides a failed identity or relevance gate.
    """
    req = required_fields or ["name", "official_domain"]
    name = str(entity.get("name") or "").strip()
    dom = str(entity.get("official_domain") or "").strip()
    desc = str(entity.get("description") or "").strip()
    prov = entity.get("_provenance") or {}

    identity_ok = bool(name and dom and entity.get("verification_status") in ("VERIFIED", "OBSERVED", "INFERRED"))
    entity_identity = 1.0 if (name and dom and entity.get("verification_status") == "VERIFIED") else (0.65 if (name and dom) else 0.1)

    goal_tokens = {w.lower() for w in re.findall(r"[A-Za-z0-9]{3,}", goal or "") if w.lower() not in ("find", "list", "top", "best", "companies", "discover")}
    hay = f"{name} {desc} {entity.get('section') or ''} {entity.get('category') or ''}".lower()
    if goal_tokens:
        hits = sum(1 for tok in goal_tokens if tok in hay)
        goal_relevance = round(min(1.0, hits / max(1, min(len(goal_tokens), 3))), 3)
        relevance_ok = hits >= 1
    else:
        goal_relevance = 0.8
        relevance_ok = True

    evidence_strength = round(min(1.0, 0.35 * len(prov) + (0.3 if dom else 0.0)), 3)
    present_req = sum(1 for f in req if entity.get(f))
    completeness = round(present_req / max(1, len(req)), 3)
    freshness = 0.85 if entity.get("year") or prov else 0.5
    source_reliability = 0.9 if entity.get("verification_status") == "VERIFIED" else 0.6

    overall = round(
        (entity_identity + goal_relevance + evidence_strength + completeness + freshness + source_reliability) / 6.0,
        3,
    )
    failures: List[str] = []
    if not identity_ok:
        failures.append("IDENTITY_GATE_FAILED")
    if not relevance_ok:
        failures.append("RELEVANCE_GATE_FAILED")

    passed = identity_ok and relevance_ok and overall >= 0.55
    return QualityAssessment(
        entity_identity=entity_identity,
        goal_relevance=goal_relevance,
        evidence_strength=evidence_strength,
        completeness=completeness,
        freshness=freshness,
        source_reliability=source_reliability,
        identity_gate_passed=identity_ok,
        relevance_gate_passed=relevance_ok,
        overall_score=overall,
        passed=passed,
        failure_reasons=failures,
    )


def detect_evidence_gaps(entity: Dict[str, Any], required_fields: Optional[List[str]] = None) -> List[str]:
    """Identify missing or conflicting fields that require follow-up research."""
    req = required_fields or ["official_domain", "description", "locations"]
    gaps = [f for f in req if not entity.get(f)]
    if entity.get("conflicts"):
        gaps.append("conflicting_evidence")
    return gaps


class EvidenceGraph:
    """Lightweight in-memory / JSON-serializable evidence relationship graph (no DB required)."""

    def __init__(self) -> None:
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: List[Dict[str, str]] = []
        self._edge_keys: set[Tuple[str, str, str]] = set()

    def add_node(self, node_id: str, kind: str, data: Optional[Dict[str, Any]] = None) -> None:
        self.nodes[node_id] = {"id": node_id, "kind": kind, **(data or {})}

    def add_edge(self, src: str, rel: str, dst: str) -> None:
        k = (src, rel, dst)
        if k not in self._edge_keys:
            self._edge_keys.add(k)
            self.edges.append({"src": src, "rel": rel, "dst": dst})

    def to_dict(self) -> Dict[str, Any]:
        return {"nodes": list(self.nodes.values()), "edges": list(self.edges)}


class SourcePerformanceTracker:
    """Track per-source yield and reliability without silently altering security policies."""

    def __init__(self) -> None:
        self._stats: Dict[str, Dict[str, Any]] = {}

    def record(self, source: str, *, yielded: int, verified: int, elapsed_ms: float) -> None:
        s = self._stats.setdefault(source, {"calls": 0, "yielded": 0, "verified": 0, "total_ms": 0.0})
        s["calls"] += 1
        s["yielded"] += yielded
        s["verified"] += verified
        s["total_ms"] += elapsed_ms

    def snapshot(self) -> Dict[str, Any]:
        return {k: dict(v) for k, v in self._stats.items()}


def decompose_research_goal(goal: str) -> Dict[str, Any]:
    """Decompose a natural-language goal into sub-questions and distinct query angles."""
    clean = (goal or "").strip()
    tokens = [w for w in re.findall(r"[A-Za-z0-9\-]+", clean) if len(w) >= 3]
    core = " ".join(tokens[:8])
    return {
        "goal": clean,
        "sub_questions": [
            f"Which entities match '{core}'?",
            f"What are the official domains and verified details for '{core}'?",
        ],
        "query_angles": [
            core,
            f"{core} directory list",
            f"{core} official website",
        ],
    }


class AutonomousResearchRunner:
    """
    Bounded autonomous research loop:
    Decompose -> Concurrent Discovery -> Shared Evidence Store -> Quality Gates ->
    Gap Detection & Adaptive Strategy -> Stream Verified Results.
    """

    def __init__(
        self,
        *,
        discover_fn: Callable[[str], List[Dict[str, Any]]],
        enrich_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        fallback_fn: Optional[Callable[[str, List[str]], List[Dict[str, Any]]]] = None,
    ) -> None:
        self.discover_fn = discover_fn
        self.enrich_fn = enrich_fn
        self.fallback_fn = fallback_fn

    def run(
        self,
        goal: str,
        *,
        target_count: int = 10,
        required_fields: Optional[List[str]] = None,
        budget: Optional[ResearchBudget] = None,
        on_partial_result: Optional[Callable[[Dict[str, Any]], None]] = None,
        cancel_check: Optional[Callable[[], bool]] = None,
    ) -> Dict[str, Any]:
        eff_budget = budget or ResearchBudget(max_research_hops=3, max_concurrent_tasks=4)
        plan = decompose_research_goal(goal)
        graph = EvidenceGraph()
        tracker = SourcePerformanceTracker()
        candidates: List[Dict[str, Any]] = []
        verified_results: List[Dict[str, Any]] = []
        seen_verified: set[str] = set()
        strategies_used: List[str] = []
        termination = TerminationReason.PARTIAL_RESULTS

        queries = list(plan["query_angles"])
        for hop in range(max(1, eff_budget.max_research_hops)):
            if cancel_check and cancel_check():
                termination = TerminationReason.CANCELLED
                break
            try:
                eff_budget.check_time()
                eff_budget.consume_hop(1)
            except BudgetExhaustedError as exc:
                termination = (
                    TerminationReason.DEADLINE_EXCEEDED
                    if exc.dimension == "elapsed_time"
                    else TerminationReason.BUDGET_EXHAUSTED
                )
                break

            before_count = len(verified_results)
            hop_queries = queries if hop == 0 else [f"{q} companies" for q in queries[:2]]
            strategies_used.append(f"hop_{hop}_concurrent_discovery")

            with ThreadPoolExecutor(max_workers=max(1, min(4, eff_budget.max_concurrent_tasks))) as pool:
                futs = {pool.submit(self.discover_fn, q): q for q in hop_queries}
                for fut in as_completed(futs):
                    q = futs[fut]
                    t0 = time.perf_counter()
                    try:
                        eff_budget.consume_request(1)
                        items = fut.result() or []
                        candidates.extend(items)
                        tracker.record(q, yielded=len(items), verified=0, elapsed_ms=(time.perf_counter() - t0) * 1000)
                    except BudgetExhaustedError:
                        termination = TerminationReason.BUDGET_EXHAUSTED
                        break
                    except Exception:
                        tracker.record(q, yielded=0, verified=0, elapsed_ms=(time.perf_counter() - t0) * 1000)

            deduped = dedupe_canonical_entities(candidates)
            for ent in deduped:
                gaps = detect_evidence_gaps(ent, required_fields)
                if gaps and self.enrich_fn is not None:
                    try:
                        eff_budget.consume_request(1)
                        ent = self.enrich_fn(ent)
                    except BudgetExhaustedError:
                        termination = TerminationReason.BUDGET_EXHAUSTED
                        break
                    except Exception:
                        pass

                qa = evaluate_evidence_quality(ent, goal, required_fields=required_fields)
                ent["quality"] = qa.to_dict()
                key = str(ent.get("official_domain") or ent.get("name") or "").lower()
                if qa.passed and key and key not in seen_verified:
                    seen_verified.add(key)
                    verified_results.append(ent)
                    graph.add_node(f"entity:{key}", "entity", {"name": ent.get("name"), "domain": ent.get("official_domain")})
                    if on_partial_result is not None:
                        on_partial_result(ent)

            if len(verified_results) >= target_count:
                termination = TerminationReason.GOAL_SATISFIED
                break

            # Adaptive strategy: if no new verified entities in this hop, try fallback_fn once
            if len(verified_results) == before_count:
                if self.fallback_fn is not None and "adaptive_fallback" not in strategies_used:
                    strategies_used.append("adaptive_fallback")
                    extra = self.fallback_fn(goal, [e.get("name", "") for e in verified_results]) or []
                    candidates.extend(extra)
                else:
                    termination = TerminationReason.NO_PROGRESS
                    break

        return {
            "goal": goal,
            "plan": plan,
            "termination_reason": termination.value,
            "verified_results": verified_results[:target_count],
            "total_candidates": len(candidates),
            "strategies_used": strategies_used,
            "evidence_graph": graph.to_dict(),
            "source_performance": tracker.snapshot(),
            "budget": eff_budget.snapshot(),
        }


__all__ = [
    "AutonomousResearchRunner",
    "EvidenceGraph",
    "QualityAssessment",
    "SourcePerformanceTracker",
    "TerminationReason",
    "decompose_research_goal",
    "detect_evidence_gaps",
    "evaluate_evidence_quality",
]
