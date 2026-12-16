"""Unified execution router, progressive escalation, shared research budgets, and request deduplication."""

from __future__ import annotations

import asyncio
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Awaitable, Callable, Dict, List, Optional

from network_security import BudgetExhaustedError, CrawlTimeoutError


class ExecutionProfile(str, Enum):
    """Execution depth & cost profile for research and extraction."""

    FAST = "FAST"
    BALANCED = "BALANCED"
    DEEP = "DEEP"
    AGENTIC = "AGENTIC"
    AUTO = "AUTO"


class EscalationStage(str, Enum):
    """Progressive execution stages from cheapest deterministic to richest."""

    NATIVE_HTTP = "NATIVE_HTTP"
    DEEP_DETERMINISTIC = "DEEP_DETERMINISTIC"
    DYNAMIC_BROWSER = "DYNAMIC_BROWSER"
    AGENTIC_REASONING = "AGENTIC_REASONING"
    EXTERNAL_API_FALLBACK = "EXTERNAL_API_FALLBACK"


@dataclass
class ResearchBudget:
    """Thread-safe shared budget across all stages of a research job."""

    max_elapsed_seconds: float = 120.0
    max_requests: int = 100
    max_pages: int = 50
    max_concurrent_tasks: int = 16
    max_browser_actions: int = 40
    max_research_hops: int = 3
    max_llm_tokens: int = 0  # 0 = no LLM spending authorized by default
    max_external_api_calls: int = 0  # 0 = free-only by default
    max_cost_usd: float = 0.0
    discovery_budget_fraction: float = 0.55
    min_verification_requests: Optional[int] = None

    started_monotonic: float = field(default_factory=time.monotonic)
    used_requests: int = 0
    reserved_requests: int = 0
    actual_requests: int = 0
    rejected_requests: int = 0
    uncertain_requests: int = 0
    used_pages: int = 0
    used_browser_actions: int = 0
    used_research_hops: int = 0
    used_llm_tokens: int = 0
    used_external_api_calls: int = 0
    used_cost_usd: float = 0.0
    _reserved_cost_usd: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def __post_init__(self) -> None:
        try:
            frac = float(self.discovery_budget_fraction)
        except (TypeError, ValueError):
            frac = 0.55
        self.discovery_budget_fraction = min(0.85, max(0.20, frac))
        if self.min_verification_requests is not None:
            self.min_verification_requests = max(0, int(self.min_verification_requests))

    def allocate_discovery_verification(
        self,
        *,
        total_requests: Optional[int] = None,
        remaining_seconds: Optional[float] = None,
        target_results: int = 10,
        verify_websites: bool = True,
        discovery_fraction: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Compute initial soft discovery ceiling and protected verification request/deadline headroom."""
        eff_req = self.remaining_requests() if total_requests is None else total_requests
        eff_sec = self.remaining_seconds() if remaining_seconds is None else remaining_seconds
        eff_frac = self.discovery_budget_fraction if discovery_fraction is None else discovery_fraction
        return allocate_discovery_verification_budget(
            total_requests=eff_req,
            remaining_seconds=eff_sec,
            target_results=target_results,
            verify_websites=verify_websites,
            discovery_fraction=eff_frac,
            min_verification_requests=self.min_verification_requests,
        )

    def elapsed_seconds(self) -> float:
        return max(0.0, time.monotonic() - self.started_monotonic)

    def remaining_seconds(self) -> float:
        return max(0.0, self.max_elapsed_seconds - self.elapsed_seconds())

    def remaining_requests(self) -> int:
        with self._lock:
            return max(0, int(self.max_requests) - (self.used_requests + self.reserved_requests))

    def check_time(self) -> None:
        if self.elapsed_seconds() > self.max_elapsed_seconds:
            raise BudgetExhaustedError(
                "elapsed_time",
                f"{self.elapsed_seconds():.2f}s > {self.max_elapsed_seconds:.2f}s",
            )

    def reserve_request(self, count: int = 1, *, deadline_monotonic: Optional[float] = None) -> str:
        """Atomically reserve physical HTTP request allowance before dispatch."""
        n = int(count)
        with self._lock:
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                self.rejected_requests += max(0, n)
                raise CrawlTimeoutError("Operation exceeded overall deadline")
            try:
                self.check_time()
            except BudgetExhaustedError:
                self.rejected_requests += max(0, n)
                raise
            if self.max_requests <= 0 or (self.used_requests + self.reserved_requests + n > self.max_requests):
                self.rejected_requests += max(0, n)
                raise BudgetExhaustedError(
                    "requests",
                    f"{self.used_requests + self.reserved_requests + n} > {self.max_requests}",
                )
            self.reserved_requests += n
            return f"req_{self.used_requests + self.reserved_requests}"

    def settle_request(self, count: int = 1, *, outcome: str = "actual") -> None:
        """Finalize a reserved request slot as actual, uncertain, rejected, or release."""
        n = int(count)
        if n <= 0:
            return
        with self._lock:
            self.reserved_requests = max(0, self.reserved_requests - n)
            if outcome == "actual":
                self.actual_requests += n
                self.used_requests += n
            elif outcome == "uncertain":
                self.uncertain_requests += n
                self.used_requests += n
            elif outcome == "rejected":
                self.rejected_requests += n

    def record_rejected(self, count: int = 1) -> None:
        if count <= 0:
            return
        with self._lock:
            self.rejected_requests += int(count)

    def consume_request(self, count: int = 1) -> None:
        with self._lock:
            try:
                self.check_time()
            except BudgetExhaustedError:
                self.rejected_requests += max(0, int(count))
                raise
            if self.max_requests <= 0 or (self.used_requests + self.reserved_requests + count > self.max_requests):
                self.rejected_requests += max(0, int(count))
                raise BudgetExhaustedError(
                    "requests",
                    f"{self.used_requests + self.reserved_requests + count} > {self.max_requests}",
                )
            self.actual_requests += count
            self.used_requests += count

    def consume_page(self, count: int = 1) -> None:
        with self._lock:
            self.check_time()
            if self.used_pages + count > self.max_pages:
                raise BudgetExhaustedError("pages", f"{self.used_pages + count} > {self.max_pages}")
            self.used_pages += count

    def consume_browser_action(self, count: int = 1) -> None:
        with self._lock:
            self.check_time()
            if self.used_browser_actions + count > self.max_browser_actions:
                raise BudgetExhaustedError(
                    "browser_actions",
                    f"{self.used_browser_actions + count} > {self.max_browser_actions}",
                )
            self.used_browser_actions += count

    def consume_hop(self, count: int = 1) -> None:
        with self._lock:
            self.check_time()
            if self.used_research_hops + count > self.max_research_hops:
                raise BudgetExhaustedError(
                    "research_hops",
                    f"{self.used_research_hops + count} > {self.max_research_hops}",
                )
            self.used_research_hops += count

    def consume_llm_tokens(self, tokens: int) -> None:
        with self._lock:
            self.check_time()
            if self.used_llm_tokens + tokens > self.max_llm_tokens:
                raise BudgetExhaustedError(
                    "llm_tokens",
                    f"{self.used_llm_tokens + tokens} > {self.max_llm_tokens}",
                )
            self.used_llm_tokens += tokens

    def reserve_external_call(self, estimated_cost_usd: float = 0.0) -> str:
        """Reserve budget for an external API call before dispatch."""
        with self._lock:
            self.check_time()
            if self.used_external_api_calls + 1 > self.max_external_api_calls:
                raise BudgetExhaustedError(
                    "external_api_calls",
                    f"{self.used_external_api_calls + 1} > {self.max_external_api_calls}",
                )
            projected = self.used_cost_usd + self._reserved_cost_usd + max(0.0, estimated_cost_usd)
            if projected > self.max_cost_usd + 1e-9:
                raise BudgetExhaustedError("cost_usd", f"{projected:.4f} > {self.max_cost_usd:.4f}")
            self.used_external_api_calls += 1
            self._reserved_cost_usd += max(0.0, estimated_cost_usd)
            return f"res_{self.used_external_api_calls}"

    def settle_external_call(self, estimated_cost_usd: float, actual_cost_usd: float) -> None:
        with self._lock:
            self._reserved_cost_usd = max(0.0, self._reserved_cost_usd - max(0.0, estimated_cost_usd))
            self.used_cost_usd += max(0.0, actual_cost_usd)

    def can_afford_external(self, estimated_cost_usd: float = 0.0) -> bool:
        with self._lock:
            if self.elapsed_seconds() > self.max_elapsed_seconds:
                return False
            if self.used_external_api_calls + 1 > self.max_external_api_calls:
                return False
            projected = self.used_cost_usd + self._reserved_cost_usd + max(0.0, estimated_cost_usd)
            return projected <= self.max_cost_usd + 1e-9

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "elapsed_seconds": round(self.elapsed_seconds(), 4),
                "max_elapsed_seconds": self.max_elapsed_seconds,
                "used_requests": self.used_requests,
                "reserved_requests": self.reserved_requests,
                "actual_requests": self.actual_requests,
                "rejected_requests": self.rejected_requests,
                "uncertain_requests": self.uncertain_requests,
                "remaining_requests": max(0, int(self.max_requests) - (self.used_requests + self.reserved_requests)),
                "max_requests": self.max_requests,
                "used_pages": self.used_pages,
                "max_pages": self.max_pages,
                "used_browser_actions": self.used_browser_actions,
                "max_browser_actions": self.max_browser_actions,
                "used_research_hops": self.used_research_hops,
                "max_research_hops": self.max_research_hops,
                "used_llm_tokens": self.used_llm_tokens,
                "max_llm_tokens": self.max_llm_tokens,
                "used_external_api_calls": self.used_external_api_calls,
                "max_external_api_calls": self.max_external_api_calls,
                "used_cost_usd": round(self.used_cost_usd, 6),
                "max_cost_usd": self.max_cost_usd,
                "discovery_budget_fraction": self.discovery_budget_fraction,
            }


def allocate_discovery_verification_budget(
    *,
    total_requests: Optional[int],
    remaining_seconds: Optional[float],
    target_results: int = 10,
    verify_websites: bool = True,
    discovery_fraction: float = 0.55,
    min_verification_requests: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Compute initial adaptive discovery soft ceiling and protected verification headroom.
    Verification always retains non-zero request and deadline headroom when verify_websites=True
    and budget >= 2, preventing Phase 1 search/registries from starving candidate verification.
    """
    try:
        eff_frac = min(0.85, max(0.20, float(discovery_fraction)))
    except (TypeError, ValueError):
        eff_frac = 0.55

    if not verify_websites:
        return {
            "discovery_soft_requests": total_requests,
            "verification_protected_requests": 0,
            "discovery_soft_seconds": round(float(remaining_seconds), 3) if remaining_seconds is not None else None,
            "verification_reserve_seconds": 0.0,
            "discovery_fraction_applied": 1.0,
            "verify_websites": False,
        }

    if total_requests is None:
        disc_req: Optional[int] = None
        verify_prot = max(1, min(max(1, int(target_results)), int(min_verification_requests or target_results)))
        frac_applied = round(eff_frac, 4)
    elif int(total_requests) <= 0:
        disc_req = 0
        verify_prot = 0
        frac_applied = 0.0
    elif int(total_requests) == 1:
        disc_req = 1
        verify_prot = 0
        frac_applied = 1.0
    else:
        tot = int(total_requests)
        raw_disc = max(1, min(tot - 1, int(round(tot * eff_frac))))
        if min_verification_requests is not None:
            v_floor = max(1, min(tot - 1, int(min_verification_requests)))
            disc_req = max(1, min(raw_disc, tot - v_floor))
        else:
            disc_req = raw_disc
        verify_prot = max(0, tot - disc_req)
        frac_applied = round(disc_req / tot, 4)

    if remaining_seconds is None:
        disc_secs: Optional[float] = None
        ver_secs = 0.0
    else:
        rem_s = max(0.0, float(remaining_seconds))
        if rem_s <= 2.5:
            disc_secs = round(rem_s, 3)
            ver_secs = 0.0
        else:
            ver_secs = round(max(1.5, min(rem_s - 1.5, rem_s * (1.0 - eff_frac))), 3)
            disc_secs = round(max(1.5, rem_s - ver_secs), 3)

    return {
        "discovery_soft_requests": disc_req,
        "verification_protected_requests": verify_prot,
        "discovery_soft_seconds": disc_secs,
        "verification_reserve_seconds": ver_secs,
        "discovery_fraction_applied": frac_applied,
        "verify_websites": True,
    }


def rebalance_discovery_verification_budget(
    *,
    remaining_requests: Optional[int],
    remaining_seconds: float,
    verified_count: int,
    target_results: int,
    pending_direct_count: int,
    pending_unlinked_count: int,
    evidence_quality: float,
    verify_websites: bool,
    discovery_requests_spent: int,
    discovery_soft_requests: Optional[int],
    verification_reserve_seconds: float,
    raw_hits_count: int = 0,
    prior_discovery_waves: int = 1,
) -> Dict[str, Any]:
    """
    Dynamically redistribute remaining allowance between additional discovery and verification
    using candidate yield, evidence quality, remaining deadline, and pending verification demand.
    """
    needed = max(0, int(target_results) - int(verified_count))
    if needed == 0:
        return {
            "stop_acquisition": True,
            "stop_reason": "targets_satisfied",
            "allow_extra_discovery": False,
            "extra_discovery_requests": 0,
            "protected_verification_requests": 0,
            "reallocation_direction": "stop_acquisition",
        }
    if remaining_requests is not None and int(remaining_requests) <= 0:
        return {
            "stop_acquisition": True,
            "stop_reason": "budget_exhausted",
            "allow_extra_discovery": False,
            "extra_discovery_requests": 0,
            "protected_verification_requests": 0,
            "reallocation_direction": "stop_acquisition",
        }
    rem_s = max(0.0, float(remaining_seconds))
    if rem_s <= 1.0:
        return {
            "stop_acquisition": True,
            "stop_reason": "deadline_headroom_exhausted",
            "allow_extra_discovery": False,
            "extra_discovery_requests": 0,
            "protected_verification_requests": 0,
            "reallocation_direction": "stop_acquisition",
        }

    p_direct = max(0, int(pending_direct_count))
    p_unlinked = max(0, int(pending_unlinked_count))
    if verify_websites:
        pending_verify_need = min(needed + 1, p_direct) + min(needed, p_unlinked) * 3
    else:
        pending_verify_need = min(needed, p_unlinked) * 2

    rem_req_int = None if remaining_requests is None else max(0, int(remaining_requests))

    # Protect verification deadline/request headroom whenever usable candidates or mined names already await resolution
    if (p_direct > 0 or p_unlinked > 0) and rem_s <= max(2.5, float(verification_reserve_seconds)):
        return {
            "stop_acquisition": False,
            "stop_reason": None,
            "allow_extra_discovery": False,
            "extra_discovery_requests": 0,
            "protected_verification_requests": rem_req_int if rem_req_int is not None else pending_verify_need,
            "reallocation_direction": "discovery_to_verification",
        }

    if (
        (p_direct + p_unlinked) >= needed
        or (rem_req_int is not None and pending_verify_need >= rem_req_int and pending_verify_need > 0)
        or (float(evidence_quality) >= 0.5 and (p_direct + p_unlinked) > 0 and discovery_soft_requests is not None and discovery_requests_spent >= discovery_soft_requests)
    ):
        return {
            "stop_acquisition": False,
            "stop_reason": None,
            "allow_extra_discovery": False,
            "extra_discovery_requests": 0,
            "protected_verification_requests": rem_req_int if rem_req_int is not None else pending_verify_need,
            "reallocation_direction": "discovery_to_verification",
        }

    # Stop early when repeated discovery returned no actionable signals or single remaining request cannot fund verify
    if (
        prior_discovery_waves >= 2
        and raw_hits_count == 0
        and p_direct == 0
        and p_unlinked == 0
        and float(evidence_quality) <= 0.0
    ):
        return {
            "stop_acquisition": True,
            "stop_reason": "no_progress_unlikely",
            "allow_extra_discovery": False,
            "extra_discovery_requests": 0,
            "protected_verification_requests": 0,
            "reallocation_direction": "stop_acquisition",
        }

    if verify_websites and rem_req_int == 1 and pending_verify_need == 0 and raw_hits_count == 0:
        return {
            "stop_acquisition": True,
            "stop_reason": "insufficient_verification_budget",
            "allow_extra_discovery": False,
            "extra_discovery_requests": 0,
            "protected_verification_requests": 1,
            "reallocation_direction": "stop_acquisition",
        }

    # Low yield & spare allowance -> dynamically shift surplus verification reserve back into extra discovery
    future_verify_reserve = (
        min(needed, max(2, (rem_req_int // 3) if rem_req_int is not None else 2))
        if verify_websites
        else 0
    )
    if rem_req_int is not None and verify_websites:
        future_verify_reserve = min(max(1, rem_req_int - 1), future_verify_reserve) if rem_req_int >= 2 else 0
    protected = max(pending_verify_need, future_verify_reserve)

    if rem_req_int is not None:
        protected = min(rem_req_int, protected)
        extra_disc: Optional[int] = max(0, rem_req_int - protected)
    else:
        extra_disc = None

    min_time_for_more_disc = 3.5 if verify_websites else 2.0
    if (extra_disc is not None and (extra_disc <= 0 or (extra_disc == 1 and pending_verify_need > 0))) or rem_s <= min_time_for_more_disc:
        if pending_verify_need > 0:
            return {
                "stop_acquisition": False,
                "stop_reason": None,
                "allow_extra_discovery": False,
                "extra_discovery_requests": 0,
                "protected_verification_requests": rem_req_int if rem_req_int is not None else pending_verify_need,
                "reallocation_direction": "discovery_to_verification",
            }
        return {
            "stop_acquisition": True,
            "stop_reason": "insufficient_verification_headroom",
            "allow_extra_discovery": False,
            "extra_discovery_requests": 0,
            "protected_verification_requests": rem_req_int if rem_req_int is not None else 0,
            "reallocation_direction": "stop_acquisition",
        }

    return {
        "stop_acquisition": False,
        "stop_reason": None,
        "allow_extra_discovery": True,
        "extra_discovery_requests": extra_disc,
        "protected_verification_requests": protected,
        "reallocation_direction": "verification_to_discovery",
    }


class InFlightRequestDeduplicator:
    """Async single-flight coalescer so concurrent fetches for the same key share one execution."""

    def __init__(self) -> None:
        self._inflight: Dict[str, asyncio.Future[Any]] = {}
        self._stats = {"coalesced": 0, "executed": 0}

    async def run(self, key: str, coro_factory: Callable[[], Awaitable[Any]]) -> Any:
        existing = self._inflight.get(key)
        if existing is not None:
            self._stats["coalesced"] += 1
            return await existing
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Any] = loop.create_future()
        self._inflight[key] = fut
        self._stats["executed"] += 1
        try:
            res = await coro_factory()
            if not fut.done():
                fut.set_result(res)
            return res
        except BaseException as exc:
            if not fut.done():
                fut.set_exception(exc)
            raise
        finally:
            self._inflight.pop(key, None)

    @property
    def stats(self) -> Dict[str, int]:
        return dict(self._stats)


_PROFILE_STAGE_ORDER: Dict[ExecutionProfile, List[EscalationStage]] = {
    ExecutionProfile.FAST: [
        EscalationStage.NATIVE_HTTP,
    ],
    ExecutionProfile.BALANCED: [
        EscalationStage.NATIVE_HTTP,
        EscalationStage.DEEP_DETERMINISTIC,
    ],
    ExecutionProfile.DEEP: [
        EscalationStage.NATIVE_HTTP,
        EscalationStage.DEEP_DETERMINISTIC,
        EscalationStage.DYNAMIC_BROWSER,
    ],
    ExecutionProfile.AGENTIC: [
        EscalationStage.NATIVE_HTTP,
        EscalationStage.DEEP_DETERMINISTIC,
        EscalationStage.DYNAMIC_BROWSER,
        EscalationStage.AGENTIC_REASONING,
        EscalationStage.EXTERNAL_API_FALLBACK,
    ],
}


def resolve_execution_profile(
    profile: ExecutionProfile | str = ExecutionProfile.AUTO,
    *,
    has_dynamic_signals: bool = False,
    requires_multi_hop: bool = False,
    budget: Optional[ResearchBudget] = None,
) -> ExecutionProfile:
    """Resolve AUTO into a concrete ExecutionProfile based on task signals and budget."""
    p = profile if isinstance(profile, ExecutionProfile) else ExecutionProfile(str(profile).upper())
    if p != ExecutionProfile.AUTO:
        return p
    if requires_multi_hop and (budget is None or budget.max_research_hops >= 2):
        return ExecutionProfile.AGENTIC if (budget and budget.max_llm_tokens > 0) else ExecutionProfile.DEEP
    if has_dynamic_signals:
        return ExecutionProfile.DEEP
    return ExecutionProfile.BALANCED


class ExecutionRouter:
    """
    Progressive execution router:
    Native HTTP -> Deep deterministic -> Dynamic browser -> Agentic reasoning -> External API fallback.
    Escalates only when sufficiency_check(result) returns False and stage handler + budget allow.
    """

    def __init__(self, handlers: Optional[Dict[EscalationStage, Callable[[Dict[str, Any]], Any]]] = None) -> None:
        self._handlers: Dict[EscalationStage, Callable[[Dict[str, Any]], Any]] = dict(handlers or {})

    def register_stage(self, stage: EscalationStage, fn: Callable[[Dict[str, Any]], Any]) -> None:
        self._handlers[stage] = fn

    def execute(
        self,
        *,
        profile: ExecutionProfile | str = ExecutionProfile.AUTO,
        context: Optional[Dict[str, Any]] = None,
        sufficiency_check: Optional[Callable[[Any], bool]] = None,
        budget: Optional[ResearchBudget] = None,
        has_dynamic_signals: bool = False,
        requires_multi_hop: bool = False,
    ) -> Dict[str, Any]:
        eff_budget = budget or ResearchBudget()
        resolved = resolve_execution_profile(
            profile,
            has_dynamic_signals=has_dynamic_signals,
            requires_multi_hop=requires_multi_hop,
            budget=eff_budget,
        )
        stages = list(_PROFILE_STAGE_ORDER[resolved])
        ctx = dict(context or {})
        trace: List[Dict[str, Any]] = []
        last_result: Any = None
        sufficient = False

        for stage in stages:
            handler = self._handlers.get(stage)
            if handler is None:
                trace.append({"stage": stage.value, "status": "skipped_no_handler"})
                continue
            try:
                eff_budget.check_time()
                if stage == EscalationStage.EXTERNAL_API_FALLBACK and not eff_budget.can_afford_external():
                    trace.append({"stage": stage.value, "status": "skipped_budget"})
                    continue
                t0 = time.perf_counter()
                ctx["prior_result"] = last_result
                ctx["budget"] = eff_budget
                last_result = handler(ctx)
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
                sufficient = bool(sufficiency_check(last_result)) if sufficiency_check else (last_result is not None)
                trace.append({"stage": stage.value, "status": "ok", "sufficient": sufficient, "elapsed_ms": elapsed_ms})
                if sufficient:
                    break
            except BudgetExhaustedError as exc:
                trace.append({"stage": stage.value, "status": "budget_exhausted", "error": str(exc)})
                break
            except Exception as exc:
                trace.append({"stage": stage.value, "status": "error", "error": f"{type(exc).__name__}: {exc}"})

        return {
            "requested_profile": profile.value if isinstance(profile, ExecutionProfile) else str(profile).upper(),
            "resolved_profile": resolved.value,
            "sufficient": sufficient,
            "result": last_result,
            "trace": trace,
            "budget": eff_budget.snapshot(),
        }


__all__ = [
    "BudgetExhaustedError",
    "EscalationStage",
    "ExecutionProfile",
    "ExecutionRouter",
    "InFlightRequestDeduplicator",
    "ResearchBudget",
    "resolve_execution_profile",
]
