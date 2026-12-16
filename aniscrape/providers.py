"""Service-agnostic optional API fallback: provider registry, declarative REST adapters, health/circuit-breaker, cost reservations, and credential safety."""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Protocol, runtime_checkable

from aniscrape.net_pool import BoundedTTLCache
from aniscrape.router import BudgetExhaustedError, ResearchBudget
from network_security import NetworkPolicy, validate_url_and_resolve


class ProviderCapability(str, Enum):
    SEARCH = "SEARCH"
    FETCH = "FETCH"
    RENDER = "RENDER"
    CRAWL = "CRAWL"
    EXTRACT = "EXTRACT"
    RESEARCH = "RESEARCH"
    LLM_REASONING = "LLM_REASONING"
    DOCUMENT_PARSE = "DOCUMENT_PARSE"


class ProviderPolicy(str, Enum):
    FREE_ONLY = "FREE_ONLY"
    FREE_FIRST = "FREE_FIRST"
    HYBRID = "HYBRID"
    EXTERNAL_ONLY = "EXTERNAL_ONLY"
    CUSTOM_PRIORITY = "CUSTOM_PRIORITY"


def _resolve_dot_path(obj: Any, path: str) -> Any:
    if not path:
        return obj
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


@dataclass
class RestProviderConfig:
    """Declarative configuration for any external or self-hosted REST API provider."""

    name: str
    base_url: str
    endpoint: str
    capabilities: List[ProviderCapability]
    http_method: str = "POST"
    auth_strategy: str = "bearer"  # bearer, header, query, none
    auth_header_name: str = "Authorization"
    auth_query_param: str = "api_key"
    api_key_env: Optional[str] = None
    request_mapping: Dict[str, str] = field(default_factory=lambda: {"query": "query"})
    response_items_path: str = "results"
    response_field_map: Dict[str, str] = field(default_factory=lambda: {"title": "title", "url": "url", "snippet": "snippet"})
    timeout_s: float = 15.0
    max_retries: int = 1
    cost_per_call_usd: float = 0.0
    priority: int = 100
    is_paid: bool = True


@runtime_checkable
class ProviderAdapterProtocol(Protocol):
    name: str
    capabilities: List[ProviderCapability]
    is_paid: bool
    cost_per_call_usd: float

    def is_configured(self) -> bool:
        ...

    def execute(self, capability: ProviderCapability, payload: Dict[str, Any], *, policy: Optional[NetworkPolicy] = None) -> Dict[str, Any]:
        ...


class DeclarativeRestProvider:
    """Generic REST provider adapter driven by RestProviderConfig with credential & SSRF protection."""

    def __init__(self, config: RestProviderConfig) -> None:
        self.config = config
        self.name = config.name
        self.capabilities = list(config.capabilities)
        self.is_paid = config.is_paid
        self.cost_per_call_usd = float(config.cost_per_call_usd)

    def _get_secret(self) -> Optional[str]:
        if not self.config.api_key_env:
            return None
        val = os.environ.get(self.config.api_key_env, "").strip()
        return val or None

    def is_configured(self) -> bool:
        if self.config.auth_strategy == "none" or not self.config.api_key_env:
            return True
        return self._get_secret() is not None

    def execute(
        self,
        capability: ProviderCapability,
        payload: Dict[str, Any],
        *,
        policy: Optional[NetworkPolicy] = None,
    ) -> Dict[str, Any]:
        if capability not in self.capabilities:
            raise ValueError(f"Provider {self.name} does not support {capability.value}")

        full_url = urllib.parse.urljoin(self.config.base_url.rstrip("/") + "/", self.config.endpoint.lstrip("/"))
        eff_policy = policy or NetworkPolicy()
        # Validate endpoint against SSRF/TLS policy before sending any credentials
        validate_url_and_resolve(full_url, policy=eff_policy, resolve_dns=True)

        secret = self._get_secret()
        if self.config.auth_strategy != "none" and self.config.api_key_env and not secret:
            raise PermissionError(f"Missing credential env var: {self.config.api_key_env}")

        headers: Dict[str, str] = {"Content-Type": "application/json", "Accept": "application/json"}
        if secret:
            if self.config.auth_strategy == "bearer":
                headers[self.config.auth_header_name] = f"Bearer {secret}"
            elif self.config.auth_strategy == "header":
                headers[self.config.auth_header_name] = secret
            elif self.config.auth_strategy == "query":
                sep = "&" if "?" in full_url else "?"
                full_url = f"{full_url}{sep}{urllib.parse.urlencode({self.config.auth_query_param: secret})}"

        mapped_body: Dict[str, Any] = {}
        for dst_k, src_k in self.config.request_mapping.items():
            if src_k in payload:
                mapped_body[dst_k] = payload[src_k]

        method = self.config.http_method.upper()
        req_data: Optional[bytes] = None
        if method == "GET":
            if mapped_body:
                sep = "&" if "?" in full_url else "?"
                full_url = f"{full_url}{sep}{urllib.parse.urlencode(mapped_body)}"
        else:
            req_data = json.dumps(mapped_body).encode("utf-8")

        req = urllib.request.Request(full_url, data=req_data, headers=headers, method=method)
        eff_timeout = policy.effective_timeout(self.config.timeout_s) if policy is not None else self.config.timeout_s
        if policy is not None:
            policy.reserve_request(1)
        settled = False
        try:
            with urllib.request.urlopen(req, timeout=eff_timeout) as resp:
                raw = resp.read(2_000_000)
                parsed = json.loads(raw.decode("utf-8", errors="ignore"))
            if policy is not None:
                policy.settle_request(1, outcome="actual")
                settled = True
        except urllib.error.HTTPError as exc:
            if policy is not None and not settled:
                policy.settle_request(1, outcome="actual")
                settled = True
            # Redact secret from any error text
            msg = f"HTTP {exc.code} from {self.name}"
            raise RuntimeError(msg) from None
        except Exception:
            if policy is not None and not settled:
                policy.settle_request(1, outcome="uncertain")
            raise

        raw_items = _resolve_dot_path(parsed, self.config.response_items_path)
        if not isinstance(raw_items, list):
            raw_items = [parsed] if isinstance(parsed, dict) else []

        normalized: List[Dict[str, Any]] = []
        for it in raw_items:
            if not isinstance(it, dict):
                continue
            row: Dict[str, Any] = {"provider": self.name, "is_untrusted_web_content": True, "verification_status": "UNVERIFIED"}
            for norm_k, src_path in self.config.response_field_map.items():
                row[norm_k] = _resolve_dot_path(it, src_path)
            normalized.append(row)

        return {"provider": self.name, "capability": capability.value, "items": normalized, "raw_count": len(normalized)}


def builtin_provider_presets() -> Dict[str, RestProviderConfig]:
    """Optional declarative presets (inactive unless caller supplies the matching API key env var)."""
    return {
        "firecrawl": RestProviderConfig(
            name="firecrawl",
            base_url="https://api.firecrawl.dev",
            endpoint="/v2/extract",
            capabilities=[ProviderCapability.EXTRACT, ProviderCapability.CRAWL, ProviderCapability.FETCH],
            api_key_env="FIRECRAWL_API_KEY",
            request_mapping={"prompt": "prompt", "urls": "urls", "schema": "schema"},
            response_items_path="data",
            cost_per_call_usd=0.01,
        ),
        "tinyfish": RestProviderConfig(
            name="tinyfish",
            base_url="https://agent.tinyfish.ai",
            endpoint="/v1/search",
            http_method="GET",
            capabilities=[ProviderCapability.SEARCH, ProviderCapability.FETCH, ProviderCapability.RESEARCH],
            api_key_env="TINYFISH_API_KEY",
            request_mapping={"query": "query", "purpose": "purpose"},
            response_items_path="results",
            cost_per_call_usd=0.0,
            is_paid=False,
        ),
        "brave_search": RestProviderConfig(
            name="brave_search",
            base_url="https://api.search.brave.com",
            endpoint="/res/v1/web/search",
            http_method="GET",
            capabilities=[ProviderCapability.SEARCH],
            auth_strategy="header",
            auth_header_name="X-Subscription-Token",
            api_key_env="BRAVE_API_KEY",
            request_mapping={"q": "query"},
            response_items_path="web.results",
            response_field_map={"title": "title", "url": "url", "snippet": "description"},
            cost_per_call_usd=0.005,
        ),
        "openai_compatible": RestProviderConfig(
            name="openai_compatible",
            base_url=os.environ.get("ANISCRAPE_LLM_BASE_URL", "http://127.0.0.1:11434"),
            endpoint="/v1/chat/completions",
            capabilities=[ProviderCapability.LLM_REASONING],
            auth_strategy="bearer",
            api_key_env="ANISCRAPE_LLM_API_KEY",
            request_mapping={"model": "model", "messages": "messages"},
            response_items_path="choices",
            response_field_map={"content": "message.content"},
            cost_per_call_usd=0.002,
        ),
    }


class ProviderRegistry:
    """
    Service-agnostic provider registry with health tracking, circuit breaker,
    provider-specific caching, and pre-dispatch budget enforcement.
    """

    def __init__(self, *, cache_ttl_s: float = 300.0) -> None:
        self._adapters: Dict[str, ProviderAdapterProtocol] = {}
        self._health: Dict[str, Dict[str, Any]] = {}
        self._cache = BoundedTTLCache(max_entries=256, ttl_seconds=cache_ttl_s)

    def register(self, adapter: ProviderAdapterProtocol, *, trusted_registration: bool = True) -> None:
        if not trusted_registration:
            raise PermissionError("Website-controlled provider registration is prohibited")
        self._adapters[adapter.name] = adapter
        self._health.setdefault(adapter.name, {"failures": 0, "cooldown_until": 0.0, "successes": 0})

    def list_capabilities(self) -> Dict[str, List[str]]:
        return {name: [c.value for c in ad.capabilities] for name, ad in self._adapters.items()}

    def _is_healthy(self, name: str) -> bool:
        h = self._health.get(name, {})
        return time.monotonic() >= float(h.get("cooldown_until", 0.0))

    def _record_success(self, name: str) -> None:
        h = self._health.setdefault(name, {"failures": 0, "cooldown_until": 0.0, "successes": 0})
        h["failures"] = 0
        h["cooldown_until"] = 0.0
        h["successes"] += 1

    def _record_failure(self, name: str) -> None:
        h = self._health.setdefault(name, {"failures": 0, "cooldown_until": 0.0, "successes": 0})
        h["failures"] += 1
        # Circuit-breaker exponential cooldown
        backoff = min(60.0, 2.0 ** min(h["failures"], 5))
        h["cooldown_until"] = time.monotonic() + backoff

    def dispatch(
        self,
        capability: ProviderCapability,
        payload: Dict[str, Any],
        *,
        policy_mode: ProviderPolicy = ProviderPolicy.FREE_FIRST,
        budget: Optional[ResearchBudget] = None,
        network_policy: Optional[NetworkPolicy] = None,
        priority_order: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        if policy_mode == ProviderPolicy.FREE_ONLY:
            eligible = [ad for ad in self._adapters.values() if capability in ad.capabilities and not ad.is_paid]
        else:
            eligible = [ad for ad in self._adapters.values() if capability in ad.capabilities]

        if priority_order:
            order_map = {n: i for i, n in enumerate(priority_order)}
            eligible.sort(key=lambda a: order_map.get(a.name, 999))
        elif policy_mode == ProviderPolicy.FREE_FIRST:
            eligible.sort(key=lambda a: (1 if a.is_paid else 0, a.cost_per_call_usd))

        cache_key = f"{capability.value}|{hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()}"
        cached = self._cache.get(cache_key)
        if cached is not None:
            return {**cached, "from_cache": True}

        errors: List[str] = []
        for ad in eligible:
            if not ad.is_configured() or not self._is_healthy(ad.name):
                continue
            if ad.is_paid and budget is not None:
                if not budget.can_afford_external(ad.cost_per_call_usd):
                    errors.append(f"{ad.name}:budget_exhausted")
                    continue
                budget.reserve_external_call(ad.cost_per_call_usd)
            try:
                res = ad.execute(capability, payload, policy=network_policy)
                if ad.is_paid and budget is not None:
                    budget.settle_external_call(ad.cost_per_call_usd, ad.cost_per_call_usd)
                self._record_success(ad.name)
                self._cache.set(cache_key, res)
                return res
            except Exception as exc:
                if ad.is_paid and budget is not None:
                    budget.settle_external_call(ad.cost_per_call_usd, 0.0)
                self._record_failure(ad.name)
                errors.append(f"{ad.name}:{type(exc).__name__}")

        return {"provider": None, "capability": capability.value, "items": [], "errors": errors}


__all__ = [
    "DeclarativeRestProvider",
    "ProviderAdapterProtocol",
    "ProviderCapability",
    "ProviderPolicy",
    "ProviderRegistry",
    "RestProviderConfig",
    "builtin_provider_presets",
]
