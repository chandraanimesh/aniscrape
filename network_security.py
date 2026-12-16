"""Centralized SSRF, DNS-rebinding-safe IP pinning, verified TLS, robots.txt, and bounded HTTP fetch policy."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
import urllib.parse
import urllib.robotparser
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple


class NetworkSecurityError(Exception):
    """Base error for Aniscrape network boundary violations or transport failures."""


class UnsafeTargetError(NetworkSecurityError):
    """Raised when a URL, hostname, resolved IP, or redirect violates network policy."""


class RobotsDisallowedError(NetworkSecurityError):
    """Raised when robots.txt prohibits crawling the requested URL."""


class ResponseLimitError(NetworkSecurityError):
    """Raised when a response or crawl exceeds byte limits (raw or decompressed)."""


class CrawlCancelledError(NetworkSecurityError):
    """Raised when a cooperative cancellation event is triggered."""


class CrawlTimeoutError(NetworkSecurityError):
    """Raised when an operation exceeds its overall deadline or socket timeout."""


class CrawlHTTPError(NetworkSecurityError):
    """Raised when an HTTP fetch fails with an error status code (e.g. 4xx/5xx)."""

    def __init__(self, status_code: int, message: str, url: str):
        super().__init__(message)
        self.status_code = status_code
        self.url = url


class BudgetExhaustedError(NetworkSecurityError, RuntimeError):
    """Raised when a shared physical request, byte, or time budget is exhausted."""

    def __init__(self, dimension: str = "requests", detail: str = "") -> None:
        msg = f"Research budget exhausted ({dimension}): {detail}" if detail else f"Research budget exhausted ({dimension})"
        super().__init__(msg)
        self.dimension = dimension


BLOCKED_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "instance-data",
    "metadata",
    "metadata.google.internal",
    "metadata.azure.internal",
})

BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
)

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


@dataclass
class FetchResponse:
    """Normalized HTTP response returned by bounded IP-pinned transport."""

    body: bytes
    final_url: str
    status_code: int
    headers: Dict[str, str] = field(default_factory=dict)
    content_type: str = ""
    etag: Optional[str] = None
    last_modified: Optional[str] = None
    content_hash: str = ""
    pinned_ip: Optional[str] = None
    redirects_followed: int = 0
    raw_bytes: int = 0
    not_modified: bool = False
    from_cache: bool = False


@dataclass
class ByteBudget:
    """Thread-safe cumulative byte counter across multi-page crawls."""

    max_total_bytes: int = 20_000_000
    used_bytes: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def consume(self, count: int) -> None:
        if count <= 0:
            return
        with self._lock:
            if self.used_bytes + count > self.max_total_bytes:
                raise ResponseLimitError(
                    f"Cumulative crawl byte limit exceeded ({self.used_bytes + count} > {self.max_total_bytes})"
                )
            self.used_bytes += count


@dataclass
class NetworkPolicy:
    """Strict SSRF, TLS, size, timeout, retry, and cancellation policy."""

    max_redirects: int = 5
    connect_timeout: float = 8.0
    read_timeout: float = 12.0
    max_response_bytes: int = 2_000_000
    max_decompressed_bytes: int = 4_000_000
    max_total_bytes: int = 20_000_000
    max_retries: int = 1
    respect_robots: bool = True
    user_agent: str = "Aniscrape/2.4 (+https://aniscrape.local)"
    allow_private_targets: bool = False
    cancel_event: Optional[threading.Event] = None
    deadline_monotonic: Optional[float] = None
    dns_resolver: Optional[Callable[[str, int], Sequence[str]]] = None
    transport: Optional[Callable[..., FetchResponse]] = None
    ssl_context: Optional[ssl.SSLContext] = None
    byte_budget: Optional[ByteBudget] = None
    max_requests: Optional[int] = None
    request_budget: Optional[Any] = None
    connection_pool: Optional[Any] = None
    response_cache: Optional[Any] = None
    rate_limiter: Optional[Any] = None
    metrics: Dict[str, int] = field(
        default_factory=lambda: {
            "requests_made": 0,
            "actual_requests": 0,
            "reserved_requests": 0,
            "rejected_requests": 0,
            "uncertain_requests": 0,
            "cache_hits": 0,
        }
    )
    _provider_metrics: Dict[str, Dict[str, Any]] = field(default_factory=dict, repr=False, compare=False)
    _parent_policy: Optional["NetworkPolicy"] = field(default=None, repr=False, compare=False)
    _parent_cancel_events: Tuple[Any, ...] = field(default=(), repr=False, compare=False)
    _stats_lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def record_request(self, *, from_cache: bool = False) -> None:
        with self._stats_lock:
            if from_cache:
                self.metrics["cache_hits"] = self.metrics.get("cache_hits", 0) + 1
            else:
                self.metrics["actual_requests"] = self.metrics.get("actual_requests", 0) + 1
                self.metrics["requests_made"] = self.metrics.get("requests_made", 0) + 1
        if self._parent_policy is not None:
            self._parent_policy.record_request(from_cache=from_cache)

    def record_rejected(self, count: int = 1) -> None:
        if count <= 0:
            return
        with self._stats_lock:
            self.metrics["rejected_requests"] = self.metrics.get("rejected_requests", 0) + count
        if self._parent_policy is not None:
            self._parent_policy.record_rejected(count)
        elif self.request_budget is not None and hasattr(self.request_budget, "record_rejected"):
            self.request_budget.record_rejected(count)

    def remaining_requests(self) -> Optional[int]:
        """Return tightest remaining physical request allowance across child, parent, and attached budget."""
        caps: List[int] = []
        if self.max_requests is not None:
            with self._stats_lock:
                used = self.metrics.get("requests_made", 0) + self.metrics.get("reserved_requests", 0)
                caps.append(max(0, int(self.max_requests) - used))
        if self._parent_policy is not None:
            p_rem = self._parent_policy.remaining_requests()
            if p_rem is not None:
                caps.append(max(0, int(p_rem)))
        elif self.request_budget is not None and hasattr(self.request_budget, "remaining_requests"):
            caps.append(max(0, int(self.request_budget.remaining_requests())))
        return min(caps) if caps else None

    def reserve_request(self, count: int = 1) -> int:
        """Atomically reserve physical request slot(s) before network dispatch, conserving parent + local caps."""
        self.check_cancelled_or_expired()
        n = int(count)
        if n <= 0:
            return 0
        upstream_reserved = False
        if self._parent_policy is not None:
            self._parent_policy.reserve_request(n)
            upstream_reserved = True
        elif self.request_budget is not None:
            try:
                if hasattr(self.request_budget, "reserve_request"):
                    self.request_budget.reserve_request(n, deadline_monotonic=self.deadline_monotonic)
                else:
                    self.request_budget.consume_request(n)
                upstream_reserved = True
            except Exception as exc:
                if isinstance(exc, BudgetExhaustedError) or type(exc).__name__ == "BudgetExhaustedError":
                    with self._stats_lock:
                        self.metrics["rejected_requests"] = self.metrics.get("rejected_requests", 0) + n
                raise
        with self._stats_lock:
            if self.max_requests is not None:
                used = self.metrics.get("requests_made", 0) + self.metrics.get("reserved_requests", 0)
                if int(self.max_requests) <= 0 or used + n > int(self.max_requests):
                    self.metrics["rejected_requests"] = self.metrics.get("rejected_requests", 0) + n
                    if upstream_reserved:
                        if self._parent_policy is not None:
                            self._parent_policy.settle_request(n, outcome="release")
                            self._parent_policy.record_rejected(n)
                        elif self.request_budget is not None:
                            if hasattr(self.request_budget, "settle_request"):
                                self.request_budget.settle_request(n, outcome="release")
                            if hasattr(self.request_budget, "record_rejected"):
                                self.request_budget.record_rejected(n)
                    raise BudgetExhaustedError("requests", f"{used + n} > {int(self.max_requests)}")
            self.metrics["reserved_requests"] = self.metrics.get("reserved_requests", 0) + n
        return n

    def settle_request(self, count: int = 1, *, outcome: str = "actual") -> None:
        """Settle a previously reserved physical request slot as actual, uncertain, rejected, or release."""
        n = int(count)
        if n <= 0:
            return
        with self._stats_lock:
            self.metrics["reserved_requests"] = max(0, self.metrics.get("reserved_requests", 0) - n)
            if outcome == "actual":
                self.metrics["actual_requests"] = self.metrics.get("actual_requests", 0) + n
                self.metrics["requests_made"] = self.metrics.get("requests_made", 0) + n
            elif outcome == "uncertain":
                self.metrics["uncertain_requests"] = self.metrics.get("uncertain_requests", 0) + n
                self.metrics["requests_made"] = self.metrics.get("requests_made", 0) + n
            elif outcome == "rejected":
                self.metrics["rejected_requests"] = self.metrics.get("rejected_requests", 0) + n
        if self._parent_policy is not None:
            self._parent_policy.settle_request(n, outcome=outcome)
        elif self.request_budget is not None and hasattr(self.request_budget, "settle_request"):
            self.request_budget.settle_request(n, outcome=outcome)

    def record_provider_call(
        self,
        provider: str,
        *,
        ok: bool,
        paid: bool = False,
        result_count: int = 0,
        error: Optional[str] = None,
    ) -> None:
        """Record invocation-scoped search provider call without global bleed."""
        with self._stats_lock:
            st = self._provider_metrics.setdefault(
                provider,
                {"calls": 0, "success_count": 0, "failure_count": 0, "paid": bool(paid), "results": 0},
            )
            st["calls"] += 1
            st["paid"] = bool(paid)
            if ok:
                st["success_count"] += 1
                st["results"] += int(result_count)
            else:
                st["failure_count"] += 1
                if error:
                    st["last_error"] = str(error)[:160]
        if self._parent_policy is not None:
            self._parent_policy.record_provider_call(
                provider, ok=ok, paid=paid, result_count=result_count, error=error
            )

    def provider_stats(self) -> Dict[str, Dict[str, Any]]:
        with self._stats_lock:
            return {k: dict(v) for k, v in self._provider_metrics.items()}

    def stats(self) -> Dict[str, Any]:
        with self._stats_lock:
            max_req = self.max_requests
            if max_req is None and self.request_budget is not None:
                max_req = getattr(self.request_budget, "max_requests", None)
            out: Dict[str, Any] = {
                "requests_made": self.metrics.get("requests_made", 0),
                "actual_requests": self.metrics.get("actual_requests", 0),
                "reserved_requests": self.metrics.get("reserved_requests", 0),
                "rejected_requests": self.metrics.get("rejected_requests", 0),
                "uncertain_requests": self.metrics.get("uncertain_requests", 0),
                "cache_hits": self.metrics.get("cache_hits", 0),
                "bytes_downloaded": self.byte_budget.used_bytes if self.byte_budget is not None else 0,
                "max_requests": max_req,
            }
        rem = self.remaining_requests()
        if rem is not None:
            out["remaining_requests"] = rem
        return out

    def child(self, **overrides: Any) -> "NetworkPolicy":
        """Create a sub-policy conserving parent/global allowance alongside optional child-local max_requests."""
        parent_dl = self.deadline_monotonic
        child_dl = overrides.pop("deadline_monotonic", parent_dl)
        if parent_dl is not None and child_dl is not None:
            eff_dl: Optional[float] = min(parent_dl, child_dl)
        else:
            eff_dl = child_dl if child_dl is not None else parent_dl
        has_local_cap = "max_requests" in overrides and overrides["max_requests"] is not None
        explicit_max_req = overrides.pop("max_requests", self.max_requests)
        explicit_req_budget = overrides.pop("request_budget", self.request_budget)
        if has_local_cap:
            eff_max_req: Optional[int] = max(0, int(explicit_max_req))
            kw_metrics: Dict[str, int] = {
                "requests_made": 0,
                "actual_requests": 0,
                "reserved_requests": 0,
                "rejected_requests": 0,
                "uncertain_requests": 0,
                "cache_hits": 0,
            }
            kw_prov: Dict[str, Dict[str, Any]] = {}
            kw_lock = threading.Lock()
            kw_parent: Optional["NetworkPolicy"] = self
            kw_req_budget = None
        else:
            eff_max_req = explicit_max_req
            kw_metrics = self.metrics
            kw_prov = self._provider_metrics
            kw_lock = self._stats_lock
            kw_parent = self._parent_policy
            kw_req_budget = explicit_req_budget
        anc_cancels = list(self._parent_cancel_events)
        if self.cancel_event is not None and self.cancel_event not in anc_cancels:
            anc_cancels.append(self.cancel_event)
        kw: Dict[str, Any] = {
            "max_redirects": overrides.pop("max_redirects", self.max_redirects),
            "connect_timeout": overrides.pop("connect_timeout", self.connect_timeout),
            "read_timeout": overrides.pop("read_timeout", self.read_timeout),
            "max_response_bytes": overrides.pop("max_response_bytes", self.max_response_bytes),
            "max_decompressed_bytes": overrides.pop("max_decompressed_bytes", self.max_decompressed_bytes),
            "max_total_bytes": overrides.pop("max_total_bytes", self.max_total_bytes),
            "max_retries": overrides.pop("max_retries", self.max_retries),
            "respect_robots": overrides.pop("respect_robots", self.respect_robots),
            "user_agent": overrides.pop("user_agent", self.user_agent),
            "allow_private_targets": overrides.pop("allow_private_targets", self.allow_private_targets),
            "cancel_event": overrides.pop("cancel_event", self.cancel_event),
            "deadline_monotonic": eff_dl,
            "dns_resolver": overrides.pop("dns_resolver", self.dns_resolver),
            "transport": overrides.pop("transport", self.transport),
            "ssl_context": overrides.pop("ssl_context", self.ssl_context),
            "byte_budget": overrides.pop("byte_budget", self.ensure_budget()),
            "max_requests": eff_max_req,
            "request_budget": kw_req_budget,
            "connection_pool": overrides.pop("connection_pool", self.connection_pool),
            "response_cache": overrides.pop("response_cache", self.response_cache),
            "rate_limiter": overrides.pop("rate_limiter", self.rate_limiter),
            "metrics": kw_metrics,
            "_provider_metrics": kw_prov,
            "_parent_policy": kw_parent,
            "_parent_cancel_events": tuple(anc_cancels),
            "_stats_lock": kw_lock,
        }
        kw.update(overrides)
        return NetworkPolicy(**kw)

    def ensure_budget(self) -> ByteBudget:
        if self.byte_budget is None:
            self.byte_budget = ByteBudget(max_total_bytes=self.max_total_bytes)
        return self.byte_budget

    def check_cancelled_or_expired(self) -> None:
        if self.cancel_event is not None and self.cancel_event.is_set():
            raise CrawlCancelledError("Operation cancelled via cooperative cancel_event")
        for anc_ev in self._parent_cancel_events:
            if anc_ev is not None and anc_ev.is_set():
                raise CrawlCancelledError("Operation cancelled via ancestor cancel_event")
        if self.deadline_monotonic is not None and time.monotonic() >= self.deadline_monotonic:
            raise CrawlTimeoutError("Operation exceeded overall deadline")

    def effective_timeout(self, base_timeout: float) -> float:
        self.check_cancelled_or_expired()
        if self.deadline_monotonic is None:
            return max(0.05, float(base_timeout))
        remaining = self.deadline_monotonic - time.monotonic()
        if remaining <= 0:
            raise CrawlTimeoutError("Operation exceeded overall deadline")
        return max(0.05, min(float(base_timeout), remaining))


def is_public_ip_address(ip_str: str) -> bool:
    """Return True iff the literal IP (after IPv4-mapped IPv6 unwrapping) is strictly public/global."""
    cleaned = (ip_str or "").strip().split("%", 1)[0]
    if not cleaned:
        return False
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False
    return bool(ip_obj.is_global)


def _resolve_ips(host: str, port: int, policy: NetworkPolicy) -> List[str]:
    if policy.dns_resolver is not None:
        raw_ips = list(policy.dns_resolver(host, port))
        ips = [str(ip).strip() for ip in raw_ips if str(ip).strip()]
        if not ips:
            raise UnsafeTargetError(f"DNS resolution returned no addresses for {host}")
        return list(dict.fromkeys(ips))

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise UnsafeTargetError(f"DNS resolution failed for {host}: {exc}") from exc

    ips = [info[4][0] for info in infos if info and len(info) >= 5 and info[4]]
    unique_ips = list(dict.fromkeys(str(ip) for ip in ips if ip))
    if not unique_ips:
        raise UnsafeTargetError(f"DNS resolution returned no addresses for {host}")
    return unique_ips


def validate_url_and_resolve(
    url: str,
    *,
    policy: Optional[NetworkPolicy] = None,
    resolve_dns: bool = True,
    allow_private: bool = False,
) -> Tuple[urllib.parse.SplitResult, List[str]]:
    """Validate URL syntax, reject unsafe hostnames/credentials, resolve DNS once, and validate all IPs."""
    eff_policy = policy or NetworkPolicy(allow_private_targets=allow_private)
    allow_private_effective = bool(eff_policy.allow_private_targets or allow_private)

    if not url or not isinstance(url, str):
        raise UnsafeTargetError("Empty or non-string URL")
    stripped = url.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in stripped):
        raise UnsafeTargetError("URL contains control characters")

    try:
        parsed = urllib.parse.urlsplit(stripped)
    except Exception as exc:
        raise UnsafeTargetError(f"Malformed URL: {exc}") from exc

    if parsed.scheme.lower() not in ("http", "https"):
        raise UnsafeTargetError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise UnsafeTargetError("URL must not contain embedded userinfo credentials")

    hostname = (parsed.hostname or "").strip().rstrip(".").lower()
    if not hostname or any(ch.isspace() for ch in hostname):
        raise UnsafeTargetError("URL host is empty or malformed")

    try:
        port = parsed.port
    except ValueError as exc:
        raise UnsafeTargetError(f"Invalid URL port: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise UnsafeTargetError(f"Port out of range: {port}")

    if not allow_private_effective:
        if hostname in BLOCKED_HOSTNAMES or hostname.endswith(BLOCKED_HOST_SUFFIXES):
            raise UnsafeTargetError(f"Blocked local or metadata hostname: {hostname}")

    effective_port = port or (443 if parsed.scheme.lower() == "https" else 80)

    # Check literal IP before attempting DNS resolution
    literal_check = hostname
    try:
        ipaddress.ip_address(literal_check.split("%", 1)[0])
        is_literal = True
    except ValueError:
        is_literal = False

    if is_literal:
        if not allow_private_effective and not is_public_ip_address(literal_check):
            raise UnsafeTargetError(f"Blocked non-public literal IP target: {literal_check}")
        return parsed, [literal_check]

    if not resolve_dns:
        return parsed, []

    resolved_ips = _resolve_ips(hostname, effective_port, eff_policy)
    if not allow_private_effective:
        for ip in resolved_ips:
            if not is_public_ip_address(ip):
                raise UnsafeTargetError(f"Blocked non-public resolved IP {ip} for {hostname}")

    return parsed, resolved_ips


def is_safe_url(
    url: str,
    *,
    allow_private: bool = False,
    resolve_dns: bool = True,
    policy: Optional[NetworkPolicy] = None,
) -> bool:
    """Boolean helper wrapping validate_url_and_resolve with fail-closed semantics."""
    try:
        validate_url_and_resolve(
            url,
            policy=policy,
            resolve_dns=resolve_dns,
            allow_private=allow_private,
        )
        return True
    except UnsafeTargetError:
        return False


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection connecting directly to a pre-validated IP (no DNS re-lookup, no env proxy)."""

    def __init__(self, pinned_ip: str, sni_host: str, port: int, timeout: float):
        super().__init__(host=sni_host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        if self._tunnel_host:
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to a pinned IP while verifying TLS cert & SNI against original host."""

    def __init__(self, pinned_ip: str, sni_host: str, port: int, timeout: float, context: ssl.SSLContext):
        super().__init__(host=sni_host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._sni_host = sni_host

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_host)
        except Exception:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise


def _default_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _read_bounded_body(
    resp: http.client.HTTPResponse,
    policy: NetworkPolicy,
    sock: Optional[socket.socket],
) -> Tuple[bytes, int]:
    """Read HTTP response stream with cancellation checks, deadline, and zip-bomb bounds."""
    budget = policy.ensure_budget()
    chunks: List[bytes] = []
    raw_total = 0

    content_encoding = (resp.getheader("Content-Encoding") or "").lower().strip()
    decompressor = None
    if content_encoding == "gzip":
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif content_encoding == "deflate":
        decompressor = zlib.decompressobj(zlib.MAX_WBITS)

    decompressed_chunks: List[bytes] = []
    decompressed_total = 0

    while True:
        policy.check_cancelled_or_expired()
        if sock is not None:
            try:
                sock.settimeout(policy.effective_timeout(policy.read_timeout))
            except OSError:
                pass

        try:
            chunk = resp.read(16384)
        except socket.timeout as exc:
            raise CrawlTimeoutError(f"Socket read timed out: {exc}") from exc

        if not chunk:
            break

        raw_total += len(chunk)
        if raw_total > policy.max_response_bytes:
            raise ResponseLimitError(
                f"Response exceeded max_response_bytes ({raw_total} > {policy.max_response_bytes})"
            )
        budget.consume(len(chunk))

        if decompressor is not None:
            remaining_dec = policy.max_decompressed_bytes - decompressed_total
            try:
                out = decompressor.decompress(chunk, max(0, remaining_dec))
            except zlib.error as exc:
                raise NetworkSecurityError(f"Corrupt compressed response: {exc}") from exc
            decompressed_total += len(out)
            if decompressor.unconsumed_tail:
                raise ResponseLimitError(
                    f"Decompressed response exceeded limit ({policy.max_decompressed_bytes} bytes)"
                )
            decompressed_chunks.append(out)
        else:
            chunks.append(chunk)

    if decompressor is not None:
        remaining_dec = policy.max_decompressed_bytes - decompressed_total
        tail = decompressor.flush(max(0, remaining_dec))
        decompressed_total += len(tail)
        if decompressed_total > policy.max_decompressed_bytes:
            raise ResponseLimitError(
                f"Decompressed response exceeded limit ({policy.max_decompressed_bytes} bytes)"
            )
        decompressed_chunks.append(tail)
        return b"".join(decompressed_chunks), raw_total

    return b"".join(chunks), raw_total


class RobotsCache:
    """Thread-safe per-origin robots.txt cache fetched through the hardened network boundary."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: Dict[str, Tuple[Optional[urllib.robotparser.RobotFileParser], Optional[float], bool]] = {}

    def check_and_get_delay(
        self,
        url: str,
        policy: NetworkPolicy,
    ) -> Optional[float]:
        """Raise RobotsDisallowedError if blocked; return optional crawl-delay in seconds."""
        if not policy.respect_robots:
            return None

        parsed = urllib.parse.urlsplit(url)
        origin = f"{parsed.scheme.lower()}://{parsed.netloc}"

        with self._lock:
            cached = self._entries.get(origin)

        if cached is None:
            robots_url = f"{origin}/robots.txt"
            parser: Optional[urllib.robotparser.RobotFileParser] = None
            disallow_all = False
            try:
                resp = fetch_url_bytes(
                    robots_url,
                    policy=policy,
                    check_robots=False,
                    raise_for_status=False,
                )
                if resp.status_code in (401, 403):
                    disallow_all = True
                elif 200 <= resp.status_code < 300:
                    rp = urllib.robotparser.RobotFileParser()
                    rp.set_url(robots_url)
                    rp.parse(resp.body.decode("utf-8", errors="ignore").splitlines())
                    parser = rp
                # 404/410/5xx without explicit disallow -> fail open for robots when 404;
                # note that SSRF/TLS/cancel/timeout errors propagate uncaught above.
            except (UnsafeTargetError, CrawlCancelledError, CrawlTimeoutError, BudgetExhaustedError):
                raise
            except NetworkSecurityError:
                parser = None

            with self._lock:
                self._entries[origin] = (parser, None, disallow_all)
                cached = self._entries[origin]

        parser, _, disallow_all = cached
        if disallow_all:
            raise RobotsDisallowedError(f"robots.txt returned access denied for {origin}")
        if parser is None:
            return None

        if not parser.can_fetch(policy.user_agent, url):
            raise RobotsDisallowedError(f"Blocked by robots.txt policy for {url}")

        delay = parser.crawl_delay(policy.user_agent)
        if delay is None:
            delay = parser.crawl_delay("*")
        return float(delay) if delay is not None else None


def _single_pinned_http_exchange(
    target_url: str,
    pinned_ip: str,
    parsed: urllib.parse.SplitResult,
    method: str,
    headers: Dict[str, str],
    body: Optional[bytes],
    policy: NetworkPolicy,
) -> Tuple[int, Dict[str, str], bytes, int]:
    scheme = parsed.scheme.lower()
    sni_host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    path_with_query = parsed.path or "/"
    if parsed.query:
        path_with_query = f"{path_with_query}?{parsed.query}"

    timeout = policy.effective_timeout(policy.connect_timeout)
    pool = policy.connection_pool
    reused_conn = False
    ssl_ctx = policy.ssl_context or (_default_ssl_context() if scheme == "https" else None)
    if pool is not None:
        conn, reused_conn = pool.acquire(
            scheme,
            pinned_ip,
            sni_host,
            port,
            timeout,
            ssl_ctx,
            _PinnedHTTPConnection,
            _PinnedHTTPSConnection,
        )
    elif scheme == "https":
        conn = _PinnedHTTPSConnection(
            pinned_ip=pinned_ip,
            sni_host=sni_host,
            port=port,
            timeout=timeout,
            context=ssl_ctx,
        )
    else:
        conn = _PinnedHTTPConnection(
            pinned_ip=pinned_ip,
            sni_host=sni_host,
            port=port,
            timeout=timeout,
        )

    req_headers = dict(headers)
    req_headers["Host"] = parsed.netloc
    req_headers.setdefault("User-Agent", policy.user_agent)
    req_headers.setdefault("Accept-Encoding", "gzip, deflate")
    req_headers.setdefault("Connection", "keep-alive" if pool is not None else "close")

    can_reuse = False
    try:
        try:
            conn.request(method, path_with_query, body=body, headers=req_headers)
        except (OSError, http.client.HTTPException):
            if not reused_conn:
                raise
            try:
                conn.close()
            except Exception:
                pass
            if scheme == "https":
                conn = _PinnedHTTPSConnection(pinned_ip=pinned_ip, sni_host=sni_host, port=port, timeout=timeout, context=ssl_ctx)
            else:
                conn = _PinnedHTTPConnection(pinned_ip=pinned_ip, sni_host=sni_host, port=port, timeout=timeout)
            conn.request(method, path_with_query, body=body, headers=req_headers)
        sock = conn.sock
        if sock is not None:
            sock.settimeout(policy.effective_timeout(policy.read_timeout))
        resp = conn.getresponse()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        resp_body, raw_bytes = _read_bounded_body(resp, policy, conn.sock)
        if pool is not None and not resp.will_close and resp_headers.get("connection", "").lower() != "close":
            can_reuse = True
        return resp.status, resp_headers, resp_body, raw_bytes
    except NetworkSecurityError:
        raise
    except (socket.timeout, TimeoutError) as exc:
        raise CrawlTimeoutError(f"Request timed out for {target_url}: {exc}") from exc
    except ssl.SSLError as exc:
        raise UnsafeTargetError(f"TLS verification failed for {target_url}: {exc}") from exc
    except (OSError, http.client.HTTPException) as exc:
        raise NetworkSecurityError(f"HTTP transport error for {target_url}: {exc}") from exc
    finally:
        if pool is not None and can_reuse:
            pool.release(scheme, pinned_ip, sni_host, port, conn)
        else:
            try:
                conn.close()
            except Exception:
                pass


def fetch_url_bytes(
    url: str,
    *,
    policy: Optional[NetworkPolicy] = None,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    data: Optional[bytes] = None,
    robots_cache: Optional[RobotsCache] = None,
    check_robots: bool = True,
    raise_for_status: bool = True,
    if_none_match: Optional[str] = None,
    if_modified_since: Optional[str] = None,
) -> FetchResponse:
    """
    Fetch URL bytes with fail-closed SSRF validation, single-DNS IP pinning,
    verified TLS, bounded redirects, zip-bomb protection, robots compliance,
    and cooperative cancellation.
    """
    eff_policy = policy or NetworkPolicy()
    eff_policy.check_cancelled_or_expired()

    current_url = url.strip()
    current_method = method.upper()
    current_data = data
    req_headers = dict(headers or {})
    if if_none_match:
        req_headers.setdefault("If-None-Match", if_none_match)
    if if_modified_since:
        req_headers.setdefault("If-Modified-Since", if_modified_since)

    if (
        eff_policy.response_cache is not None
        and current_method == "GET"
        and not if_none_match
        and not if_modified_since
    ):
        cached_resp = eff_policy.response_cache.get(current_url)
        if cached_resp is not None:
            eff_policy.record_request(from_cache=True)
            return FetchResponse(
                body=cached_resp.body,
                final_url=cached_resp.final_url,
                status_code=cached_resp.status_code,
                headers=dict(cached_resp.headers),
                content_type=cached_resp.content_type,
                etag=cached_resp.etag,
                last_modified=cached_resp.last_modified,
                content_hash=cached_resp.content_hash,
                pinned_ip=cached_resp.pinned_ip,
                redirects_followed=cached_resp.redirects_followed,
                raw_bytes=cached_resp.raw_bytes,
                not_modified=cached_resp.not_modified,
                from_cache=True,
            )

    if eff_policy.transport is not None:
        eff_policy.reserve_request(1)
        try:
            res_t = eff_policy.transport(
                url,
                policy=eff_policy,
                method=method,
                headers=headers,
                data=data,
                check_robots=check_robots,
                raise_for_status=raise_for_status,
            )
            eff_policy.settle_request(1, outcome="actual")
            return res_t
        except BaseException:
            eff_policy.settle_request(1, outcome="uncertain")
            raise

    redirects = 0
    seen_hops: set[str] = set()

    while True:
        eff_policy.check_cancelled_or_expired()
        parsed, resolved_ips = validate_url_and_resolve(
            current_url,
            policy=eff_policy,
            resolve_dns=True,
        )
        pinned_ip = resolved_ips[0]

        if check_robots and eff_policy.respect_robots and robots_cache is not None:
            robots_cache.check_and_get_delay(current_url, eff_policy)

        attempts = max(1, int(eff_policy.max_retries) + 1)
        last_exc: Optional[Exception] = None
        exchange_result: Optional[Tuple[int, Dict[str, str], bytes, int]] = None

        for attempt in range(attempts):
            eff_policy.check_cancelled_or_expired()
            eff_policy.reserve_request(1)
            dispatched = False
            settled = False
            try:
                if eff_policy.rate_limiter is not None:
                    eff_policy.rate_limiter.wait_for_slot(
                        parsed.netloc.lower(),
                        cancel_event=eff_policy.cancel_event,
                        deadline_monotonic=eff_policy.deadline_monotonic,
                    )
                dispatched = True
                exchange_result = _single_pinned_http_exchange(
                    current_url,
                    pinned_ip,
                    parsed,
                    current_method,
                    req_headers,
                    current_data,
                    eff_policy,
                )
                eff_policy.settle_request(1, outcome="actual")
                settled = True
                if eff_policy.rate_limiter is not None:
                    eff_policy.rate_limiter.record_status(parsed.netloc.lower(), exchange_result[0])
                break
            except (UnsafeTargetError, RobotsDisallowedError, ResponseLimitError, CrawlCancelledError, BudgetExhaustedError) as exc:
                if not settled:
                    outcome = "actual" if isinstance(exc, ResponseLimitError) else ("uncertain" if dispatched else "release")
                    eff_policy.settle_request(1, outcome=outcome)
                raise
            except (CrawlTimeoutError, NetworkSecurityError) as exc:
                if not settled:
                    eff_policy.settle_request(1, outcome=("uncertain" if dispatched else "release"))
                last_exc = exc
                if attempt + 1 >= attempts:
                    raise
                time.sleep(min(0.2 * (attempt + 1), eff_policy.effective_timeout(0.5)))

        assert exchange_result is not None or last_exc is not None
        status, resp_headers, body_bytes, raw_bytes = exchange_result  # type: ignore[misc]

        if status in REDIRECT_STATUSES and "location" in resp_headers:
            redirects += 1
            if redirects > eff_policy.max_redirects:
                raise UnsafeTargetError(
                    f"Too many HTTP redirects (> {eff_policy.max_redirects}) starting from {url}"
                )
            next_url = urllib.parse.urljoin(current_url, resp_headers["location"])
            next_url, _ = urllib.parse.urldefrag(next_url)
            if next_url in seen_hops:
                raise UnsafeTargetError(f"Redirect loop detected at {next_url}")
            seen_hops.add(current_url)
            if status in (301, 302, 303) and current_method not in ("GET", "HEAD"):
                current_method = "GET"
                current_data = None
            current_url = next_url
            continue

        if status == 304:
            return FetchResponse(
                body=b"",
                final_url=current_url,
                status_code=304,
                headers=resp_headers,
                content_type=resp_headers.get("content-type", ""),
                etag=resp_headers.get("etag") or if_none_match,
                last_modified=resp_headers.get("last-modified") or if_modified_since,
                content_hash="",
                pinned_ip=pinned_ip,
                redirects_followed=redirects,
                raw_bytes=0,
                not_modified=True,
            )

        if raise_for_status and status >= 400:
            raise CrawlHTTPError(status, f"HTTP {status} for {current_url}", current_url)

        content_type = resp_headers.get("content-type", "")
        content_hash = hashlib.sha256(body_bytes).hexdigest()
        final_resp = FetchResponse(
            body=body_bytes,
            final_url=current_url,
            status_code=status,
            headers=resp_headers,
            content_type=content_type,
            etag=resp_headers.get("etag"),
            last_modified=resp_headers.get("last-modified"),
            content_hash=content_hash,
            pinned_ip=pinned_ip,
            redirects_followed=redirects,
            raw_bytes=raw_bytes,
        )
        if (
            eff_policy.response_cache is not None
            and current_method == "GET"
            and 200 <= status < 300
            and not if_none_match
            and not if_modified_since
        ):
            eff_policy.response_cache.set(url.strip(), final_resp)
        return final_resp


__all__ = [
    "BudgetExhaustedError",
    "ByteBudget",
    "CrawlCancelledError",
    "CrawlHTTPError",
    "CrawlTimeoutError",
    "FetchResponse",
    "NetworkPolicy",
    "NetworkSecurityError",
    "RobotsCache",
    "RobotsDisallowedError",
    "ResponseLimitError",
    "UnsafeTargetError",
    "fetch_url_bytes",
    "is_public_ip_address",
    "is_safe_url",
    "validate_url_and_resolve",
    "normalize_url",
]


_TRACKING_PARAM_EXACT = frozenset({
    "msockid", "fbclid", "gclid", "gbraid", "wbraid", "yclid", "mc_cid", "mc_eid",
    "mkt_tok", "_hsenc", "_hsmi", "igshid", "si", "spm", "ref_src", "ref_url",
    "ved", "usg", "oc", "oly_anon_id", "oly_enc_id", "vero_id",
})


_MULTISLASH_RE = re.compile(r"/{2,}")


def normalize_url(
    url: str,
    *,
    strip_tracking: bool = True,
    drop_fragment: bool = True,
    keep_trailing_slash: bool = True,
) -> str:
    """
    Canonicalize an HTTP(S) URL by lowercasing scheme/host, stripping default ports,
    collapsing redundant path slashes, dropping fragments, and removing tracking parameters.
    """
    raw = (url or "").strip()
    if not raw:
        return ""
    if (
        raw.startswith(("https://", "http://"))
        and "?" not in raw
        and "#" not in raw
        and "//" not in raw[8:]
        and ":80/" not in raw
        and ":443/" not in raw
    ):
        # Fast path for clean URLs
        scheme_sep = raw.find("://") + 3
        path_sep = raw.find("/", scheme_sep)
        if path_sep != -1:
            host_part = raw[scheme_sep:path_sep]
            if host_part.islower() and ":" not in host_part and (keep_trailing_slash or not raw.endswith("/") or path_sep == len(raw) - 1):
                return raw
    try:
        parsed = urllib.parse.urlsplit(raw)
    except Exception:
        return raw
    if parsed.scheme and parsed.scheme.lower() not in ("http", "https"):
        return raw if not drop_fragment else urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path, parsed.query, ""))

    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").lower()
    if not host:
        return raw
    port = parsed.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port else host

    path = parsed.path or "/"
    if "//" in path:
        path = _MULTISLASH_RE.sub("/", path)
    if not keep_trailing_slash and len(path) > 1:
        path = path.rstrip("/") or "/"

    query = parsed.query
    if query and strip_tracking:
        kept: List[Tuple[str, str]] = []
        for k, v in urllib.parse.parse_qsl(query, keep_blank_values=True):
            kl = k.lower()
            if kl.startswith("utm_") or kl in _TRACKING_PARAM_EXACT:
                continue
            kept.append((k, v))
        query = urllib.parse.urlencode(kept, doseq=True)

    frag = "" if drop_fragment else parsed.fragment
    return urllib.parse.urlunsplit((scheme, netloc, path, query, frag))
