"""Thread-safe connection pooling, bounded TTL response caching, and adaptive per-domain rate limiting."""

from __future__ import annotations

import http.client
import ssl
import threading
import time
from collections import OrderedDict
from typing import Any, Dict, Optional, Tuple


class PinnedConnectionPool:
    """Thread-safe keep-alive connection pool keyed by (scheme, pinned_ip, sni_host, port)."""

    def __init__(self, max_per_host: int = 4, max_total: int = 32, idle_ttl_seconds: float = 20.0) -> None:
        self._max_per_host = max(1, int(max_per_host))
        self._max_total = max(1, int(max_total))
        self._idle_ttl = max(1.0, float(idle_ttl_seconds))
        self._lock = threading.Lock()
        self._pools: Dict[Tuple[str, str, str, int], list[Tuple[http.client.HTTPConnection, float]]] = {}
        self._total = 0

    def acquire(
        self,
        scheme: str,
        pinned_ip: str,
        sni_host: str,
        port: int,
        timeout: float,
        ssl_context: Optional[ssl.SSLContext],
        http_cls: Any,
        https_cls: Any,
    ) -> Tuple[http.client.HTTPConnection, bool]:
        """Return (connection, reused_from_pool). Caller must call release() or close()."""
        key = (scheme, pinned_ip, sni_host, port)
        now = time.monotonic()
        with self._lock:
            bucket = self._pools.get(key)
            while bucket:
                conn, ts = bucket.pop()
                self._total = max(0, self._total - 1)
                if (now - ts) <= self._idle_ttl and getattr(conn, "sock", None) is not None:
                    conn.timeout = timeout
                    return conn, True
                try:
                    conn.close()
                except Exception:
                    pass
        if scheme == "https":
            return https_cls(pinned_ip=pinned_ip, sni_host=sni_host, port=port, timeout=timeout, context=ssl_context), False
        return http_cls(pinned_ip=pinned_ip, sni_host=sni_host, port=port, timeout=timeout), False

    def release(self, scheme: str, pinned_ip: str, sni_host: str, port: int, conn: http.client.HTTPConnection) -> None:
        """Return a healthy keep-alive connection to the pool or close it if full."""
        if getattr(conn, "sock", None) is None:
            return
        key = (scheme, pinned_ip, sni_host, port)
        now = time.monotonic()
        with self._lock:
            bucket = self._pools.setdefault(key, [])
            if len(bucket) >= self._max_per_host or self._total >= self._max_total:
                try:
                    conn.close()
                except Exception:
                    pass
                return
            bucket.append((conn, now))
            self._total += 1

    def close_all(self) -> None:
        with self._lock:
            for bucket in self._pools.values():
                for conn, _ in bucket:
                    try:
                        conn.close()
                    except Exception:
                        pass
            self._pools.clear()
            self._total = 0


class BoundedTTLCache:
    """Thread-safe LRU + TTL response cache for GET requests."""

    def __init__(self, max_entries: int = 256, ttl_seconds: float = 300.0) -> None:
        self._max_entries = max(1, int(max_entries))
        self._ttl = max(0.1, float(ttl_seconds))
        self._lock = threading.Lock()
        self._items: OrderedDict[str, Tuple[Any, float]] = OrderedDict()

    def get(self, url: str) -> Optional[Any]:
        now = time.monotonic()
        with self._lock:
            entry = self._items.get(url)
            if entry is None:
                return None
            val, expires_at = entry
            if now >= expires_at:
                self._items.pop(url, None)
                return None
            self._items.move_to_end(url)
            return val

    def set(self, url: str, value: Any) -> None:
        expires_at = time.monotonic() + self._ttl
        with self._lock:
            if url in self._items:
                self._items.move_to_end(url)
            self._items[url] = (value, expires_at)
            while len(self._items) > self._max_entries:
                self._items.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()


class AdaptiveDomainLimiter:
    """Per-domain politeness cooldown + adaptive backoff on 429/503 responses."""

    def __init__(self, default_delay: float = 0.0, max_backoff: float = 10.0) -> None:
        self._default_delay = max(0.0, float(default_delay))
        self._max_backoff = max(0.5, float(max_backoff))
        self._lock = threading.Lock()
        self._next_allowed: Dict[str, float] = {}
        self._backoff: Dict[str, float] = {}

    def wait_for_slot(self, domain: str, cancel_event: Optional[threading.Event] = None, deadline_monotonic: Optional[float] = None) -> None:
        with self._lock:
            target = self._next_allowed.get(domain, 0.0)
            now = time.monotonic()
            delay = max(0.0, target - now)
            base_delay = max(self._default_delay, self._backoff.get(domain, 0.0))
            self._next_allowed[domain] = max(now, target) + base_delay
        if delay > 0:
            if deadline_monotonic is not None and (time.monotonic() + delay) >= deadline_monotonic:
                delay = max(0.0, deadline_monotonic - time.monotonic())
            end = time.monotonic() + delay
            while time.monotonic() < end:
                if cancel_event is not None and cancel_event.is_set():
                    return
                time.sleep(min(0.05, max(0.0, end - time.monotonic())))

    def record_status(self, domain: str, status_code: int) -> None:
        with self._lock:
            if status_code in (429, 503):
                cur = self._backoff.get(domain, 0.5)
                self._backoff[domain] = min(self._max_backoff, max(0.5, cur * 2.0))
                self._next_allowed[domain] = time.monotonic() + self._backoff[domain]
            elif 200 <= status_code < 400 and domain in self._backoff:
                cur = self._backoff[domain] * 0.5
                if cur < 0.05:
                    self._backoff.pop(domain, None)
                else:
                    self._backoff[domain] = cur


__all__ = ["AdaptiveDomainLimiter", "BoundedTTLCache", "PinnedConnectionPool"]
