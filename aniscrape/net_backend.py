"""Optional Go networking backend contract, backend capability detection, and safe Python fallback."""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import importlib.util
import json
import os
import shutil
import subprocess
import urllib.parse
from typing import Any, Dict, List, Optional, Protocol, runtime_checkable

from aniscrape.async_engine import GlobalConcurrencyScheduler, async_crawl_urls, async_fetch_url_bytes
from network_security import (
    BudgetExhaustedError,
    CrawlCancelledError,
    CrawlTimeoutError,
    FetchResponse,
    NetworkPolicy,
    NetworkSecurityError,
    validate_url_and_resolve,
)


@runtime_checkable
class NetworkBackendProtocol(Protocol):
    """Port interface for high-concurrency HTTP networking backends."""

    name: str

    async def fetch_many(
        self,
        urls: List[str],
        *,
        policy: Optional[NetworkPolicy] = None,
        scheduler: Optional[GlobalConcurrencyScheduler] = None,
        include_body: bool = False,
    ) -> List[Dict[str, Any]]:
        ...


class PythonAsyncNetworkBackend:
    """Zero-dependency native asyncio IP-pinned HTTP/HTTPS networking backend."""

    name = "python_async"

    @staticmethod
    def is_available() -> bool:
        return True

    async def fetch_many(
        self,
        urls: List[str],
        *,
        policy: Optional[NetworkPolicy] = None,
        scheduler: Optional[GlobalConcurrencyScheduler] = None,
        include_body: bool = False,
    ) -> List[Dict[str, Any]]:
        return await async_crawl_urls(urls, policy=policy, scheduler=scheduler, include_body=include_body)


class GoNetworkingBackend:
    """
    Optional bounded Go worker networking backend over stdio NDJSON.
    Enforces SSRF/DNS validation & policy boundaries in Python before dispatch
    and degrades safely to PythonAsyncNetworkBackend when the Go binary is absent.
    """

    name = "go_worker"

    def __init__(self, binary_path: Optional[str] = None) -> None:
        self._binary_path = binary_path or os.environ.get("ANISCRAPE_GO_NET_BIN") or self._default_binary_path()

    @staticmethod
    def _default_binary_path() -> Optional[str]:
        exe_name = "aniscrape-net.exe" if os.name == "nt" else "aniscrape-net"
        repo_bin = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "native", "aniscrape_go", exe_name)
        )
        if os.path.isfile(repo_bin):
            return repo_bin
        return shutil.which(exe_name)

    def is_available(self) -> bool:
        return bool(self._binary_path and os.path.isfile(self._binary_path))

    async def fetch_many(
        self,
        urls: List[str],
        *,
        policy: Optional[NetworkPolicy] = None,
        scheduler: Optional[GlobalConcurrencyScheduler] = None,
        include_body: bool = True,
    ) -> List[Dict[str, Any]]:
        if not self.is_available():
            raise RuntimeError("Go networking worker binary is not installed")
        eff_policy = policy or NetworkPolicy()
        eff_policy.check_cancelled_or_expired()

        results: Dict[int, Dict[str, Any]] = {}
        pending: Dict[int, str] = {}
        for i, u in enumerate(urls):
            if eff_policy.response_cache is not None:
                cached = eff_policy.response_cache.get(u.strip())
                if cached is not None:
                    eff_policy.record_request(from_cache=True)
                    item_c: Dict[str, Any] = {
                        "url": u,
                        "final_url": cached.final_url,
                        "status_code": cached.status_code,
                        "content_hash": cached.content_hash,
                        "bytes": len(cached.body),
                        "from_cache": True,
                        "ok": 200 <= int(cached.status_code) < 300,
                    }
                    if include_body:
                        item_c["body"] = cached.body
                        item_c["headers"] = dict(cached.headers)
                        item_c["content_type"] = cached.content_type
                    results[i] = item_c
                    continue
            pending[i] = u

        for hop in range(max(0, int(eff_policy.max_redirects)) + 1):
            if not pending:
                break
            eff_policy.check_cancelled_or_expired()
            validated_tasks: List[Dict[str, Any]] = []
            reserved_in_batch: set[int] = set()
            for idx, target_u in sorted(pending.items()):
                try:
                    parsed, resolved_ips = validate_url_and_resolve(
                        target_u, policy=eff_policy, resolve_dns=True
                    )
                    eff_policy.reserve_request(1)
                    reserved_in_batch.add(idx)
                    norm_url = urllib.parse.urlunsplit(parsed)
                    pinned_ip = resolved_ips[0] if resolved_ips else (parsed.hostname or "")
                    task_timeout_s = eff_policy.effective_timeout(eff_policy.read_timeout)
                    validated_tasks.append({
                        "id": idx,
                        "url": norm_url,
                        "pinned_ip": pinned_ip,
                        "sni_host": parsed.hostname or "",
                        "timeout_ms": int(max(100.0, task_timeout_s * 1000)),
                        "max_bytes": int(eff_policy.max_response_bytes),
                        "max_redirects": int(eff_policy.max_redirects),
                        "user_agent": eff_policy.user_agent,
                        "include_body": bool(include_body),
                    })
                except CrawlCancelledError:
                    if idx in reserved_in_batch:
                        reserved_in_batch.discard(idx)
                        eff_policy.settle_request(1, outcome="release")
                    if reserved_in_batch:
                        eff_policy.settle_request(len(reserved_in_batch), outcome="release")
                        reserved_in_batch.clear()
                    raise
                except (BudgetExhaustedError, CrawlTimeoutError) as exc:
                    if idx in reserved_in_batch:
                        reserved_in_batch.discard(idx)
                        eff_policy.settle_request(1, outcome="release")
                    results[idx] = {
                        "url": urls[idx],
                        "ok": False,
                        "budget_rejected": isinstance(exc, BudgetExhaustedError),
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                except Exception as exc:
                    if idx in reserved_in_batch:
                        reserved_in_batch.discard(idx)
                        eff_policy.settle_request(1, outcome="release")
                    results[idx] = {"url": urls[idx], "ok": False, "error": f"{type(exc).__name__}: {exc}"}

            if not validated_tasks:
                break

            payload = ("\n".join(json.dumps(t) for t in validated_tasks) + "\n").encode("utf-8")
            stream_limit = max(1_048_576, int(eff_policy.max_response_bytes) + 65_536)
            timeout_s = eff_policy.effective_timeout(max(2.0, eff_policy.connect_timeout + eff_policy.read_timeout + 15.0))
            deadline_ms = int(max(100.0, timeout_s * 1000))
            proc = await asyncio.create_subprocess_exec(
                self._binary_path,
                "-max-requests",
                str(len(validated_tasks)),
                "-deadline-ms",
                str(deadline_ms),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                limit=stream_limit,
            )
            next_pending: Dict[int, str] = {}
            try:
                assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
                proc.stdin.write(payload)
                await proc.stdin.drain()
                proc.stdin.close()

                async def _read_stream() -> None:
                    assert proc.stdout is not None
                    while True:
                        eff_policy.check_cancelled_or_expired()
                        line_b = await proc.stdout.readline()
                        if not line_b:
                            break
                        line = line_b.decode("utf-8", errors="replace").strip()
                        if not line:
                            continue
                        item = json.loads(line)
                        body_len = int(item.pop("body_len", 0) or 0)
                        if body_len > 0:
                            item["body"] = await proc.stdout.readexactly(body_len)
                        elif include_body:
                            item["body"] = b""
                        ctype = item.get("content_type", "") or ""
                        enc = "utf-8"
                        for part in ctype.split(";"):
                            if "charset=" in part.lower():
                                enc = part.split("=", 1)[1].strip().strip('"').strip("'") or "utf-8"
                                break
                        item["encoding"] = enc

                        idx = int(item.get("id", -1))
                        if idx < 0:
                            continue
                        if idx in reserved_in_batch:
                            reserved_in_batch.discard(idx)
                            if item.get("budget_rejected"):
                                eff_policy.settle_request(1, outcome="rejected")
                            elif int(item.get("status_code", 0) or 0) > 0:
                                eff_policy.settle_request(1, outcome="actual")
                            else:
                                eff_policy.settle_request(1, outcome="uncertain")
                        redir = item.pop("redirect_location", "") or ""
                        status = int(item.get("status_code", 0) or 0)
                        if 300 <= status < 400 and redir:
                            if hop >= int(eff_policy.max_redirects):
                                results[idx] = {
                                    "url": urls[idx],
                                    "ok": False,
                                    "status_code": status,
                                    "error": "RedirectLimitError: max redirects exceeded",
                                }
                            else:
                                base_u = item.get("final_url") or pending.get(idx) or urls[idx]
                                next_pending[idx] = urllib.parse.urljoin(base_u, redir)
                        else:
                            item["url"] = urls[idx]
                            if (
                                eff_policy.response_cache is not None
                                and include_body
                                and 200 <= status < 300
                            ):
                                body_b = item.get("body") or b""
                                eff_policy.response_cache.set(
                                    urls[idx].strip(),
                                    FetchResponse(
                                        body=body_b,
                                        final_url=item.get("final_url") or urls[idx],
                                        status_code=status,
                                        headers=dict(item.get("headers") or {}),
                                        content_type=ctype,
                                        content_hash=item.get("content_hash") or hashlib.sha256(body_b).hexdigest(),
                                        redirects_followed=hop,
                                        raw_bytes=int(item.get("bytes", len(body_b)) or 0),
                                    ),
                                )
                            results[idx] = item

                await asyncio.wait_for(_read_stream(), timeout=timeout_s)
                stderr_b = await proc.stderr.read()
                await proc.wait()
            except BaseException:
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()
                raise
            finally:
                if reserved_in_batch:
                    eff_policy.settle_request(len(reserved_in_batch), outcome="uncertain")
                    reserved_in_batch.clear()

            if proc.returncode != 0:
                err_txt = stderr_b.decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"Go worker exited {proc.returncode}: {err_txt}")
            pending = next_pending

        return [results.get(i, {"url": urls[i], "ok": False, "error": "missing_go_result"}) for i in range(len(urls))]


_NET_BACKENDS: Dict[str, NetworkBackendProtocol] = {
    "python_async": PythonAsyncNetworkBackend(),
    "go_worker": GoNetworkingBackend(),
}


def register_network_backend(name: str, backend: NetworkBackendProtocol) -> None:
    _NET_BACKENDS[str(name).strip().lower()] = backend


def get_network_backend(name: str = "auto") -> NetworkBackendProtocol:
    """Resolve 'python_async', 'go_worker', or 'auto' with safe Python fallback."""
    key = (name or "auto").strip().lower()
    if key == "auto":
        go_b = _NET_BACKENDS.get("go_worker")
        if go_b is not None and go_b.is_available():
            return go_b
        return _NET_BACKENDS["python_async"]
    b = _NET_BACKENDS.get(key)
    if b is not None and b.is_available():
        return b
    return _NET_BACKENDS["python_async"]


def detect_backend_capabilities() -> Dict[str, Any]:
    """Inspect available extraction, networking, browser, and native backends."""
    from aniscrape.extraction_backend import get_extraction_backend

    ext_rust = get_extraction_backend("rust_native")
    net_go = _NET_BACKENDS.get("go_worker")
    playwright_ok = False
    try:
        playwright_ok = importlib.util.find_spec("playwright") is not None
    except Exception:
        playwright_ok = False

    return {
        "extraction": {
            "python": True,
            "rust_native": ext_rust.name == "rust_native" and ext_rust.is_available(),
            "selected_auto": get_extraction_backend("auto").name,
        },
        "networking": {
            "python_async": True,
            "go_worker": bool(net_go is not None and net_go.is_available()),
            "selected_auto": get_network_backend("auto").name,
        },
        "browser": {
            "playwright_installed": playwright_ok,
        },
    }


__all__ = [
    "GoNetworkingBackend",
    "NetworkBackendProtocol",
    "PythonAsyncNetworkBackend",
    "detect_backend_capabilities",
    "get_network_backend",
    "register_network_backend",
]
