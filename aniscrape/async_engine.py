"""Native asyncio networking, IP-pinned async HTTP/1.1 framing & connection pooling, and global concurrency scheduler."""

from __future__ import annotations

import asyncio
import hashlib
import ssl
import time
import urllib.parse
import zlib
from typing import Any, Dict, List, Optional, Tuple

from network_security import (
    BudgetExhaustedError,
    CrawlCancelledError,
    CrawlHTTPError,
    CrawlTimeoutError,
    FetchResponse,
    NetworkPolicy,
    NetworkSecurityError,
    REDIRECT_STATUSES,
    ResponseLimitError,
    UnsafeTargetError,
    validate_url_and_resolve,
)


class GlobalConcurrencyScheduler:
    """Async global + per-origin bounded concurrency coordinator."""

    def __init__(self, max_global: int = 32, max_per_origin: int = 8) -> None:
        self._global_sem = asyncio.Semaphore(max(1, int(max_global)))
        self._per_origin_limit = max(1, int(max_per_origin))
        self._origin_sems: Dict[str, asyncio.Semaphore] = {}

    def origin_semaphore(self, origin: str) -> asyncio.Semaphore:
        if origin not in self._origin_sems:
            self._origin_sems[origin] = asyncio.Semaphore(self._per_origin_limit)
        return self._origin_sems[origin]

    @property
    def global_semaphore(self) -> asyncio.Semaphore:
        return self._global_sem


class AsyncPinnedConnectionPool:
    """Asyncio keep-alive connection pool keyed by (scheme, pinned_ip, sni_host, port)."""

    def __init__(self, max_per_host: int = 32, max_total: int = 128, idle_ttl_seconds: float = 20.0) -> None:
        self._max_per_host = max(1, int(max_per_host))
        self._max_total = max(1, int(max_total))
        self._idle_ttl = max(1.0, float(idle_ttl_seconds))
        self._pools: Dict[Tuple[str, str, str, int], List[Tuple[asyncio.StreamReader, asyncio.StreamWriter, float]]] = {}
        self._total = 0

    def try_acquire(
        self, scheme: str, pinned_ip: str, sni_host: str, port: int
    ) -> Optional[Tuple[asyncio.StreamReader, asyncio.StreamWriter]]:
        key = (scheme, pinned_ip, sni_host, port)
        now = time.monotonic()
        bucket = self._pools.get(key)
        while bucket:
            reader, writer, ts = bucket.pop()
            self._total = max(0, self._total - 1)
            if (now - ts) <= self._idle_ttl and not writer.is_closing() and not reader.at_eof():
                return reader, writer
            _close_writer_nowait(writer)
        return None

    def release(
        self,
        scheme: str,
        pinned_ip: str,
        sni_host: str,
        port: int,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        if writer.is_closing() or reader.at_eof():
            _close_writer_nowait(writer)
            return
        key = (scheme, pinned_ip, sni_host, port)
        bucket = self._pools.setdefault(key, [])
        if len(bucket) >= self._max_per_host or self._total >= self._max_total:
            _close_writer_nowait(writer)
            return
        bucket.append((reader, writer, time.monotonic()))
        self._total += 1

    async def close_all(self) -> None:
        for bucket in self._pools.values():
            for _, writer, _ in bucket:
                _close_writer_nowait(writer)
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
        self._pools.clear()
        self._total = 0


def _close_writer_nowait(writer: asyncio.StreamWriter) -> None:
    try:
        if not writer.is_closing():
            writer.close()
    except Exception:
        pass


def _try_decode_chunked_complete(data: bytes) -> Tuple[bool, bytes]:
    """Decode HTTP/1.1 chunked body; return (is_complete, decoded_bytes)."""
    out = bytearray()
    pos = 0
    n = len(data)
    while True:
        crlf = data.find(b"\r\n", pos)
        if crlf == -1:
            return False, bytes(out)
        size_hex = data[pos:crlf].split(b";", 1)[0].strip()
        if not size_hex:
            return False, bytes(out)
        try:
            size = int(size_hex, 16)
        except ValueError:
            raise NetworkSecurityError("Invalid HTTP chunk size")
        if size == 0:
            # Consume trailing CRLF after terminal 0-size chunk (allow optional trailers)
            end_trail = data.find(b"\r\n\r\n", pos)
            if crlf + 4 <= n and data[crlf + 2 : crlf + 4] == b"\r\n":
                return True, bytes(out)
            if end_trail != -1:
                return True, bytes(out)
            return False, bytes(out)
        start = crlf + 2
        if start + size + 2 > n:
            return False, bytes(out)
        out.extend(data[start : start + size])
        pos = start + size + 2


def _decode_chunked(data: bytes) -> bytes:
    """Backward-compatible helper decoding chunked buffer."""
    _, decoded = _try_decode_chunked_complete(data)
    return decoded


async def _async_single_exchange(
    url: str,
    pinned_ip: str,
    parsed: urllib.parse.SplitResult,
    headers: Dict[str, str],
    policy: NetworkPolicy,
    async_pool: Optional[AsyncPinnedConnectionPool] = None,
) -> Tuple[int, Dict[str, str], bytes, int]:
    scheme = parsed.scheme.lower()
    sni_host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    path_q = parsed.path or "/"
    if parsed.query:
        path_q = f"{path_q}?{parsed.query}"

    ssl_ctx = None
    if scheme == "https":
        ssl_ctx = policy.ssl_context or ssl.create_default_context()
        ssl_ctx.check_hostname = True
        ssl_ctx.verify_mode = ssl.CERT_REQUIRED

    timeout = policy.effective_timeout(policy.connect_timeout)
    reused_pair = async_pool.try_acquire(scheme, pinned_ip, sni_host, port) if async_pool is not None else None
    if reused_pair is not None:
        reader, writer = reused_pair
        reused = True
    else:
        reused = False
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host=pinned_ip,
                    port=port,
                    ssl=ssl_ctx,
                    server_hostname=sni_host if scheme == "https" else None,
                ),
                timeout=timeout,
            )
        except asyncio.TimeoutError as exc:
            raise CrawlTimeoutError(f"Async connect timed out for {url}") from exc
        except ssl.SSLError as exc:
            raise UnsafeTargetError(f"TLS verification failed for {url}: {exc}") from exc
        except OSError as exc:
            raise NetworkSecurityError(f"Async connect failed for {url}: {exc}") from exc

    can_reuse = False
    try:
        conn_pref = "keep-alive" if async_pool is not None else "close"
        req_lines = [
            f"GET {path_q} HTTP/1.1",
            f"Host: {parsed.netloc}",
            f"User-Agent: {headers.get('User-Agent', policy.user_agent)}",
            "Accept-Encoding: gzip, deflate",
            f"Connection: {conn_pref}",
        ]
        for k, v in headers.items():
            if k.lower() not in ("host", "user-agent", "accept-encoding", "connection"):
                req_lines.append(f"{k}: {v}")
        raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1", errors="ignore")
        try:
            writer.write(raw_req)
            await asyncio.wait_for(writer.drain(), timeout=policy.effective_timeout(policy.read_timeout))
        except OSError:
            if reused:
                _close_writer_nowait(writer)
                return await _async_single_exchange(url, pinned_ip, parsed, headers, policy, async_pool=None)
            raise

        # Read status + headers (handle stale keep-alive EOF cleanly)
        hdr_buf = bytearray()
        while b"\r\n\r\n" not in hdr_buf:
            policy.check_cancelled_or_expired()
            chunk = await asyncio.wait_for(reader.read(4096), timeout=policy.effective_timeout(policy.read_timeout))
            if not chunk:
                break
            hdr_buf.extend(chunk)
            if len(hdr_buf) > 65_536:
                raise ResponseLimitError("HTTP response headers exceeded 64KB")

        sep = hdr_buf.find(b"\r\n\r\n")
        if sep == -1:
            if reused and not hdr_buf:
                # Pooled keep-alive socket closed by server before request; retry on a fresh socket
                _close_writer_nowait(writer)
                return await _async_single_exchange(url, pinned_ip, parsed, headers, policy, async_pool=None)
            raise NetworkSecurityError(f"Malformed HTTP response from {url}")

        hdr_text = hdr_buf[:sep].decode("latin-1", errors="ignore")
        body_tail = bytes(hdr_buf[sep + 4 :])
        lines = hdr_text.split("\r\n")
        status_parts = lines[0].split(" ", 2)
        status = int(status_parts[1]) if len(status_parts) >= 2 and status_parts[1].isdigit() else 500
        resp_headers: Dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                hk, hv = ln.split(":", 1)
                resp_headers[hk.strip().lower()] = hv.strip()

        budget = policy.ensure_budget()
        conn_hdr = resp_headers.get("connection", "").lower()
        te_hdr = resp_headers.get("transfer-encoding", "").lower()
        cl_hdr = resp_headers.get("content-length")

        # 1. Bodyless status codes (204, 304, 1xx)
        if status in (204, 304) or (100 <= status < 200):
            can_reuse = (conn_hdr != "close")
            return status, resp_headers, b"", 0

        # 2. Chunked Transfer-Encoding framing
        if "chunked" in te_hdr:
            raw_chunks = [body_tail] if body_tail else []
            raw_total = len(body_tail)
            if raw_total > policy.max_response_bytes:
                raise ResponseLimitError("Response exceeded max_response_bytes")
            budget.consume(raw_total)
            done, decoded = _try_decode_chunked_complete(body_tail)
            while not done:
                policy.check_cancelled_or_expired()
                chunk = await asyncio.wait_for(reader.read(16384), timeout=policy.effective_timeout(policy.read_timeout))
                if not chunk:
                    break
                raw_total += len(chunk)
                if raw_total > policy.max_response_bytes:
                    raise ResponseLimitError("Response exceeded max_response_bytes")
                budget.consume(len(chunk))
                raw_chunks.append(chunk)
                done, decoded = _try_decode_chunked_complete(b"".join(raw_chunks))
            raw_body = decoded
            can_reuse = done and (conn_hdr != "close")

        # 3. Content-Length framing (exact read, never hangs on keep-alive)
        elif cl_hdr is not None:
            try:
                content_len = int(cl_hdr.strip())
            except ValueError as exc:
                raise NetworkSecurityError(f"Invalid Content-Length header from {url}: {cl_hdr}") from exc
            if content_len < 0:
                raise NetworkSecurityError(f"Negative Content-Length from {url}")
            if content_len > policy.max_response_bytes:
                raise ResponseLimitError(f"Response Content-Length {content_len} exceeded max_response_bytes")

            if len(body_tail) > content_len:
                raw_body = body_tail[:content_len]
                raw_total = content_len
                budget.consume(raw_total)
            else:
                raw_chunks = [body_tail] if body_tail else []
                raw_total = len(body_tail)
                budget.consume(raw_total)
                while raw_total < content_len:
                    policy.check_cancelled_or_expired()
                    need = min(32768, content_len - raw_total)
                    chunk = await asyncio.wait_for(reader.read(need), timeout=policy.effective_timeout(policy.read_timeout))
                    if not chunk:
                        break
                    if raw_total + len(chunk) > content_len:
                        chunk = chunk[: content_len - raw_total]
                    raw_total += len(chunk)
                    budget.consume(len(chunk))
                    raw_chunks.append(chunk)
                raw_body = b"".join(raw_chunks)
            can_reuse = (len(raw_body) == content_len) and (conn_hdr != "close")

        # 4. Close-delimited fallback when neither Content-Length nor chunked
        else:
            raw_chunks = [body_tail] if body_tail else []
            raw_total = len(body_tail)
            if raw_total > policy.max_response_bytes:
                raise ResponseLimitError("Response exceeded max_response_bytes")
            budget.consume(raw_total)
            while True:
                policy.check_cancelled_or_expired()
                chunk = await asyncio.wait_for(reader.read(16384), timeout=policy.effective_timeout(policy.read_timeout))
                if not chunk:
                    break
                raw_total += len(chunk)
                if raw_total > policy.max_response_bytes:
                    raise ResponseLimitError("Response exceeded max_response_bytes")
                budget.consume(len(chunk))
                raw_chunks.append(chunk)
            raw_body = b"".join(raw_chunks)
            can_reuse = False

        c_enc = resp_headers.get("content-encoding", "").lower().strip()
        if c_enc == "gzip":
            dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = dec.decompress(raw_body, policy.max_decompressed_bytes)
            if dec.unconsumed_tail:
                raise ResponseLimitError("Decompressed response exceeded limit")
            raw_body = out + dec.flush(max(0, policy.max_decompressed_bytes - len(out)))
        elif c_enc == "deflate":
            dec = zlib.decompressobj(zlib.MAX_WBITS)
            out = dec.decompress(raw_body, policy.max_decompressed_bytes)
            if dec.unconsumed_tail:
                raise ResponseLimitError("Decompressed response exceeded limit")
            raw_body = out + dec.flush(max(0, policy.max_decompressed_bytes - len(out)))

        return status, resp_headers, raw_body, raw_total
    except asyncio.TimeoutError as exc:
        can_reuse = False
        raise CrawlTimeoutError(f"Async read timed out for {url}") from exc
    except (asyncio.CancelledError, CrawlCancelledError):
        can_reuse = False
        raise
    except Exception:
        can_reuse = False
        raise
    finally:
        if can_reuse and async_pool is not None:
            async_pool.release(scheme, pinned_ip, sni_host, port, reader, writer)
        else:
            _close_writer_nowait(writer)
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def async_fetch_url_bytes(
    url: str,
    *,
    policy: Optional[NetworkPolicy] = None,
    headers: Optional[Dict[str, str]] = None,
    raise_for_status: bool = True,
    if_none_match: Optional[str] = None,
    if_modified_since: Optional[str] = None,
    async_pool: Optional[AsyncPinnedConnectionPool] = None,
) -> FetchResponse:
    """Native asyncio SSRF-safe, IP-pinned HTTP(S) fetch with connection pooling, TTL cache, and cancellation."""
    eff_policy = policy or NetworkPolicy()
    eff_policy.check_cancelled_or_expired()
    if eff_policy.transport is not None:
        eff_policy.reserve_request(1)
        try:
            res_t = eff_policy.transport(
                url,
                policy=eff_policy,
                method="GET",
                headers=headers,
                data=None,
                check_robots=eff_policy.respect_robots,
                raise_for_status=raise_for_status,
            )
            eff_policy.settle_request(1, outcome="actual")
            return res_t
        except BaseException:
            eff_policy.settle_request(1, outcome="uncertain")
            raise
    current_url = url.strip()
    req_headers = dict(headers or {})
    if if_none_match:
        req_headers.setdefault("If-None-Match", if_none_match)
    if if_modified_since:
        req_headers.setdefault("If-Modified-Since", if_modified_since)

    if (
        eff_policy.response_cache is not None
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
                from_cache=True,
            )

    redirects = 0
    seen: set[str] = set()
    while True:
        eff_policy.check_cancelled_or_expired()
        parsed, ips = validate_url_and_resolve(current_url, policy=eff_policy, resolve_dns=True)
        pinned_ip = ips[0]
        eff_policy.reserve_request(1)
        settled = False
        try:
            status, resp_headers, body_bytes, raw_bytes = await _async_single_exchange(
                current_url, pinned_ip, parsed, req_headers, eff_policy, async_pool=async_pool
            )
            eff_policy.settle_request(1, outcome="actual")
            settled = True
        except ResponseLimitError:
            if not settled:
                eff_policy.settle_request(1, outcome="actual")
            raise
        except BaseException:
            if not settled:
                eff_policy.settle_request(1, outcome="uncertain")
            raise
        if status in REDIRECT_STATUSES and "location" in resp_headers:
            redirects += 1
            if redirects > eff_policy.max_redirects:
                raise UnsafeTargetError(f"Too many HTTP redirects (> {eff_policy.max_redirects})")
            nxt = urllib.parse.urljoin(current_url, resp_headers["location"]).split("#")[0]
            if nxt in seen:
                raise UnsafeTargetError(f"Redirect loop detected at {nxt}")
            seen.add(current_url)
            current_url = nxt
            continue
        if status == 304:
            return FetchResponse(
                body=b"", final_url=current_url, status_code=304, headers=resp_headers,
                etag=resp_headers.get("etag") or if_none_match,
                last_modified=resp_headers.get("last-modified") or if_modified_since,
                pinned_ip=pinned_ip, redirects_followed=redirects, raw_bytes=0, not_modified=True,
            )
        if raise_for_status and status >= 400:
            raise CrawlHTTPError(status, f"HTTP {status} for {current_url}", current_url)
        final_resp = FetchResponse(
            body=body_bytes, final_url=current_url, status_code=status, headers=resp_headers,
            content_type=resp_headers.get("content-type", ""),
            etag=resp_headers.get("etag"), last_modified=resp_headers.get("last-modified"),
            content_hash=hashlib.sha256(body_bytes).hexdigest(),
            pinned_ip=pinned_ip, redirects_followed=redirects, raw_bytes=raw_bytes,
        )
        if eff_policy.response_cache is not None and 200 <= status < 300 and not if_none_match and not if_modified_since:
            eff_policy.response_cache.set(url.strip(), final_resp)
        return final_resp


async def async_crawl_urls(
    urls: List[str],
    *,
    policy: Optional[NetworkPolicy] = None,
    scheduler: Optional[GlobalConcurrencyScheduler] = None,
    connection_pool: Optional[AsyncPinnedConnectionPool] = None,
    include_body: bool = False,
) -> List[Dict[str, Any]]:
    """Concurrently fetch URLs using native asyncio + AsyncPinnedConnectionPool + cancellation support."""
    eff_policy = policy or NetworkPolicy()
    sched = scheduler or GlobalConcurrencyScheduler()
    pool = connection_pool or AsyncPinnedConnectionPool()
    owns_pool = connection_pool is None

    async def _one(u: str) -> Dict[str, Any]:
        eff_policy.check_cancelled_or_expired()
        origin = urllib.parse.urlsplit(u).netloc.lower()
        async with sched.global_semaphore, sched.origin_semaphore(origin):
            eff_policy.check_cancelled_or_expired()
            try:
                resp = await async_fetch_url_bytes(u, policy=eff_policy, async_pool=pool)
                item: Dict[str, Any] = {
                    "url": u,
                    "final_url": resp.final_url,
                    "status_code": resp.status_code,
                    "content_hash": resp.content_hash,
                    "bytes": len(resp.body),
                    "from_cache": resp.from_cache,
                    "ok": True,
                }
                if include_body:
                    item["body"] = resp.body
                    item["headers"] = resp.headers
                    item["content_type"] = resp.headers.get("content-type", "")
                return item
            except CrawlCancelledError:
                raise
            except BudgetExhaustedError as exc:
                return {"url": u, "ok": False, "budget_rejected": True, "error": f"{type(exc).__name__}: {exc}"}
            except Exception as exc:
                return {"url": u, "ok": False, "error": f"{type(exc).__name__}: {exc}"}

    tasks = [asyncio.create_task(_one(u)) for u in urls]
    try:
        return await asyncio.gather(*tasks)
    except CrawlCancelledError:
        for t in tasks:
            if not t.done():
                t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise
    finally:
        if owns_pool:
            await pool.close_all()


__all__ = [
    "AsyncPinnedConnectionPool",
    "GlobalConcurrencyScheduler",
    "async_crawl_urls",
    "async_fetch_url_bytes",
]
