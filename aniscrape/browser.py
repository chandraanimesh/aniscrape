"""Optional Playwright headless browser adapter with SSRF route isolation, pooling, lazy scroll, and API capture."""

from __future__ import annotations

import importlib.util
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from network_security import (
    BudgetExhaustedError,
    CrawlCancelledError,
    CrawlTimeoutError,
    NetworkPolicy,
    UnsafeTargetError,
    normalize_url,
    validate_url_and_resolve,
)


class BrowserUnavailableError(RuntimeError):
    """Raised when Playwright browser rendering is requested but Playwright is not installed."""


@dataclass
class RenderedPageResult:
    """Normalized output of a browser-rendered page with captured public APIs and rendered forms."""

    url: str
    final_url: str
    html: str
    visible_text: str = ""
    api_responses: List[Dict[str, Any]] = field(default_factory=list)
    forms: List[Dict[str, Any]] = field(default_factory=list)
    scroll_steps_executed: int = 0
    paginated_pages: int = 1
    warnings: List[str] = field(default_factory=list)
    stop_reason: str = "COMPLETE"
    blocked_reason: Optional[str] = None
    extracted_records: List[Dict[str, Any]] = field(default_factory=list)


class PlaywrightBrowserRenderer:
    """
    Secure, pooled Playwright Chromium renderer enforcing network_security SSRF checks
    on initial navigation AND all subresources/redirects, bounded scrolling, and download blocking.
    """

    def __init__(self, *, headless: bool = True, max_api_responses: int = 15, max_api_bytes: int = 250_000) -> None:
        self.headless = headless
        self.max_api_responses = max_api_responses
        self.max_api_bytes = max_api_bytes
        self._lock = threading.Lock()
        self._pw = None
        self._browser = None
        # Keep Playwright's sync greenlet/event loop isolated from caller threads' asyncio loops.
        self._pw_executor: Optional[ThreadPoolExecutor] = None

    def _get_executor(self) -> ThreadPoolExecutor:
        if self._pw_executor is None:
            self._pw_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="aniscrape-pw")
        return self._pw_executor

    @staticmethod
    def is_available() -> bool:
        return importlib.util.find_spec("playwright") is not None

    def __enter__(self) -> "PlaywrightBrowserRenderer":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _ensure_browser(self):
        if not self.is_available():
            raise BrowserUnavailableError("playwright is not installed; install optional extra 'aniscrape[browser]'")
        with self._lock:
            if self._browser is None:
                from playwright.sync_api import sync_playwright  # type: ignore

                self._pw = sync_playwright().start()
                launch_args = ["--disable-extensions", "--no-default-browser-check", "--disable-dev-shm-usage"]
                try:
                    self._browser = self._pw.chromium.launch(headless=self.headless, args=launch_args)
                except Exception:
                    self._browser = self._pw.chromium.launch(headless=self.headless, channel="chromium", args=launch_args)
            return self._browser

    def close(self) -> None:
        def _close_sync() -> None:
            with self._lock:
                if self._browser is not None:
                    try:
                        self._browser.close()
                    except Exception:
                        pass
                    self._browser = None
                if self._pw is not None:
                    try:
                        self._pw.stop()
                    except Exception:
                        pass
                    self._pw = None

        ex = self._pw_executor
        if ex is not None:
            try:
                ex.submit(_close_sync).result(timeout=10.0)
            except Exception:
                pass
            ex.shutdown(wait=False)
            self._pw_executor = None
        else:
            _close_sync()

    def render_html(self, url: str, *, timeout: float = 10.0, policy: Optional[NetworkPolicy] = None) -> str:
        """BrowserRendererProtocol-compatible entrypoint returning rendered HTML string."""
        return self.render_page(url, timeout=timeout, policy=policy).html

    def render_page(
        self,
        url: str,
        *,
        timeout: float = 12.0,
        policy: Optional[NetworkPolicy] = None,
        max_scrolls: int = 3,
        scroll_pause_ms: int = 350,
        next_button_selector: Optional[str] = None,
        max_client_pages: int = 3,
    ) -> RenderedPageResult:
        """
        Render a JS page inside an isolated BrowserContext with SSRF route interception,
        bounded infinite scroll, optional client-side pagination, and public JSON XHR capture.
        """
        eff_policy = policy or NetworkPolicy(connect_timeout=timeout, read_timeout=timeout)
        eff_policy.check_cancelled_or_expired()
        validate_url_and_resolve(url, policy=eff_policy, resolve_dns=True)
        # Reserve navigation-level physical request allowance before opening Chromium context.
        eff_policy.reserve_request(1)

        def _render_in_worker() -> RenderedPageResult:
            browser = self._ensure_browser()
            timeout_ms = int(eff_policy.effective_timeout(timeout) * 1000)
            api_responses: List[Dict[str, Any]] = []
            warnings: List[str] = ["browser_subresources_unmetered_ssrf_only"]
            ctx = browser.new_context(accept_downloads=False, user_agent=eff_policy.user_agent)
            nav_settled = False

            try:
                page = ctx.new_page()
                page.set_default_timeout(timeout_ms)

                def _route_guard(route: Any) -> None:
                    req_url = route.request.url
                    if req_url.startswith(("data:", "blob:", "about:")):
                        route.continue_()
                        return
                    try:
                        eff_policy.check_cancelled_or_expired()
                        validate_url_and_resolve(req_url, policy=eff_policy, resolve_dns=True)
                        route.continue_()
                    except (UnsafeTargetError, CrawlCancelledError, CrawlTimeoutError):
                        warnings.append(f"blocked_subresource:{req_url[:120]}")
                        route.abort()

                page.route("**/*", _route_guard)

                def _on_response(resp: Any) -> None:
                    if len(api_responses) >= self.max_api_responses:
                        return
                    try:
                        ctype = (resp.headers.get("content-type") or "").lower()
                        if "application/json" in ctype and 200 <= resp.status < 300:
                            raw = resp.body()
                            if raw and len(raw) <= self.max_api_bytes:
                                api_responses.append({
                                    "url": resp.url,
                                    "status": resp.status,
                                    "data": json.loads(raw.decode("utf-8", errors="ignore")),
                                })
                    except Exception:
                        pass

                page.on("response", _on_response)
                try:
                    page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                    eff_policy.settle_request(1, outcome="actual")
                    nav_settled = True
                except Exception:
                    if not nav_settled:
                        eff_policy.settle_request(1, outcome="uncertain")
                        nav_settled = True
                    raise
                try:
                    page.wait_for_load_state("networkidle", timeout=min(timeout_ms, 3000))
                except Exception:
                    pass

                # Bounded lazy-load / infinite scroll
                scrolls_done = 0
                prev_h = 0
                for _ in range(max(0, int(max_scrolls))):
                    eff_policy.check_cancelled_or_expired()
                    cur_h = page.evaluate("document.body ? document.body.scrollHeight : 0")
                    if cur_h <= prev_h and scrolls_done > 0:
                        break
                    prev_h = cur_h
                    page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
                    page.wait_for_timeout(max(100, int(scroll_pause_ms)))
                    scrolls_done += 1

                # Bounded client-side dynamic pagination
                html_parts = [page.content()]
                paginated = 1
                if next_button_selector and max_client_pages > 1:
                    for _ in range(max_client_pages - 1):
                        eff_policy.check_cancelled_or_expired()
                        btn = page.query_selector(next_button_selector)
                        if not btn or not btn.is_visible():
                            break
                        try:
                            eff_policy.reserve_request(1)
                        except BudgetExhaustedError:
                            warnings.append("browser_pagination_budget_exhausted")
                            break
                        hop_settled = False
                        try:
                            btn.click()
                            page.wait_for_timeout(max(200, int(scroll_pause_ms)))
                            eff_policy.settle_request(1, outcome="actual")
                            hop_settled = True
                        except Exception:
                            if not hop_settled:
                                eff_policy.settle_request(1, outcome="uncertain")
                            raise
                        html_parts.append(page.content())
                        paginated += 1

                final_url = normalize_url(page.url)
                validate_url_and_resolve(final_url, policy=eff_policy, resolve_dns=True)
                full_html = "\n".join(html_parts) if len(html_parts) > 1 else html_parts[0]
                visible_text = page.inner_text("body") if page.query_selector("body") else ""

                from aniscrape.extraction import extract_forms_and_languages

                forms = [f.to_dict() for f in extract_forms_and_languages(full_html, final_url).get("forms", [])]

                return RenderedPageResult(
                    url=normalize_url(url),
                    final_url=final_url,
                    html=full_html,
                    visible_text=visible_text,
                    api_responses=api_responses,
                    forms=forms,
                    scroll_steps_executed=scrolls_done,
                    paginated_pages=paginated,
                    warnings=warnings,
                )
            except Exception:
                if not nav_settled:
                    eff_policy.settle_request(1, outcome="release")
                raise
            finally:
                try:
                    ctx.close()
                except Exception:
                    pass

        return self._get_executor().submit(_render_in_worker).result()

    @staticmethod
    def _wait_for_dom_settle(page: Any, *, max_wait_ms: int = 1500, poll_ms: int = 120) -> None:
        """Intelligent readiness detection: wait until DOM text length & height stabilize instead of fixed sleep."""
        deadline = time.monotonic() + (max_wait_ms / 1000.0)
        prev_sig: Optional[Tuple[int, int]] = None
        while time.monotonic() < deadline:
            try:
                cur_sig = tuple(page.evaluate(
                    "[document.body ? document.body.scrollHeight : 0, document.body ? document.body.innerText.length : 0]"
                ))
            except Exception:
                break
            if prev_sig is not None and cur_sig == prev_sig and cur_sig[1] > 0:
                return
            prev_sig = cur_sig
            page.wait_for_timeout(poll_ms)

    def extract_dynamic_listing(
        self,
        url: str,
        *,
        timeout: float = 12.0,
        policy: Optional[NetworkPolicy] = None,
        budget: Optional[Any] = None,
        next_selector: Optional[str] = None,
        load_more_selector: Optional[str] = None,
        expand_selector: Optional[str] = None,
        filter_selector: Optional[str] = None,
        filter_value: Optional[str] = None,
        max_pages: int = 5,
        max_scrolls: int = 3,
    ) -> RenderedPageResult:
        """
        Navigate and extract dynamic listings (Next-page, Load More, infinite scroll,
        read-only filters, expandable sections) with intelligent readiness and stop conditions.
        """
        from aniscrape.dom_intel import (
            detect_access_block_or_captcha,
            extract_link_preserving_records,
            should_stop_pagination,
        )
        from aniscrape.extraction_backend import PythonExtractionBackend

        eff_policy = policy or NetworkPolicy(connect_timeout=timeout, read_timeout=timeout)
        eff_policy.check_cancelled_or_expired()
        validate_url_and_resolve(url, policy=eff_policy, resolve_dns=True)
        fp_backend = PythonExtractionBackend()

        def _run() -> RenderedPageResult:
            browser = self._ensure_browser()
            timeout_ms = int(eff_policy.effective_timeout(timeout) * 1000)
            warnings: List[str] = []
            ctx = browser.new_context(accept_downloads=False, user_agent=eff_policy.user_agent)
            try:
                page = ctx.new_page()
                page.set_default_timeout(timeout_ms)

                def _route_guard(route: Any) -> None:
                    req_url = route.request.url
                    if req_url.startswith(("data:", "blob:", "about:")):
                        route.continue_()
                        return
                    try:
                        eff_policy.check_cancelled_or_expired()
                        validate_url_and_resolve(req_url, policy=eff_policy, resolve_dns=True)
                        route.continue_()
                    except (UnsafeTargetError, CrawlCancelledError, CrawlTimeoutError):
                        warnings.append(f"blocked_subresource:{req_url[:120]}")
                        route.abort()

                page.route("**/*", _route_guard)
                page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                self._wait_for_dom_settle(page, max_wait_ms=2000)

                if filter_selector and filter_value is not None:
                    el = page.query_selector(filter_selector)
                    if el and el.is_visible():
                        tag = (el.evaluate("e => e.tagName.toLowerCase()") or "")
                        if tag == "select":
                            el.select_option(str(filter_value))
                        else:
                            el.click()
                        if budget is not None:
                            budget.consume_browser_action(1)
                        self._wait_for_dom_settle(page, max_wait_ms=1500)

                if expand_selector:
                    for btn in page.query_selector_all(expand_selector)[:10]:
                        if btn.is_visible():
                            btn.click()
                            if budget is not None:
                                budget.consume_browser_action(1)
                    self._wait_for_dom_settle(page, max_wait_ms=1000)

                seen_fps: set[str] = set()
                seen_nav: set[tuple[str, str]] = set()
                seen_names: set[str] = set()
                all_records: List[Dict[str, Any]] = []
                html_parts: List[str] = []
                stop_reason = "MAX_PAGES_REACHED"
                blocked_reason: Optional[str] = None
                scrolls_done = 0
                pages_done = 0

                for _ in range(max(1, int(max_pages))):
                    eff_policy.check_cancelled_or_expired()
                    for _s in range(max(0, int(max_scrolls))):
                        prev_h = page.evaluate("document.body ? document.body.scrollHeight : 0")
                        page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
                        self._wait_for_dom_settle(page, max_wait_ms=900)
                        scrolls_done += 1
                        cur_h = page.evaluate("document.body ? document.body.scrollHeight : 0")
                        if cur_h <= prev_h:
                            break

                    cur_html = page.content()
                    cur_url = normalize_url(page.url)
                    blk = detect_access_block_or_captcha(cur_html)
                    if blk:
                        blocked_reason = blk
                        stop_reason = blk
                        break

                    html_parts.append(cur_html)
                    pages_done += 1
                    if budget is not None:
                        budget.consume_page(1)

                    recs = extract_link_preserving_records(cur_html, cur_url)
                    new_count = 0
                    for r in recs:
                        k = r["name"].lower()
                        if k not in seen_names:
                            seen_names.add(k)
                            all_records.append(r)
                            new_count += 1

                    cur_fp = fp_backend.content_fingerprint(page.inner_text("body") if page.query_selector("body") else cur_html)
                    ctrl_sel = load_more_selector or next_selector
                    ctrl_btn = page.query_selector(ctrl_sel) if ctrl_sel else None
                    has_ctrl = bool(ctrl_btn and ctrl_btn.is_visible() and ctrl_btn.is_enabled())

                    budget_out = False
                    if budget is not None:
                        try:
                            budget.check_time()
                            if budget.used_pages >= budget.max_pages or budget.used_browser_actions >= budget.max_browser_actions:
                                budget_out = True
                        except Exception:
                            budget_out = True

                    stop, reason = should_stop_pagination(
                        current_fingerprint=cur_fp,
                        seen_fingerprints=seen_fps,
                        new_entities_count=new_count,
                        current_url=cur_url,
                        seen_nav_states=seen_nav,
                        has_next_control=has_ctrl,
                        budget_exhausted=budget_out,
                    )
                    seen_fps.add(cur_fp)
                    seen_nav.add((cur_url, cur_fp))
                    if stop:
                        stop_reason = reason
                        break

                    ctrl_btn.click()
                    if budget is not None:
                        budget.consume_browser_action(1)
                    self._wait_for_dom_settle(page, max_wait_ms=1500)

                final_url = normalize_url(page.url)
                validate_url_and_resolve(final_url, policy=eff_policy, resolve_dns=True)
                full_html = "\n".join(html_parts)
                visible_text = page.inner_text("body") if page.query_selector("body") else ""
                return RenderedPageResult(
                    url=normalize_url(url),
                    final_url=final_url,
                    html=full_html,
                    visible_text=visible_text,
                    scroll_steps_executed=scrolls_done,
                    paginated_pages=max(1, pages_done),
                    warnings=warnings,
                    stop_reason=stop_reason,
                    blocked_reason=blocked_reason,
                    extracted_records=all_records,
                )
            finally:
                try:
                    ctx.close()
                except Exception:
                    pass

        return self._get_executor().submit(_run).result()


__all__ = ["BrowserUnavailableError", "PlaywrightBrowserRenderer", "RenderedPageResult"]
