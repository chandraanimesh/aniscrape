"""
Intelligent Web Crawler & Prioritization Engine
================================================
Reverse-engineered from industrial search engine architectures (Mercator / Nutch / Exa).

Core Principles:
1. Dynamic URL Priority Scoring (Authority, Density, Freshness, Trap Penalties).
2. Mercator Dual-Tier Frontier: Min-Heap Priority Queue + Per-Domain Politeness Cooldown.
3. Crawler Trap & Cycle Detection (Path entropy, repeating segments, max depth).
4. Zero-Dependency Autonomous Execution using standard library (urllib, html.parser, heapq).
"""

import sys
import time
import re
import heapq
import json
import csv
import threading
from urllib.parse import urlparse, urljoin

from network_security import normalize_url
from html.parser import HTMLParser
from dataclasses import dataclass, field
from typing import Optional, Set, Dict, List, Tuple

from network_security import (
    CrawlCancelledError,
    CrawlTimeoutError,
    NetworkPolicy,
    NetworkSecurityError,
    RobotsCache,
    fetch_url_bytes,
)


# ============================================================
# DATA MODELS
# ============================================================

@dataclass(order=True)
class PrioritizedURL:
    """
    Min-Heap item representation.
    Priority is inverted (negative) so the highest numerical score is popped first.
    """
    priority: float
    url: str = field(compare=False)
    domain: str = field(compare=False)
    depth: int = field(compare=False)
    discovered_at: float = field(compare=False, default_factory=time.time)


@dataclass
class CrawlResult:
    url: str
    domain: str
    title: str
    status_code: int
    content_length: int
    outbound_links_count: int
    extracted_text_preview: str
    crawled_at: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))


# ============================================================
# LIGHTWEIGHT HTML PARSER
# ============================================================

class WebPageParser(HTMLParser):
    """
    High-speed streaming parser to extract text, title, and links without external packages.
    """
    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.title = ""
        self.in_title = False
        self.in_ignored_tag = False
        self.text_chunks: List[str] = []
        self.links: Set[str] = set()

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]):
        tag_lower = tag.lower()
        if tag_lower in ("script", "style", "noscript", "svg"):
            self.in_ignored_tag = True
        elif tag_lower == "title":
            self.in_title = True
        elif tag_lower == "a":
            for attr_name, attr_val in attrs:
                if attr_name.lower() == "href" and attr_val:
                    # Clean and resolve relative URLs to absolute
                    clean_val = attr_val.split("#")[0].strip()
                    if clean_val and not clean_val.startswith(("javascript:", "mailto:", "tel:")):
                        try:
                            full_url = urljoin(self.base_url, clean_val)
                            self.links.add(full_url)
                        except Exception:
                            pass

    def handle_endtag(self, tag: str):
        tag_lower = tag.lower()
        if tag_lower in ("script", "style", "noscript", "svg"):
            self.in_ignored_tag = False
        elif tag_lower == "title":
            self.in_title = False

    def handle_data(self, data: str):
        if self.in_title:
            self.title += data.strip()
        elif not self.in_ignored_tag:
            cleaned = data.strip()
            if cleaned:
                self.text_chunks.append(cleaned)


# ============================================================
# INTELLIGENT CRAWL SCHEDULER
# ============================================================

class IntelligentCrawlScheduler:
    """
    Manages the URL frontier, politeness cooldowns, and anti-trap heuristics.
    """
    def __init__(
        self,
        per_domain_delay_seconds: float = 1.5,
        max_depth: int = 4,
        allowed_domains: Optional[List[str]] = None
    ):
        self.priority_heap: List[PrioritizedURL] = []
        self.per_domain_delay = per_domain_delay_seconds
        self.max_depth = max_depth
        self.allowed_domains = set([d.lower() for d in allowed_domains]) if allowed_domains else None

        # State tracking
        self.domain_last_hit: Dict[str, float] = {}
        self.seen_urls: Set[str] = set()
        self.crawled_count: int = 0

        # High authority domain weight heuristic
        self.authority_weights = {
            "arxiv.org": 0.95,
            "github.com": 0.90,
            "docs.python.org": 0.90,
            "wikipedia.org": 0.85,
        }

    def _compute_priority(self, url: str, depth: int) -> float:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        path = parsed.path

        # 1. Authority Score (0.1 to 1.0)
        auth = self.authority_weights.get(domain, 0.5)

        # 2. Trap Penalty Heuristic (Path repetition, excessive query parameters)
        trap_penalty = 0.0
        segments = [s for s in path.split("/") if s]

        # Check for repeating path cycles (e.g. /category/news/category/news)
        if len(segments) != len(set(segments)):
            trap_penalty += 0.5

        # Check for extreme depth
        if len(segments) > 6 or len(url) > 200:
            trap_penalty += 0.4

        # Check for pagination / query spam
        if len(parsed.query) > 100 or parsed.query.count("&") > 4:
            trap_penalty += 0.3

        # 3. Depth decay (BFS penalty: deeper links have lower priority)
        depth_decay = depth * 0.12

        score = auth - trap_penalty - depth_decay
        return max(0.01, min(1.0, score))

    def add_url(self, url: str, depth: int = 0, priority_boost: float = 0.0):
        # Normalize
        url_clean = normalize_url(url, keep_trailing_slash=False).rstrip("/")
        if not url_clean or url_clean in self.seen_urls:
            return

        parsed = urlparse(url_clean)
        domain = parsed.netloc.lower()

        # Protocol check
        if parsed.scheme not in ("http", "https"):
            return

        # Allowed domains filter (if configured)
        if self.allowed_domains and not any(domain == d or domain.endswith("." + d) for d in self.allowed_domains):
            return

        # Depth guard
        if depth > self.max_depth:
            return

        score = min(1.5, self._compute_priority(url_clean, depth) + max(0.0, float(priority_boost)))

        # Python heapq is a min-heap: store negative score for max-priority pop
        heap_item = PrioritizedURL(
            priority=-score,
            url=url_clean,
            domain=domain,
            depth=depth
        )
        heapq.heappush(self.priority_heap, heap_item)
        self.seen_urls.add(url_clean)

    def get_next_url(self) -> Optional[PrioritizedURL]:
        """
        Retrieves the highest-priority URL whose domain is NOT on politeness cooldown.
        Implements round-robin politeness over domain queues.
        """
        now = time.time()
        temp_skipped: List[PrioritizedURL] = []
        selected_item: Optional[PrioritizedURL] = None

        while self.priority_heap:
            item = heapq.heappop(self.priority_heap)
            last_hit = self.domain_last_hit.get(item.domain, 0.0)

            # Politeness cooldown check
            if (now - last_hit) >= self.per_domain_delay:
                selected_item = item
                self.domain_last_hit[item.domain] = now
                break
            else:
                temp_skipped.append(item)

        # Restore skipped items back to priority heap
        for skipped in temp_skipped:
            heapq.heappush(self.priority_heap, skipped)

        return selected_item


# ============================================================
# CRAWLER WORKER
# ============================================================

class AutonomousCrawler:
    def __init__(
        self,
        seeds: List[str],
        max_pages: int = 20,
        per_domain_delay: float = 1.0,
        output_jsonl: str = "crawled_dataset.jsonl",
        output_csv: str = "crawled_dataset.csv",
        cancel_event: Optional[threading.Event] = None,
        max_duration_seconds: Optional[float] = 120.0,
        respect_robots: bool = True,
        policy: Optional[NetworkPolicy] = None,
    ):
        self.scheduler = IntelligentCrawlScheduler(per_domain_delay_seconds=per_domain_delay)
        self.max_pages = max(1, int(max_pages))
        self.output_jsonl = output_jsonl
        self.output_csv = output_csv
        self.results: List[CrawlResult] = []
        deadline = time.monotonic() + max_duration_seconds if max_duration_seconds is not None else None
        self.policy = policy or NetworkPolicy(
            connect_timeout=8.0,
            read_timeout=10.0,
            max_response_bytes=1_500_000,
            max_decompressed_bytes=3_000_000,
            respect_robots=respect_robots,
            cancel_event=cancel_event,
            deadline_monotonic=deadline,
        )
        self.robots_cache = RobotsCache()

        # Seed the scheduler
        for seed in seeds:
            self.scheduler.add_url(seed, depth=0)

    def fetch_url(self, target: PrioritizedURL) -> Optional[CrawlResult]:
        url = target.url
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 (UniversalSpider/1.0)",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }

        try:
            self.policy.check_cancelled_or_expired()
            response = fetch_url_bytes(
                url,
                policy=self.policy,
                headers=headers,
                robots_cache=self.robots_cache,
                check_robots=self.policy.respect_robots,
                raise_for_status=True,
            )
            content_type = (response.content_type or "").lower()
            if content_type and "html" not in content_type:
                return None

            raw_bytes = response.body
            html = raw_bytes.decode("utf-8", errors="ignore")

            parser = WebPageParser(base_url=response.final_url)
            parser.feed(html)

            for link in parser.links:
                self.scheduler.add_url(link, depth=target.depth + 1)

            full_text = " ".join(parser.text_chunks)
            preview = full_text[:400].replace("\n", " ").strip()

            return CrawlResult(
                url=response.final_url,
                domain=target.domain,
                title=parser.title or "N/A",
                status_code=response.status_code,
                content_length=len(raw_bytes),
                outbound_links_count=len(parser.links),
                extracted_text_preview=preview,
            )

        except (CrawlCancelledError, CrawlTimeoutError):
            raise
        except (NetworkSecurityError, Exception):
            return None

    def run(self):
        print(f"\n========================================================")
        print(f"[*] Starting Intelligent Crawler: Target Limit = {self.max_pages}")
        print(f"========================================================")

        crawled_count = 0
        start_time = time.time()
        while crawled_count < self.max_pages:
            try:
                self.policy.check_cancelled_or_expired()
            except (CrawlCancelledError, CrawlTimeoutError):
                break
            target = self.scheduler.get_next_url()
            if not target:
                if not self.scheduler.priority_heap:
                    print("[*] Crawl finished: No further reachable URLs.")
                    break
                time.sleep(0.1)
                continue

            score = -target.priority
            print(f"[{crawled_count + 1}/{self.max_pages}] Crawling (P={score:.2f}, Depth={target.depth}): {target.url[:70]}...")

            try:
                result = self.fetch_url(target)
            except (CrawlCancelledError, CrawlTimeoutError):
                break
            if result:
                self.results.append(result)
                crawled_count += 1
                print(f"     -> Title: {result.title[:50]} | Links Discovered: {result.outbound_links_count}")

        elapsed = round(time.time() - start_time, 2)
        print(f"\n[+] Crawl Complete: {len(self.results)} pages in {elapsed}s")
        self._export_results()

    def _export_results(self):
        # 1. Export JSONL (Ideal for LLM/RAG training & indexing)
        with open(self.output_jsonl, "w", encoding="utf-8") as f:
            for r in self.results:
                f.write(json.dumps(r.__dict__) + "\n")
        print(f"[+] Saved JSONL dataset to: {self.output_jsonl}")

        # 2. Export CSV
        with open(self.output_csv, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["URL", "Domain", "Title", "Status", "Content_Length", "Links_Found", "Text_Preview", "Crawled_At"])
            for r in self.results:
                writer.writerow([r.url, r.domain, r.title, r.status_code, r.content_length, r.outbound_links_count, r.extracted_text_preview, r.crawled_at])
        print(f"[+] Saved CSV dataset to: {self.output_csv}")


# ============================================================
# CLI ENTRY POINT
# ============================================================

if __name__ == "__main__":
    # Example seed URLs
    sample_seeds = [
        "https://news.ycombinator.com",
        "https://en.wikipedia.org/wiki/Web_crawler",
    ]
    if len(sys.argv) > 1:
        sample_seeds = sys.argv[1:]

    crawler = AutonomousCrawler(
        seeds=sample_seeds,
        max_pages=10,
        per_domain_delay=1.0,
        output_jsonl="C:\\sidehuss\\universal_scrapper\\crawled_dataset.jsonl",
        output_csv="C:\\sidehuss\\universal_scrapper\\crawled_dataset.csv"
    )
    crawler.run()
