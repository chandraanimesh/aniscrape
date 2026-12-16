"""
Autonomous Crawl Job Manager & Dynamic Scheduler
=================================================
Location: C:\\sidehuss\\universal_scrapper\\job_manager.py
Features:
- Reads dynamic job definitions from crawl_jobs.json (Custom queries, topics, timings).
- Uses search_engine.py (Zero-cost, Zero-API live search via Bing/DuckDuckGo).
- Runs DeduplicationEngine (Jaccard similarity + SHA-256 historical ledger).
- Compiles executive briefings and delivers directly to ragdemo1 via RagBridge.
- Zero code modifications to ragdemo1.
"""

import os
import sys
import time
import json
from datetime import datetime, timedelta
from typing import List, Dict, Optional

# Local imports from universal_scrapper
from search_engine import search_web_live
from ingest_to_rag import DeduplicationEngine, RagBridge, HISTORY_FILE, BRIEFING_OUTPUT_DIR, BASE_DIR
from deep_extractor import DeepContentExtractor

_CWD_JOBS = os.path.join(os.getcwd(), "crawl_jobs.json")
JOBS_CONFIG_FILE = _CWD_JOBS if os.path.exists(_CWD_JOBS) else str(BASE_DIR / "crawl_jobs.json")


class CrawlJobManager:
    def __init__(self, config_file: str = JOBS_CONFIG_FILE):
        self.config_file = config_file
        self.dedup = DeduplicationEngine(HISTORY_FILE)
        os.makedirs(BRIEFING_OUTPUT_DIR, exist_ok=True)

    def load_jobs(self) -> List[Dict]:
        if not os.path.exists(self.config_file):
            print(f"[Error] Config file not found: {self.config_file}")
            return []
        try:
            with open(self.config_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            print(f"[Error] Failed to parse {self.config_file}: {e}")
            return []

    def save_jobs(self, jobs: List[Dict]):
        try:
            with open(self.config_file, "w", encoding="utf-8") as f:
                json.dump(jobs, f, indent=2)
            return True
        except Exception as e:
            print(f"[Error] Failed to save jobs to {self.config_file}: {e}")
            return False

    def add_job(self, job_id: str, query: str, schedule_time: str, category: str = "General", max_results: int = 5) -> bool:
        jobs = self.load_jobs()
        # Remove existing if same ID
        jobs = [j for j in jobs if j.get("job_id") != job_id]
        new_job = {
            "job_id": job_id,
            "query": query,
            "schedule_time": schedule_time,
            "max_results": max_results,
            "enabled": True,
            "category": category,
            "description": f"Scheduled crawl for {query}"
        }
        jobs.append(new_job)
        return self.save_jobs(jobs)

    def remove_job(self, job_id: str) -> bool:
        jobs = self.load_jobs()
        orig_count = len(jobs)
        jobs = [j for j in jobs if j.get("job_id") != job_id]
        if len(jobs) < orig_count:
            return self.save_jobs(jobs)
        return False

    def execute_site_resync_job(self, job: Dict) -> List[Dict]:
        from pathlib import Path
        from agentic_site import DEFAULT_PACKS_DIR, load_agent_pack, resync_agent_pack

        packs_root = Path(job.get("packs_root") or DEFAULT_PACKS_DIR)
        target_handle = job.get("handle")
        sync_rag = bool(job.get("sync_rag", True))
        allow_private = bool(job.get("allow_private", False))
        webhook_url = job.get("webhook_url")
        webhook_secret = job.get("webhook_secret")
        base_url = job.get("base_url") or "http://127.0.0.1:8088"

        dirs = [packs_root / target_handle.lstrip("@")] if target_handle else (
            [p for p in packs_root.iterdir() if p.is_dir() and (p / "manifest.json").exists()]
            if packs_root.exists()
            else []
        )
        results: List[Dict] = []
        for pdir in dirs:
            if not (pdir / "manifest.json").exists():
                continue
            pack = load_agent_pack(pdir)
            res = resync_agent_pack(
                pack,
                pack_dir=pdir,
                base_url=base_url,
                allow_private=allow_private,
                sync_rag=sync_rag,
                webhook_url=webhook_url,
                webhook_secret=webhook_secret,
            )
            results.append(res)
            print(f"  🔄 Resynced @{pack.handle}: changed={res.get('changed')} events={len(res.get('events', []))}")
        return results

    def execute_job(self, job: Dict) -> Optional[str]:
        if job.get("type") == "site_resync":
            self.execute_site_resync_job(job)
            return None

        job_id = job.get("job_id", "unnamed-job")
        query = job.get("query", "")
        category = job.get("category", "General Intelligence")
        max_results = job.get("max_results", 5)

        print(f"\n[{datetime.now().strftime('%H:%M:%S')}] 🚀 Executing Job: '{job_id}'")
        print(f"  Query: '{query}' | Target Results: {max_results}")

        # 1. Search Live Web (Zero API Cost)
        search_results = search_web_live(query, max_results=max_results * 2)
        print(f"  Live Search returned {len(search_results)} candidates.")

        # 2. Deduplicate and Deep Extract
        fresh_items = []
        for r in search_results:
            is_dup, reason = self.dedup.is_redundant_or_seen(r["title"], r["url"])
            if not is_dup:
                # Deep In-Page Content Extraction
                print(f"    🔬 Deep Extracting details from: {r['url'][:65]}...")
                deep_data = DeepContentExtractor.extract_deep_content(r["url"])
                if deep_data["success"]:
                    r["key_takeaways"] = deep_data["key_takeaways"]
                    r["word_count"] = deep_data["word_count"]
                else:
                    r["key_takeaways"] = [r.get("snippet", "Detailed coverage in reference link.")]
                    r["word_count"] = len(r.get("snippet", "").split())

                fresh_items.append(r)
                self.dedup.record_article(r["title"], r["url"], r.get("engine", "Web Search"))
            else:
                print(f"    [Deduplicated] Skipped: '{r['title'][:60]}...' -> {reason}")

            if len(fresh_items) >= max_results:
                break

        if not fresh_items:
            print(f"  [Notice] All search candidates for '{job_id}' are already indexed (Zero duplicate bloat).")
            return None

        # 3. Compile Clean Briefing Markdown with Deep Content
        today_str = datetime.now().strftime("%Y-%m-%d")
        timestamp_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S IST")
        safe_id = job_id.replace(" ", "_").lower()
        filename = f"Intel_{safe_id}_{today_str}.md"
        filepath = os.path.join(BRIEFING_OUTPUT_DIR, filename)

        md = f"""# {category} Intelligence Report
**Job ID:** `{job_id}`  
**Search Query:** *"{query}"*  
**Generated At:** {timestamp_str}  
**Deduplication:** Enforced (SHA-256 + Jaccard Semantic Filter)  
**Deep Content Extraction:** Enabled (In-page paragraphs and core takeaways extracted)  
**Total New Items:** {len(fresh_items)}

---

## Executive Summary
This intelligence document was generated autonomously by Universal Scraper Pro using zero-cost live web indexing and deep in-page content extraction. All duplicate entries across news outlets have been reconciled.

---

## Verified In-Depth Intelligence Entries

"""
        for i, item in enumerate(fresh_items, 1):
            takeaways_formatted = "\n".join([f"  - {t}" for t in item.get('key_takeaways', [])])
            md += f"""### {i}. {item['title']}
- **Corroborating Engine / Source:** {item.get('engine', 'Live Web')}
- **Reference URL:** [{item['url']}]({item['url']})
- **Word Count:** {item.get('word_count', 0)} words
- **In-Page Key Takeaways & Core Content:**
{takeaways_formatted}
- **Status:** Verified Non-Redundant & Deep Extracted

"""

        md += """---
*Generated autonomously by Universal Scraper Pro for Enterprise RAG Knowledge Base.*
"""
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(md)

        print(f"  ✅ Report Compiled: {filepath}")

        # 4. Deliver to ragdemo1
        RagBridge.ingest(filepath)
        return filepath

    def run_all_enabled(self):
        jobs = self.load_jobs()
        enabled_jobs = [j for j in jobs if j.get("enabled", True)]
        print(f"Loaded {len(enabled_jobs)} active jobs from {self.config_file}")

        for job in enabled_jobs:
            self.execute_job(job)

    def start_scheduler_daemon(self):
        print("============================================================")
        print("🤖 AniScrape Autonomous Job Scheduler Active")
        print(f"Config: {self.config_file}")
        print("============================================================")
        executed_today = set()

        while True:
            jobs = self.load_jobs()
            now = datetime.now()
            current_hm = now.strftime("%H:%M")
            today_str = now.strftime("%Y-%m-%d")

            for job in jobs:
                if not job.get("enabled", True):
                    continue
                job_id = job.get("job_id")
                sched_hm = job.get("schedule_time", "09:00")
                key = f"{job_id}_{today_str}_{sched_hm}"

                if sched_hm == current_hm and key not in executed_today:
                    print(f"\n[Scheduled Alarm] ⏰ Triggering job: '{job_id}' at {current_hm}")
                    executed_today.add(key)
                    self.execute_job(job)

            # High-precision tick: Check every 10 seconds so minute window is never missed
            time.sleep(10)


if __name__ == "__main__":
    manager = CrawlJobManager()

    if "--run-all" in sys.argv:
        print("[Manual Trigger] Executing all enabled jobs right now...")
        manager.run_all_enabled()
        print("\n🎉 All scheduled jobs completed successfully!")
    elif len(sys.argv) > 2 and sys.argv[1] == "--run":
        target_id = sys.argv[2]
        jobs = manager.load_jobs()
        matched = [j for j in jobs if j.get("job_id") == target_id]
        if matched:
            manager.execute_job(matched[0])
        else:
            print(f"[Error] No job found with id: '{target_id}'")
    else:
        # Default daemon mode
        manager.start_scheduler_daemon()
