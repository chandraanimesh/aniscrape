# Universal Web Intelligence & Scraper Pro (v2.3)

An industrial-grade, zero-cost web intelligence, extraction, and scheduled crawling suite built using **Reverse-Engineered Search Engine Architectures (Mercator, DuckDuckGo, Bing, Diffbot)**.

Integrates seamlessly with Enterprise RAG systems (like `ragdemo1`) without touching backend code.

---

## 🏗️ System Architecture

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ 1. Universal Zero-API Search Engine (`search_engine.py`)                               │
│    - No Google / Brave Paid Search APIs needed (Zero cost, Zero KYC, No 2027 cutoff)   │
│    - Bing Reverse-Engineered Base64 URL Unpacker (`&u=a1<BASE64>`)                     │
│    - DuckDuckGo Fallback Engine with `uddg` direct URL unquoting                       │
└──────────────────────────────────────────┬─────────────────────────────────────────────┘
                                           │
┌──────────────────────────────────────────▼─────────────────────────────────────────────┐
│ 2. Dynamic Crawl Job Manager & Scheduler (`job_manager.py` + `crawl_jobs.json`)        │
│    - Schedule ANY query, topic, or keyword at ANY time (e.g. 09:00 AM, 14:00 PM)       │
│    - Automated Multi-Job Execution & Autonomous Background Daemon                      │
└──────────────────────────────────────────┬─────────────────────────────────────────────┘
                                           │
┌──────────────────────────────────────────▼─────────────────────────────────────────────┐
│ 3. Semantic Deduplication Engine (`ingest_to_rag.py`)                                  │
│    - Jaccard Keyword Token Overlap (Similarity >= 0.50 drops redundant stories)        │
│    - Historical SHA-256 Ledger: Prevents indexing the same news across multiple days   │
└──────────────────────────────────────────┬─────────────────────────────────────────────┘
                                           │
┌──────────────────────────────────────────▼─────────────────────────────────────────────┐
│ 4. Executive Briefing Formatter & Zero-Touch RAG Bridge                                │
│    - Generates Clean Markdown Intel Briefings (`Intel_<job_id>_<date>.md`)             │
│    - Automatically syncs into `ragdemo1/uploaded_docs/` & calls `/documents/upload`    │
└──────────────────────────────────────────┬─────────────────────────────────────────────┘
                                           │
┌──────────────────────────────────────────▼─────────────────────────────────────────────┐
│ 5. Universal In-Browser Chrome Extension Pro (v2.2) (`popup.html` + `popup.js`)        │
│    - On-Screen Floating Scraper Dock (Immune to Chrome popup close/freeze)             │
│    - Deep Adapters for MakeMyTrip (22 fields), Amazon, Flipkart, Naukri, & Any Site    │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## ⚡ Quick Start & Commands

### 1. Run Live Web Search (Zero API Keys):
```bash
python search_engine.py "quantum computing breakthroughs 2026"
```

### 2. Execute All Dynamic Scheduled Crawl Jobs Right Now:
```bash
python job_manager.py --run-all
```

### 3. Run a Specific Job by ID:
```bash
python job_manager.py --run ai-morning-intel
```

### 4. Start 24/7 Persistent Scheduler Daemon:
```bash
python job_manager.py
```

### 5. Define Custom Topics (`crawl_jobs.json`):
Add any new query, schedule time, and category:
```json
{
  "job_id": "crypto-ai-monitor",
  "query": "decentralized AI compute blockchain developments",
  "schedule_time": "11:00",
  "max_results": 5,
  "enabled": true,
  "category": "Decentralized AI",
  "description": "Daily tracking of AI agent compute networks"
}
```

---

## 🔒 Strict Isolation Guarantee
All scraping, crawling, deduplication, and scheduling code resides strictly inside `C:\sidehuss\universal_scrapper`. No tracked files in `ragdemo1` are altered.
