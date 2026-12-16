# AniScrape (`aniscrape` v2.7.6)

Zero-dependency-core live web intelligence, company discovery, website-to-agent onboarding, and governed MCP tooling in Python — with optional Playwright rendering, optional Rust HTML extraction (`native/aniscrape_rust`), and optional Go high-concurrency networking (`native/aniscrape_go`).

> **Strict Core Dependency Guarantee:** Core installation has `dependencies = []` in `pyproject.toml` (Python `>=3.9` stdlib only). Optional extras add PDF parsing (`[pdf]`), DNS/MX lookups (`[dns]`), headless Playwright (`[browser]`), or `[all]`.

---

## Architecture Overview

```
aniscrape/
├── __init__.py              # Unified public Python package exports (v2.7.6)
├── contracts.py             # Typed contracts & 8 ResearchMode definitions
├── research_engine.py       # Unified 8-mode ResearchEngine + MCP/A2A cards
├── router.py                # ExecutionProfile (FAST/BALANCED/DEEP/AGENTIC/AUTO) & ResearchBudget
├── discovery.py             # Company discovery, directory extraction & domain verification
├── lead_intel.py            # Profiles, official contact filtering, tech detection & MX checks
├── dom_intel.py             # Site role classification, CAPTCHA/block detection & boilerplate pruning
├── extraction.py            # HTML/document/microdata extraction & chunking
├── extraction_backend.py    # PythonExtractionBackend & optional NativeRustExtractionBackend
├── net_backend.py           # PythonAsyncNetworkBackend & optional GoNetworkingBackend
├── async_engine.py          # AsyncPinnedConnectionPool & GlobalConcurrencyScheduler
├── autonomous_research.py   # Goal decomposition, evidence graph & gap-driven research loops
├── onboarding.py            # Multi-step website onboarding store, preview sessions & claim flow
├── monitoring.py            # Snapshot diffing, BatchResearchRunner & cross-job deduplication
├── browser.py               # Optional PlaywrightBrowserRenderer (respects SSRF/block guards)
├── providers.py             # Configurable provider registry & declarative REST provider adapters
└── mcp_server.py            # Read-only JSON-RPC 2.0 MCP stdio server

Top-level modules:
├── agentic_site.py          # Agent pack builder & HTTP hub server (llms.txt, AGENTS.md, /for-ai, /ask)
├── network_security.py      # SSRF protection, DNS-pinned sockets, ByteBudget & request limits
├── search_engine.py         # Zero-API live search (Bing/DDG/News RSS/HN) & official domain resolution
├── deep_extractor.py        # Clean in-page article & takeaway extraction
├── unified_retriever.py     # Exa-style 1-hop parallel fetch + micro-highlights
├── crawler.py               # Autonomous & scheduled Mercator-style web crawler
├── job_manager.py           # Crawl job configuration & recurring scheduler daemon
├── ingest_to_rag.py         # Markdown briefing formatter, Jaccard dedup & optional RAG upload sync
└── cli.py                   # Unified `aniscrape` CLI entrypoint
```

---

## Key Features (v2.7.6)

- **Physical Request & Cost Budgets:** `ResearchBudget`, `NetworkPolicy`, and `ExecutionRouter` enforce thread-safe, wire-level physical request counts, byte limits, wall-clock deadlines, and discovery-vs-verification budget allocation (`allocate_discovery_verification`) with fail-closed `BudgetExhaustedError` guards. Paid API calls and LLM spending default to `0` (`FREE_FIRST`).
- **Website Onboarding & Agentic Site Engine (`aniscrape.onboarding` + `agentic_site.py`):** Turn any website URL into live AI-readable surfaces (`llms.txt`, `AGENTS.md`, `agent.json`, `guest-agent.json`, `/for-ai`, `/@handle/ask`) through a multi-step onboarding flow with SSE progress streaming, inline metadata edits, look-and-feel customization, atomic pack claiming, and Guest Q&A sessions.
- **Company Discovery & Contact Hygiene (`aniscrape.discovery` + `aniscrape.lead_intel`):** Filter directory/aggregator chrome (`classify_site_role`), resolve official company domains (`resolve_official_domain`), verify geography & industry (`verify_geography_and_industry`), isolate official company contacts from publisher/directory contacts (`filter_official_company_contacts`), and check email syntax/MX records (`verify_domain_mx_detailed`).
- **SSRF & Network Safety (`network_security.py`):** Blocks loopback/private/reserved IPs by default (`allow_private_targets=False`), re-validates DNS resolution, enforces response byte caps, and preserves cancellation/timeout semantics.
- **Governed Read-Only MCP Server (`aniscrape.mcp_server`):** Exposes `aniscrape_research` and `aniscrape_verify_contact` over stdio JSON-RPC 2.0.

---

## Installation

```bash
# Core package (zero mandatory third-party dependencies)
pip install .

# Editable development install
pip install -e .

# Optional extras (PDF extraction, DNS/MX checks, Playwright browser)
pip install -e ".[pdf,dns,browser]"
# or everything:
pip install -e ".[all]"
```

Optional native backends live under `native/`:
- `native/aniscrape_rust`: PyO3/Rust acceleration (`NativeRustExtractionBackend`), auto-detected when installed; falls back to `PythonExtractionBackend`.
- `native/aniscrape_go`: Go worker binary (`aniscrape-net`), auto-detected via `ANISCRAPE_GO_NET_BIN` or `native/aniscrape_go/`; falls back safely to `PythonAsyncNetworkBackend`.

---

## How to Use

### 1. CLI Quick Start

```bash
# Show full CLI help
aniscrape --help

# Live web search (zero API keys)
aniscrape search "industrial automation Pune" --results 5

# 1-hop retrieval with micro-highlights
aniscrape 1hop "quantum computing breakthroughs 2026" --results 3

# Deep extract clean page content from a URL
aniscrape deep "https://example.com/about"

# Instant crawl + Markdown briefing generation
aniscrape crawl "B2B SaaS pricing strategies" --results 5

# Multi-page site spidering
aniscrape spider "https://example.com" --pages 10
```

### 2. Unified 8-Mode Research Engine (CLI & Python)

Supported `ResearchMode` values:
`DOMAIN_RESEARCH`, `COMPANY_DISCOVERY`, `PROSPECT_ENRICHMENT`, `SIGNAL_DISCOVERY`, `COMPANY_MONITORING`, `LIVE_WEB_RESEARCH`, `WEBSITE_KNOWLEDGE`, `AGENT_DISCOVERY`.

**CLI:**
```bash
aniscrape research DOMAIN_RESEARCH https://example.com --pages 8 --results 5 --check-mx
```

**Python SDK:**
```python
from aniscrape import NetworkPolicy, ResearchEngine, ResearchMode

engine = ResearchEngine(
    policy=NetworkPolicy(max_requests_per_run=40, allow_private_targets=False)
)

result = engine.run(
    ResearchMode.DOMAIN_RESEARCH,
    "https://example.com",
    max_pages=8,
    max_results=5,
    check_mx=True,
)
print(result.to_dict())
```

### 3. Budgeted Company Discovery & Domain Intelligence (Python)

```python
from aniscrape import (
    ResearchBudget,
    deep_discover_companies,
    filter_official_company_contacts,
)

budget = ResearchBudget(
    max_elapsed_seconds=45.0,
    max_requests=30,
    max_external_api_calls=0,  # free-first: zero paid API spend
    discovery_budget_fraction=0.55,
)

discovery = deep_discover_companies(
    "CNC manufacturing companies in Ahmedabad",
    max_companies=10,
    budget=budget,
)
print(discovery.to_dict())
```

### 4. Agentic Site Builder & Tobira-Style Onboarding Hub

**One-command Web UI Hub:**
```bash
# Start Hub UI at http://127.0.0.1:8088/
aniscrape hub --host 127.0.0.1 --port 8088
```

**CLI site pack workflow (`agentify` -> `serve-agent`):**
```bash
# Crawl site and build llms.txt, AGENTS.md, agent.json, guest-agent.json, /for-ai
aniscrape agentify https://example.com --handle exampleco --pages 15

# Serve generated @handle endpoints locally
aniscrape serve-agent --handle exampleco --host 127.0.0.1 --port 8088

# Export bundle to connected RAG bridge (optional)
aniscrape sync-rag --handle exampleco

# Re-crawl site for changes, refresh chatbot pack & optionally sync RAG / notify webhook
aniscrape resync --handle exampleco --sync-rag --webhook-url https://hooks.example.com/aniscrape --webhook-secret "$WEBHOOK_SECRET"
```

**Onboarding & Guest Session HTTP API (`aniscrape hub`):**
1. `POST /api/v1/onboarding/start` with `{"url": "https://example.com", "handle": "exampleco", "max_pages": 15}` -> returns a preview `token`.
2. `GET /api/v1/onboarding/{token}/events` -> SSE stream (`event: phase`, terminal `event: done`).
3. `GET /api/v1/onboarding/{token}` -> full preview snapshot (`stats`, `prepared_examples`, `ai_files.llms_txt`, `ai_files.speedup`, `status`).
4. `PATCH /api/v1/onboarding/{token}/progress` -> edit `display_name`, `pricing_facts`, `widget_look`, or `custom_rules`.
5. `POST /api/v1/onboarding/{token}/claim` with `{"handle": "exampleco"}` -> publishes `/@exampleco/llms.txt`, `/@exampleco/AGENTS.md`, `/@exampleco/agent.json`, `/api/v1/agents/exampleco/guest-agent.json`, `/@exampleco/for-ai`, and `/@exampleco/ask`.
6. Guest chat API:
   - `POST /api/v1/guest/session` -> creates a session token for `@exampleco`.
   - `POST /api/v1/guest/message` -> sends visitor/agent questions (`{"token": "...", "content": "What is the pricing?"}`).

### 5. Automated Site Re-Sync, Chatbot Updates & Signed Webhooks

Keep `@handle` agent packs, the guest chatbot (`/@handle/ask` & `/api/v1/guest/message`), and connected RAG knowledge bases synchronized when target websites change:

**Background Scheduler (`aniscrape hub` / `serve-agent`):**
```bash
# Re-crawl registered sites every 300s using ETag/Last-Modified, refresh AgentPack + RAG, and emit signed webhooks
aniscrape hub --host 127.0.0.1 --port 8088 --auto-resync-seconds 300 --auto-sync-rag --webhook-url https://hooks.example.com/aniscrape --webhook-secret "$ANISCRAPE_WEBHOOK_SECRET"
```

**HTTP Endpoints:**
- `POST /api/v1/webhooks/recrawl`: Inbound webhook (`{"handle": "exampleco"}` or `{"url": "https://example.com"}`, optional `sync_rag`, `force`, `webhook_url`). When `ANISCRAPE_WEBHOOK_SECRET` / `--webhook-secret` is set, verifies `X-Aniscrape-Signature` / `X-Hub-Signature-256` (`sha256=<hmac>`) or `Authorization: Bearer <secret>`.
- `POST /api/v1/agents/{handle}/resync`: On-demand conditional re-crawl + incremental `AgentPack` refresh (also available in Setup Studio `/@handle/setup`).
- `GET /api/v1/resync/status`: Inspect scheduler state and recent re-sync runs.

**Outbound Webhook Security:** `webhook_url` enforces `is_safe_url` SSRF & no-redirect guards and signs payloads (`X-Aniscrape-Event: site.changed`, `X-Aniscrape-Signature: sha256=...`) when a secret is configured.

### 6. Scheduled Crawls & Job Manager

```bash
aniscrape add-job ai-morning --query "enterprise AI agents" --time "09:00" --category "AI" --results 5
aniscrape list-jobs
aniscrape run ai-morning
aniscrape run-jobs
aniscrape status
aniscrape schedule
```

> `crawl_jobs.json` also supports `"type": "site_resync"` jobs (`handle`, `sync_rag`, `webhook_url`) to run scheduled website re-syncs alongside search briefings.

### 7. Read-Only MCP Server (Stdio JSON-RPC 2.0)

```bash
aniscrape mcp
```

Tools exposed by `aniscrape.mcp_server`:
- `aniscrape_research` (`mode`, `target`, `max_pages`, `max_results`, `check_mx`)
- `aniscrape_verify_contact` (`email`, `check_mx`)

---

## Offline Verification

Run the offline unit & security test suite in `C:\sidehuss\universal_scrapper`:

```bash
python -m unittest test_auto_resync_webhooks test_onboarding test_physical_request_budget test_core_modules test_agentic_site test_lead_intelligence test_v260_features test_v261_fixes test_v270_optimizations test_v271_discovery -v
```
