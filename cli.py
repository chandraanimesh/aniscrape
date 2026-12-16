"""
AniScrape Pro - Unified Command Line Interface (CLI)
====================================================
Location: C:\\sidehuss\\universal_scrapper\\cli.py
Command Name: aniscrape
"""

import sys
import os
import json
import re
from datetime import datetime
from pathlib import Path

# Ensure sibling modules (e.g. agentic_site.py) resolve when launched via static editable shims
_PACKAGE_ROOT = str(Path(__file__).resolve().parent)
if _PACKAGE_ROOT not in sys.path:
    sys.path.insert(0, _PACKAGE_ROOT)

# Local module imports
import ingest_to_rag
from search_engine import search_web_live
from deep_extractor import DeepContentExtractor
from job_manager import CrawlJobManager, JOBS_CONFIG_FILE
from ingest_to_rag import HISTORY_FILE, BRIEFING_OUTPUT_DIR
from crawler import AutonomousCrawler
from unified_retriever import unified_1hop_retrieve
from agentic_site import (
    DEFAULT_PACKS_DIR,
    create_agent_server,
    create_hub_server,
    load_agent_pack,
    resync_agent_pack,
    save_agent_pack,
    scan_site,
    sync_pack_to_rag,
)


def print_banner():
    print(r"""
╔═══════════════════════════════════════════════════════════════════════╗
║   ⚡ ANISCRAPE PRO — AI Analyst & Live Web Intelligence              ║
║   Zero-API Live Search • Deep In-Page Extraction • RAG Auto-Sync      ║
╚═══════════════════════════════════════════════════════════════════════╝
    """)


def print_help():
    print_banner()
    print("""Usage: aniscrape <command> [options]

1. DIRECT QUERY & IMMEDIATE CRAWL:
  aniscrape 1hop "<query>" [--results N]    Exa-Style Unified 1-Hop Neural Retrieval (Micro-Highlights)
  aniscrape search "<query>" [--results N]  Live web search (zero API keys, top results)
  aniscrape deep "<url>"                    Extract in-page article paragraphs & takeaways
  aniscrape crawl "<query>" [--results N]   1-Click instant crawl, deep-extract & sync to RAG!
  aniscrape spider "<seed_url>" [--pages N] Multi-page recursive Mercator crawler (CSV/JSONL export)

2. SCHEDULE MANAGEMENT (DIRECT FROM CLI):
  aniscrape add-job <job_id> --query "<query>" --time "<HH:MM>" [--category "<cat>"] [--results N]
  aniscrape remove-job <job_id>             Delete a scheduled job
  aniscrape list-jobs                       View all configured schedules
  aniscrape run <job_id>                    Execute a specific job on-demand
  aniscrape run-jobs                        Execute all active jobs right now
  aniscrape schedule                        Start 24/7 background scheduler daemon

3. SYSTEM HEALTH:
  aniscrape status                          Show tracked ledger count, reports & sync status

4. AGENTIC SITE ENGINE (Tobira-Compatible):
  aniscrape hub [--host 127.0.0.1] [--port 8088] [--allow-private]
                                            Start Universal Web UI: paste ANY company URL
                                            and auto-generate + serve live agent surfaces
  aniscrape agentify <url> [--handle H] [--pages N] [--base-url URL] [--out DIR]
                                            Scan site and generate llms.txt, AGENTS.md,
                                            agent.json, guest-agent.json, and /for-ai pack
  aniscrape serve-agent [--handle H | --dir DIR] [--host 127.0.0.1] [--port 8088]
                                            Serve single @handle (or Hub when omitted)
  aniscrape sync-rag [--handle H | --dir DIR]
                                            Export clean Markdown bundle & upload via RagBridge
  aniscrape resync [--handle H | --dir DIR] [--sync-rag] [--force] [--webhook-url URL]
                                            Re-crawl site for changes, update chatbot pack & sync RAG

Examples:
  aniscrape crawl "quantum computing breakthroughs 2026"
  aniscrape add-job tech-morning --query "latest AI LLMs" --time "09:30" --category "AI"
  aniscrape list-jobs
  aniscrape schedule
    """)


def cmd_1hop(query: str, num_results: int = 3, num_highlights: int = 2):
    print(f"\n⚡ [Exa-Style Unified 1-Hop Retrieval] Query: '{query}' | Results: {num_results}")
    print("Executing Concurrent Parallel Fetch & Micro-Highlighting...\n")
    data = unified_1hop_retrieve(query, num_results=num_results, num_highlights=num_highlights)
    print(f"🎉 Roundtrip Time: {data['elapsed_ms']} ms ({data['total_results']} sources retrieved):\n")
    for idx, r in enumerate(data["results"], 1):
        print(f"[{idx}] {r['title']}")
        print(f"    URL:    {r['url']}")
        print(f"    Engine: {r['engine']} | Article Size: {r['word_count']} words")
        print(f"    Micro-Highlights ({len(r['highlights'])} sentences):")
        for h in r["highlights"]:
            print(f"      • \"{h}\"")
        print()


def cmd_search(query: str, max_results: int = 5):
    print(f"\n🔍 Searching live web for: '{query}' (Results: {max_results}, Zero API Keys)...")
    results = search_web_live(query, max_results=max_results)
    print(f"Found {len(results)} clean results:\n")
    for idx, r in enumerate(results, 1):
        print(f"[{idx}] {r['title']}")
        print(f"    URL:     {r['url']}")
        print(f"    Engine:  {r['engine']}")
        print(f"    Snippet: {r['snippet'][:110]}...\n")


def cmd_deep(url: str):
    print(f"\n🔬 Deep Extracting Content from: {url} ...\n")
    data = DeepContentExtractor.extract_deep_content(url)
    if not data["success"]:
        print(f"⚠️ Could not extract deep content: {data.get('error', 'Unknown error')}")
        return

    print(f"Title:       {data['title']}")
    print(f"Description: {data['description'][:140]}...")
    print(f"Word Count:  {data['word_count']} words")
    print(f"\nKey In-Page Takeaways ({len(data['key_takeaways'])} extracted):")
    for i, t in enumerate(data['key_takeaways'], 1):
        print(f"  [{i}] {t}\n")


def cmd_spider(seed_url: str, max_pages: int = 5):
    print(f"\n🕷️ [Intelligent Mercator Spider] Starting recursive crawl at: {seed_url}")
    print(f"Target Pages: {max_pages} | Politeness Cooldown: 1.0s/domain\n")
    base_dir = os.path.dirname(os.path.abspath(__file__))
    crawler = AutonomousCrawler(
        seeds=[seed_url],
        max_pages=max_pages,
        per_domain_delay=1.0,
        output_jsonl=os.path.join(base_dir, "crawled_dataset.jsonl"),
        output_csv=os.path.join(base_dir, "crawled_dataset.csv")
    )
    crawler.run()


def cmd_instant_crawl(query: str, max_results: int = 5):
    print(f"\n🚀 [Instant 1-Click Crawl] Query: '{query}' | Results: {max_results}")
    manager = CrawlJobManager()
    temp_job = {
        "job_id": f"query_{int(datetime.now().timestamp())}",
        "query": query,
        "category": "On-Demand Intelligence",
        "max_results": max_results
    }
    report_file = manager.execute_job(temp_job)
    if report_file:
        print(f"\n🎉 Success! Crawled, deep-extracted and synced to ragdemo1:")
        print(f"   {report_file}")
    else:
        print("\n✅ All results for this query were already indexed (Zero duplicate bloat).")


def cmd_add_job(args):
    if len(args) < 1:
        print("Error: Missing job_id.\nUsage: aniscrape add-job <job_id> --query '<query>' --time '<HH:MM>' [--category '<cat>'] [--results N]")
        return

    job_id = args[0]
    query = ""
    schedule_time = "09:00"
    category = "General"
    max_results = 5

    i = 1
    while i < len(args):
        arg = args[i]
        if arg == "--query" and i + 1 < len(args):
            query = args[i + 1]
            i += 2
        elif arg == "--time" and i + 1 < len(args):
            schedule_time = args[i + 1]
            i += 2
        elif arg == "--category" and i + 1 < len(args):
            category = args[i + 1]
            i += 2
        elif arg == "--results" and i + 1 < len(args):
            try: max_results = int(args[i + 1])
            except ValueError: pass
            i += 2
        else:
            i += 1

    if not query:
        print("Error: --query is required!")
        return

    # Validate HH:MM
    if not re.match(r'^(?:[01]\d|2[0-3]):[0-5]\d$', schedule_time):
        print(f"Error: Invalid time format '{schedule_time}'. Please use 24-hour format HH:MM (e.g. 09:30, 18:00).")
        return

    manager = CrawlJobManager()
    success = manager.add_job(
        job_id=job_id,
        query=query,
        schedule_time=schedule_time,
        category=category,
        max_results=max_results
    )

    if success:
        print(f"\n✅ Job '{job_id}' successfully scheduled!")
        print(f"   • Query:    \"{query}\"")
        print(f"   • Time:     Everyday @ {schedule_time} IST")
        print(f"   • Category: {category}")
        print(f"   • Results:  Top {max_results} pages")
        print(f"\nRun 'aniscrape schedule' to activate the 24/7 background scheduler daemon.")
    else:
        print(f"❌ Failed to add job '{job_id}'. Check file permissions.")


def cmd_remove_job(job_id: str):
    manager = CrawlJobManager()
    if manager.remove_job(job_id):
        print(f"✅ Job '{job_id}' removed successfully.")
    else:
        print(f"⚠️ Job '{job_id}' not found.")


def cmd_status():
    print_banner()
    manager = CrawlJobManager()
    jobs = manager.load_jobs()
    enabled = [j for j in jobs if j.get("enabled", True)]

    ledger_count = 0
    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r", encoding="utf-8") as f:
                ledger_count = len(json.load(f))
        except Exception:
            pass

    briefings_count = len(os.listdir(BRIEFING_OUTPUT_DIR)) if os.path.exists(BRIEFING_OUTPUT_DIR) else 0
    rag_upload_dir = getattr(ingest_to_rag, "RAG_UPLOAD_DIR", None)
    rag_sync_count = len(os.listdir(rag_upload_dir)) if rag_upload_dir and os.path.exists(rag_upload_dir) else 0

    print("📊 Current System Health & Status:")
    print(f"  • Configured Jobs:          {len(jobs)} ({len(enabled)} active)")
    print(f"  • Deduplication Ledger:     {ledger_count} historical articles tracked (Zero redundancy)")
    print(f"  • Local Briefings Created:  {briefings_count} reports in {BRIEFING_OUTPUT_DIR}")
    print(f"  • RAG Knowledge Sync:       {rag_sync_count} documents (direct REST upload mode)" if not rag_upload_dir else f"  • RAG Knowledge Sync:       {rag_sync_count} documents in {rag_upload_dir}")
    print(f"  • Zero-API Search Engine:   READY (Bing Base64 Unpacker + DDG)")
    print(f"  • Deep In-Page Extractor:   READY (HTML boilerplate stripper)\n")


def cmd_list_jobs():
    manager = CrawlJobManager()
    jobs = manager.load_jobs()
    print_banner()
    print(f"📋 Configured Crawl Jobs ({len(jobs)} total):\n")
    for j in jobs:
        status_icon = "🟢 ACTIVE" if j.get("enabled", True) else "⚪ DISABLED"
        print(f"  • ID:       {j.get('job_id')} [{status_icon}]")
        print(f"    Schedule: Everyday @ {j.get('schedule_time', '09:00')} IST")
        print(f"    Query:    \"{j.get('query')}\"")
        print(f"    Category: {j.get('category')}\n")


def parse_query_and_count(args: list, default_query: str = "", default_count: int = 5):
    results_count = default_count
    clean_parts = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("--results", "-n") and i + 1 < len(args):
            try:
                results_count = int(args[i + 1])
                i += 2
                continue
            except ValueError:
                pass
        clean_parts.append(arg)
        i += 1
    q = " ".join(clean_parts).strip() if clean_parts else default_query
    return q, results_count


def cmd_agentify(args: list):
    import argparse
    parser = argparse.ArgumentParser(prog="aniscrape agentify")
    parser.add_argument("url", help="Target website URL to scan")
    parser.add_argument("--handle", default=None, help="Public agent handle (without @)")
    parser.add_argument("--pages", type=int, default=25, help="Max pages to crawl (default: 25)")
    parser.add_argument("--base-url", default="http://127.0.0.1:8088", help="Base URL embedded in generated links")
    parser.add_argument("--out", default=None, help="Output directory for generated agent pack")
    parser.add_argument("--allow-private", action="store_true", help="Allow scanning localhost/private IPs")
    ns = parser.parse_args(args)

    print(f"\n🤖 Scanning {ns.url} (max_pages={ns.pages})...")
    pack = scan_site(
        ns.url,
        handle=ns.handle,
        max_pages=max(1, ns.pages),
        allow_private=ns.allow_private,
    )
    out_dir = Path(ns.out) if ns.out else (DEFAULT_PACKS_DIR / pack.handle)
    saved = save_agent_pack(pack, out_dir, base_url=ns.base_url)

    print(f"✅ Generated Agent Pack for '{pack.display_name}' (@{pack.handle})")
    print(f"   • Indexed pages:  {len(pack.pages)}")
    print(f"   • Services found: {len(pack.services)}")
    print(f"   • Contacts found: {len(pack.contacts)}")
    print(f"   • Pricing facts:  {len(pack.pricing_facts)}")
    print(f"   • Output folder:  {saved}")
    print(f"\nNext: run 'aniscrape serve-agent --handle {pack.handle}' to serve live endpoints.\n")


def cmd_serve_agent(args: list, force_hub: bool = False):
    import argparse
    parser = argparse.ArgumentParser(prog="aniscrape hub" if force_hub else "aniscrape serve-agent")
    parser.add_argument("--handle", default=None, help="Serve a single handle under agent_packs/")
    parser.add_argument("--dir", default=None, help="Path to a single saved agent pack directory")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8088, help="Bind port (default: 8088)")
    parser.add_argument("--public-url", default=None, help="Public origin URL for Link headers & discovery")
    parser.add_argument("--allow-private", action="store_true", help="Allow scanning localhost/private URLs in Hub")
    parser.add_argument("--auto-resync-seconds", type=float, default=None, help="Enable background site re-crawl interval (seconds)")
    parser.add_argument("--auto-sync-rag", action="store_true", help="Auto-upload changed packs via RagBridge on resync")
    parser.add_argument("--webhook-url", default=None, help="Outbound webhook URL notified when a site changes")
    parser.add_argument("--webhook-secret", default=None, help="HMAC secret for inbound/outbound webhooks")
    ns = parser.parse_args(args)

    base = (ns.public_url or f"http://{ns.host}:{ns.port}").rstrip("/")

    if not force_hub and (ns.dir or ns.handle):
        pack_dir = Path(ns.dir) if ns.dir else (DEFAULT_PACKS_DIR / ns.handle.lstrip("@"))
        pack = load_agent_pack(pack_dir)
        server = create_agent_server(
            pack,
            host=ns.host,
            port=ns.port,
            public_base_url=base,
            pack_dir=pack_dir,
            allow_private=ns.allow_private,
            auto_resync_interval_seconds=ns.auto_resync_seconds,
            auto_sync_rag=ns.auto_sync_rag if ns.auto_sync_rag else None,
            webhook_url=ns.webhook_url,
            webhook_secret=ns.webhook_secret,
        )
        print(f"\n🚀 Serving @{pack.handle} ({pack.display_name}) at {base}")
        print(f"   • Human page:       {base}/@{pack.handle}")
        print(f"   • llms.txt:         {base}/@{pack.handle}/llms.txt")
        print(f"   • AGENTS.md:        {base}/@{pack.handle}/AGENTS.md")
        print(f"   • agent.json:       {base}/@{pack.handle}/agent.json")
        print(f"   • guest-agent.json: {base}/api/v1/agents/{pack.handle}/guest-agent.json")
        print(f"   • /for-ai:          {base}/@{pack.handle}/for-ai")
        print(f"   • Ask endpoint:     {base}/@{pack.handle}/ask?q=What+do+you+do")
        print(f"   • Webhook endpoint: POST {base}/api/v1/webhooks/recrawl")
    else:
        server = create_hub_server(
            host=ns.host,
            port=ns.port,
            public_base_url=base,
            packs_root=DEFAULT_PACKS_DIR,
            allow_private=ns.allow_private,
            auto_resync_interval_seconds=ns.auto_resync_seconds,
            auto_sync_rag=ns.auto_sync_rag if ns.auto_sync_rag else None,
            webhook_url=ns.webhook_url,
            webhook_secret=ns.webhook_secret,
        )
        print(f"\n🌐 Universal Agentic Site Hub running at {base}/")
        print(f"   • Open {base}/ in your browser and paste ANY company website URL")
        print(f"   • API endpoint:     POST {base}/api/v1/agentify  {{\"url\": \"https://...\"}}")
        print(f"   • Webhook endpoint: POST {base}/api/v1/webhooks/recrawl")
        print(f"   • Saved packs dir:  {DEFAULT_PACKS_DIR}")

    print("Press Ctrl+C to stop.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n🛑 Stopping Agentic Site server.")
        server.shutdown()
    finally:
        server.server_close()


def cmd_sync_rag(args: list):
    import argparse
    parser = argparse.ArgumentParser(prog="aniscrape sync-rag")
    parser.add_argument("--handle", default=None, help="Handle under agent_packs/")
    parser.add_argument("--dir", default=None, help="Path to saved agent pack directory")
    parser.add_argument("--base-url", default="http://127.0.0.1:8088", help="Base URL for rendered links")
    ns = parser.parse_args(args)

    if ns.dir:
        pack_dir = Path(ns.dir)
    elif ns.handle:
        pack_dir = DEFAULT_PACKS_DIR / ns.handle.lstrip("@")
    else:
        print("Specify --handle <name> or --dir <path>.")
        sys.exit(1)

    pack = load_agent_pack(pack_dir)
    try:
        res = sync_pack_to_rag(pack, pack_dir, base_url=ns.base_url)
    except ValueError as exc:
        print(f"⚠️ RAG sync blocked cleanly: {exc}")
        sys.exit(1)
    print(f"✅ Synced @{pack.handle} ({res.get('pages_synced')} pages) -> doc_id={res.get('document_id')} chunks={res.get('chunks_created')}")


def cmd_resync(args: list):
    import argparse
    parser = argparse.ArgumentParser(prog="aniscrape resync")
    parser.add_argument("--handle", default=None, help="Handle under agent_packs/")
    parser.add_argument("--dir", default=None, help="Path to saved agent pack directory")
    parser.add_argument("--base-url", default="http://127.0.0.1:8088", help="Base URL for rendered links")
    parser.add_argument("--sync-rag", action="store_true", help="Upload updated pack to RAG if changed")
    parser.add_argument("--force", action="store_true", help="Force pack rebuild & sync even if unchanged")
    parser.add_argument("--webhook-url", default=None, help="Outbound webhook URL to notify on change")
    parser.add_argument("--webhook-secret", default=None, help="HMAC secret for webhook signature")
    parser.add_argument("--allow-private", action="store_true", help="Allow localhost/private URLs")
    ns = parser.parse_args(args)

    if ns.dir:
        pack_dir = Path(ns.dir)
    elif ns.handle:
        pack_dir = DEFAULT_PACKS_DIR / ns.handle.lstrip("@")
    else:
        print("Specify --handle <name> or --dir <path>.")
        sys.exit(1)

    pack = load_agent_pack(pack_dir)
    res = resync_agent_pack(
        pack,
        pack_dir=pack_dir,
        base_url=ns.base_url,
        allow_private=ns.allow_private,
        force=ns.force,
        sync_rag=ns.sync_rag,
        webhook_url=ns.webhook_url,
        webhook_secret=ns.webhook_secret,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    if not res.get("ok"):
        sys.exit(1)


def cmd_research(args: list):
    import argparse
    from aniscrape.research_engine import ResearchEngine
    from network_security import NetworkPolicy

    parser = argparse.ArgumentParser(prog="aniscrape research")
    parser.add_argument("mode", help="Research mode (DOMAIN_RESEARCH, COMPANY_DISCOVERY, PROSPECT_ENRICHMENT, SIGNAL_DISCOVERY, COMPANY_MONITORING, LIVE_WEB_RESEARCH, WEBSITE_KNOWLEDGE, AGENT_DISCOVERY)")
    parser.add_argument("target", help="Target URL, domain, company name, or search query")
    parser.add_argument("--pages", type=int, default=10, help="Max pages to crawl")
    parser.add_argument("--results", type=int, default=5, help="Max search results")
    parser.add_argument("--check-mx", action="store_true", help="Verify domain MX records for emails")
    parser.add_argument("--allow-private", action="store_true", help="Allow private/localhost targets")
    ns = parser.parse_args(args)

    pol = NetworkPolicy(allow_private_targets=ns.allow_private) if ns.allow_private else None
    engine = ResearchEngine(policy=pol)
    res = engine.run(ns.mode, ns.target, max_pages=ns.pages, max_results=ns.results, check_mx=ns.check_mx)
    print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))


def main():
    if len(sys.argv) < 2:
        print_help()
        sys.exit(0)

    cmd = sys.argv[1].lower()

    if cmd in ("--help", "-h", "help"):
        print_help()
    elif cmd in ("1hop", "exa"):
        q, results_count = parse_query_and_count(sys.argv[2:], default_query="latest quantum computing advancements 2026", default_count=3)
        cmd_1hop(q, num_results=results_count)
    elif cmd == "search":
        q, results_count = parse_query_and_count(sys.argv[2:], default_query="latest AI breakthroughs", default_count=5)
        cmd_search(q, max_results=results_count)
    elif cmd == "deep":
        url = sys.argv[2] if len(sys.argv) > 2 else "https://en.wikipedia.org/wiki/Artificial_intelligence"
        cmd_deep(url)
    elif cmd == "crawl":
        q, results_count = parse_query_and_count(sys.argv[2:], default_query="generative AI", default_count=5)
        cmd_instant_crawl(q, max_results=results_count)
    elif cmd == "spider":
        seed = sys.argv[2] if len(sys.argv) > 2 else "https://news.ycombinator.com"
        pages_count = 5
        if "--pages" in sys.argv:
            idx = sys.argv.index("--pages")
            if idx + 1 < len(sys.argv):
                try: pages_count = int(sys.argv[idx + 1])
                except ValueError: pass
        cmd_spider(seed, max_pages=pages_count)
    elif cmd == "add-job":
        cmd_add_job(sys.argv[2:])
    elif cmd == "remove-job":
        if len(sys.argv) < 3:
            print("Usage: aniscrape remove-job <job_id>")
        else:
            cmd_remove_job(sys.argv[2])
    elif cmd == "run-jobs":
        manager = CrawlJobManager()
        manager.run_all_enabled()
    elif cmd == "run":
        if len(sys.argv) < 3:
            print("Please specify job_id: aniscrape run <job_id>")
            sys.exit(1)
        job_id = sys.argv[2]
        manager = CrawlJobManager()
        jobs = manager.load_jobs()
        matched = [j for j in jobs if j.get("job_id") == job_id]
        if matched:
            manager.execute_job(matched[0])
        else:
            print(f"Error: Job '{job_id}' not found.")
    elif cmd == "schedule":
        manager = CrawlJobManager()
        manager.start_scheduler_daemon()
    elif cmd == "status":
        cmd_status()
    elif cmd == "list-jobs":
        cmd_list_jobs()
    elif cmd == "agentify":
        cmd_agentify(sys.argv[2:])
    elif cmd == "serve-agent":
        cmd_serve_agent(sys.argv[2:], force_hub=False)
    elif cmd == "hub":
        cmd_serve_agent(sys.argv[2:], force_hub=True)
    elif cmd == "sync-rag":
        cmd_sync_rag(sys.argv[2:])
    elif cmd == "resync":
        cmd_resync(sys.argv[2:])
    elif cmd == "research":
        cmd_research(sys.argv[2:])
    elif cmd == "mcp":
        from aniscrape.mcp_server import serve_mcp_stdio
        serve_mcp_stdio()
    else:
        print(f"Unknown command: '{cmd}'")
        print("Run 'aniscrape --help' for available commands.")


if __name__ == "__main__":
    main()
