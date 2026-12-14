"""Standalone governed read-only MCP stdio JSON-RPC 2.0 server (zero external dependencies)."""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, IO, Optional

from aniscrape.contracts import CONTRACT_VERSION, ResearchMode
from aniscrape.lead_intel import classify_business_contact, verify_domain_mx_detailed
from aniscrape.research_engine import ResearchEngine


MCP_TOOLS = [
    {
        "name": "aniscrape_research",
        "description": "Execute bounded read-only web/company research across 8 ResearchModes with SSRF protection.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": [m.value for m in ResearchMode]},
                "target": {"type": "string"},
                "max_pages": {"type": "integer", "minimum": 1, "maximum": 30, "default": 8},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 20, "default": 5},
                "check_mx": {"type": "boolean", "default": False},
            },
            "required": ["mode", "target"],
        },
    },
    {
        "name": "aniscrape_verify_contact",
        "description": "Validate email syntax and check domain MX / Null MX routing (never probes mailboxes).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "email": {"type": "string"},
                "check_mx": {"type": "boolean", "default": True},
            },
            "required": ["email"],
        },
    },
]


def handle_mcp_request(req: Dict[str, Any], *, engine: Optional[ResearchEngine] = None) -> Optional[Dict[str, Any]]:
    """Process a single JSON-RPC 2.0 MCP message and return response dict (or None for notifications)."""
    method = req.get("method", "")
    req_id = req.get("id")
    params = req.get("params") or {}

    if req_id is None and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "aniscrape-mcp", "version": CONTRACT_VERSION},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        eff_engine = engine or ResearchEngine()
        try:
            if name == "aniscrape_research":
                res = eff_engine.run(
                    args.get("mode", "DOMAIN_RESEARCH"),
                    args.get("target", ""),
                    max_pages=min(30, max(1, int(args.get("max_pages", 8)))),
                    max_results=min(20, max(1, int(args.get("max_results", 5)))),
                    check_mx=bool(args.get("check_mx", False)),
                )
                payload = res.to_dict()
            elif name == "aniscrape_verify_contact":
                email = str(args.get("email", "")).strip()
                bc = classify_business_contact(email, "mcp://input", check_mx=bool(args.get("check_mx", True)))
                payload = bc.to_dict()
            else:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}]},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}]},
            }

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_mcp_stdio(stdin: Optional[IO[str]] = None, stdout: Optional[IO[str]] = None) -> None:
    """Run blocking JSON-RPC 2.0 MCP server over stdio."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    engine = ResearchEngine()
    for line in in_stream:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except Exception:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            out_stream.write(json.dumps(err) + "\n")
            out_stream.flush()
            continue
        resp = handle_mcp_request(req, engine=engine)
        if resp is not None:
            out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out_stream.flush()


__all__ = ["MCP_TOOLS", "handle_mcp_request", "serve_mcp_stdio"]
