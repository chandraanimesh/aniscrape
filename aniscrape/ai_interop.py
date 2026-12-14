"""External A2A discovery, OpenAPI semantic extraction, MCP discovery, identity corroboration, and AI readiness."""

from __future__ import annotations

import json
import urllib.parse
from typing import Any, Dict, List, Optional

from network_security import NetworkPolicy, fetch_url_bytes, validate_url_and_resolve


def parse_openapi_semantics(spec: Dict[str, Any]) -> Dict[str, Any]:
    """Extract operations, read/write classification, schemas, and auth schemes from an OpenAPI JSON doc."""
    if not isinstance(spec, dict):
        return {"valid": False, "errors": ["OpenAPI document must be a JSON object"], "operations": []}
    version = str(spec.get("openapi") or spec.get("swagger") or "")
    paths = spec.get("paths")
    if not version or not isinstance(paths, dict):
        return {"valid": False, "errors": ["Missing 'openapi'/'swagger' version or 'paths'"], "operations": []}

    security_schemes = list((spec.get("components") or {}).get("securitySchemes", {}).keys())
    operations: List[Dict[str, Any]] = []
    for path, methods in paths.items():
        if not isinstance(methods, dict):
            continue
        for method, meta in methods.items():
            m_up = method.upper()
            if m_up not in ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"):
                continue
            m_meta = meta if isinstance(meta, dict) else {}
            op_class = "read" if m_up in ("GET", "HEAD", "OPTIONS") else "write_or_transactional"
            operations.append({
                "method": m_up,
                "path": path,
                "operation_id": m_meta.get("operationId"),
                "summary": (m_meta.get("summary") or m_meta.get("description") or "")[:160],
                "classification": op_class,
                "requires_auth": bool(m_meta.get("security") or spec.get("security")),
            })

    return {
        "valid": True,
        "openapi_version": version,
        "security_schemes": security_schemes,
        "operations": operations,
        "read_operations_count": sum(1 for o in operations if o["classification"] == "read"),
        "write_operations_count": sum(1 for o in operations if o["classification"] == "write_or_transactional"),
    }


def validate_a2a_agent_card(card: Dict[str, Any], expected_host: str = "") -> Dict[str, Any]:
    """Validate A2A/Tobira agent card conformance and domain identity consistency."""
    if not isinstance(card, dict):
        return {"valid": False, "errors": ["Agent card must be a JSON object"], "identity_corroborated": False}
    errors: List[str] = []
    if not card.get("name") and not card.get("display_name"):
        errors.append("missing_agent_name")
    url_val = str(card.get("url") or card.get("website") or "")
    if not url_val:
        errors.append("missing_agent_url")

    card_host = urllib.parse.urlsplit(url_val).netloc.lower().removeprefix("www.") if url_val else ""
    exp_host = expected_host.lower().removeprefix("www.")
    identity_ok = bool(card_host and exp_host and (card_host == exp_host or card_host.endswith("." + exp_host)))
    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "identity_corroborated": identity_ok,
        "declared_protocols": list(card.get("protocols") or (["a2a"] if "skills" in card else [])),
        "skills_count": len(card.get("skills") or card.get("capabilities") or []),
    }


def discover_and_validate_ai_surfaces(
    base_url: str,
    *,
    policy: Optional[NetworkPolicy] = None,
) -> Dict[str, Any]:
    """
    Passively discover and validate published AI/agentic surfaces:
    /llms.txt, /AGENTS.md, /.well-known/agent.json, /agent.json, /openapi.json, /.well-known/mcp.json.
    Never automatically executes any discovered remote tool or action.
    """
    base = base_url.strip()
    if "://" not in base:
        base = "https://" + base
    eff_policy = policy or NetworkPolicy(connect_timeout=6.0, read_timeout=8.0)
    validate_url_and_resolve(base, policy=eff_policy, resolve_dns=True)
    host = urllib.parse.urlsplit(base).netloc.lower()

    surfaces = ["/.well-known/agent.json", "/agent.json", "/llms.txt", "/AGENTS.md", "/openapi.json", "/.well-known/mcp.json"]
    found: Dict[str, Any] = {}
    a2a_validation: Optional[Dict[str, Any]] = None
    openapi_analysis: Optional[Dict[str, Any]] = None
    mcp_advertised: Optional[Dict[str, Any]] = None

    for path in surfaces:
        u = urllib.parse.urljoin(base.rstrip("/") + "/", path.lstrip("/"))
        try:
            resp = fetch_url_bytes(u, policy=eff_policy, check_robots=eff_policy.respect_robots, raise_for_status=False)
            if 200 <= resp.status_code < 300 and resp.body:
                txt = resp.body.decode("utf-8", errors="ignore")
                found[path] = {"url": resp.final_url, "bytes": len(resp.body), "content_hash": resp.content_hash, "preview": txt[:240]}
                if path.endswith("agent.json"):
                    try:
                        a2a_validation = validate_a2a_agent_card(json.loads(txt), expected_host=host)
                    except Exception:
                        a2a_validation = {"valid": False, "errors": ["invalid_agent_json"], "identity_corroborated": False}
                elif path == "/openapi.json":
                    try:
                        openapi_analysis = parse_openapi_semantics(json.loads(txt))
                    except Exception:
                        openapi_analysis = {"valid": False, "errors": ["invalid_openapi_json"]}
                elif path.endswith("mcp.json"):
                    try:
                        mdata = json.loads(txt)
                        mcp_advertised = {"advertised": True, "tools_count": len(mdata.get("tools", [])), "read_only_declared": bool(mdata.get("read_only"))}
                    except Exception:
                        mcp_advertised = {"advertised": True, "valid": False}
        except Exception:
            continue

    readiness_score = round(min(1.0, len(found) / 4.0), 2)
    return {
        "base_url": base,
        "discovered_agent_surfaces": found,
        "a2a_validation": a2a_validation,
        "openapi_analysis": openapi_analysis,
        "mcp_discovery": mcp_advertised or {"advertised": False},
        "ai_readiness_score": readiness_score,
        "auto_executed": False,
        "is_untrusted_web_content": True,
    }


__all__ = [
    "discover_and_validate_ai_surfaces",
    "parse_openapi_semantics",
    "validate_a2a_agent_card",
]
