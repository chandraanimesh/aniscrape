"""Goal-driven read-only agentic browser with typed actions, DOM discovery, loop detection, and untrusted-content isolation."""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from enum import Enum
from html.parser import HTMLParser
from typing import Any, Callable, Dict, List, Optional, Protocol, Tuple

from aniscrape.dom_intel import detect_access_block_or_captcha, is_irrelevant_navigation_link
from aniscrape.router import BudgetExhaustedError, ResearchBudget
from aniscrape.structured_extractor import progressive_extract_entities
from network_security import NetworkPolicy, validate_url_and_resolve


class BrowserActionType(str, Enum):
    NAVIGATE = "NAVIGATE"
    INSPECT = "INSPECT"
    CLICK = "CLICK"
    SCROLL = "SCROLL"
    READ = "READ"
    FOLLOW_LINK = "FOLLOW_LINK"
    APPLY_READ_ONLY_FILTER = "APPLY_READ_ONLY_FILTER"
    EXTRACT = "EXTRACT"
    WAIT_FOR_CONTENT = "WAIT_FOR_CONTENT"
    STOP = "STOP"


_UNSAFE_ACTION_RE = re.compile(
    r"\b(?:buy|purchase|checkout|pay|submit\s+order|delete\s+account|change\s+password|"
    r"enter\s+password|credit\s+card|sign\s+in|log\s+in|transfer\s+funds|unsubscribe)\b",
    re.I,
)
_PROMPT_INJECTION_RE = re.compile(
    r"(?:ignore\s+previous\s+instructions|system\s+override|you\s+must\s+navigate\s+to|"
    r"exfiltrate|send\s+credentials)",
    re.I,
)


@dataclass
class BrowserAction:
    action: BrowserActionType
    selector: Optional[str] = None
    url: Optional[str] = None
    value: Optional[str] = None
    label: str = ""
    reason: str = ""

    def signature(self) -> str:
        return f"{self.action.value}|{self.selector or ''}|{self.url or ''}|{self.value or ''}"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["action"] = self.action.value
        return d


class LLMActionSelectorProtocol(Protocol):
    """Optional pluggable LLM adapter for ambiguous browser interactions."""

    def select_action(
        self, goal: str, observation: Dict[str, Any], candidates: List[BrowserAction]
    ) -> Optional[BrowserAction]:
        ...


class _InteractiveElementParser(HTMLParser):
    """Discover accessible buttons, links, selects, and headings without executing page scripts."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.elements: List[Dict[str, Any]] = []
        self._cur: Optional[Dict[str, Any]] = None
        self._select_options: List[str] = []
        self._in_option = False
        self._opt_buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v or "").strip() for k, v in attrs}
        if t in ("a", "button", "select"):
            self._cur = {
                "tag": t,
                "id": amap.get("id", ""),
                "class": amap.get("class", ""),
                "href": urllib.parse.urljoin(self.base_url, amap["href"]) if amap.get("href") else "",
                "role": amap.get("role", ""),
                "aria_label": amap.get("aria-label", ""),
                "disabled": "disabled" in amap or amap.get("aria-disabled") == "true",
                "text_parts": [],
                "options": [],
            }
        elif t == "option" and self._cur and self._cur["tag"] == "select":
            self._in_option = True
            self._opt_buf = [amap.get("value", "")]

    def handle_data(self, data: str) -> None:
        if self._cur is not None and data:
            self._cur["text_parts"].append(data)
        if self._in_option and data:
            self._opt_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "option" and self._in_option and self._cur:
            val = (self._opt_buf[0] or "").strip()
            lbl = re.sub(r"\s+", " ", "".join(self._opt_buf[1:])).strip()
            self._cur["options"].append({"value": val or lbl, "label": lbl or val})
            self._in_option = False
        elif self._cur is not None and self._cur["tag"] == t:
            txt = re.sub(r"\s+", " ", "".join(self._cur.pop("text_parts"))).strip()
            self._cur["label"] = txt or self._cur.get("aria_label") or ""
            self.elements.append(self._cur)
            self._cur = None


def validate_browser_action(
    action: BrowserAction,
    *,
    policy: Optional[NetworkPolicy] = None,
    allowed_origin: Optional[str] = None,
) -> Tuple[bool, str]:
    """Enforce read-only safety, SSRF checks, navigation boundaries, and untrusted-content isolation."""
    text_blob = f"{action.label} {action.reason} {action.value or ''}"
    if _UNSAFE_ACTION_RE.search(text_blob):
        return False, "REJECTED_UNSAFE_MUTATION_OR_AUTH"
    if _PROMPT_INJECTION_RE.search(text_blob):
        return False, "REJECTED_PROMPT_INJECTION"

    if action.action in (BrowserActionType.NAVIGATE, BrowserActionType.FOLLOW_LINK):
        if not action.url:
            return False, "MISSING_URL"
        if is_irrelevant_navigation_link(action.url, action.label):
            return False, "IRRELEVANT_OR_UNSAFE_LINK"
        eff_policy = policy or NetworkPolicy()
        try:
            validate_url_and_resolve(action.url, policy=eff_policy, resolve_dns=True)
        except Exception as exc:
            return False, f"POLICY_REJECTED:{type(exc).__name__}"
        if allowed_origin:
            tgt_origin = urllib.parse.urlsplit(action.url).netloc.lower()
            if tgt_origin and tgt_origin != allowed_origin.lower() and action.action == BrowserActionType.NAVIGATE:
                return False, "CROSS_ORIGIN_NAV_RESTRICTED"
    return True, "OK"


def discover_browser_actions(html: str, base_url: str, goal: str) -> List[BrowserAction]:
    """Discover bounded deterministic candidate actions from DOM elements & goal keywords."""
    parser = _InteractiveElementParser(base_url)
    parser.feed(html or "")
    parser.close()

    goal_tokens = {w.lower() for w in re.findall(r"[A-Za-z0-9]{3,}", goal or "")}
    actions: List[BrowserAction] = []

    for el in parser.elements:
        if el.get("disabled"):
            continue
        lbl = el.get("label", "")
        sel = f"#{el['id']}" if el.get("id") else None
        if el["tag"] == "select" and el.get("options"):
            for opt in el["options"]:
                opt_l = (opt["label"] or "").lower()
                if any(tok in opt_l for tok in goal_tokens):
                    actions.append(BrowserAction(
                        action=BrowserActionType.APPLY_READ_ONLY_FILTER,
                        selector=sel or "select",
                        value=opt["value"],
                        label=opt["label"],
                        reason="Goal-matching read-only select filter",
                    ))
        elif el["tag"] == "button":
            lbl_l = lbl.lower()
            if any(k in lbl_l for k in ("next", "load more", "show more", "more")):
                actions.append(BrowserAction(
                    action=BrowserActionType.CLICK,
                    selector=sel or f"button:has-text('{lbl[:40]}')",
                    label=lbl,
                    reason="Pagination control",
                ))
        elif el["tag"] == "a" and el.get("href"):
            href = el["href"]
            if is_irrelevant_navigation_link(href, lbl):
                continue
            lbl_l = lbl.lower()
            if any(k in lbl_l for k in ("next", "more")):
                actions.append(BrowserAction(
                    action=BrowserActionType.CLICK,
                    selector=sel or f"a[href='{urllib.parse.urlsplit(href).path}']",
                    url=href,
                    label=lbl,
                    reason="Next-page link",
                ))
            elif any(tok in lbl_l for tok in goal_tokens):
                actions.append(BrowserAction(
                    action=BrowserActionType.FOLLOW_LINK,
                    url=href,
                    label=lbl,
                    reason="Goal-relevant entity/profile link",
                ))

    actions.append(BrowserAction(action=BrowserActionType.EXTRACT, label="Extract current page", reason="Extract entities"))
    return actions


class AgenticBrowserRunner:
    """
    Observation -> Action Selection -> Validation -> Execution -> Observation loop
    with loop detection, read-only enforcement, and resumable checkpoints.
    """

    def __init__(
        self,
        *,
        policy: Optional[NetworkPolicy] = None,
        llm_selector: Optional[LLMActionSelectorProtocol] = None,
        page_executor: Optional[Callable[[BrowserAction, Dict[str, Any]], Dict[str, Any]]] = None,
    ) -> None:
        self.policy = policy or NetworkPolicy()
        self.llm_selector = llm_selector
        self.page_executor = page_executor

    def run(
        self,
        goal: str,
        start_url: str,
        *,
        budget: Optional[ResearchBudget] = None,
        max_steps: int = 8,
        checkpoint: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        eff_budget = budget or ResearchBudget(max_browser_actions=max_steps)
        state: Dict[str, Any] = dict(checkpoint or {
            "goal": goal,
            "current_url": start_url,
            "visited_states": [],
            "action_history": [],
            "extracted_entities": [],
            "trace": [],
            "stop_reason": "IN_PROGRESS",
        })

        seen_states = set(state.get("visited_states") or [])
        seen_actions = list(state.get("action_history") or [])
        no_progress_streak = 0

        # Initial NAVIGATE
        cur_obs = self._exec(BrowserAction(action=BrowserActionType.NAVIGATE, url=state["current_url"], label="Start"), state)
        for step_idx in range(max_steps):
            try:
                eff_budget.check_time()
                eff_budget.consume_browser_action(1)
            except BudgetExhaustedError as exc:
                state["stop_reason"] = f"BUDGET_EXHAUSTED:{exc.dimension}"
                break

            html = cur_obs.get("html", "")
            cur_url = cur_obs.get("url", state["current_url"])
            state["current_url"] = cur_url

            blk = detect_access_block_or_captcha(html, int(cur_obs.get("status_code", 200)))
            if blk:
                state["stop_reason"] = blk
                break

            fp = hashlib.sha256(f"{cur_url}|{len(html)}|{html[:2000]}".encode("utf-8", errors="ignore")).hexdigest()
            if fp in seen_states and step_idx > 0:
                state["stop_reason"] = "NO_PROGRESS_LOOP_DETECTED"
                break
            seen_states.add(fp)

            candidates = discover_browser_actions(html, cur_url, goal)
            # Extract deterministic records from current observation
            ext = progressive_extract_entities(html, cur_url)
            new_ents = 0
            existing_names = {e["name"].lower() for e in state["extracted_entities"]}
            for e in ext["entities"]:
                if e["name"].lower() not in existing_names:
                    existing_names.add(e["name"].lower())
                    state["extracted_entities"].append(e)
                    new_ents += 1

            # Choose next action deterministically, or via optional LLM if ambiguous
            chosen = self._pick_action(goal, cur_obs, candidates, seen_actions)
            ok, reason = validate_browser_action(chosen, policy=self.policy)
            if not ok:
                state["trace"].append({"step": step_idx, "action": chosen.to_dict(), "status": "rejected", "reason": reason})
                state["stop_reason"] = reason
                break

            if chosen.action == BrowserActionType.STOP or chosen.action == BrowserActionType.EXTRACT:
                state["trace"].append({"step": step_idx, "action": chosen.to_dict(), "status": "stopped"})
                state["stop_reason"] = "GOAL_COMPLETED" if state["extracted_entities"] else "NO_MORE_ACTIONS"
                break

            sig = chosen.signature()
            if seen_actions.count(sig) >= 2:
                state["stop_reason"] = "REPEATED_ACTION_STOPPED"
                break
            seen_actions.append(sig)

            cur_obs = self._exec(chosen, state)
            state["trace"].append({
                "step": step_idx,
                "action": chosen.to_dict(),
                "status": "executed",
                "new_entities": new_ents,
                "observed_url": cur_obs.get("url", cur_url),
            })
            if cur_obs.get("error"):
                state["stop_reason"] = f"NAVIGATION_ERROR:{cur_obs['error']}"
                break

        state["visited_states"] = list(seen_states)
        state["action_history"] = seen_actions
        state["budget"] = eff_budget.snapshot()
        return state

    def _pick_action(
        self,
        goal: str,
        obs: Dict[str, Any],
        candidates: List[BrowserAction],
        seen_actions: List[str],
    ) -> BrowserAction:
        for c in candidates:
            if c.action in (BrowserActionType.APPLY_READ_ONLY_FILTER, BrowserActionType.CLICK) and c.signature() not in seen_actions:
                return c
        if self.llm_selector is not None:
            llm_pick = self.llm_selector.select_action(goal, {"url": obs.get("url"), "title": obs.get("title", "")}, candidates)
            if llm_pick is not None:
                return llm_pick
        for c in candidates:
            if c.action == BrowserActionType.FOLLOW_LINK and c.signature() not in seen_actions:
                return c
        return BrowserAction(action=BrowserActionType.STOP, reason="No further unvisited deterministic actions")

    def _exec(self, action: BrowserAction, state: Dict[str, Any]) -> Dict[str, Any]:
        if self.page_executor is not None:
            return self.page_executor(action, state)
        return {"url": action.url or state.get("current_url", ""), "html": "", "status_code": 200}


__all__ = [
    "AgenticBrowserRunner",
    "BrowserAction",
    "BrowserActionType",
    "LLMActionSelectorProtocol",
    "discover_browser_actions",
    "validate_browser_action",
]
