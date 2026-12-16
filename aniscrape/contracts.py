"""Versioned structured contracts and evidence models for aniscrape 2.7.1."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


CONTRACT_VERSION = "2.7.6"


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


class ResearchMode(str, Enum):
    """Supported unified research execution modes."""

    DOMAIN_RESEARCH = "DOMAIN_RESEARCH"
    COMPANY_DISCOVERY = "COMPANY_DISCOVERY"
    PROSPECT_ENRICHMENT = "PROSPECT_ENRICHMENT"
    SIGNAL_DISCOVERY = "SIGNAL_DISCOVERY"
    COMPANY_MONITORING = "COMPANY_MONITORING"
    LIVE_WEB_RESEARCH = "LIVE_WEB_RESEARCH"
    WEBSITE_KNOWLEDGE = "WEBSITE_KNOWLEDGE"
    AGENT_DISCOVERY = "AGENT_DISCOVERY"


@dataclass
class ResearchEvidence:
    """Field-level provenance, freshness, and verification metadata for any extracted fact."""

    evidence_id: str
    source_url: str
    source_type: str  # html, jsonld, microdata, rdfa, llms_txt, sitemap, spa_bundle, pdf, docx, search_snippet, dns_mx, http_header
    snippet: str
    extracted_at: str = field(default_factory=utc_now_iso)
    final_url: Optional[str] = None
    content_hash: Optional[str] = None
    verification_status: str = "OBSERVED"  # VERIFIED, OBSERVED, INFERRED, UNVERIFIED, CONFLICTING
    confidence: float = 0.7
    confidence_reason: str = "Observed in fetched source"
    uncertainty_reason: Optional[str] = None
    is_untrusted_web_content: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PageClassification:
    """Semantic classification of a crawled web page for goal-aware prioritization."""

    url: str
    category: str  # home, pricing, product, about, contact, careers, news, security_compliance, docs, legal, blog, other
    confidence: float
    matched_signals: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FormDescriptor:
    """Passive descriptor of a discovered HTML form (never auto-executed)."""

    action_url: str
    method: str
    purpose: str  # contact, demo_request, newsletter, search, login, checkout, other
    fields: List[Dict[str, str]] = field(default_factory=list)
    source_url: str = ""
    is_untrusted_web_content: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ProductItem:
    """Structured product, service, or pricing tier extracted from HTML, tables, or Schema.org."""

    name: str
    description: str = ""
    category: str = "offering"
    price: Optional[str] = None
    currency: Optional[str] = None
    billing_cycle: Optional[str] = None
    source_url: str = ""
    evidence: List[ResearchEvidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CompanyDiscoveryResult:
    """Candidate company discovered via search/directory queries with domain resolution status."""

    query: str
    candidate_name: str
    candidate_url: str
    resolved_domain: Optional[str] = None
    is_official_domain: Optional[bool] = None
    domain_resolution_method: str = "unresolved"  # direct_match, search_rank, jsonld_sameas, unresolved
    snippet: str = ""
    search_engine: str = ""
    rank: int = 0
    evidence: List[ResearchEvidence] = field(default_factory=list)
    source_provenance: Dict[str, Any] = field(default_factory=dict)
    is_untrusted_web_content: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class BusinessContact:
    """Publicly published business contact with explicit verification status (no guessed/mailbox claims)."""

    contact_type: str  # email, phone, social, contact_form
    value: str
    normalized_value: Optional[str] = None
    role_or_label: Optional[str] = None
    department: Optional[str] = None  # sales, support, press, careers, general, leadership
    person_name: Optional[str] = None
    syntax_valid: bool = False
    mx_verified: Optional[bool] = None  # True = domain has MX records (NOT mailbox check); None = not checked
    is_role_based: bool = False
    is_third_party_domain: bool = False
    domain_matches_company: Optional[bool] = None
    verification_status: str = "OBSERVED"  # MX_VERIFIED, SYNTAX_ONLY, THIRD_PARTY_UNVERIFIED, OBSERVED, UNVERIFIED
    evidence: List[ResearchEvidence] = field(default_factory=list)
    is_untrusted_web_content: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TechnologySignal:
    """Detected technology/stack indicator from passive HTTP/HTML/script inspection."""

    name: str
    category: str  # cms, framework, analytics, crm, payments, cloud_cdn, auth, chat, ecommerce, other
    version: Optional[str] = None
    detection_source: str = "html_meta"  # http_header, html_meta, script_url, dom_pattern, dns_txt
    confidence: float = 0.7
    evidence: List[ResearchEvidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class BusinessSignal:
    """Observed public business activity signal (never claimed as confirmed buying intent)."""

    signal_type: str  # hiring, pricing_change, product_launch, expansion, compliance_trust, partnership, funding_news, tech_adoption
    title: str
    summary: str
    detected_at: str = field(default_factory=utc_now_iso)
    published_at: Optional[str] = None
    strength: str = "MEDIUM"  # HIGH, MEDIUM, LOW
    is_confirmed_intent: bool = False  # Always False: signals are opportunity indicators, not confirmed intent
    evidence: List[ResearchEvidence] = field(default_factory=list)
    is_untrusted_web_content: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CompanyProfile:
    """Normalized B2B company intelligence profile with explicit provenance and unknown tracking."""

    canonical_domain: str
    root_url: str
    display_name: str
    legal_name: Optional[str] = None
    description: Optional[str] = None
    industry: Optional[str] = None
    headquarters: Optional[str] = None
    locations: List[str] = field(default_factory=list)
    employee_range: Optional[str] = None
    languages: List[str] = field(default_factory=list)
    offerings: List[ProductItem] = field(default_factory=list)
    pricing_summary: List[str] = field(default_factory=list)
    leadership: List[Dict[str, str]] = field(default_factory=list)
    social_links: List[Dict[str, str]] = field(default_factory=list)
    contacts: List[BusinessContact] = field(default_factory=list)
    forms: List[FormDescriptor] = field(default_factory=list)
    technologies: List[TechnologySignal] = field(default_factory=list)
    signals: List[BusinessSignal] = field(default_factory=list)
    conflicts: List[Dict[str, Any]] = field(default_factory=list)
    field_provenance: Dict[str, List[ResearchEvidence]] = field(default_factory=dict)
    evidence: List[ResearchEvidence] = field(default_factory=list)
    completeness_score: float = 0.0
    unknown_fields: List[str] = field(default_factory=list)
    contract_version: str = CONTRACT_VERSION
    is_untrusted_web_content: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class BusinessChangeEvent:
    """Structured delta detected between a previous snapshot and current crawl/profile."""

    event_id: str
    canonical_domain: str
    change_type: str  # page_added, page_modified, page_removed, pricing_changed, contact_changed, leadership_changed, signal_added
    summary: str
    previous_hash: Optional[str] = None
    current_hash: Optional[str] = None
    previous_value: Optional[Any] = None
    current_value: Optional[Any] = None
    detected_at: str = field(default_factory=utc_now_iso)
    evidence: List[ResearchEvidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ResearchJobResult:
    """Unified output envelope across all 8 research modes."""

    job_id: str
    mode: str
    status: str  # complete, partial, failed, cancelled
    target: str
    discoveries: List[CompanyDiscoveryResult] = field(default_factory=list)
    profiles: List[CompanyProfile] = field(default_factory=list)
    change_events: List[BusinessChangeEvent] = field(default_factory=list)
    web_evidence: List[ResearchEvidence] = field(default_factory=list)
    raw_pages: List[Dict[str, Any]] = field(default_factory=list)
    custom_extractions: Dict[str, Any] = field(default_factory=dict)
    pages_discovered: int = 0
    pages_fetched: int = 0
    pages_failed: int = 0
    pages_not_modified: int = 0
    total_bytes_downloaded: int = 0
    elapsed_ms: int = 0
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    contract_version: str = CONTRACT_VERSION
    is_untrusted_web_content: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


__all__ = [
    "CONTRACT_VERSION",
    "BusinessChangeEvent",
    "BusinessContact",
    "BusinessSignal",
    "CompanyDiscoveryResult",
    "CompanyProfile",
    "FormDescriptor",
    "PageClassification",
    "ProductItem",
    "ResearchEvidence",
    "ResearchJobResult",
    "ResearchMode",
    "utc_now_iso",
]
