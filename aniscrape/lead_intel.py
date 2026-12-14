"""Business intelligence, entity normalization, contact verification, tech fingerprinting, and signal extraction."""

from __future__ import annotations

import hashlib
import re
import socket
import struct
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from aniscrape.contracts import (
    BusinessContact,
    BusinessSignal,
    CompanyProfile,
    FormDescriptor,
    ProductItem,
    ResearchEvidence,
    TechnologySignal,
    utc_now_iso,
)
from aniscrape.extraction import classify_page


_LEGAL_SUFFIX_RE = re.compile(
    r",?\s*\b(?:inc\.?|incorporated|llc|l\.l\.c\.|ltd\.?|limited|corp\.?|corporation|pvt\.?\s*ltd\.?|gmbh|s\.a\.|b\.v\.|plc|co\.?)\s*$",
    re.IGNORECASE,
)
_EMAIL_SYNTAX_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_ROLE_PREFIXES = frozenset({
    "info", "sales", "support", "help", "contact", "hello", "hi", "team",
    "press", "media", "careers", "jobs", "hr", "billing", "security", "privacy", "legal", "admin",
})

_TECH_SIGNATURES: List[Tuple[str, str, str, str]] = [
    # (name, category, source, regex_pattern)
    ("Next.js", "framework", "dom_pattern", r"__NEXT_DATA__|_next/static"),
    ("Vite", "framework", "script_url", r"/assets/index-[a-z0-9_-]+\.js|@vite/client"),
    ("React", "framework", "script_url", r"react(?:\.production|\.dom|-dom)|data-reactroot"),
    ("Vue.js", "framework", "script_url", r"vue(?:\.runtime|\.global|\.min)?\.js|data-v-[0-9a-f]+"),
    ("Tailwind CSS", "framework", "dom_pattern", r"tailwindcss|tw-[a-z]+|text-\[#|bg-\[#"),
    ("Bootstrap", "framework", "script_url", r"bootstrap(?:\.min)?\.(?:js|css)"),
    ("jQuery", "framework", "script_url", r"jquery(?:-[0-9.]+)?(?:\.min)?\.js"),
    ("WordPress", "cms", "dom_pattern", r"wp-content/|wp-includes/|name=[\"']generator[\"'][^>]*WordPress"),
    ("Webflow", "cms", "dom_pattern", r"webflow\.js|data-wf-site"),
    ("Shopify", "ecommerce", "script_url", r"cdn\.shopify\.com|Shopify\.theme"),
    ("IndiaMART Webstore", "ecommerce", "dom_pattern", r"imimg\.com|indiamart\.com|ims-catalog"),
    ("HubSpot", "crm", "script_url", r"js\.hs-scripts\.com|hsforms\.net"),
    ("Salesforce", "crm", "script_url", r"force\.com|pardot\.com"),
    ("Intercom", "chat", "script_url", r"widget\.intercom\.io"),
    ("WhatsApp Widget", "chat", "dom_pattern", r"wa\.me/|api\.whatsapp\.com"),
    ("Drift", "chat", "script_url", r"js\.driftt\.com"),
    ("Zendesk", "chat", "script_url", r"static\.zdassets\.com"),
    ("Stripe", "payments", "script_url", r"js\.stripe\.com"),
    ("Razorpay", "payments", "script_url", r"checkout\.razorpay\.com|razorpay"),
    ("Google Tag Manager", "analytics", "script_url", r"googletagmanager\.com/gtm\.js"),
    ("Google Analytics", "analytics", "script_url", r"googletagmanager\.com/gtag|google-analytics\.com"),
    ("Segment", "analytics", "script_url", r"cdn\.segment\.com/analytics\.js"),
    ("Google Fonts", "other", "dom_pattern", r"fonts\.googleapis\.com|fonts\.gstatic\.com"),
    ("Font Awesome", "other", "dom_pattern", r"font-awesome|fontawesome"),
    ("Cloudflare", "cloud_cdn", "http_header", r"cloudflare|__cf_bm|cf-ray"),
    ("Nginx", "cloud_cdn", "http_header", r"server:\s*nginx"),
    ("Vercel", "cloud_cdn", "http_header", r"server:\s*vercel|x-vercel-"),
    ("Netlify", "cloud_cdn", "http_header", r"server:\s*netlify|x-nf-request-id"),
    ("Apache", "cloud_cdn", "http_header", r"server:\s*apache"),
    ("AWS CloudFront", "cloud_cdn", "http_header", r"cloudfront|x-amz-cf-"),
]

_COMPILED_TECH_SIGNATURES: List[Tuple[str, str, str, re.Pattern[str], Tuple[str, ...]]] = [
    (
        name,
        cat,
        det_src,
        re.compile(pattern, re.IGNORECASE),
        tuple(re.findall(r"[a-z0-9_]{3,}", pattern.lower())),
    )
    for name, cat, det_src, pattern in _TECH_SIGNATURES
]
_FAST_TECH_HINTS: List[Tuple[str, str, str, re.Pattern[str], Tuple[str, ...]]] = [
    (
        name,
        cat,
        det_src,
        comp_re,
        tuple(
            tok for tok in (
                "__next_data__", "_next/static", "react", "vue", "data-v-", "tailwind", "tw-",
                "bootstrap", "jquery", "wp-content", "wp-includes", "wordpress", "webflow",
                "data-wf-site", "shopify", "imimg", "indiamart", "ims-catalog", "hs-scripts",
                "hsforms", "force.com", "pardot", "intercom", "wa.me", "whatsapp", "driftt",
                "zdassets", "stripe", "razorpay", "gtm.js", "gtag", "google-analytics", "segment.com",
                "fonts.google", "fonts.gstatic", "fontawesome", "font-awesome", "cloudflare",
                "__cf_bm", "cf-ray", "nginx", "vercel", "netlify", "apache", "cloudfront", "x-amz-cf-",
            ) if tok in _TECH_SIGNATURES[idx][3].lower()
        ),
    )
    for idx, (name, cat, det_src, comp_re, _) in enumerate(_COMPILED_TECH_SIGNATURES)
]
_COMBINED_BODY_TECH_RE = re.compile(
    "|".join(f"(?P<t{i}>{pat})" for i, (_, _, det_src, pat) in enumerate(_TECH_SIGNATURES) if det_src != "http_header"),
    re.IGNORECASE,
)
_COMBINED_HDR_TECH_RE = re.compile(
    "|".join(f"(?P<h{i}>{pat})" for i, (_, _, det_src, pat) in enumerate(_TECH_SIGNATURES) if det_src == "http_header"),
    re.IGNORECASE,
)


def _make_evidence(
    source_url: str,
    source_type: str,
    snippet: str,
    *,
    verification_status: str = "OBSERVED",
    confidence: float = 0.75,
    confidence_reason: str = "Observed in fetched source",
    uncertainty_reason: Optional[str] = None,
    content_hash: Optional[str] = None,
) -> ResearchEvidence:
    raw_id = f"{source_url}|{source_type}|{snippet[:120]}"
    ev_id = "ev_" + hashlib.sha256(raw_id.encode("utf-8", errors="ignore")).hexdigest()[:16]
    return ResearchEvidence(
        evidence_id=ev_id,
        source_url=source_url,
        source_type=source_type,
        snippet=snippet[:300],
        extracted_at=utc_now_iso(),
        content_hash=content_hash,
        verification_status=verification_status,
        confidence=confidence,
        confidence_reason=confidence_reason,
        uncertainty_reason=uncertainty_reason,
    )


def normalize_company_name(name: str) -> str:
    """Normalize company display name by stripping legal suffixes and extra whitespace."""
    cleaned = " ".join((name or "").split()).strip()
    return _LEGAL_SUFFIX_RE.sub("", cleaned).strip(" ,.-")


_HEADLINE_TAIL_RE = re.compile(
    r"\s+(?:inks\s+deal|announces|launches|raises\s+(?:funding|rs|\$|₹|inr|usd)|secures|partners\s+with|"
    r"acquires|expands\s+into|signs\s+mou|reports\s+q[1-4]|opens\s+new|bags\s+order|sets\s+up|"
    r"to\s+acquire|joins\s+hands|collaborates\s+with)\b.*$",
    re.IGNORECASE,
)
_ROLE_SPAM_LOCALPARTS = frozenset({"noreply", "no-reply", "donotreply", "mailer-daemon", "postmaster", "abuse"})
_THIRD_PARTY_CONTACT_HOSTS = frozenset({
    "indiamart.com", "tradeindia.com", "exportersindia.com", "weblink.in", "justdial.com", "sulekha.com",
    "themachinemaker.com", "yourstory.com", "inc42.com", "techcrunch.com", "indiatimes.com",
    "economictimes.indiatimes.com", "livemint.com", "business-standard.com", "reuters.com",
    "bloomberg.com", "forbes.com", "prnewswire.com", "businesswire.com", "globenewswire.com",
    "wixpress.com", "sentry.io", "example.com", "example.org", "test.com",
})
_FREEMAIL_HOSTS = frozenset({"gmail.com", "yahoo.com", "yahoo.in", "outlook.com", "hotmail.com", "proton.me"})


def extract_clean_company_name(raw_name: str, *, fallback_domain: Optional[str] = None) -> str:
    """Normalize an observed title or entity string away from article headlines and nav breadcrumbs."""
    text = " ".join((raw_name or "").split()).strip()
    if text:
        for sep in (" | ", " :: ", " — ", " - Case Study", " - Home", " - Overview"):
            if sep in text:
                text = text.split(sep, 1)[0].strip()
        if " - " in text and len(text) > 36:
            text = text.split(" - ", 1)[0].strip()
        text = _HEADLINE_TAIL_RE.sub("", text).strip(" :-–—|,.")
        text = re.sub(r"^(?:welcome\s+to|home\s*[-–|:]?\s*)\s+", "", text, flags=re.IGNORECASE).strip()
    if (not text or len(text) < 2) and fallback_domain:
        stem = fallback_domain.split(".")[0].replace("-", " ").replace("_", " ").strip()
        return stem.title() if stem else fallback_domain
    return text[:160]


def _evaluate_contact_domain_relation(email_domain: str, official_domain: Optional[str]) -> Tuple[bool, Optional[bool]]:
    ed = (email_domain or "").strip().lower()
    od = normalize_domain(official_domain or "")
    if not ed:
        return False, None
    if any(ed == h or ed.endswith("." + h) for h in _THIRD_PARTY_CONTACT_HOSTS):
        return True, False
    if not od:
        return False, None
    if ed == od or ed.endswith("." + od) or od.endswith("." + ed):
        return False, True
    if od.split(".")[0] and len(od.split(".")[0]) >= 4 and od.split(".")[0] in ed:
        return False, True
    if ed in _FREEMAIL_HOSTS:
        return False, False
    return True, False


def filter_official_company_contacts(
    contacts: List[BusinessContact],
    official_domain: Optional[str] = None,
) -> List[BusinessContact]:
    """Return contacts valid for an official company entity, excluding publisher/directory/spam emails."""
    clean_dom = normalize_domain(official_domain or "")
    kept: List[BusinessContact] = []
    for c in contacts:
        if c.contact_type == "email" and c.normalized_value and "@" in c.normalized_value:
            lp, _, dom = c.normalized_value.lower().partition("@")
            if lp in _ROLE_SPAM_LOCALPARTS:
                continue
            is_third, _ = _evaluate_contact_domain_relation(dom, clean_dom)
            if is_third:
                continue
        kept.append(c)
    return kept


def normalize_domain(url_or_domain: str) -> str:
    """Normalize a URL or host string to its bare lowercase domain (without www.)."""
    raw = (url_or_domain or "").strip().lower()
    if "://" in raw:
        host = urllib.parse.urlsplit(raw).netloc
    else:
        host = raw.split("/")[0]
    host = host.split(":")[0].removeprefix("www.")
    return host


def normalize_phone(raw_phone: str, *, default_country_code: Optional[str] = None) -> Optional[str]:
    """Normalize phone string to E.164-like digits / leading + format with optional country context."""
    cleaned = re.sub(r"[^\d+]", "", (raw_phone or "").strip())
    digits = re.sub(r"\D", "", cleaned)
    if not (7 <= len(digits) <= 15):
        return None
    if cleaned.startswith("+"):
        return "+" + digits
    if default_country_code:
        cc = re.sub(r"\D", "", default_country_code)
        if cc and len(digits) == 10:
            return f"+{cc}{digits}"
    if len(digits) < 9:
        return None
    return digits


def _encode_dns_name(domain: str) -> bytes:
    parts = [p.encode("ascii", errors="ignore") for p in domain.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def _decode_dns_name(packet: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    jumped = False
    orig_next = offset
    seen_offsets: set[int] = set()
    while offset < len(packet):
        if offset in seen_offsets:
            break
        seen_offsets.add(offset)
        length = packet[offset]
        if length == 0:
            if not jumped:
                orig_next = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                break
            ptr = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                orig_next = offset + 2
            offset = ptr
            jumped = True
            continue
        offset += 1
        labels.append(packet[offset : offset + length].decode("ascii", errors="ignore"))
        offset += length
    return ".".join(labels), orig_next


def _query_mx_stdlib_udp(domain: str, *, dns_server: str = "8.8.8.8", timeout: float = 3.0) -> Dict[str, Any]:
    """Pure-Python RFC 1035/7505 UDP DNS MX lookup (zero external dependencies)."""
    tx_id = 0x4A21
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    qname = _encode_dns_name(domain)
    question = header + qname + struct.pack("!HH", 15, 1)  # QTYPE=15 (MX), QCLASS=1 (IN)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(question, (dns_server, 53))
        resp, _ = sock.recvfrom(2048)
    except socket.timeout:
        return {"status": "DNS_TIMEOUT", "mx_hosts": [], "accepts_mail": None, "method": "stdlib_dns_udp"}
    except OSError as exc:
        return {"status": "DNS_ERROR", "mx_hosts": [], "accepts_mail": None, "method": "stdlib_dns_udp", "error": str(exc)}
    finally:
        sock.close()

    if len(resp) < 12:
        return {"status": "DNS_ERROR", "mx_hosts": [], "accepts_mail": None, "method": "stdlib_dns_udp"}

    _, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", resp[:12])
    rcode = flags & 0x0F
    if rcode == 3:
        return {"status": "NO_MX", "mx_hosts": [], "accepts_mail": False, "method": "stdlib_dns_udp"}

    pos = 12
    for _ in range(qdcount):
        _, pos = _decode_dns_name(resp, pos)
        pos += 4

    mx_records: List[Tuple[int, str]] = []
    for _ in range(ancount):
        if pos >= len(resp):
            break
        _, pos = _decode_dns_name(resp, pos)
        if pos + 10 > len(resp):
            break
        rtype, _, _, rdlength = struct.unpack("!HHIH", resp[pos : pos + 10])
        pos += 10
        rdata_end = pos + rdlength
        if rtype == 15 and rdlength >= 3 and rdata_end <= len(resp):
            pref = struct.unpack("!H", resp[pos : pos + 2])[0]
            exch, _ = _decode_dns_name(resp, pos + 2)
            mx_records.append((pref, exch.rstrip(".")))
        pos = rdata_end

    if not mx_records:
        return {"status": "NO_MX", "mx_hosts": [], "accepts_mail": False, "method": "stdlib_dns_udp"}
    if len(mx_records) == 1 and mx_records[0][0] == 0 and mx_records[0][1] == "":
        return {"status": "NULL_MX", "mx_hosts": [], "accepts_mail": False, "method": "stdlib_dns_udp"}
    mx_records.sort(key=lambda x: x[0])
    return {
        "status": "MX_VERIFIED",
        "mx_hosts": [h for _, h in mx_records if h],
        "accepts_mail": True,
        "method": "stdlib_dns_udp",
    }


def verify_domain_mx_detailed(domain: str, timeout: float = 3.0, dns_server: str = "8.8.8.8") -> Dict[str, Any]:
    """
    Verify domain mail-routing (MX) and detect RFC 7505 Null MX.
    Uses dnspython if installed, falling back to pure-Python stdlib UDP DNS.
    NEVER implies mailbox existence or SMTP deliverability.
    """
    clean_dom = normalize_domain(domain)
    if not clean_dom:
        return {"status": "NO_MX", "mx_hosts": [], "accepts_mail": False, "method": "validation"}
    try:
        import dns.resolver  # type: ignore

        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        answers = resolver.resolve(clean_dom, "MX")
        records = [(int(r.preference), str(r.exchange).rstrip(".")) for r in answers]
        if len(records) == 1 and records[0][0] == 0 and records[0][1] == "":
            return {"status": "NULL_MX", "mx_hosts": [], "accepts_mail": False, "method": "dnspython"}
        records.sort(key=lambda x: x[0])
        return {
            "status": "MX_VERIFIED" if records else "NO_MX",
            "mx_hosts": [h for _, h in records if h],
            "accepts_mail": bool(records),
            "method": "dnspython",
        }
    except ImportError:
        return _query_mx_stdlib_udp(clean_dom, dns_server=dns_server, timeout=timeout)
    except Exception as exc:
        name = type(exc).__name__.lower()
        if "timeout" in name or "lifetime" in name:
            return {"status": "DNS_TIMEOUT", "mx_hosts": [], "accepts_mail": None, "method": "dnspython"}
        if "noanswer" in name or "nxdomain" in name:
            return {"status": "NO_MX", "mx_hosts": [], "accepts_mail": False, "method": "dnspython"}
        return {"status": "DNS_ERROR", "mx_hosts": [], "accepts_mail": None, "method": "dnspython", "error": str(exc)}


def verify_domain_mx(domain: str, timeout: float = 3.0) -> Optional[bool]:
    """
    Boolean wrapper over verify_domain_mx_detailed.
    Returns True for MX_VERIFIED, False for NULL_MX/NO_MX, None on DNS timeout/error.
    Note: MX existence NEVER proves a specific mailbox exists.
    """
    res = verify_domain_mx_detailed(domain, timeout=timeout)
    if res["status"] == "MX_VERIFIED":
        return True
    if res["status"] in ("NULL_MX", "NO_MX"):
        return False
    return None


def validate_email_syntax(email: str) -> bool:
    """Return True if email matches strict syntax rules without spaces or trailing dots."""
    e = (email or "").strip()
    if not e or len(e) > 254 or ".." in e:
        return False
    return bool(_EMAIL_SYNTAX_RE.match(e))


def detect_contact_conflicts(contacts: List[BusinessContact]) -> List[Dict[str, Any]]:
    """Detect conflicting email domains or mismatched department contacts across sources."""
    conflicts: List[Dict[str, Any]] = []
    email_domains: Dict[str, List[str]] = {}
    for c in contacts:
        if c.contact_type == "email" and "@" in c.value:
            dom = c.value.split("@", 1)[1].lower()
            email_domains.setdefault(dom, []).append(c.value)
    if len(email_domains) > 1:
        conflicts.append({
            "field": "contacts.email_domains",
            "values": sorted(email_domains.keys()),
            "reason": "Multiple distinct email domains observed across public pages",
        })
    return conflicts
def _infer_department(local_part: str, label: str = "") -> Optional[str]:
    hay = f"{local_part} {label}".lower()
    if any(k in hay for k in ("sales", "bd", "business", "enterprise", "demo")):
        return "sales"
    if any(k in hay for k in ("support", "help", "care", "service")):
        return "support"
    if any(k in hay for k in ("press", "media", "pr")):
        return "press"
    if any(k in hay for k in ("career", "jobs", "hr", "talent", "recruit")):
        return "careers"
    if any(k in hay for k in ("security", "privacy", "legal", "dpo")):
        return "security_legal"
    if local_part in _ROLE_PREFIXES:
        return "general"
    return None


def _extract_company_target_domain(official_domain: Optional[str], source_url: str) -> str:
    if official_domain:
        dom = normalize_domain(official_domain).split(":", 1)[0]
        return dom if ("." in dom and not dom.replace(".", "").isdigit()) else ""
    su = (source_url or "").strip().lower()
    if su.startswith(("http://", "https://")):
        dom = normalize_domain(su).split(":", 1)[0]
        if dom and "." in dom and dom not in ("127.0.0.1", "localhost") and not dom.replace(".", "").isdigit():
            return dom
    return ""


def classify_business_contact(
    raw_contact: str,
    source_url: str,
    *,
    check_mx: bool = False,
    official_domain: Optional[str] = None,
) -> BusinessContact:
    """Normalize a raw email/phone contact string into a BusinessContact with evidence and domain check."""
    text = (raw_contact or "").strip()
    email_m = re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)
    if email_m:
        email = email_m.group(0).lower()
        label = text.replace(email_m.group(0), "").strip(" ()-:")
        local_part, _, domain = email.partition("@")
        syntax_ok = validate_email_syntax(email)
        target_dom = _extract_company_target_domain(official_domain, source_url)
        is_third_party, dom_match = _evaluate_contact_domain_relation(domain, target_dom)
        is_spam_role = local_part in _ROLE_SPAM_LOCALPARTS
        mx_det = verify_domain_mx_detailed(domain) if (check_mx and syntax_ok and not is_third_party) else None
        mx_ok = (mx_det["status"] == "MX_VERIFIED") if mx_det else None
        is_role = local_part in _ROLE_PREFIXES
        if is_third_party or is_spam_role:
            v_status = "THIRD_PARTY_UNVERIFIED"
            conf = 0.2
            reason = f"Email domain '{domain}' does not match official company domain '{target_dom or 'unknown'}' or belongs to a third-party platform"
        elif mx_det and mx_det["status"] == "NULL_MX":
            v_status = "NULL_MX"
            conf = 0.9
            reason = "Domain publishes RFC 7505 Null MX (does not accept mail)"
        elif mx_ok is True:
            v_status = "MX_VERIFIED"
            conf = 0.85
            reason = f"Email syntax valid and domain MX present ({', '.join(mx_det.get('mx_hosts', [])[:2])}); mailbox not probed"
        elif mx_det and mx_det["status"] == "NO_MX":
            v_status = "NO_MX"
            conf = 0.45
            reason = "Email syntax valid but domain has no MX records"
        elif syntax_ok:
            v_status = "SYNTAX_ONLY"
            conf = 0.7
            reason = "Email syntax valid; MX not verified"
        else:
            v_status = "UNVERIFIED"
            conf = 0.3
            reason = "Failed strict email syntax validation"
        ev = _make_evidence(
            source_url,
            "html",
            text,
            verification_status=v_status,
            confidence=conf,
            confidence_reason=reason,
        )
        return BusinessContact(
            contact_type="email",
            value=email,
            normalized_value=email if syntax_ok else None,
            role_or_label=label or None,
            department=_infer_department(local_part, label),
            syntax_valid=syntax_ok,
            mx_verified=mx_ok,
            is_role_based=is_role,
            is_third_party_domain=is_third_party or is_spam_role,
            domain_matches_company=dom_match,
            verification_status=v_status,
            evidence=[ev],
        )

    norm_ph = normalize_phone(text)
    ev = _make_evidence(
        source_url,
        "html",
        text,
        verification_status="OBSERVED" if norm_ph else "UNVERIFIED",
        confidence=0.75 if norm_ph else 0.3,
        confidence_reason="Observed phone string on public page" if norm_ph else "Unnormalized phone candidate",
    )
    return BusinessContact(
        contact_type="phone",
        value=text,
        normalized_value=norm_ph,
        syntax_valid=bool(norm_ph),
        verification_status="OBSERVED" if norm_ph else "UNVERIFIED",
        evidence=[ev],
    )


def detect_technologies(
    *,
    headers: Optional[Dict[str, str]] = None,
    html_text: str = "",
    script_urls: Optional[List[str]] = None,
    source_url: str = "",
) -> List[TechnologySignal]:
    """Passively detect web technologies from HTTP headers, HTML, and script URLs (single-pass precompiled)."""
    hdr_blob = " ".join(f"{k}:{v}" for k, v in (headers or {}).items()) if headers else ""
    body_blob = (((" ".join(script_urls)) + " ") if script_urls else "") + (html_text or "")
    found: List[TechnologySignal] = []
    seen: set[str] = set()

    if hdr_blob and _COMBINED_HDR_TECH_RE.search(hdr_blob):
        for name, cat, det_src, comp_re, _ in _FAST_TECH_HINTS:
            if det_src == "http_header" and name not in seen:
                m = comp_re.search(hdr_blob)
                if m:
                    seen.add(name)
                    ev = _make_evidence(
                        source_url, "http_header", f"Matched {name} signature: {m.group(0)[:80]}",
                        verification_status="OBSERVED", confidence=0.8, confidence_reason="Passive signature match in http_header",
                    )
                    found.append(TechnologySignal(name=name, category=cat, detection_source=det_src, confidence=0.8, evidence=[ev]))

    if body_blob and _COMBINED_BODY_TECH_RE.search(body_blob):
        body_low = body_blob.lower()
        for name, cat, det_src, comp_re, hint_toks in _FAST_TECH_HINTS:
            if det_src != "http_header" and name not in seen:
                if hint_toks and not any(ht in body_low for ht in hint_toks) and name != "Tailwind CSS" and name != "Vue.js":
                    continue
                m = comp_re.search(body_blob)
                if m:
                    seen.add(name)
                    ev = _make_evidence(
                        source_url, "html", f"Matched {name} signature: {m.group(0)[:80]}",
                        verification_status="OBSERVED", confidence=0.8, confidence_reason=f"Passive signature match in {det_src}",
                    )
                    found.append(TechnologySignal(name=name, category=cat, detection_source=det_src, confidence=0.8, evidence=[ev]))
    return found


def extract_locations(pages: List[Any], structured_data: Optional[List[Dict[str, Any]]] = None) -> List[Tuple[str, str, str]]:
    """Extract verified business locations (location_str, source_url, snippet) from JSON-LD/Microdata and page text."""
    results: List[Tuple[str, str, str]] = []
    seen: set[str] = set()

    def _add(loc: str, url: str, snip: str) -> None:
        clean = " ".join((loc or "").split()).strip(" ,.-|")
        if not (3 <= len(clean) <= 120):
            return
        k = clean.lower()
        if k not in seen:
            seen.add(k)
            results.append((clean, url, snip[:220]))

    for item in structured_data or []:
        props = item.get("properties") if isinstance(item, dict) else None
        if isinstance(props, dict):
            city = (props.get("addressLocality") or [""])[0]
            reg = (props.get("addressRegion") or [""])[0]
            ctry = (props.get("addressCountry") or [""])[0]
            joined = ", ".join(x for x in (city, reg, ctry) if x)
            if joined:
                _add(joined, "", f"Structured PostalAddress: {joined}")

    loc_patterns = [
        re.compile(r"\bfrom\s+([A-Z][A-Za-z\s]{2,25},\s*[A-Z][A-Za-z\s]{2,25}(?:,\s*India)?)\b"),
        re.compile(r"(?:Registered\s+Office|Corporate\s+Office|Head\s+Office|Address|Location)\s*[:\-]\s*([^\n|]{8,110})", re.I),
        re.compile(r"\b(Ahmedabad,\s*Gujarat(?:\s*[-,]?\s*38\d{4})?(?:,\s*India)?)", re.I),
        re.compile(r"\b([A-Z][a-z]+,\s*(?:Gujarat|Maharashtra|Karnataka|Tamil Nadu|Uttar Pradesh|Rajasthan|Haryana|Delhi|India)(?:\s*[-,]?\s*\d{6})?)\b"),
        re.compile(r"\b([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?,\s*(?:CA|NY|TX|WA|MA|IL|FL|UK|USA|Germany|Singapore))\b"),
    ]
    for p in pages:
        url = getattr(p, "source_url", "") or ""
        txt = f"{getattr(p, 'description', '')} {getattr(p, 'clean_text', '')}"
        for pat in loc_patterns:
            for m in pat.finditer(txt):
                cand = (m.group(1) if m.lastindex else m.group(0)).strip()
                # Reject obvious code/CSS/sentence fragments
                if len(cand.split()) <= 14 and not any(bad in cand.lower() for bad in ("click", "privacy", "cookie", "terms")):
                    _add(cand, url, m.group(0))
                if len(results) >= 6:
                    return results
    return results


def _infer_industry_and_legal_name(display_name: str, description: str, pages: List[Any]) -> Tuple[Optional[str], Optional[str]]:
    """Infer verified industry label and legal entity name when positively evidenced."""
    blob = " ".join([display_name or "", description or ""] + [(getattr(p, "clean_text", "") or "")[:1500] for p in pages[:3]])
    low = blob.lower()
    legal_m = re.search(
        r"\b([A-Z][A-Za-z0-9&' ]{1,45}?\s+(?:Private\s+Limited|Pvt\.?\s*Ltd\.?|LLP|Limited|Inc\.|LLC))\b",
        blob,
    )
    legal_name = " ".join(legal_m.group(1).split()).strip(" ,.-") if legal_m else None

    industry: Optional[str] = None
    if any(k in low for k in ("machinery", "machine tool", "extruder", "molding machine", "moulding machine", "cnc", "lathe", "manufacturer")):
        industry = "Industrial Machinery Manufacturing"
    elif any(k in low for k in ("hotel", "hospitality", "travel agency", "travel agencies", "booking")):
        industry = "Hospitality & Travel Technology"
    elif any(k in low for k in ("saas", "software", "platform", "api", "automation", "ai-powered", "artificial intelligence")):
        industry = "B2B Software / AI SaaS"
    elif any(k in low for k in ("exporter", "supplier", "industrial")):
        industry = "Industrial Supplies & Trading"
    return industry, legal_name


def extract_business_signals(pages: List[Any], search_results: Optional[List[Dict[str, str]]] = None) -> List[BusinessSignal]:
    """Extract opportunity/activity signals (hiring, compliance, pricing, exports, heritage, launches) with is_confirmed_intent=False."""
    signals: List[BusinessSignal] = []
    seen_keys: set[str] = set()

    for p in pages:
        url = getattr(p, "source_url", "") or ""
        title = getattr(p, "title", "") or ""
        text = getattr(p, "clean_text", "") or ""
        chash = getattr(p, "version", None)
        cls = classify_page(url, title, getattr(p, "headings", []), text)

        if cls.category == "careers" or re.search(r"\b(?:we are hiring|join our team|open positions|career opportunities)\b", text, re.I):
            key = f"hiring:{url}"
            if key not in seen_keys:
                seen_keys.add(key)
                ev = _make_evidence(url, "html", title or text[:150] or url, confidence=0.85, confidence_reason="Hiring/careers indicator observed", content_hash=chash)
                signals.append(
                    BusinessSignal(
                        signal_type="hiring",
                        title=f"Active Careers / Hiring Indicator: {title or url}",
                        summary=text[:220],
                        strength="MEDIUM",
                        is_confirmed_intent=False,
                        evidence=[ev],
                    )
                )

        compliance_hits = re.findall(
            r"\b(SOC\s*2(?:\s*Type\s*II?)?|ISO\s*27001|ISO\s*9001(?::\d{4})?|ISO\s*14001|CE\s*Certified|HIPAA|GDPR|TrustSEAL|MSME|NSIC)\b",
            text,
            re.IGNORECASE,
        )
        if compliance_hits:
            badge = compliance_hits[0].upper()
            key = f"compliance:{badge}"
            if key not in seen_keys:
                seen_keys.add(key)
                ev = _make_evidence(url, "html", f"Certification/compliance mention: {badge}", confidence=0.82, confidence_reason="Certification/compliance term observed", content_hash=chash)
                signals.append(
                    BusinessSignal(
                        signal_type="compliance_trust",
                        title=f"Certification / Compliance Mentioned: {badge}",
                        summary=f"Observed {badge} reference on {url}",
                        strength="MEDIUM",
                        is_confirmed_intent=False,
                        evidence=[ev],
                    )
                )

        if cls.category == "pricing":
            key = f"pricing:{url}"
            if key not in seen_keys:
                seen_keys.add(key)
                ev = _make_evidence(url, "html", f"Public pricing page: {title or url}", confidence=0.85, confidence_reason="Dedicated pricing page published", content_hash=chash)
                signals.append(
                    BusinessSignal(
                        signal_type="pricing_transparency",
                        title=f"Published Pricing Plans: {title or url}",
                        summary=text[:220],
                        strength="HIGH",
                        is_confirmed_intent=False,
                        evidence=[ev],
                    )
                )

        exp_m = re.search(r"\b(exporter|exporting\s+to\s+\d+\+?\s+countries|global\s+presence|turnkey\s+project|manufacturer\s+of)\b", text, re.I)
        if exp_m:
            key = f"expansion:{exp_m.group(1).lower()}"
            if key not in seen_keys:
                seen_keys.add(key)
                ev = _make_evidence(url, "html", exp_m.group(0), confidence=0.75, confidence_reason="Commercial operations / export signal observed", content_hash=chash)
                signals.append(
                    BusinessSignal(
                        signal_type="expansion",
                        title=f"Operational / Export Capability: {exp_m.group(1)}",
                        summary=text[:200],
                        strength="MEDIUM",
                        is_confirmed_intent=False,
                        evidence=[ev],
                    )
                )

        if cls.category == "news" and text:
            key = f"news:{url}"
            if key not in seen_keys:
                seen_keys.add(key)
                ev = _make_evidence(url, "html", title or text[:150], confidence=0.75, confidence_reason="News/announcement page", content_hash=chash)
                signals.append(
                    BusinessSignal(
                        signal_type="product_launch",
                        title=title or f"News Update ({url})",
                        summary=text[:220],
                        strength="LOW",
                        is_confirmed_intent=False,
                        evidence=[ev],
                    )
                )

    for sr in search_results or []:
        title = sr.get("title", "")
        snippet = sr.get("snippet", "")
        url = sr.get("url", "")
        blob = f"{title} {snippet}".lower()
        if any(k in blob for k in ("series a", "series b", "raised $", "funding", "acquires", "partnership", "expands")):
            key = f"search_sig:{url}"
            if key not in seen_keys:
                seen_keys.add(key)
                ev = _make_evidence(url, "search_snippet", f"{title}: {snippet}"[:250], confidence=0.65, confidence_reason="Observed in live search snippet")
                sig_type = "funding_news" if any(k in blob for k in ("series", "raised", "funding")) else "expansion"
                signals.append(
                    BusinessSignal(
                        signal_type=sig_type,
                        title=title or url,
                        summary=snippet[:220],
                        strength="MEDIUM",
                        is_confirmed_intent=False,
                        evidence=[ev],
                    )
                )
    return signals


def build_company_profile(
    outcome: Any,
    *,
    check_mx: bool = False,
    search_results: Optional[List[Dict[str, str]]] = None,
) -> CompanyProfile:
    """Compile a structured CompanyProfile from a CrawlOutcome / AgentPack with complete field-level evidence."""
    pack = getattr(outcome, "pack", None)
    pages = getattr(outcome, "pages", []) or (getattr(pack, "pages", []) if pack else [])
    root_url = getattr(outcome, "root_url", None) or (getattr(pack, "website", "") if pack else "")
    domain = normalize_domain(root_url)
    display_name = getattr(pack, "display_name", "") if pack else domain
    description = getattr(pack, "description", None) if pack else None
    home_hash = getattr(pages[0], "version", None) if pages else None

    provenance: Dict[str, List[ResearchEvidence]] = {}
    if display_name:
        provenance["display_name"] = [_make_evidence(root_url, "html", display_name, confidence=0.85, content_hash=home_hash)]
    if description:
        provenance["description"] = [_make_evidence(root_url, "html", description[:250], confidence=0.8, content_hash=home_hash)]

    contacts: List[BusinessContact] = []
    filtered_third_party_contacts: List[str] = []
    seen_vals: set[str] = set()
    raw_contacts = list(getattr(pack, "contacts", []) if pack else [])
    for rc in raw_contacts:
        bc = classify_business_contact(rc, root_url, check_mx=check_mx, official_domain=domain)
        k = (bc.normalized_value or bc.value).lower()
        if bc.is_third_party_domain:
            filtered_third_party_contacts.append(bc.value)
            continue
        if k not in seen_vals:
            seen_vals.add(k)
            contacts.append(bc)
    if contacts:
        provenance["contacts"] = [ev for c in contacts[:6] for ev in c.evidence]

    offerings: List[ProductItem] = []
    for off in (getattr(pack, "offerings", []) if pack else []):
        name = off.get("name", "")
        if name:
            offerings.append(
                ProductItem(
                    name=name,
                    description=off.get("description", ""),
                    source_url=root_url,
                    evidence=[_make_evidence(root_url, "html", f"{name}: {off.get('description', '')}"[:200], content_hash=home_hash)],
                )
            )
    if offerings:
        provenance["offerings"] = [ev for o in offerings[:6] for ev in o.evidence]

    pricing_facts = list(getattr(pack, "pricing_facts", []) if pack else [])
    if pricing_facts:
        provenance["pricing_summary"] = [_make_evidence(root_url, "html", pf[:220], confidence=0.8, content_hash=home_hash) for pf in pricing_facts[:5]]

    forms = [FormDescriptor(**f) if isinstance(f, dict) else f for f in (getattr(pack, "forms", []) if pack else [])]
    techs: List[TechnologySignal] = []
    seen_tech: set[str] = set()
    for p in pages:
        p_url = getattr(p, "source_url", root_url)
        p_hdrs = getattr(p, "raw_headers", None) or {}
        p_scripts = getattr(p, "script_urls", None) or []
        p_html = "\n".join(x for x in [getattr(p, "html_markers", "") or "", getattr(p, "clean_markdown", "") or getattr(p, "clean_text", "") or ""] if x)
        for ts in detect_technologies(headers=p_hdrs, html_text=p_html, script_urls=p_scripts, source_url=p_url):
            if ts.name not in seen_tech:
                seen_tech.add(ts.name)
                techs.append(ts)
    if techs:
        provenance["technologies"] = [ev for t in techs[:6] for ev in t.evidence]

    signals = extract_business_signals(pages, search_results=search_results)
    if signals:
        provenance["signals"] = [ev for s in signals[:6] for ev in s.evidence]

    loc_tuples = extract_locations(pages, getattr(pack, "structured_data", None) if pack else None)
    locations = [lt[0] for lt in loc_tuples]
    headquarters = locations[0] if locations else None
    if loc_tuples:
        provenance["locations"] = [
            _make_evidence(lt[1] or root_url, "html", lt[2], confidence=0.8, confidence_reason="Address/location phrase observed", content_hash=home_hash)
            for lt in loc_tuples[:4]
        ]
        provenance["headquarters"] = [provenance["locations"][0]]

    industry, legal_name = _infer_industry_and_legal_name(display_name, description or "", pages)
    if industry:
        provenance["industry"] = [_make_evidence(root_url, "html", f"Industry indicator: {industry}", verification_status="INFERRED", confidence=0.72, content_hash=home_hash)]
    if legal_name:
        provenance["legal_name"] = [_make_evidence(root_url, "html", legal_name, confidence=0.8, content_hash=home_hash)]

    leadership = list(getattr(pack, "leadership", []) if pack else [])
    if leadership:
        provenance["leadership"] = [
            _make_evidence(ld.get("url") or root_url, "html", f"{ld.get('name', '')} ({ld.get('role', '')})", confidence=0.8)
            for ld in leadership[:4]
        ]

    languages = [getattr(pack, "language", "en")] if (pack and getattr(pack, "language", None)) else []

    # Aggregate unique evidence records across all fields
    all_ev: List[ResearchEvidence] = []
    seen_ev_ids: set[str] = set()
    for ev_list in provenance.values():
        for ev in ev_list:
            if ev.evidence_id not in seen_ev_ids:
                seen_ev_ids.add(ev.evidence_id)
                all_ev.append(ev)

    conflicts = detect_contact_conflicts(contacts)
    if filtered_third_party_contacts:
        conflicts.append({
            "field": "contacts.excluded_third_party",
            "values": filtered_third_party_contacts[:6],
            "reason": "Excluded publisher/directory/unrelated-domain email addresses from company contacts",
        })
    display_name = extract_clean_company_name(display_name, fallback_domain=domain) or domain
    profile = CompanyProfile(
        canonical_domain=domain,
        root_url=root_url,
        display_name=display_name,
        legal_name=legal_name,
        description=description or None,
        industry=industry,
        headquarters=headquarters,
        locations=locations,
        employee_range=None,
        languages=languages,
        offerings=offerings,
        pricing_summary=pricing_facts,
        leadership=leadership,
        social_links=list(getattr(pack, "social_links", []) if pack else []),
        contacts=contacts,
        forms=forms,
        technologies=techs,
        signals=signals,
        conflicts=conflicts,
        field_provenance=provenance,
        evidence=all_ev[:25],
    )

    check_fields = {
        "display_name": bool(profile.display_name),
        "description": bool(profile.description),
        "legal_name": bool(profile.legal_name),
        "industry": bool(profile.industry),
        "headquarters": bool(profile.headquarters),
        "employee_range": bool(profile.employee_range),
        "offerings": bool(profile.offerings),
        "contacts": bool(profile.contacts),
        "leadership": bool(profile.leadership),
    }
    profile.unknown_fields = [k for k, present in check_fields.items() if not present]
    profile.completeness_score = round(sum(1 for v in check_fields.values() if v) / len(check_fields), 2)
    return profile


__all__ = [
    "build_company_profile",
    "classify_business_contact",
    "detect_contact_conflicts",
    "detect_technologies",
    "extract_business_signals",
    "extract_clean_company_name",
    "extract_locations",
    "filter_official_company_contacts",
    "normalize_company_name",
    "normalize_domain",
    "normalize_phone",
    "validate_email_syntax",
    "verify_domain_mx",
    "verify_domain_mx_detailed",
]
