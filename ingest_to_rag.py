"""
Intelligent News Crawler, Deduplication Engine & Secure RAG Ingestion Bridge
=============================================================================
Location: C:\\sidehuss\\universal_scrapper\\ingest_to_rag.py
Target: Ingests daily, deduplicated AI & Tech news into RAGDemo1 via authenticated REST API.

Phase 4.1.1 Hardened Ingestion Architecture:
1. Authoritative API Route: POST /documents/upload?department_code={code}[&workspace_id={id}]
2. Pre-Crawl Config & Transport Validation: Fails closed before any crawl or ledger write.
3. Transport Security:
   - Remote HTTPS mandatory; plain HTTP restricted to loopback in non-production.
   - Strict TLS CERT_REQUIRED by default; production prohibits disabling SSL verification.
   - Custom NoAuthRedirectHandler rejects 3xx redirects so Authorization never leaks.
4. Zero Unindexed Filesystem Fallback: No copies to uploaded_docs/.
5. Retry-Safe Atomic Ledger & OS Scheduler Lock:
   - OS-level exclusive file locking prevents concurrent lost updates.
   - Corrupt JSON ledgers quarantined without silent wipe; fails closed.
   - Articles suppressed permanently ONLY after briefing status reaches UPLOADED.
   - Pending/failed staged briefings verified by content hash and retried directly.
6. Bounded Retry & Error Classification:
   - 409 permanent unless recognized duplicate with valid document_id.
   - Numeric & HTTP-date Retry-After bounded support.
   - Complete feed outage exits 1; partial failure tracked explicitly.
"""

from __future__ import annotations

import argparse
import email.utils
import hashlib
import json
import logging
import os
import random
import re
import shutil
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

if os.name == "nt":
    import msvcrt
else:
    import fcntl

# ============================================================
# CUSTOM EXCEPTIONS
# ============================================================
class CorruptedLedgerError(RuntimeError):
    """Raised when the history ledger is unreadable or corrupted; fails closed."""


class SchedulerLockError(RuntimeError):
    """Raised when another scheduler instance already holds the exclusive lock."""


# ============================================================
# LOGGING & SANITIZATION
# ============================================================
logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("rag_ingest_bridge")

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_RETRY_AFTER_SECONDS = 60.0
PERMANENT_HTTP_STATUS_CODES = {301, 302, 303, 307, 308, 400, 401, 403, 404, 413, 422}


_SANITIZE_JWT_RE = re.compile(r"eyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{6,}")
_SANITIZE_AUTH_RE = re.compile(r"(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)[^\s,;\"']+", re.IGNORECASE)
_SANITIZE_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9_\-\.=+/]{6,}", re.IGNORECASE)
_SANITIZE_SECRET_KV_RE = re.compile(
    r"((?:access_token|api_key|apikey|token|password|secret)\s*[=:]\s*[\"']?)([^&\s,;\"']+)",
    re.IGNORECASE,
)


def sanitize_text(text: str) -> str:
    """Redact sensitive tokens, credentials, headers, and JWTs from log/error output."""
    if not text:
        return ""
    s = str(text)
    low = s.lower()
    if (
        "eyj" not in s
        and "bearer" not in low
        and "authorization" not in low
        and "token" not in low
        and "api_key" not in low
        and "apikey" not in low
        and "password" not in low
        and "secret" not in low
    ):
        return s
    sanitized = _SANITIZE_JWT_RE.sub("[REDACTED_JWT]", s)
    sanitized = _SANITIZE_AUTH_RE.sub(r"\1[REDACTED_TOKEN]", sanitized)
    sanitized = _SANITIZE_BEARER_RE.sub(r"\1[REDACTED_TOKEN]", sanitized)
    sanitized = _SANITIZE_SECRET_KV_RE.sub(r"\1[REDACTED]", sanitized)
    return sanitized


def sanitize_url_for_log(url: str) -> str:
    """Strip credentials and query parameters from URLs before logging."""
    try:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or ""
        port = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme}://{host}{port}{parsed.path}"
    except Exception:
        return "[INVALID_URL]"


def sanitize_multipart_filename(filename: str) -> str:
    """
    Sanitize filename before embedding in Content-Disposition header to prevent
    CR/LF header injection, quote breaking, control chars, or path traversal.
    """
    raw = str(filename or "").strip()
    # Strip both POSIX and Windows directory prefixes
    base = raw.replace("\\", "/").split("/")[-1]
    # Remove quotes, semicolons, CR/LF, NUL, and control chars
    cleaned = re.sub(r'[\x00-\x1f\x7f"\\/;]+', "_", base).strip("._ ")
    return cleaned or "briefing.md"


# ============================================================
# ENVIRONMENT & TRANSPORT SECURITY
# ============================================================
def is_production_env() -> bool:
    """
    Inspect repository-standard environment variables (ENV / ENVIRONMENT / RAG_ENV / APP_ENV)
    to determine whether strict production safeguards apply.
    """
    env_val = (
        os.environ.get("ENV")
        or os.environ.get("ENVIRONMENT")
        or os.environ.get("RAG_ENV")
        or os.environ.get("APP_ENV")
        or "dev"
    ).strip().lower()
    return env_val in ("prod", "production")


def validate_transport_config(base_url: str, ssl_verify: bool) -> str:
    """
    Enforce HTTPS for remote endpoints and strict TLS verification in production.
    Loopback plain HTTP (127.0.0.1, localhost, ::1) is permitted only in non-production.
    Returns normalized base URL without trailing slash.
    """
    raw_url = (base_url or "").strip().rstrip("/")
    if not raw_url:
        raise ValueError("Configuration failed closed: RAG_INGEST_BASE_URL is empty.")

    parsed = urllib.parse.urlparse(raw_url)
    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").lower().strip("[]")

    if scheme not in ("http", "https") or not hostname:
        raise ValueError(f"Invalid RAG_INGEST_BASE_URL '{sanitize_url_for_log(raw_url)}': HTTP/HTTPS URL with hostname required.")

    is_loopback = hostname in LOOPBACK_HOSTS
    in_prod = is_production_env()

    if in_prod and not ssl_verify:
        raise ValueError(
            "Security policy violation: RAG_INGEST_SSL_VERIFY=false is strictly prohibited in production."
        )

    if scheme == "http":
        if in_prod:
            raise ValueError(
                f"Security policy violation: Plain HTTP '{sanitize_url_for_log(raw_url)}' is prohibited in production; HTTPS is mandatory."
            )
        if not is_loopback:
            raise ValueError(
                f"Insecure transport rejected: Plain HTTP is forbidden for remote host '{hostname}'. Use HTTPS."
            )

    if not ssl_verify and not is_loopback:
        raise ValueError(
            f"Security policy violation: Disabling TLS verification is prohibited for remote host '{hostname}'."
        )

    return raw_url


def get_ssl_context(verify: bool = True) -> ssl.SSLContext:
    """
    Returns an SSLContext enforcing CERT_REQUIRED and hostname checking by default.
    """
    if not verify:
        if is_production_env():
            raise ValueError(
                "Security policy violation: Cannot construct unverified SSLContext in production."
            )
        logger.warning(
            "[SECURITY WARNING] SSL verification explicitly disabled for local non-production endpoint. "
            "Never use this setting in production environments!"
        )
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class NoAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """
    Custom redirect handler that rejects all HTTP 3xx responses (301, 302, 303, 307, 308)
    for authenticated upload calls so Bearer JWTs are never forwarded to redirect targets
    and POST uploads are never converted to unauthenticated GETs.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        safe_dest = sanitize_url_for_log(str(newurl))
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Redirect blocked ({code} -> {safe_dest}): automatic redirects forbidden on authenticated uploads",
            headers,
            fp,
        )


def parse_retry_after(header_value: Optional[str], max_wait: float = MAX_RETRY_AFTER_SECONDS) -> Optional[float]:
    """
    Parse HTTP Retry-After header (numeric seconds or HTTP-date) with an upper clamp.
    """
    if not header_value:
        return None
    raw = header_value.strip()
    if not raw:
        return None
    try:
        seconds = float(raw)
        return max(0.0, min(max_wait, seconds))
    except ValueError:
        pass

    try:
        target_dt = email.utils.parsedate_to_datetime(raw)
        if target_dt.tzinfo is None:
            target_dt = target_dt.replace(tzinfo=timezone.utc)
        delta = (target_dt - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, min(max_wait, delta))
    except Exception:
        return None


# ============================================================
# CONFIGURATION
# ============================================================
DEFAULT_RAG_BASE_URL = "http://127.0.0.1:8000"
_MODULE_DIR = Path(__file__).resolve().parent
if "site-packages" in str(_MODULE_DIR) or "dist-packages" in str(_MODULE_DIR):
    BASE_DIR = Path(os.environ.get("ANISCRAPE_HOME") or (Path.home() / ".aniscrape"))
else:
    BASE_DIR = _MODULE_DIR
HISTORY_FILE = str(BASE_DIR / "news_history_ledger.json")
BRIEFING_OUTPUT_DIR = str(BASE_DIR / "daily_briefings")

FEEDS = [
    {
        "source": "Ars Technica AI & Tech",
        "url": "https://feeds.arstechnica.com/arstechnica/technology-lab",
        "format": "rss",
        "category": "Technology & Cyber Security",
    },
    {
        "source": "The Verge AI & Tech",
        "url": "https://www.theverge.com/rss/index.xml",
        "format": "atom",
        "category": "Consumer Tech & AI Innovation",
    },
    {
        "source": "Hacker News Top Stories",
        "url": "https://news.ycombinator.com/",
        "format": "hn_html",
        "category": "Engineering & AI Discussions",
    },
]


def load_bridge_config() -> Dict[str, Any]:
    """
    Load environment-driven configuration for RAG ingestion bridge.
    """
    base_url = (
        os.environ.get("RAG_INGEST_BASE_URL")
        or os.environ.get("RAG_API_URL")
        or DEFAULT_RAG_BASE_URL
    ).strip().rstrip("/")

    access_token = (
        os.environ.get("RAG_INGEST_ACCESS_TOKEN")
        or os.environ.get("RAG_ACCESS_TOKEN")
        or ""
    ).strip()

    department_code = (
        os.environ.get("RAG_INGEST_DEPARTMENT_CODE")
        or os.environ.get("RAG_DEPARTMENT_CODE")
        or ""
    ).strip()

    workspace_id = (
        os.environ.get("RAG_INGEST_WORKSPACE_ID")
        or os.environ.get("RAG_WORKSPACE_ID")
        or ""
    ).strip() or None

    ssl_verify_raw = os.environ.get("RAG_INGEST_SSL_VERIFY", "true").strip().lower()
    ssl_verify = ssl_verify_raw not in ("false", "0", "no", "off")

    try:
        max_retries = max(1, int(os.environ.get("RAG_INGEST_MAX_RETRIES", "3")))
    except ValueError:
        max_retries = 3

    try:
        timeout = max(1.0, float(os.environ.get("RAG_INGEST_TIMEOUT", "30.0")))
    except ValueError:
        timeout = 30.0

    try:
        min_usable_feeds = max(1, int(os.environ.get("RAG_INGEST_MIN_USABLE_FEEDS", "1")))
    except ValueError:
        min_usable_feeds = 1

    return {
        "base_url": base_url,
        "access_token": access_token,
        "department_code": department_code,
        "workspace_id": workspace_id,
        "ssl_verify": ssl_verify,
        "max_retries": max_retries,
        "timeout": timeout,
        "min_usable_feeds": min_usable_feeds,
    }


# ============================================================
# OS-LEVEL SINGLE-INSTANCE SCHEDULER LOCK
# ============================================================
class SchedulerLock:
    """
    Portable OS-level exclusive non-blocking lock protecting scheduler runs and
    ledger read-modify-write sequences. Automatically released by the OS on crash/exit.
    """

    def __init__(self, lock_filepath: str):
        self.lock_filepath = lock_filepath
        self._fp = None
        self.locked = False

    def acquire(self) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.lock_filepath)), exist_ok=True)
        fp = open(self.lock_filepath, "a+b")
        try:
            if os.name == "nt":
                fp.seek(0, os.SEEK_END)
                if fp.tell() == 0:
                    fp.write(b"\0")
                    fp.flush()
                fp.seek(0)
                msvcrt.locking(fp.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._fp = fp
            self.locked = True
        except OSError as e:
            fp.close()
            raise SchedulerLockError(
                f"Scheduler lock already held at '{self.lock_filepath}': {e}"
            ) from e

    def release(self) -> None:
        if self._fp is not None:
            try:
                if self.locked:
                    if os.name == "nt":
                        self._fp.seek(0)
                        msvcrt.locking(self._fp.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(self._fp.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            finally:
                try:
                    self._fp.close()
                finally:
                    self._fp = None
                    self.locked = False

    def __enter__(self) -> "SchedulerLock":
        self.acquire()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.release()


# ============================================================
# DEDUPLICATION & INGESTION LEDGER ENGINE
# ============================================================
class DeduplicationEngine:
    """
    Prevents duplicate stories and manages the ingestion ledger safely.

    Lifecycle:
        Articles:  DISCOVERED -> GENERATED -> UPLOADED
        Briefings: GENERATED -> UPLOAD_PENDING -> UPLOADED / FAILED

    Guarantees:
    - Corrupted JSON is quarantined unchanged and fails closed (CorruptedLedgerError).
    - Permanent deduplication suppresses an article ONLY after confirmed UPLOADED
      (plus legacy records without a 'status' field).
    - Atomic persistence uses PID+UUID unique temp filenames + os.replace().
    """

    def __init__(self, history_filepath: str = HISTORY_FILE):
        self.filepath = history_filepath
        self.history: Dict[str, Dict[str, Any]] = self._load_history()

    @staticmethod
    def _file_sha256(path: str) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()

    def _quarantine_corrupt_ledger(self, reason: str) -> None:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        quarantine_path = f"{self.filepath}.corrupt.{ts}_{uuid.uuid4().hex[:8]}"
        try:
            orig_hash = self._file_sha256(self.filepath)
            shutil.copy2(self.filepath, quarantine_path)
            quarantine_hash = self._file_sha256(quarantine_path)
            if orig_hash != quarantine_hash:
                raise IOError("Quarantine hash verification mismatch")
        except Exception as q_err:
            raise CorruptedLedgerError(
                f"Corrupted ledger '{self.filepath}' ({reason}); quarantine copy failed: {q_err}"
            ) from q_err

        raise CorruptedLedgerError(
            f"Corrupted ledger '{self.filepath}' ({reason}). Original bytes preserved and quarantined to "
            f"'{quarantine_path}'. Manual recovery required before ingestion can resume."
        )

    def _load_history(self) -> Dict[str, Dict[str, Any]]:
        if not os.path.exists(self.filepath):
            return {}
        try:
            with open(self.filepath, "r", encoding="utf-8") as f:
                content = f.read()
        except Exception as e:
            raise CorruptedLedgerError(f"Unable to read ledger '{self.filepath}': {e}") from e

        if not content.strip():
            return {}

        try:
            data = json.loads(content)
        except Exception as e:
            self._quarantine_corrupt_ledger(f"JSON decode error: {e}")
            raise  # unreachable

        if not isinstance(data, dict):
            self._quarantine_corrupt_ledger(f"Expected JSON object root, got {type(data).__name__}")

        return data

    def _save_history(self) -> None:
        """Atomically persist ledger via unique temp file and os.replace."""
        temp_path = f"{self.filepath}.tmp.{os.getpid()}.{uuid.uuid4().hex}"
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.filepath)), exist_ok=True)
            with open(temp_path, "w", encoding="utf-8") as f:
                json.dump(self.history, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp_path, self.filepath)
        except Exception as e:
            if os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except OSError:
                    pass
            logger.error(f"Could not persist history ledger atomically: {e}")
            raise

    @staticmethod
    def _tokenize(text: str) -> Set[str]:
        words = re.findall(r"\b[a-zA-Z0-9]{3,}\b", text.lower())
        stopwords = {
            "the", "and", "for", "with", "from", "that", "this", "new", "how",
            "why", "what", "are", "was", "now", "has", "been", "have", "its", "into"
        }
        return set(w for w in words if w not in stopwords)

    @staticmethod
    def _is_permanently_ingested_article(record: Dict[str, Any]) -> bool:
        if record.get("type") == "briefing":
            return False
        status = record.get("status")
        # Legacy records without a 'status' field remain permanently ingested;
        # new records are suppressed only after confirmed 'UPLOADED'.
        return status is None or status == "UPLOADED"

    def is_redundant_or_seen(
        self,
        title: str,
        url: str,
        in_run_urls: Optional[Set[str]] = None,
        in_run_tokens: Optional[List[Set[str]]] = None,
    ) -> Tuple[bool, Optional[str]]:
        url_hash = hashlib.sha256(url.encode()).hexdigest()

        # Check 0: Within current crawl run
        if in_run_urls and url in in_run_urls:
            return True, "Duplicate URL within current crawl run"

        # Check 1: Confirmed ingested URL in ledger
        existing = self.history.get(url_hash)
        if existing and self._is_permanently_ingested_article(existing):
            return True, "Exact URL already ingested"

        # Check 2: Near-duplicate title similarity (Jaccard >= 0.50)
        new_tokens = self._tokenize(title)
        if len(new_tokens) < 2:
            return True, "Too short / non-descriptive"

        if in_run_tokens:
            for run_toks in in_run_tokens:
                if not run_toks:
                    continue
                inter = len(new_tokens.intersection(run_toks))
                uni = len(new_tokens.union(run_toks))
                if uni > 0 and (inter / uni) >= 0.50:
                    return True, "Near-duplicate story within current crawl run"

        for past_record in self.history.values():
            if not self._is_permanently_ingested_article(past_record):
                continue
            past_tokens = set(past_record.get("tokens", []))
            if not past_tokens:
                continue

            intersection = len(new_tokens.intersection(past_tokens))
            union = len(new_tokens.union(past_tokens))
            similarity = intersection / union if union > 0 else 0.0

            if similarity >= 0.50:
                return True, f"Redundant with: '{past_record.get('title')}' ({past_record.get('source')})"

        return False, None

    def record_article(
        self,
        title: str,
        url: str,
        source: str,
        category: str = "",
        status: str = "DISCOVERED",
    ) -> str:
        url_hash = hashlib.sha256(url.encode()).hexdigest()
        self.history[url_hash] = {
            "type": "article",
            "title": title,
            "url": url,
            "source": source,
            "category": category,
            "tokens": list(self._tokenize(title)),
            "status": status,
            "discovered_at": datetime.now(timezone.utc).isoformat(),
        }
        self._save_history()
        return url_hash

    def update_articles_status(
        self,
        urls: List[str],
        status: str,
        rag_document_id: Optional[str] = None,
    ) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        for url in urls:
            url_hash = hashlib.sha256(url.encode()).hexdigest()
            if url_hash in self.history:
                self.history[url_hash]["status"] = status
                if rag_document_id:
                    self.history[url_hash]["rag_document_id"] = rag_document_id
                self.history[url_hash]["updated_at"] = now_iso
        self._save_history()

    def record_briefing(
        self,
        publication_date: str,
        filename: str,
        content_hash: str,
        status: str,
        rag_document_id: Optional[str] = None,
        department_code: Optional[str] = None,
        workspace_id: Optional[str] = None,
        articles_count: int = 0,
        retry_count: int = 0,
        last_error: Optional[str] = None,
        filepath: Optional[str] = None,
        article_urls: Optional[List[str]] = None,
        retryable: Optional[bool] = None,
    ) -> str:
        briefing_key = f"briefing_{publication_date}_{content_hash[:12]}"
        prev = self.history.get(briefing_key, {})
        self.history[briefing_key] = {
            "type": "briefing",
            "publication_date": publication_date,
            "filename": filename,
            "filepath": filepath if filepath is not None else prev.get("filepath"),
            "content_hash": content_hash,
            "status": status,
            "rag_document_id": rag_document_id,
            "department_code": department_code,
            "workspace_id": workspace_id,
            "articles_count": articles_count if articles_count else prev.get("articles_count", 0),
            "article_urls": article_urls if article_urls is not None else prev.get("article_urls", []),
            "retry_count": retry_count,
            "retryable": retryable if retryable is not None else prev.get("retryable", True),
            "last_error": sanitize_text(last_error) if last_error else None,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self._save_history()
        return briefing_key

    def get_briefing(self, content_hash: str) -> Optional[Dict[str, Any]]:
        for record in self.history.values():
            if record.get("type") == "briefing" and record.get("content_hash") == content_hash:
                return record
        return None

    def get_pending_briefings(self) -> List[Dict[str, Any]]:
        """Return briefings awaiting upload completion (GENERATED, UPLOAD_PENDING, FAILED)."""
        pending: List[Dict[str, Any]] = []
        for record in self.history.values():
            if record.get("type") == "briefing" and record.get("status") in (
                "GENERATED",
                "UPLOAD_PENDING",
                "FAILED",
            ):
                pending.append(record)
        pending.sort(key=lambda r: r.get("timestamp", ""))
        return pending


# ============================================================
# CRAWLER & BRIEFING PIPELINE
# ============================================================
class DailyNewsPipeline:
    def __init__(
        self,
        history_file: str = HISTORY_FILE,
        ssl_verify: bool = True,
        dedup: Optional[DeduplicationEngine] = None,
        briefing_output_dir: str = BRIEFING_OUTPUT_DIR,
    ):
        self.dedup = dedup if dedup is not None else DeduplicationEngine(history_file)
        self.ssl_verify = ssl_verify
        self.ssl_context = get_ssl_context(verify=ssl_verify)
        self.briefing_output_dir = briefing_output_dir
        os.makedirs(self.briefing_output_dir, exist_ok=True)

    def _fetch_feed_with_status(
        self,
        feed_meta: Dict[str, Any],
        in_run_urls: Optional[Set[str]] = None,
        in_run_tokens: Optional[List[Set[str]]] = None,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Returns (articles, feed_succeeded_bool)."""
        url = feed_meta["url"]
        fmt = feed_meta["format"]
        source_name = feed_meta["source"]
        category = feed_meta["category"]
        articles: List[Dict[str, Any]] = []

        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/124.0.0.0 Safari/537.36 RAGDemoBridge/2.4.1"
            )
        }

        raw_data = None
        max_feed_retries = 2
        for attempt in range(max_feed_retries):
            try:
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=15, context=self.ssl_context) as response:
                    raw_data = response.read()
                break
            except Exception as e:
                sanitized_err = sanitize_text(str(e))
                if attempt < max_feed_retries - 1:
                    time.sleep(0.8 + random.uniform(0.1, 0.3))
                else:
                    logger.warning(
                        f"Feed unreachable after {max_feed_retries} attempts: {source_name} ({url}): {sanitized_err}"
                    )
                    return [], False

        if not raw_data:
            return [], False

        try:
            candidates: List[Tuple[str, str, str]] = []
            if fmt == "rss":
                root = ET.fromstring(raw_data)
                for item in root.findall(".//item"):
                    title_el = item.find("title")
                    link_el = item.find("link")
                    title = (title_el.text or "").strip() if title_el is not None else ""
                    link = (link_el.text or "").strip() if link_el is not None else ""
                    desc = (item.find("description").text or "").strip() if item.find("description") is not None else ""
                    desc_clean = re.sub(r"<[^>]+>", "", desc).replace("\n", " ").strip()[:240]
                    if title and link:
                        candidates.append((title, link, desc_clean))
            elif fmt == "atom":
                root = ET.fromstring(raw_data)
                for entry in root.findall("{http://www.w3.org/2005/Atom}entry"):
                    title_el = entry.find("{http://www.w3.org/2005/Atom}title")
                    link_el = entry.find("{http://www.w3.org/2005/Atom}link")
                    title = (title_el.text or "").strip() if title_el is not None else ""
                    link = link_el.attrib.get("href", "").strip() if link_el is not None else ""
                    if title and link:
                        candidates.append((title, link, title))
            elif fmt == "hn_html":
                html = raw_data.decode("utf-8", errors="ignore")
                matches = re.findall(r'<span class="titleline"><a href="([^"]+)".*?>([^<]+)</a>', html)
                for link, title in matches:
                    t = title.strip()
                    l = link.strip()
                    if t and l:
                        candidates.append((t, l, "Technical and AI discussion thread from the Hacker News community."))

            for title, link, summary in candidates:
                is_dup, reason = self.dedup.is_redundant_or_seen(
                    title, link, in_run_urls=in_run_urls, in_run_tokens=in_run_tokens
                )
                if not is_dup:
                    articles.append({
                        "title": title,
                        "url": link,
                        "summary": summary,
                        "source": source_name,
                        "category": category,
                    })
                    if in_run_urls is not None:
                        in_run_urls.add(link)
                    if in_run_tokens is not None:
                        in_run_tokens.append(self.dedup._tokenize(title))
                    self.dedup.record_article(title, link, source_name, category, status="DISCOVERED")
                else:
                    logger.debug(f"[Deduplicated] Skipped: '{title}' -> Reason: {reason}")

            return articles, True
        except Exception as e:
            logger.warning(f"Error parsing feed {source_name}: {sanitize_text(str(e))}")
            return [], False

    def fetch_feed(self, feed_meta: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Fetch a single feed with failure isolation."""
        articles, _ = self._fetch_feed_with_status(feed_meta)
        return articles

    def run_crawl_and_generate(self) -> Dict[str, Any]:
        """
        Crawl all feeds with per-feed isolation and generate a uniquely named staged briefing.
        Returns telemetry dict including feed health and staged briefing path/articles.
        """
        logger.info("Starting Multi-Feed AI News Crawl...")
        all_unique_news: List[Dict[str, Any]] = []
        in_run_urls: Set[str] = set()
        in_run_tokens: List[Set[str]] = []
        healthy_feeds = 0
        failed_feeds: List[str] = []

        for feed in FEEDS:
            source_name = feed.get("source", "unknown")
            try:
                found, ok = self._fetch_feed_with_status(
                    feed, in_run_urls=in_run_urls, in_run_tokens=in_run_tokens
                )
                if ok:
                    healthy_feeds += 1
                    logger.info(f"  -> {source_name}: {len(found)} fresh non-redundant stories.")
                    all_unique_news.extend(found)
                else:
                    failed_feeds.append(source_name)
            except Exception as e:
                failed_feeds.append(source_name)
                logger.warning(f"Feed error isolated for '{source_name}': {sanitize_text(str(e))}. Continuing.")

        if not all_unique_news:
            return {
                "filepath": None,
                "articles": [],
                "healthy_feeds": healthy_feeds,
                "failed_feeds": failed_feeds,
                "total_feeds": len(FEEDS),
            }

        now_utc = datetime.now(timezone.utc)
        today_str = now_utc.strftime("%Y-%m-%d")
        timestamp_str = now_utc.strftime("%Y-%m-%d %H:%M:%S")
        short_nonce = f"{now_utc.strftime('%H%M%S')}_{uuid.uuid4().hex[:6]}"
        filename = f"Daily_AI_Tech_Briefing_{today_str}_{short_nonce}.md"
        filepath = os.path.join(self.briefing_output_dir, filename)

        md_content = f"""# Daily AI & Technology Intelligence Briefing
**Publication Date:** {today_str}  
**Generated At:** {timestamp_str} UTC  
**Deduplication Protocol:** Active (Multi-Source Jaccard Similarity + SHA-256 Ledger)  
**Total Fresh Articles:** {len(all_unique_news)}

---

## Executive Summary
This document contains deduplicated, verified artificial intelligence and technology news crawled across authorized engineering news hubs for **{today_str}**. Duplicate coverage of identical announcements has been synthesized and filtered out.

---

## Verified Intelligence Entries

"""
        for idx, item in enumerate(all_unique_news, 1):
            md_content += f"""### {idx}. {item['title']}
- **Category:** {item['category']}
- **Corroborating Source:** {item['source']}
- **Reference URL:** [{item['url']}]({item['url']})
- **Summary:** {item.get('summary', 'Detailed coverage in link.')}
- **Verification Status:** Unique & Non-Redundant

"""

        md_content += """---
*Generated autonomously by Universal Scraper Ingestion Bridge for Enterprise RAG Knowledge Base.*
"""
        with open(filepath, "w", encoding="utf-8", newline="\n") as f:
            f.write(md_content)

        content_hash = hashlib.sha256(md_content.encode("utf-8")).hexdigest()
        urls = [a["url"] for a in all_unique_news]
        self.dedup.update_articles_status(urls, status="GENERATED")
        self.dedup.record_briefing(
            publication_date=today_str,
            filename=filename,
            filepath=filepath,
            content_hash=content_hash,
            status="GENERATED",
            articles_count=len(all_unique_news),
            article_urls=urls,
        )

        logger.info(f"Compiled daily briefing: {filepath} (SHA-256: {content_hash[:12]}...)")
        return {
            "filepath": filepath,
            "articles": all_unique_news,
            "healthy_feeds": healthy_feeds,
            "failed_feeds": failed_feeds,
            "total_feeds": len(FEEDS),
        }

    def generate_daily_briefing(self) -> Optional[Tuple[str, List[Dict[str, Any]]]]:
        res = self.run_crawl_and_generate()
        if not res["filepath"]:
            return None
        return res["filepath"], res["articles"]


# ============================================================
# SECURE RAG INGESTION BRIDGE
# ============================================================
class RagBridge:
    """
    Authoritative ingestion client connecting external briefings directly into RAGDemo1's
    authenticated document upload API.
    """

    def __init__(
        self,
        base_url: Optional[str] = None,
        access_token: Optional[str] = None,
        department_code: Optional[str] = None,
        workspace_id: Optional[str] = None,
        ssl_verify: Optional[bool] = None,
        max_retries: Optional[int] = None,
        timeout: Optional[float] = None,
        history_file: str = HISTORY_FILE,
        dedup: Optional[DeduplicationEngine] = None,
    ):
        config = load_bridge_config()
        raw_base_url = base_url if base_url is not None else config["base_url"]
        self.access_token = (access_token if access_token is not None else config["access_token"]).strip()
        self.department_code = (department_code if department_code is not None else config["department_code"]).strip()
        self.workspace_id = workspace_id if workspace_id is not None else config["workspace_id"]
        self.ssl_verify = ssl_verify if ssl_verify is not None else config["ssl_verify"]
        self.max_retries = max(1, int(max_retries if max_retries is not None else config["max_retries"]))
        self.timeout = float(timeout if timeout is not None else config["timeout"])

        # Validate credentials and transport FIRST before touching files or network
        if not self.access_token:
            raise ValueError(
                "Authentication failed closed: RAG_INGEST_ACCESS_TOKEN environment variable is missing. "
                "Set a valid service account bearer token before running ingestion."
            )
        if not self.department_code:
            raise ValueError(
                "Configuration failed closed: RAG_INGEST_DEPARTMENT_CODE environment variable is missing. "
                "Specify the mandatory department code (e.g. 'RESEARCH', 'INTELLIGENCE') before running ingestion."
            )

        self.base_url = validate_transport_config(raw_base_url, self.ssl_verify)
        self.ssl_context = get_ssl_context(verify=self.ssl_verify)
        self.dedup = dedup if dedup is not None else DeduplicationEngine(history_file)

    def _build_upload_url(self) -> str:
        params = {"department_code": self.department_code}
        if self.workspace_id:
            params["workspace_id"] = str(self.workspace_id).strip()
        query = urllib.parse.urlencode(params)
        return f"{self.base_url}/documents/upload?{query}"

    @staticmethod
    def _encode_multipart_form(filename: str, file_bytes: bytes) -> Tuple[bytes, str]:
        safe_filename = sanitize_multipart_filename(filename)
        boundary = f"----RAGBridgeBoundary{uuid.uuid4().hex}"
        header = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{safe_filename}"\r\n'
            f"Content-Type: text/markdown\r\n\r\n"
        ).encode("utf-8")
        footer = f"\r\n--{boundary}--\r\n".encode("utf-8")
        body = header + file_bytes + footer
        return body, boundary

    def _send_request(self, req: urllib.request.Request):
        """
        Execute HTTP/HTTPS request using a dedicated opener enforcing TLS context
        and NoAuthRedirectHandler so redirects are blocked and never leak Authorization.
        """
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self.ssl_context),
            NoAuthRedirectHandler(),
        )
        return opener.open(req, timeout=self.timeout)

    def upload_briefing(self, file_path: str, article_urls: Optional[List[str]] = None) -> Dict[str, Any]:
        if not file_path or not os.path.exists(file_path):
            raise FileNotFoundError(f"Briefing file does not exist: {file_path}")

        filename = os.path.basename(file_path)
        with open(file_path, "rb") as f:
            file_bytes = f.read()

        content_hash = hashlib.sha256(file_bytes).hexdigest()
        existing_briefing = self.dedup.get_briefing(content_hash)
        effective_urls = article_urls if article_urls is not None else (
            existing_briefing.get("article_urls", []) if existing_briefing else []
        )
        today_str = (
            existing_briefing.get("publication_date")
            if existing_briefing and existing_briefing.get("publication_date")
            else datetime.now(timezone.utc).strftime("%Y-%m-%d")
        )
        upload_url = self._build_upload_url()

        self.dedup.record_briefing(
            publication_date=today_str,
            filename=filename,
            filepath=file_path,
            content_hash=content_hash,
            status="UPLOAD_PENDING",
            department_code=self.department_code,
            workspace_id=self.workspace_id,
            article_urls=effective_urls,
        )

        last_error_msg: Optional[str] = None
        is_retryable = True
        attempt = 0

        while attempt < self.max_retries:
            attempt += 1
            body, boundary = self._encode_multipart_form(filename, file_bytes)
            headers = {
                "Authorization": f"Bearer {self.access_token}",
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "User-Agent": "UniversalScrapper-IngestBridge/2.4.1",
                "Accept": "application/json",
            }
            req = urllib.request.Request(upload_url, data=body, headers=headers, method="POST")

            try:
                logger.info(
                    f"[RAG Bridge] Upload attempt {attempt}/{self.max_retries} for '{filename}' "
                    f"to department '{self.department_code}'..."
                )
                with self._send_request(req) as resp:
                    resp_bytes = resp.read()
                    status_code = getattr(resp, "status", 200)

                if 300 <= status_code < 400:
                    raise urllib.error.HTTPError(
                        upload_url,
                        status_code,
                        f"Unexpected {status_code} redirect status returned",
                        getattr(resp, "headers", None),
                        None,
                    )

                resp_data = json.loads(resp_bytes.decode("utf-8"))
                if not isinstance(resp_data, dict):
                    raise ValueError(f"Expected JSON object from upload API, got {type(resp_data).__name__}")

                document_id = resp_data.get("document_id")
                if not isinstance(document_id, str) or not document_id.strip():
                    raise ValueError(f"Server responded {status_code} OK without a valid document_id: {resp_data}")

                document_id = document_id.strip()
                skipped = bool(resp_data.get("skipped", False))
                reason = resp_data.get("reason")
                chunks_created = resp_data.get("chunks_created", 0)

                if skipped:
                    logger.info(
                        f"[RAG Bridge] Server confirmed existing document (idempotent match): "
                        f"document_id={document_id} ({reason})"
                    )
                else:
                    logger.info(
                        f"[RAG Bridge] Ingestion success: document_id={document_id}, "
                        f"chunks_created={chunks_created}"
                    )

                self.dedup.record_briefing(
                    publication_date=today_str,
                    filename=filename,
                    filepath=file_path,
                    content_hash=content_hash,
                    status="UPLOADED",
                    rag_document_id=document_id,
                    department_code=self.department_code,
                    workspace_id=self.workspace_id,
                    articles_count=len(effective_urls),
                    article_urls=effective_urls,
                    retry_count=attempt - 1,
                    retryable=False,
                )
                if effective_urls:
                    self.dedup.update_articles_status(effective_urls, status="UPLOADED", rag_document_id=document_id)

                return {
                    "success": True,
                    "status": "UPLOADED",
                    "document_id": document_id,
                    "skipped": skipped,
                    "chunks_created": chunks_created,
                    "reason": reason,
                    "attempts": attempt,
                }

            except urllib.error.HTTPError as e:
                err_body = ""
                try:
                    if e.fp is not None:
                        err_body = e.read().decode("utf-8", errors="ignore")
                except Exception:
                    pass
                finally:
                    try:
                        e.close()
                    except Exception:
                        pass

                # Handle HTTP 409 Conflict: idempotent ONLY if body confirms skipped=True + valid document_id
                if e.code == 409:
                    try:
                        conflict_data = json.loads(err_body) if err_body else {}
                        conflict_doc_id = conflict_data.get("document_id")
                        if (
                            isinstance(conflict_data, dict)
                            and conflict_data.get("skipped") is True
                            and isinstance(conflict_doc_id, str)
                            and conflict_doc_id.strip()
                        ):
                            conflict_doc_id = conflict_doc_id.strip()
                            self.dedup.record_briefing(
                                publication_date=today_str,
                                filename=filename,
                                filepath=file_path,
                                content_hash=content_hash,
                                status="UPLOADED",
                                rag_document_id=conflict_doc_id,
                                department_code=self.department_code,
                                workspace_id=self.workspace_id,
                                articles_count=len(effective_urls),
                                article_urls=effective_urls,
                                retry_count=attempt - 1,
                                retryable=False,
                            )
                            if effective_urls:
                                self.dedup.update_articles_status(
                                    effective_urls, status="UPLOADED", rag_document_id=conflict_doc_id
                                )
                            return {
                                "success": True,
                                "status": "UPLOADED",
                                "document_id": conflict_doc_id,
                                "skipped": True,
                                "chunks_created": 0,
                                "reason": conflict_data.get("reason", "409 idempotent duplicate"),
                                "attempts": attempt,
                            }
                    except Exception:
                        pass

                    last_error_msg = sanitize_text(f"HTTP 409 ({e.reason}): {err_body}")
                    is_retryable = False
                    logger.error(f"[RAG Bridge] Permanent 409 Conflict. Stopping retries: {last_error_msg}")
                    break

                sanitized_err = sanitize_text(f"HTTP {e.code} ({e.reason}): {err_body}")
                last_error_msg = sanitized_err

                if e.code in PERMANENT_HTTP_STATUS_CODES:
                    is_retryable = False
                    logger.error(
                        f"[RAG Bridge] Permanent HTTP error {e.code}. Stopping retries immediately: {sanitized_err}"
                    )
                    break

                # Transient errors (408, 429, 5xx)
                retry_after_header = e.headers.get("Retry-After") if e.headers else None
                parsed_retry_after = parse_retry_after(retry_after_header)
                backoff = min(15.0, (1.8 ** attempt) + random.uniform(0.2, 0.8))
                if parsed_retry_after is not None:
                    backoff = max(backoff, parsed_retry_after)
                    backoff = min(MAX_RETRY_AFTER_SECONDS, backoff)

                if attempt < self.max_retries:
                    logger.warning(
                        f"[RAG Bridge] Transient HTTP error {e.code} on attempt {attempt}/{self.max_retries}. "
                        f"Retrying in {backoff:.2f}s..."
                    )
                    time.sleep(backoff)
                else:
                    logger.error(
                        f"[RAG Bridge] HTTP error {e.code} persisted after {attempt}/{self.max_retries} attempts."
                    )

            except ssl.SSLCertVerificationError as e:
                sanitized_err = sanitize_text(f"SSLCertVerificationError: {e}")
                last_error_msg = sanitized_err
                is_retryable = False
                logger.error(f"[RAG Bridge] Deterministic TLS certificate failure (0 retries): {sanitized_err}")
                break

            except (urllib.error.URLError, ssl.SSLError, TimeoutError) as e:
                # Inspect URLError wrapping SSLCertVerificationError
                reason_obj = getattr(e, "reason", None)
                if isinstance(reason_obj, ssl.SSLCertVerificationError):
                    sanitized_err = sanitize_text(f"SSLCertVerificationError: {reason_obj}")
                    last_error_msg = sanitized_err
                    is_retryable = False
                    logger.error(f"[RAG Bridge] Deterministic TLS certificate failure (0 retries): {sanitized_err}")
                    break

                sanitized_err = sanitize_text(f"{type(e).__name__}: {e}")
                last_error_msg = sanitized_err
                if attempt < self.max_retries:
                    backoff = min(15.0, (1.8 ** attempt) + random.uniform(0.2, 0.8))
                    logger.warning(
                        f"[RAG Bridge] Network/TLS error on attempt {attempt}/{self.max_retries}: {sanitized_err}. "
                        f"Retrying in {backoff:.2f}s..."
                    )
                    time.sleep(backoff)
                else:
                    logger.error(f"[RAG Bridge] Network/TLS error persisted after {attempt} attempts: {sanitized_err}")

            except Exception as e:
                sanitized_err = sanitize_text(f"Unexpected error: {type(e).__name__}: {e}")
                last_error_msg = sanitized_err
                is_retryable = False
                logger.error(f"[RAG Bridge] Non-retryable error: {sanitized_err}")
                break

        logger.error(f"[RAG Bridge] Ingestion failed for '{filename}'. Staging file preserved at: {file_path}")
        self.dedup.record_briefing(
            publication_date=today_str,
            filename=filename,
            filepath=file_path,
            content_hash=content_hash,
            status="FAILED",
            department_code=self.department_code,
            workspace_id=self.workspace_id,
            articles_count=len(effective_urls),
            article_urls=effective_urls,
            retry_count=attempt,
            last_error=last_error_msg,
            retryable=is_retryable,
        )

        return {
            "success": False,
            "status": "FAILED",
            "document_id": None,
            "error": last_error_msg,
            "attempts": attempt,
            "retryable": is_retryable,
            "staged_file": file_path,
        }

    @classmethod
    def ingest(cls, file_path: str, article_urls: Optional[List[str]] = None) -> Dict[str, Any]:
        try:
            bridge = cls()
            return bridge.upload_briefing(file_path, article_urls=article_urls)
        except Exception as e:
            err_sanitized = sanitize_text(str(e))
            logger.error(f"[RAG Bridge] Configuration/Ingestion failure: {err_sanitized}")
            return {"success": False, "status": "FAILED", "error": err_sanitized}


# ============================================================
# SUPERVISED SCHEDULER & CLI
# ============================================================
def _retry_pending_briefings(bridge: RagBridge, dedup: DeduplicationEngine, briefing_output_dir: str) -> Tuple[bool, Optional[str]]:
    """
    Attempt recovery upload for any previously staged pending/failed briefings.
    Returns (all_ok, error_message).
    """
    pending = dedup.get_pending_briefings()
    for record in pending:
        staged_path = record.get("filepath") or os.path.join(briefing_output_dir, record.get("filename", ""))
        expected_hash = record.get("content_hash")
        if not staged_path or not os.path.exists(staged_path):
            msg = f"Pending briefing staging file missing: '{staged_path}'. Manual recovery required."
            dedup.record_briefing(
                publication_date=record.get("publication_date", ""),
                filename=record.get("filename", "unknown.md"),
                filepath=staged_path,
                content_hash=expected_hash or "",
                status="RECOVERY_ERROR",
                department_code=bridge.department_code,
                workspace_id=bridge.workspace_id,
                last_error=msg,
                article_urls=record.get("article_urls", []),
                retryable=False,
            )
            return False, msg

        with open(staged_path, "rb") as f:
            actual_hash = hashlib.sha256(f.read()).hexdigest()

        if expected_hash and actual_hash != expected_hash:
            msg = f"Pending briefing hash mismatch for '{staged_path}'. Refusing unsafe retry."
            dedup.record_briefing(
                publication_date=record.get("publication_date", ""),
                filename=record.get("filename", "unknown.md"),
                filepath=staged_path,
                content_hash=expected_hash,
                status="RECOVERY_ERROR",
                department_code=bridge.department_code,
                workspace_id=bridge.workspace_id,
                last_error=msg,
                article_urls=record.get("article_urls", []),
                retryable=False,
            )
            return False, msg

        logger.info(f"Retrying previously staged briefing: {staged_path}")
        res = bridge.upload_briefing(staged_path, article_urls=record.get("article_urls"))
        if not res.get("success"):
            return False, res.get("error")

    return True, None


def run_once(
    history_file: str = HISTORY_FILE,
    briefing_output_dir: str = BRIEFING_OUTPUT_DIR,
) -> int:
    """
    Executes one ingestion cycle deterministically (--now mode):
    1. Validate config, credentials, and HTTPS/TLS policy BEFORE touching lock, ledger, or feeds.
    2. Acquire OS exclusive lock across entire run.
    3. Load ledger (fails closed on corruption).
    4. Retry any staged pending/failed briefings before crawling new items.
    5. Crawl feeds with isolation, generate uniquely named briefing, and upload.
    Returns 0 on success or clean no-new-content, 1 on failure or complete feed outage.
    """
    config = load_bridge_config()

    # Step 1: Pre-crawl validation (fail closed with zero network/ledger side effects)
    try:
        validated_url = validate_transport_config(config["base_url"], config["ssl_verify"])
        if not config["access_token"]:
            raise ValueError(
                "Authentication failed closed: RAG_INGEST_ACCESS_TOKEN environment variable is missing."
            )
        if not config["department_code"]:
            raise ValueError(
                "Configuration failed closed: RAG_INGEST_DEPARTMENT_CODE environment variable is missing."
            )
        get_ssl_context(verify=config["ssl_verify"])
    except Exception as e:
        logger.error(f"Pre-flight configuration failed closed: {sanitize_text(str(e))}")
        return 1

    logger.info("Executing one-shot intelligence briefing crawl (--now)...")
    logger.info(f"Target RAG API: {sanitize_url_for_log(validated_url)}")
    logger.info(f"Target Department: '{config['department_code']}'")
    if config["workspace_id"]:
        logger.info(f"Target Workspace: '{config['workspace_id']}'")

    lock_path = f"{history_file}.lock"
    try:
        with SchedulerLock(lock_path):
            dedup = DeduplicationEngine(history_file)
            bridge = RagBridge(
                base_url=validated_url,
                access_token=config["access_token"],
                department_code=config["department_code"],
                workspace_id=config["workspace_id"],
                ssl_verify=config["ssl_verify"],
                max_retries=config["max_retries"],
                timeout=config["timeout"],
                history_file=history_file,
                dedup=dedup,
            )

            # Retry previously failed / pending staged briefings first
            ok_pending, pending_err = _retry_pending_briefings(bridge, dedup, briefing_output_dir)
            if not ok_pending:
                logger.error(f"Pending briefing recovery failed: {sanitize_text(str(pending_err))}")
                return 1

            pipeline = DailyNewsPipeline(
                history_file=history_file,
                ssl_verify=config["ssl_verify"],
                dedup=dedup,
                briefing_output_dir=briefing_output_dir,
            )
            crawl_res = pipeline.run_crawl_and_generate()
            healthy_feeds = crawl_res["healthy_feeds"]
            failed_feeds = crawl_res["failed_feeds"]
            total_feeds = crawl_res["total_feeds"]

            if total_feeds > 0 and healthy_feeds == 0:
                logger.error(f"Complete feed outage: all {total_feeds} feeds failed ({failed_feeds}).")
                return 1

            if healthy_feeds < config["min_usable_feeds"]:
                logger.error(
                    f"Feed health below threshold: {healthy_feeds}/{total_feeds} healthy "
                    f"(required >= {config['min_usable_feeds']}). Failed: {failed_feeds}."
                )
                return 1

            if failed_feeds:
                logger.warning(f"Partial feed failures encountered ({len(failed_feeds)}/{total_feeds}): {failed_feeds}")

            briefing_file = crawl_res["filepath"]
            if not briefing_file:
                logger.info("Crawl completed: No fresh deduplicated articles found. Knowledge base up to date.")
                return 0

            urls = [a["url"] for a in crawl_res["articles"]]
            upload_res = bridge.upload_briefing(briefing_file, article_urls=urls)
            if upload_res.get("success"):
                logger.info(f"Ingestion successful! RAG Document ID: {upload_res.get('document_id')}")
                return 0

            logger.error(f"Ingestion failed: {upload_res.get('error')}")
            return 1

    except (SchedulerLockError, CorruptedLedgerError) as e:
        logger.error(f"Aborted safely: {sanitize_text(str(e))}")
        return 1
    except Exception as e:
        logger.error(f"Fatal ingestion execution error: {sanitize_text(str(e))}")
        return 1


def run_daily_scheduler(target_hour: int = 9, target_minute: int = 0):
    """
    Long-running scheduler for environments without external supervision.
    Recommended production deployment is external supervision triggering: python ingest_to_rag.py --now
    """
    logger.info("============================================================")
    logger.info("Autonomous News Scheduler Active")
    logger.info(f"Target Schedule: Everyday at {target_hour:02d}:{target_minute:02d} local time")
    logger.info(f"Deduplication Engine: Active ({HISTORY_FILE})")
    logger.info("Production Recommendation: Use external timer invoking 'ingest_to_rag.py --now'")
    logger.info("============================================================")

    while True:
        now = datetime.now()
        target = now.replace(hour=target_hour, minute=target_minute, second=0, microsecond=0)
        if now >= target:
            target += timedelta(days=1)

        wait_seconds = (target - now).total_seconds()
        hours = int(wait_seconds // 3600)
        minutes = int((wait_seconds % 3600) // 60)
        logger.info(f"Next scheduled run in {hours}h {minutes}m (at {target.strftime('%Y-%m-%d %H:%M:%S')}).")

        time.sleep(wait_seconds)
        try:
            run_once()
        except Exception as e:
            logger.error(f"Scheduler execution error: {sanitize_text(str(e))}")


# ============================================================
# ENTRYPOINT
# ============================================================
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Universal Scraper & RAGDemo1 Scheduled Ingestion Bridge")
    parser.add_argument(
        "--now",
        action="store_true",
        help="Execute a single crawl and ingestion cycle immediately and exit with code 0/1.",
    )
    parser.add_argument(
        "--hour",
        type=int,
        default=9,
        help="Target daily hour for long-running scheduler mode (default: 9).",
    )
    parser.add_argument(
        "--minute",
        type=int,
        default=0,
        help="Target daily minute for long-running scheduler mode (default: 0).",
    )
    args = parser.parse_args()

    if args.now:
        sys.exit(run_once())
    else:
        run_daily_scheduler(target_hour=args.hour, target_minute=args.minute)
