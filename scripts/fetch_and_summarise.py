#!/usr/bin/env python3
"""
BriefWire News Pipeline (v2.2)
------------------------------
Fetches curated cybersecurity, AI, and technology RSS/Atom feeds, strips HTML
boilerplate and editorial fluff, filters out low-signal numbers (such as
routine software/patch version numbers), extracts and enriches CVSS severity
scores, selects a single vetted editorial image, and formats each item into a
concise IEEE-abstract brief (Overview -> Details -> Impact Conclusion).

Summarisation uses a two-tier hybrid engine:
  1. Primary: Free-tier Gemini API (google-genai SDK, strict JSON schema +
     post-generation high-signal numeric audit against source text).
  2. Fallback: Deterministic offline extractive summariser (Position + TF-ISF +
     numeric-density + anti-biography conclusion scoring).
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import feedparser
import requests
import trafilatura
from lxml import html as lxml_html

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("briefwire")

REPO_ROOT = Path(__file__).resolve().parent.parent
FEEDS_CONFIG_PATH = REPO_ROOT / "config" / "feeds.json"
FILTERS_CONFIG_PATH = REPO_ROOT / "config" / "filters.json"
SEEN_CACHE_PATH = REPO_ROOT / "data" / "seen.json"
OUTPUT_ARTICLES_PATH = REPO_ROOT / "docs" / "data" / "articles.json"

USER_AGENT = (
    "Mozilla/5.0 (compatible; BriefWireBot/2.2; +https://github.com/briefwire)"
)
REQUEST_TIMEOUT = 15
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

STOP_WORDS = {
    "a", "an", "and", "are", "as", "at", "be", "been", "being", "by", "for",
    "from", "had", "has", "have", "he", "her", "his", "if", "in", "into", "is",
    "it", "its", "may", "more", "most", "no", "not", "of", "on", "or", "our",
    "out", "over", "said", "says", "she", "so", "some", "such", "than", "that",
    "the", "their", "them", "then", "there", "these", "they", "this", "those",
    "to", "up", "was", "we", "were", "what", "when", "where", "which", "while",
    "who", "will", "with", "would", "you", "your", "also", "about", "after",
    "before", "between", "can", "could", "new", "now", "one", "two", "using",
}

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

# Explicit inline CVSS score patterns (ordered most specific first)
CVSS_INLINE_PATTERNS = [
    re.compile(
        r"\bCVSS(?:\s+v?[234](?:\.\d)?)?(?:\s+(?:base\s+)?score)?(?:\s+of)?\s*:?\s*(\d{1,2}(?:\.\d)?)(?:\s*/\s*10)?\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:severity|vulnerability)\s+(?:rating|score)\s+(?:of\s+)?(\d{1,2}(?:\.\d)?)\s*(?:/\s*10|out\s+of\s+10)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bscored?\s+(\d{1,2}\.\d)\s*(?:/\s*10|out\s+of\s+10)\s+(?:on\s+the\s+CVSS|severity)\b",
        re.IGNORECASE,
    ),
]

# High-signal quantitative metrics ONLY (deliberately excludes routine software version numbers & bare dates)
METRIC_PATTERNS = [
    CVE_PATTERN,
    re.compile(
        r"(?:£|\$|€)\d+(?:,\d{3})*(?:\.\d+)?(?:\s?(?:million|billion|trillion|thousand|[MBK]))?(?:/(?:month|year|user|token|M\s+tokens))?\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b\d+(?:\.\d+)?%(?:\s+(?:faster|slower|reduction|increase|accuracy|lower|higher|drop|gain))?\b", re.IGNORECASE),
    re.compile(r"\b\d+(?:\.\d+)?x\s+(?:faster|speedup|higher|lower|more|larger|smaller|cheaper)\b", re.IGNORECASE),
    re.compile(
        r"\b\d+(?:,\d{3})*(?:\.\d+)?\s?(?:million|billion|trillion|thousand|[MBKT])?\s?"
        r"(?:zero-days?|0-days?|vulnerabilities|flaws|exploits|CVEs|"
        r"users|customers|victims|accounts|patients|citizens|"
        r"servers|devices|endpoints|hosts|instances|routers|systems|machines|"
        r"records|files|credentials|tokens|repositories|packages|domains|apps|extensions|"
        r"organisations|organizations|companies|enterprises|agencies|countries|"
        r"parameters|context|GPUs|chips|cores|"
        r"GB|TB|PB|MB|KB|Gbps|Mbps|ms|seconds|minutes|hours|days|BTC|ETH)\b",
        re.IGNORECASE,
    ),
]

# Patterns identifying low-signal / unimportant numbers to strip from metric pills
LOW_SIGNAL_METRIC_PATTERNS = [
    # Standalone semantic / patch versions (e.g., "v3.4.2", "14.2.1", "2.0", "132.0.6834.83")
    re.compile(r"^\s*v?\d+(?:\.\d+){1,4}(?:-[a-z0-9.]+)?\s*$", re.IGNORECASE),
    # Explicit version/build/release labels (e.g., "version 3.4.2", "build 26100", "patch 1.2")
    re.compile(
        r"\b(?:version|ver\.?|build|release|update|patch|rev\.?|revision|firmware|driver)\s+v?\d+(?:\.\d+)*\b",
        re.IGNORECASE,
    ),
    # Product + version strings (e.g., "iOS 19.2", "Chrome 132", "OpenSSL 3.4.2", "Linux 6.12")
    re.compile(
        r"^\s*(?:ios|ipados|macos|watchos|android|windows|linux|kernel|chrome|chromium|firefox|"
        r"safari|edge|openssl|openssh|python|node\.?js|java|php|go|rust|wordpress|drupal|"
        r"vmware|esxi|citrix|fortios|pan-os|junos|cisco|ios\s+xe|exchange|sharepoint|apache|nginx)\s+v?\d+(?:\.\d+)*\s*$",
        re.IGNORECASE,
    ),
    # Version ranges (e.g., "3.4.0 to 3.4.2", "v1.2 - v1.4")
    re.compile(r"^\s*v?\d+(?:\.\d+)+\s*(?:to|-|–|through)\s*v?\d+(?:\.\d+)+\s*$", re.IGNORECASE),
    # Raw CVSS pills (displayed separately in the dedicated CVSS side badge)
    re.compile(r"^\s*CVSS\b", re.IGNORECASE),
    # Bare years, quarters, calendar dates, timestamps
    re.compile(r"^\s*(?:19|20)\d{2}\s*$"),
    re.compile(r"^\s*Q[1-4]\s*(?:20\d{2})?\s*$", re.IGNORECASE),
    re.compile(
        r"^\s*(?:\d{1,2}\s+)?(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*(?:\s+\d{1,2})?(?:,?\s+\d{4})?\s*$",
        re.IGNORECASE,
    ),
    re.compile(r"^\s*\d{1,2}:\d{2}(?:\s*(?:UTC|GMT|EST|PST|AM|PM))?\s*$", re.IGNORECASE),
    # Bare contextless integers or decimals with no unit/meaning
    re.compile(r"^\s*\d+(?:,\d{3})*(?:\.\d+)?\s*$"),
    # Listicle/trivial counts
    re.compile(r"^\s*\d+\s+(?:ways|tips|things|reasons|steps|parts|pages|paragraphs|minutes?\s+read)\s*$", re.IGNORECASE),
]

# Conclusion scoring cues: reward practical impact/mitigation, penalise biography/background
CONCLUSION_POSITIVE_CUES = (
    "should", "must", "upgrade", "patch", "update", "mitigat", "recommend",
    "impact", "means", "risk", "warn", "advis", "fix", "prevent", "reduce",
    "future", "next", "expected", "rollout", "available", "critical", "urgent",
    "protect", "defend", "disable", "enable", "allow", "highlight", "underscore",
    "shift", "milestone", "consequence", "remains", "affect", "exposure",
    "deadline", "compliance", "enforce", "require", "deploy",
)

CONCLUSION_NEGATIVE_BIO_CUES = (
    "previously", "formerly", "earlier in", "worked at", "served as",
    "founded in", "born in", "career", "background", "biography", "history",
    "years ago", "prior to", "before joining", "graduated", "alma mater",
    "according to linkedin", "named after", "headquartered in", "was established",
    "first spotted in", "first emerged in", "dates back to", "in 201",
    "in 2020", "in 2021", "in 2022", "in 2023", "last year,", "for decades",
)

AD_ANCESTOR_TOKENS = (
    "ad-", "ads", "advert", "sponsor", "promo", "banner", "widget", "sidebar",
    "related", "newsletter", "subscribe", "cta", "callout", "partner", "outbrain",
    "taboola", "recommend", "footer", "aside",
)

AD_LINK_HINTS = (
    "utm_", "sponsor", "doubleclick", "googleadservices", "click", "track",
    "redirect", "promo", "webinar", "ebook", "whitepaper", "campaign", "aff_",
)


def load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def save_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def normalise_url(url: str) -> str:
    parsed = urlparse(url.strip())
    clean_path = parsed.path.rstrip("/")
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{clean_path}"


def make_item_id(url: str) -> str:
    return hashlib.sha256(normalise_url(url).encode("utf-8")).hexdigest()[:16]


def parse_entry_date(entry: Any) -> datetime:
    for attr in ("published_parsed", "updated_parsed"):
        parsed = getattr(entry, attr, None)
        if parsed:
            try:
                return datetime(*parsed[:6], tzinfo=timezone.utc)
            except (TypeError, ValueError):
                pass
    return datetime.now(timezone.utc)


def normalise_title_tokens(title: str) -> set[str]:
    words = re.findall(r"[a-z0-9]{3,}", title.lower())
    return {w for w in words if w not in STOP_WORDS}


def is_duplicate_title(
    title: str,
    existing_token_sets: list[set[str]],
    threshold: float = 0.58,
) -> bool:
    tokens = normalise_title_tokens(title)
    if len(tokens) < 3:
        return False
    for other in existing_token_sets:
        if not other:
            continue
        union = tokens | other
        if not union:
            continue
        jaccard = len(tokens & other) / len(union)
        if jaccard >= threshold:
            return True
    return False


def is_blocked_title(title: str, blocked_keywords: list[str]) -> bool:
    lowered = title.lower()
    return any(kw.lower() in lowered for kw in blocked_keywords)


def strip_boilerplate(text: str, patterns: list[str]) -> str:
    if not text:
        return ""
    compiled = [re.compile(p) for p in patterns]
    cleaned_lines: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if any(rx.search(stripped) for rx in compiled):
            continue
        cleaned_lines.append(stripped)
    return "\n\n".join(cleaned_lines)


def cvss_severity_label(score: float) -> str:
    """Official FIRST / NVD qualitative severity scale (CVSS v3.x and v4.0)."""
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return "None"


def extract_cves(text: str) -> list[str]:
    if not text:
        return []
    seen: set[str] = set()
    cves: list[str] = []
    for match in CVE_PATTERN.finditer(text):
        cve = match.group(0).upper()
        if cve not in seen:
            seen.add(cve)
            cves.append(cve)
    return cves


def extract_cvss_inline(text: str, cves: list[str] | None = None) -> dict[str, Any] | None:
    """Extract the highest valid CVSS score explicitly mentioned in the article."""
    if not text:
        return None
    scores: list[float] = []
    for pattern in CVSS_INLINE_PATTERNS:
        for match in pattern.finditer(text):
            try:
                val = float(match.group(1))
            except (TypeError, ValueError):
                continue
            if 0.1 <= val <= 10.0:
                scores.append(round(val, 1))
    if not scores:
        return None
    top_score = max(scores)
    return {
        "score": top_score,
        "severity": cvss_severity_label(top_score),
        "cve": cves[0] if cves else None,
        "source": "article",
    }


def parse_nvd_cvss_response(payload: dict[str, Any], cve_id: str) -> dict[str, Any] | None:
    """Parse CVSS v4.0, v3.1, or v3.0 base score from an NVD API v2.0 JSON payload."""
    vulns = payload.get("vulnerabilities") or []
    if not vulns:
        return None
    metrics = vulns[0].get("cve", {}).get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key) or []
        for entry in entries:
            cvss_data = entry.get("cvssData") or {}
            base_score = cvss_data.get("baseScore")
            if base_score is not None:
                try:
                    score = round(float(base_score), 1)
                except (TypeError, ValueError):
                    continue
                if 0.1 <= score <= 10.0:
                    return {
                        "score": score,
                        "severity": cvss_severity_label(score),
                        "cve": cve_id.upper(),
                        "source": "nvd",
                    }
    return None


def lookup_cvss_from_nvd(cve_id: str) -> dict[str, Any] | None:
    """Best-effort free lookup against NVD API v2.0 (no API key required)."""
    try:
        resp = requests.get(
            NVD_API_URL,
            params={"cveId": cve_id.upper()},
            headers={"User-Agent": USER_AGENT},
            timeout=6,
        )
        if not resp.ok:
            return None
        return parse_nvd_cvss_response(resp.json(), cve_id)
    except Exception as exc:
        logger.debug("NVD lookup skipped for %s: %s", cve_id, exc)
        return None


def is_low_signal_metric(token: str) -> bool:
    """
    Distinguish unimportant numbers (software/patch version numbers, build IDs,
    bare years/dates, contextless integers, raw CVSS strings) from high-signal
    impact metrics (CVEs, scale counts, financial amounts, benchmarks, timings).
    """
    cleaned = re.sub(r"\s+", " ", str(token or "")).strip()
    if not cleaned or len(cleaned) > 48:
        return True
    # Always allow CVE identifiers
    if CVE_PATTERN.fullmatch(cleaned):
        return False
    for pattern in LOW_SIGNAL_METRIC_PATTERNS:
        if pattern.search(cleaned):
            return True
    return False


def extract_metrics(text: str, max_items: int = 8) -> list[str]:
    """Extract only high-signal quantitative metrics (excluding software versions & CVSS)."""
    if not text:
        return []
    found: list[str] = []
    seen_norm: set[str] = set()
    for pattern in METRIC_PATTERNS:
        for match in pattern.finditer(text):
            token = re.sub(r"\s+", " ", match.group(0)).strip()
            if is_low_signal_metric(token):
                continue
            norm = token.lower()
            if norm in seen_norm:
                continue
            seen_norm.add(norm)
            found.append(token)
            if len(found) >= max_items:
                return found
    return found


def _extract_numeric_cores(text: str) -> list[str]:
    raw = re.findall(r"\d+(?:,\d{3})*(?:\.\d+)?", text)
    return [r.replace(",", "") for r in raw]


def audit_metrics(candidate_metrics: list[str], source_text: str) -> list[str]:
    """
    Verify every metric returned by an LLM against BOTH:
      1. Grounding in the raw source text (no hallucinated numbers).
      2. High-signal taxonomy (strips software version numbers, build numbers,
         bare dates, and duplicate CVSS chips).
    """
    if not candidate_metrics:
        return []
    normalised_source = source_text.replace(",", "").lower()
    source_cores = set(_extract_numeric_cores(source_text))
    verified: list[str] = []
    seen: set[str] = set()

    for metric in candidate_metrics:
        cleaned = re.sub(r"\s+", " ", str(metric)).strip()
        if is_low_signal_metric(cleaned):
            continue
        key = cleaned.lower()
        if key in seen:
            continue

        cores = _extract_numeric_cores(cleaned)
        if cores:
            if all(core in source_cores or core in normalised_source for core in cores):
                verified.append(cleaned)
                seen.add(key)
        else:
            if key in normalised_source:
                verified.append(cleaned)
                seen.add(key)

        if len(verified) >= 5:
            break
    return verified


def _parse_int_attr(value: Any) -> int | None:
    if value is None:
        return None
    match = re.search(r"\d+", str(value))
    return int(match.group(0)) if match else None


def _base_domain(url: str) -> str:
    host = (urlparse(url).netloc or "").lower()
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _is_inside_ad_or_external_link(img_elem: Any, base_url: str) -> bool:
    article_domain = _base_domain(base_url)

    for anchor in img_elem.xpath("ancestor::a"):
        href = (anchor.get("href") or "").strip()
        if not href:
            continue
        rel = (anchor.get("rel") or "").lower()
        if "sponsored" in rel or ("nofollow" in rel and any(h in href.lower() for h in AD_LINK_HINTS)):
            return True
        full_href = urljoin(base_url, href)
        href_lower = full_href.lower()
        if re.search(r"\.(png|jpe?g|webp|gif)(\?.*)?$", href_lower):
            continue
        if any(hint in href_lower for hint in AD_LINK_HINTS):
            return True
        href_domain = _base_domain(full_href)
        if href_domain and article_domain and href_domain != article_domain:
            return True

    for ancestor in img_elem.xpath("ancestor::*"):
        tag = str(ancestor.tag).lower()
        if tag in ("aside", "footer", "nav", "header"):
            return True
        attr_blob = f"{ancestor.get('class', '')} {ancestor.get('id', '')} {ancestor.get('role', '')}".lower()
        if any(tok in attr_blob for tok in AD_ANCESTOR_TOKENS):
            return True

    return False


def extract_substantive_images(
    html: str,
    base_url: str,
    decorative_patterns: list[str],
    min_width: int = 400,
    min_height: int = 180,
    max_images: int = 1,
) -> list[dict[str, str]]:
    """
    Extract up to `max_images` (default: 1) editorial visuals.
    Prioritises canonical og:image / twitter:image metadata, then falls back to
    vetted <article> images while rejecting ad containers and external ad links.
    """
    if not html or max_images <= 0:
        return []
    try:
        doc = lxml_html.fromstring(html)
    except Exception:
        return []

    images: list[dict[str, str]] = []
    seen_urls: set[str] = set()
    dec_lower = [p.lower() for p in decorative_patterns]

    meta_xpaths = (
        "//meta[@property='og:image']/@content",
        "//meta[@property='og:image:secure_url']/@content",
        "//meta[@name='twitter:image']/@content",
        "//meta[@name='twitter:image:src']/@content",
    )
    for xp in meta_xpaths:
        if len(images) >= max_images:
            break
        for raw_url in doc.xpath(xp):
            candidate = str(raw_url).strip()
            if not candidate or candidate.startswith("data:") or candidate.lower().endswith(".svg"):
                continue
            full_url = urljoin(base_url, candidate)
            if not full_url.startswith(("http://", "https://")) or full_url in seen_urls:
                continue
            if any(pat in full_url.lower() for pat in dec_lower):
                continue
            alt_list = doc.xpath("//meta[@property='og:image:alt']/@content")
            caption = str(alt_list[0]).strip()[:180] if alt_list else ""
            seen_urls.add(full_url)
            images.append({"url": full_url, "caption": caption})
            break

    if len(images) >= max_images:
        return images

    containers = (
        doc.xpath("//article")
        or doc.xpath("//main")
        or doc.xpath("//*[@role='main']")
        or doc.xpath("//body")
        or [doc]
    )
    container = containers[0]

    for img in container.xpath(".//img"):
        if len(images) >= max_images:
            break
        src = (
            img.get("src")
            or img.get("data-src")
            or img.get("data-lazy-src")
            or img.get("data-original")
        )
        if not src:
            continue
        src = src.strip()
        if src.startswith("data:") or src.lower().endswith(".svg"):
            continue

        full_url = urljoin(base_url, src)
        if not full_url.startswith(("http://", "https://")) or full_url in seen_urls:
            continue

        if _is_inside_ad_or_external_link(img, base_url):
            continue

        alt = (img.get("alt") or "").strip()
        classes = (img.get("class") or "").strip()
        inspect_blob = f"{full_url} {alt} {classes}".lower()
        if any(pat in inspect_blob for pat in dec_lower):
            continue

        width = _parse_int_attr(img.get("width"))
        height = _parse_int_attr(img.get("height"))
        if width is not None and width < min_width:
            continue
        if height is not None and height < min_height:
            continue

        caption = ""
        figure = img.xpath("ancestor::figure[1]")
        if figure:
            figcaptions = figure[0].xpath(".//figcaption")
            if figcaptions:
                caption = re.sub(r"\s+", " ", figcaptions[0].text_content()).strip()
        if not caption:
            caption = alt

        seen_urls.add(full_url)
        images.append({"url": full_url, "caption": caption[:180]})

    return images


def fetch_article_content(
    url: str,
    rss_summary: str,
    filters: dict[str, Any],
) -> tuple[str, list[dict[str, str]], bool]:
    html = ""
    try:
        resp = requests.get(
            url,
            headers={"User-Agent": USER_AGENT},
            timeout=REQUEST_TIMEOUT,
        )
        if resp.ok and "text/html" in resp.headers.get("Content-Type", ""):
            html = resp.text
    except requests.RequestException as exc:
        logger.debug("Fetch failed for %s: %s", url, exc)

    extracted = ""
    if html:
        extracted = (
            trafilatura.extract(
                html,
                url=url,
                include_comments=False,
                include_tables=False,
                favor_precision=True,
            )
            or ""
        )

    cleaned = strip_boilerplate(
        extracted,
        filters.get("boilerplate_line_patterns", []),
    )
    limits = filters.get("limits", {})
    min_words = int(limits.get("min_extracted_words", 80))

    used_fallback = False
    if len(cleaned.split()) < min_words:
        try:
            fallback_doc = lxml_html.fromstring(rss_summary or "<span></span>")
            fallback_text = re.sub(r"\s+", " ", fallback_doc.text_content()).strip()
        except Exception:
            fallback_text = re.sub(r"<[^>]+>", " ", rss_summary or "").strip()
        if len(fallback_text.split()) > len(cleaned.split()):
            cleaned = strip_boilerplate(
                fallback_text,
                filters.get("boilerplate_line_patterns", []),
            )
            used_fallback = True

    images = extract_substantive_images(
        html=html,
        base_url=url,
        decorative_patterns=filters.get("decorative_image_patterns", []),
        min_width=int(limits.get("min_image_width", 400)),
        min_height=int(limits.get("min_image_height", 180)),
        max_images=int(limits.get("max_images_per_article", 1)),
    )
    return cleaned, images, used_fallback


def split_sentences(text: str) -> list[str]:
    normalised = re.sub(r"\s+", " ", text).strip()
    if not normalised:
        return []
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(])", normalised)
    return [p.strip() for p in parts if len(p.strip().split()) >= 6]


def _score_conclusion_sentence(sentence: str, title_tokens: set[str], base_score: float) -> float:
    """
    Score a candidate conclusion sentence for practical impact/mitigation while
    heavily penalising biographical or retrospective historical filler.
    """
    lowered = sentence.lower()
    pos_hits = sum(1 for cue in CONCLUSION_POSITIVE_CUES if cue in lowered)
    neg_hits = sum(1 for cue in CONCLUSION_NEGATIVE_BIO_CUES if cue in lowered)

    sent_tokens = normalise_title_tokens(sentence)
    topic_overlap = len(sent_tokens & title_tokens) / max(1, len(title_tokens))

    score = base_score * 0.4 + pos_hits * 0.85 + topic_overlap * 0.7 - neg_hits * 1.4
    if pos_hits == 0:
        score -= 0.45
    return score


def summarise_extractive_ieee(
    title: str,
    text: str,
    metrics: list[str],
    cvss: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Deterministic zero-API IEEE-abstract summariser using Position + TF-ISF +
    Numeric-Density + Anti-Biography Conclusion Scoring.
    """
    sentences = split_sentences(text)
    if not sentences:
        return {
            "overview": title,
            "details": text[:420].strip() or "Full details are available via the original source link.",
            "conclusion": "Review the full report for technical impact and any recommended mitigations.",
            "metrics": metrics[:5],
            "summariser": "extractive",
        }

    if len(sentences) <= 3:
        overview = sentences[0]
        details = sentences[1] if len(sentences) > 1 else sentences[0]
        conclusion = (
            sentences[2]
            if len(sentences) > 2
            else "Review the original source for technical impact and recommended next steps."
        )
        return {
            "overview": overview,
            "details": details,
            "conclusion": conclusion,
            "metrics": metrics[:5],
            "summariser": "extractive",
        }

    tokenised: list[list[str]] = []
    doc_freq: Counter[str] = Counter()
    for sent in sentences:
        words = [
            w for w in re.findall(r"[a-z0-9]{3,}", sent.lower())
            if w not in STOP_WORDS
        ]
        tokenised.append(words)
        doc_freq.update(set(words))

    num_sents = len(sentences)
    scores: list[float] = []
    for sent, words in zip(sentences, tokenised):
        if not words:
            scores.append(0.0)
            continue
        tf_isf = sum(
            math.log(1 + num_sents / (1 + doc_freq[w])) for w in words
        ) / len(words)

        sent_metrics = extract_metrics(sent, max_items=6)
        numeric_boost = min(len(sent_metrics), 3) * 0.45

        word_len = len(sent.split())
        length_factor = 1.0 if 12 <= word_len <= 38 else 0.78

        scores.append((tf_isf + numeric_boost) * length_factor)

    # 1. Overview: first substantive opening sentence
    overview_idx = 0
    for i in range(min(3, num_sents)):
        if len(sentences[i].split()) >= 10:
            overview_idx = i
            break
    overview = sentences[overview_idx]

    # 2. Conclusion: pick the highest impact/mitigation sentence (avoiding biography tails)
    title_tokens = normalise_title_tokens(title)
    best_conc_idx: int | None = None
    best_conc_score = -999.0
    for i in range(overview_idx + 1, num_sents):
        # Slight preference for sentences in the second half if equally impactful
        pos_bonus = 0.25 if i >= int(num_sents * 0.45) else 0.0
        cand_score = _score_conclusion_sentence(sentences[i], title_tokens, scores[i]) + pos_bonus
        if cand_score > best_conc_score:
            best_conc_score = cand_score
            best_conc_idx = i

    if best_conc_idx is not None and best_conc_score >= 0.45:
        conclusion = sentences[best_conc_idx]
    else:
        best_conc_idx = None
        if cvss:
            conclusion = (
                f"Rated {cvss['severity']} (CVSS {cvss['score']}), this issue warrants prompt "
                "review of vendor advisories and available mitigations."
            )
        else:
            conclusion = (
                "Stakeholders should monitor vendor advisories and official updates as further "
                "operational impact and mitigation guidance emerge."
            )

    # 3. Details: top 2 remaining sentences (prioritising high-signal numbers & non-bio lines)
    middle_indices = [
        i for i in range(num_sents)
        if i != overview_idx and i != best_conc_idx
    ]
    def _detail_rank(idx: int) -> float:
        lowered = sentences[idx].lower()
        bio_penalty = 0.9 if any(c in lowered for c in CONCLUSION_NEGATIVE_BIO_CUES) else 0.0
        return scores[idx] - bio_penalty

    middle_ranked = sorted(middle_indices, key=_detail_rank, reverse=True)
    selected_detail_indices = sorted(middle_ranked[:2])
    details = " ".join(sentences[i] for i in selected_detail_indices)

    return {
        "overview": overview,
        "details": details,
        "conclusion": conclusion,
        "metrics": metrics[:5],
        "summariser": "extractive",
    }


def summarise_with_gemini(
    client: Any,
    model_name: str,
    title: str,
    source_name: str,
    text: str,
    anchor_metrics: list[str],
    cvss: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    from pydantic import BaseModel, Field

    class IEEEBrief(BaseModel):
        overview: str = Field(
            description="1 to 2 sentences explaining clearly what the news, vulnerability, release, or technological breakthrough is."
        )
        details: str = Field(
            description="2 to 3 concise sentences giving the core technical mechanics, scope, and high-signal impact numbers from the source."
        )
        conclusion: str = Field(
            description="1 to 2 decisive sentences stating the practical impact, security or operational risk, required mitigation, or why this matters going forward. NEVER include biographical history or unrelated past context."
        )
        metrics: list[str] = Field(
            description="Up to 5 short HIGH-SIGNAL quantitative chips verbatim from the source (CVEs, affected user/server counts, financial figures, benchmark %, speedups, model sizes, exposure windows). NEVER include routine software version numbers, build numbers, bare years/dates, or CVSS scores (CVSS is shown in a separate badge)."
        )
        cvss_score: float | None = Field(
            default=None,
            description="Exact CVSS base score (0.1 to 10.0) ONLY if explicitly stated in the article; otherwise null."
        )

    clipped_text = text[:9000]
    metrics_hint = ", ".join(anchor_metrics) if anchor_metrics else "None detected"
    cvss_hint = f"CVSS {cvss['score']} ({cvss['severity']})" if cvss else "None detected"

    prompt = (
        "Summarise the following news item in British English using an IEEE paper "
        "abstract structure (Overview -> Details -> Conclusion). Total word count "
        "across overview, details, and conclusion must be 110 to 160 words.\n\n"
        "STRICT RULES:\n"
        "1. HIGH-SIGNAL NUMBERS ONLY in metrics[]: Keep CVEs, affected counts (users, "
        "servers, records, organisations), financial sums (fines, ransoms, funding), "
        "benchmarks/percentages (speedup, accuracy, latency), model sizes/context limits, "
        "and critical timelines. EXCLUDE routine software/patch/build version numbers "
        "(e.g., do NOT output 'v3.4.2', '12.1.4', 'iOS 19.2'), bare dates/years, or raw "
        "'CVSS X.X' strings (CVSS is rendered separately).\n"
        "2. NEVER invent, estimate, or round numbers that are not explicitly in the source.\n"
        "3. DECISIVE CONCLUSION: The conclusion MUST explain the real-world security/industry "
        "impact, mitigation action, or forward-looking significance. NEVER end with someone's "
        "personal biography, career history, company founding history, or tangential backstory.\n"
        "4. Eliminate marketing fluff, clickbait phrasing, and filler.\n\n"
        f"Title: {title}\n"
        f"Source: {source_name}\n"
        f"Detected high-signal metrics: {metrics_hint}\n"
        f"Detected CVSS: {cvss_hint}\n\n"
        f"Article text:\n{clipped_text}"
    )

    try:
        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
            config={
                "response_mime_type": "application/json",
                "response_schema": IEEEBrief,
                "temperature": 0.2,
            },
        )
        raw_json = response.text
        if not raw_json:
            return None
        parsed = json.loads(raw_json)
        verified_metrics = audit_metrics(
            parsed.get("metrics", []),
            f"{title}\n{text}",
        )
        if not verified_metrics and anchor_metrics:
            verified_metrics = anchor_metrics[:4]

        # Accept AI-extracted CVSS only if verified literally in the source text
        ai_cvss = parsed.get("cvss_score")
        verified_cvss = cvss
        if verified_cvss is None and ai_cvss is not None:
            try:
                score_val = round(float(ai_cvss), 1)
                if 0.1 <= score_val <= 10.0 and str(score_val) in f"{title}\n{text}":
                    verified_cvss = {
                        "score": score_val,
                        "severity": cvss_severity_label(score_val),
                        "cve": extract_cves(f"{title}\n{text}")[0] if extract_cves(f"{title}\n{text}") else None,
                        "source": "article",
                    }
            except (TypeError, ValueError):
                pass

        return {
            "overview": str(parsed.get("overview", "")).strip(),
            "details": str(parsed.get("details", "")).strip(),
            "conclusion": str(parsed.get("conclusion", "")).strip(),
            "metrics": verified_metrics,
            "cvss": verified_cvss,
            "summariser": model_name,
        }
    except Exception as exc:
        logger.warning("Gemini summarisation failed (%s); falling back.", exc)
        return None


def classify_tier(
    feed_default_tier: str,
    title: str,
    word_count: int,
    filters: dict[str, Any],
) -> str:
    if feed_default_tier == "deep":
        return "deep"
    threshold = int(filters.get("limits", {}).get("deep_dive_word_threshold", 1800))
    if word_count >= threshold:
        return "deep"
    deep_kws = filters.get("deep_tier_title_keywords", [])
    lowered = title.lower()
    if any(kw.lower() in lowered for kw in deep_kws):
        return "deep"
    return "quick"


def estimate_read_minutes(word_count: int) -> int:
    return max(1, round(word_count / 230))


def build_gemini_client() -> tuple[Any | None, str]:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    model_name = os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite").strip()
    if not api_key:
        logger.info("GEMINI_API_KEY not set — running with offline extractive summariser.")
        return None, model_name
    try:
        from google import genai
        client = genai.Client(api_key=api_key)
        logger.info("Gemini client initialised with model: %s", model_name)
        return client, model_name
    except Exception as exc:
        logger.warning("Could not initialise google-genai client (%s); using fallback.", exc)
        return None, model_name


def _upgrade_existing_article(art: dict[str, Any], max_imgs: int) -> dict[str, Any]:
    """Clean up cached articles on re-runs (trim extra images, lift CVSS, drop version pills)."""
    if isinstance(art.get("images"), list) and len(art["images"]) > max_imgs:
        art["images"] = art["images"][:max_imgs]

    # Lift any legacy "CVSS X.X" pill into structured cvss object
    raw_metrics = art.get("metrics") or []
    if not art.get("cvss"):
        joined = " ".join(
            [str(art.get("title", "")), str(art.get("details", "")), *map(str, raw_metrics)]
        )
        cves = extract_cves(joined)
        art["cvss"] = extract_cvss_inline(joined, cves)

    art["metrics"] = [m for m in raw_metrics if not is_low_signal_metric(str(m))][:5]
    return art


def run_pipeline() -> None:
    now = datetime.now(timezone.utc)
    feeds_cfg = load_json(FEEDS_CONFIG_PATH, {"feeds": []})
    filters = load_json(FILTERS_CONFIG_PATH, {})
    limits = filters.get("limits", {})

    max_age_days = int(limits.get("max_article_age_days", 5))
    cache_days = int(limits.get("seen_cache_retention_days", 7))
    max_stored = int(limits.get("max_feed_items_stored", 60))
    max_new_per_run = int(limits.get("max_new_items_per_run", 18))
    dup_threshold = float(limits.get("duplicate_jaccard_threshold", 0.58))
    api_delay = float(limits.get("api_delay_seconds", 4.5))
    max_imgs = int(limits.get("max_images_per_article", 1))
    max_nvd_lookups = int(limits.get("max_nvd_lookups_per_run", 4))

    seen_data = load_json(SEEN_CACHE_PATH, {"seen": {}})
    seen_map: dict[str, str] = seen_data.get("seen", {})

    existing_payload = load_json(OUTPUT_ARTICLES_PATH, {"articles": []})
    existing_articles: list[dict[str, Any]] = [
        a for a in existing_payload.get("articles", [])
        if not a.get("is_sample")
    ]

    age_cutoff = now - timedelta(days=max_age_days)
    cache_cutoff = now - timedelta(days=cache_days)

    kept_articles: list[dict[str, Any]] = []
    for art in existing_articles:
        try:
            pub = datetime.fromisoformat(art["published_at"].replace("Z", "+00:00"))
        except Exception:
            pub = now
        if pub >= age_cutoff:
            kept_articles.append(_upgrade_existing_article(art, max_imgs))

    pruned_seen: dict[str, str] = {}
    for item_id, ts in seen_map.items():
        try:
            seen_dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except Exception:
            seen_dt = now
        if seen_dt >= cache_cutoff:
            pruned_seen[item_id] = ts

    title_token_index = [normalise_title_tokens(a["title"]) for a in kept_articles]
    gemini_client, gemini_model = build_gemini_client()

    new_articles: list[dict[str, Any]] = []
    blocked_keywords = filters.get("blocked_title_keywords", [])
    nvd_lookups_used = 0

    for feed in feeds_cfg.get("feeds", []):
        if not feed.get("enabled", True):
            continue
        if len(new_articles) >= max_new_per_run:
            break

        feed_name = feed["name"]
        feed_url = feed["url"]
        max_per_day = int(feed.get("max_per_day", 4))

        day_cutoff = now - timedelta(hours=24)
        source_recent_count = sum(
            1
            for a in kept_articles + new_articles
            if a.get("source_id") == feed["id"]
            and datetime.fromisoformat(a["published_at"].replace("Z", "+00:00")) >= day_cutoff
        )
        if source_recent_count >= max_per_day:
            logger.info("Skipping %s (24h cap of %d reached).", feed_name, max_per_day)
            continue

        logger.info("Fetching feed: %s", feed_name)
        try:
            parsed = feedparser.parse(
                feed_url,
                request_headers={"User-Agent": USER_AGENT},
            )
        except Exception as exc:
            logger.warning("Failed to parse feed %s: %s", feed_name, exc)
            continue

        added_from_feed = 0
        for entry in parsed.entries[:12]:
            if len(new_articles) >= max_new_per_run:
                break
            if source_recent_count + added_from_feed >= max_per_day:
                break

            url = (entry.get("link") or "").strip()
            title = re.sub(r"\s+", " ", (entry.get("title") or "").strip())
            if not url or not title:
                continue

            item_id = make_item_id(url)
            if item_id in pruned_seen:
                continue

            pub_dt = parse_entry_date(entry)
            if pub_dt < age_cutoff:
                continue

            if is_blocked_title(title, blocked_keywords):
                logger.info("Filtered noisy title: %s", title)
                pruned_seen[item_id] = now.isoformat()
                continue

            if is_duplicate_title(title, title_token_index, threshold=dup_threshold):
                logger.info("Suppressed duplicate story: %s", title)
                pruned_seen[item_id] = now.isoformat()
                continue

            rss_summary = entry.get("summary") or entry.get("description") or ""
            clean_text, images, used_fallback = fetch_article_content(
                url=url,
                rss_summary=rss_summary,
                filters=filters,
            )

            word_count = len(clean_text.split())
            if word_count < 20:
                logger.info("Skipping empty/unreadable item: %s", title)
                pruned_seen[item_id] = now.isoformat()
                continue

            full_blob = f"{title}\n{clean_text}"
            cves = extract_cves(full_blob)
            cvss = extract_cvss_inline(full_blob, cves)

            # Enrich CVE with official NVD CVSS score when omitted from article text
            if cvss is None and cves and nvd_lookups_used < max_nvd_lookups:
                nvd_lookups_used += 1
                cvss = lookup_cvss_from_nvd(cves[0])
                time.sleep(1.0)

            anchor_metrics = extract_metrics(full_blob)

            brief = None
            if gemini_client is not None:
                brief = summarise_with_gemini(
                    client=gemini_client,
                    model_name=gemini_model,
                    title=title,
                    source_name=feed_name,
                    text=clean_text,
                    anchor_metrics=anchor_metrics,
                    cvss=cvss,
                )
                time.sleep(api_delay)

            if brief is None:
                brief = summarise_extractive_ieee(
                    title=title,
                    text=clean_text,
                    metrics=anchor_metrics,
                    cvss=cvss,
                )
                brief["cvss"] = cvss

            tier = classify_tier(
                feed_default_tier=feed.get("default_tier", "quick"),
                title=title,
                word_count=word_count,
                filters=filters,
            )

            article_obj = {
                "id": item_id,
                "title": title,
                "url": url,
                "source_id": feed["id"],
                "source_name": feed_name,
                "category": feed["category"],
                "tier": tier,
                "published_at": pub_dt.isoformat(),
                "original_words": word_count,
                "original_read_mins": estimate_read_minutes(word_count),
                "cvss": brief.get("cvss"),
                "metrics": brief["metrics"],
                "overview": brief["overview"],
                "details": brief["details"],
                "conclusion": brief["conclusion"],
                "images": images,
                "summariser": brief["summariser"],
                "rss_fallback": used_fallback,
            }

            new_articles.append(article_obj)
            title_token_index.append(normalise_title_tokens(title))
            pruned_seen[item_id] = now.isoformat()
            added_from_feed += 1
            logger.info("Processed [%s/%s]: %s", tier, brief["summariser"], title)

    combined = kept_articles + new_articles

    combined.sort(
        key=lambda a: (
            0 if a.get("tier") == "quick" else 1,
            -datetime.fromisoformat(a["published_at"].replace("Z", "+00:00")).timestamp(),
        )
    )
    combined = combined[:max_stored]

    output_payload = {
        "updated_at": now.isoformat(),
        "total_count": len(combined),
        "quick_count": sum(1 for a in combined if a.get("tier") == "quick"),
        "deep_count": sum(1 for a in combined if a.get("tier") == "deep"),
        "articles": combined,
    }

    save_json(OUTPUT_ARTICLES_PATH, output_payload)
    save_json(SEEN_CACHE_PATH, {"seen": pruned_seen})
    logger.info(
        "Done. Stored %d articles (%d new, %d quick, %d deep).",
        len(combined),
        len(new_articles),
        output_payload["quick_count"],
        output_payload["deep_count"],
    )


if __name__ == "__main__":
    run_pipeline()
