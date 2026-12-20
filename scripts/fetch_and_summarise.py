#!/usr/bin/env python3
"""
BriefWire News Pipeline
-----------------------
Fetches curated cybersecurity, AI, and technology RSS/Atom feeds, strips HTML
boilerplate and editorial fluff, extracts grounded quantitative metrics and up
to 2 substantive images, and formats each item into a concise IEEE-abstract
brief (Overview -> Key Details -> Conclusion).

Summarisation uses a two-tier hybrid engine:
  1. Primary: Free-tier Gemini API (google-genai SDK, strict JSON schema +
     post-generation numeric audit against source text).
  2. Fallback: Deterministic offline extractive summariser (Position + TF-ISF +
     numeric-density scoring) if no API key is configured or rate limits occur.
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
    "Mozilla/5.0 (compatible; BriefWireBot/2.0; +https://github.com/briefwire)"
)
REQUEST_TIMEOUT = 15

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

# Ordered by signal priority for quantitative anchoring
METRIC_PATTERNS = [
    re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE),
    re.compile(
        r"\bCVSS(?:\s+v?\d(?:\.\d)?)?(?:\s+score)?(?:\s+of)?\s+\d{1,2}(?:\.\d)?(?:/10)?\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:£|\$|€)\d+(?:,\d{3})*(?:\.\d+)?(?:\s?(?:million|billion|trillion|thousand|[MBK]))?\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b\d+(?:\.\d+)?%"),
    re.compile(
        r"\b\d+(?:,\d{3})*(?:\.\d+)?\s?(?:million|billion|trillion|thousand|"
        r"GB|TB|MB|KB|Gbps|Mbps|ms|seconds|minutes|hours|days|weeks|months|years|"
        r"tokens|parameters|users|customers|servers|devices|endpoints|records|"
        r"organisations|organizations|vulnerabilities|flaws|patches|models|GPUs|BTC|ETH)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bv?\d+\.\d+(?:\.\d+){1,2}\b"),
]

CONCLUSION_CUES = (
    "patch", "upgrade", "update", "mitigat", "recommend", "impact", "means",
    "next", "expected", "allow", "enable", "advis", "should", "must", "fix",
    "prevent", "reduce", "future", "rollout", "available", "released",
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


def extract_metrics(text: str, max_items: int = 10) -> list[str]:
    """Extract quantitative metrics and technical identifiers deterministically."""
    if not text:
        return []
    found: list[str] = []
    seen_norm: set[str] = set()
    for pattern in METRIC_PATTERNS:
        for match in pattern.finditer(text):
            token = re.sub(r"\s+", " ", match.group(0)).strip()
            norm = token.lower()
            if norm in seen_norm:
                continue
            seen_norm.add(norm)
            found.append(token)
            if len(found) >= max_items:
                return found
    return found


def _extract_numeric_cores(text: str) -> list[str]:
    """Return normalised numeric substrings (e.g., '180000', '9.1', '2026')."""
    raw = re.findall(r"\d+(?:,\d{3})*(?:\.\d+)?", text)
    return [r.replace(",", "") for r in raw]


def audit_metrics(candidate_metrics: list[str], source_text: str) -> list[str]:
    """
    Verify every metric returned by an LLM against the original source text so
    hallucinated numbers never appear in the feed.
    """
    if not candidate_metrics:
        return []
    normalised_source = source_text.replace(",", "").lower()
    source_cores = set(_extract_numeric_cores(source_text))
    verified: list[str] = []
    seen: set[str] = set()

    for metric in candidate_metrics:
        cleaned = re.sub(r"\s+", " ", str(metric)).strip()
        if not cleaned or len(cleaned) > 48:
            continue
        key = cleaned.lower()
        if key in seen:
            continue

        cores = _extract_numeric_cores(cleaned)
        if cores:
            # Every number inside the metric pill must exist in the raw source
            if all(core in source_cores or core in normalised_source for core in cores):
                verified.append(cleaned)
                seen.add(key)
        else:
            # Non-numeric technical identifier (must literally exist in source)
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


def extract_substantive_images(
    html: str,
    base_url: str,
    decorative_patterns: list[str],
    min_width: int = 400,
    min_height: int = 180,
    max_images: int = 2,
) -> list[dict[str, str]]:
    """
    Extract up to `max_images` meaningful in-article visuals while discarding
    logos, avatars, icons, tracking pixels, and ad creatives.
    """
    if not html:
        return []
    try:
        doc = lxml_html.fromstring(html)
    except Exception:
        return []

    # Prefer semantic article containers over full page chrome
    containers = (
        doc.xpath("//article")
        or doc.xpath("//main")
        or doc.xpath("//*[@role='main']")
        or doc.xpath("//body")
        or [doc]
    )
    container = containers[0]

    images: list[dict[str, str]] = []
    seen_urls: set[str] = set()
    dec_lower = [p.lower() for p in decorative_patterns]

    for img in container.xpath(".//img"):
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
        if not full_url.startswith(("http://", "https://")):
            continue
        if full_url in seen_urls:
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

        # Grab figcaption if wrapped in <figure>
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
        if len(images) >= max_images:
            break

    return images


def fetch_article_content(
    url: str,
    rss_summary: str,
    filters: dict[str, Any],
) -> tuple[str, list[dict[str, str]], bool]:
    """
    Download an article, extract clean main body via trafilatura, strip
    boilerplate lines, and collect up to 2 valid in-article images.
    Returns (clean_text, images, used_rss_fallback).
    """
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
        max_images=int(limits.get("max_images_per_article", 2)),
    )
    return cleaned, images, used_fallback


def split_sentences(text: str) -> list[str]:
    normalised = re.sub(r"\s+", " ", text).strip()
    if not normalised:
        return []
    # Split on sentence-ending punctuation followed by whitespace and capital/number
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(])", normalised)
    return [p.strip() for p in parts if len(p.strip().split()) >= 6]


def summarise_extractive_ieee(
    title: str,
    text: str,
    metrics: list[str],
) -> dict[str, Any]:
    """
    Deterministic zero-API IEEE-abstract summariser using Position + TF-ISF +
    Numeric-Density scoring. Always produces structured Overview, Details,
    Conclusion, and verified metrics.
    """
    sentences = split_sentences(text)
    if not sentences:
        return {
            "overview": title,
            "details": text[:420].strip() or "Full details are available via the original source link.",
            "conclusion": "Open the original report for complete technical context and updates.",
            "metrics": metrics[:5],
            "summariser": "extractive",
        }

    if len(sentences) <= 3:
        overview = sentences[0]
        details = sentences[1] if len(sentences) > 1 else sentences[0]
        conclusion = (
            sentences[2]
            if len(sentences) > 2
            else "Review the original source for further technical guidance."
        )
        return {
            "overview": overview,
            "details": details,
            "conclusion": conclusion,
            "metrics": metrics[:5],
            "summariser": "extractive",
        }

    # Build TF-ISF scores across sentences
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
    for idx, (sent, words) in enumerate(zip(sentences, tokenised)):
        if not words:
            scores.append(0.0)
            continue
        tf_isf = sum(
            math.log(1 + num_sents / (1 + doc_freq[w])) for w in words
        ) / len(words)

        # Heavy boost for grounded numbers & CVEs
        sent_metrics = extract_metrics(sent, max_items=6)
        numeric_boost = min(len(sent_metrics), 3) * 0.45

        # Length sweet-spot preference (12 to 38 words)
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

    # 2. Conclusion: strongest takeaway sentence in final 35% of article
    tail_start = max(overview_idx + 2, int(num_sents * 0.65))
    best_conc_idx = num_sents - 1
    best_conc_score = -1.0
    for i in range(tail_start, num_sents):
        cue_bonus = 0.6 if any(c in sentences[i].lower() for c in CONCLUSION_CUES) else 0.0
        cand_score = scores[i] + cue_bonus
        if cand_score > best_conc_score:
            best_conc_score = cand_score
            best_conc_idx = i
    conclusion = sentences[best_conc_idx]

    # 3. Details: top 2 middle sentences (prioritising numeric density), chronological order
    middle_indices = [
        i for i in range(num_sents)
        if i != overview_idx and i != best_conc_idx
    ]
    middle_ranked = sorted(middle_indices, key=lambda i: scores[i], reverse=True)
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
) -> dict[str, Any] | None:
    """
    Generate an IEEE-abstract structured brief using Gemini structured JSON
    output, then run a deterministic numeric audit against the raw source text.
    """
    from pydantic import BaseModel, Field

    class IEEEBrief(BaseModel):
        overview: str = Field(
            description="1 to 2 sentences explaining clearly what the news, release, vulnerability, or technological development is."
        )
        details: str = Field(
            description="2 to 3 concise sentences giving the key technical details, scope, mechanisms, and exact numbers from the source."
        )
        conclusion: str = Field(
            description="1 to 2 sentences stating the practical impact, mitigation status, or what changes next."
        )
        metrics: list[str] = Field(
            description="Up to 5 short quantitative chips verbatim from the source (e.g., 'CVE-2026-4102', 'CVSS 9.1', '180,000 servers', '35% faster'). Empty list if no numbers appear."
        )

    clipped_text = text[:9000]
    metrics_hint = ", ".join(anchor_metrics) if anchor_metrics else "None detected"

    prompt = (
        "Summarise the following news item in British English using an IEEE paper "
        "abstract structure (Overview -> Details -> Conclusion). Total word count "
        "across overview, details, and conclusion must be 110 to 160 words.\n\n"
        "STRICT RULES:\n"
        "1. Preserve concrete numbers, CVE IDs, CVSS scores, percentages, model sizes, "
        "costs, version numbers, and affected counts wherever present.\n"
        "2. NEVER invent, estimate, or round numbers that are not explicitly in the source.\n"
        "3. Eliminate marketing fluff, clickbait phrasing, and filler.\n"
        "4. Write direct, factual technical prose.\n\n"
        f"Title: {title}\n"
        f"Source: {source_name}\n"
        f"Detected source numbers/IDs to preserve if relevant: {metrics_hint}\n\n"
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
        # If Gemini omitted valid detected CVEs/metrics, top up cautiously
        if not verified_metrics and anchor_metrics:
            verified_metrics = anchor_metrics[:4]

        return {
            "overview": str(parsed.get("overview", "")).strip(),
            "details": str(parsed.get("details", "")).strip(),
            "conclusion": str(parsed.get("conclusion", "")).strip(),
            "metrics": verified_metrics,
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
    """
    Assign 'quick' (Tier 1: top of feed) or 'deep' (Tier 2: below the fold).
    """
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

    seen_data = load_json(SEEN_CACHE_PATH, {"seen": {}})
    seen_map: dict[str, str] = seen_data.get("seen", {})

    existing_payload = load_json(OUTPUT_ARTICLES_PATH, {"articles": []})
    existing_articles: list[dict[str, Any]] = [
        a for a in existing_payload.get("articles", [])
        if not a.get("is_sample")
    ]

    # Prune old articles and expired cache entries
    age_cutoff = now - timedelta(days=max_age_days)
    cache_cutoff = now - timedelta(days=cache_days)

    kept_articles: list[dict[str, Any]] = []
    for art in existing_articles:
        try:
            pub = datetime.fromisoformat(art["published_at"].replace("Z", "+00:00"))
        except Exception:
            pub = now
        if pub >= age_cutoff:
            kept_articles.append(art)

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

    for feed in feeds_cfg.get("feeds", []):
        if not feed.get("enabled", True):
            continue
        if len(new_articles) >= max_new_per_run:
            break

        feed_name = feed["name"]
        feed_url = feed["url"]
        max_per_day = int(feed.get("max_per_day", 4))

        # Count how many articles from this source are already in today's window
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

            anchor_metrics = extract_metrics(f"{title}\n{clean_text}")

            brief = None
            if gemini_client is not None:
                brief = summarise_with_gemini(
                    client=gemini_client,
                    model_name=gemini_model,
                    title=title,
                    source_name=feed_name,
                    text=clean_text,
                    anchor_metrics=anchor_metrics,
                )
                time.sleep(api_delay)

            if brief is None:
                brief = summarise_extractive_ieee(
                    title=title,
                    text=clean_text,
                    metrics=anchor_metrics,
                )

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

    # Morning/bedtime ranking: Tier 1 ('quick') first, newest-first within each tier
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
