# BriefWire — Requirements & Architecture Specification (v2.0)

## 1. Objective
Provide a zero-cost, single-user mobile Progressive Web App (PWA) delivering clean, text-first daily briefs across **Cybersecurity**, **AI**, and **Technological Progress**. Designed for low-friction morning and bedtime reading on a mobile phone without ad clutter, paywall traps, or wall-of-text fatigue.

---

## 2. Core Functional Requirements

### 2.1 IEEE-Abstract Card Format
Every published item is normalised into a structured **110–160 word brief**:
1. **Overview:** 1–2 sentences stating what the event, exploit, release, or milestone is.
2. **Details:** 2–3 sentences covering technical scope, mechanisms, and concrete figures.
3. **Conclusion:** 1–2 sentences highlighting practical impact, mitigation status, or what changes next.
4. **Metrics Strip:** Up to 5 scannable numeric/identifier pills (CVEs, CVSS scores, percentages, model sizes, costs, counts) verified against the raw source text.

### 2.2 Two-Tier Hybrid Summarisation Engine
* **Stage A — Extraction & Deduplication:** `trafilatura` extracts core article text while discarding navigation, sidebars, and cookie banners. `data/seen.json` maintains a rolling 7-day URL hash cache so each item is processed only once. Cross-source duplicates are suppressed via Jaccard title-token similarity (`>= 0.58`).
* **Stage B — Primary AI Summariser:** Uses the free-tier **Gemini 3.1 Flash-Lite** model (`google-genai` SDK) with a strict Pydantic JSON schema (`overview`, `details`, `conclusion`, `metrics`). A deterministic **Numeric Audit** cross-checks every returned metric against the raw article text and strips unverified numbers.
* **Stage C — Zero-API Offline Fallback:** If `GEMINI_API_KEY` is omitted or an API rate limit occurs, the pipeline seamlessly falls back to a deterministic Python extractive summariser combining **sentence position**, **TF-ISF keyword centrality**, and **numeric-density scoring**.

### 2.3 Noise Filtering & Selective Image Policy
* **Editorial noise:** Titles containing terms in `config/filters.json` (`sponsored`, `webinar`, `podcast`, `deals`, `roundup`, etc.) are dropped. High-volume sources obey per-source 24-hour caps.
* **Boilerplate trimming:** Trailing newsletter prompts and social follow lines are stripped via regex.
* **Substantive visuals:** Up to 2 in-article images from `<article>` / `<main>` are retained when they pass decorative-pattern exclusion (`logo`, `avatar`, `icon`, `pixel`, `ad`) and dimension thresholds (`>= 400px` width, `>= 180px` height when declared).

### 2.4 Morning & Bedtime Feed Ordering
* **Tier 1 (`quick`) — Top of Feed:** Breaking security incidents, AI launches, and concise industry news (< 1,800 words), sorted newest-first.
* **Tier 2 (`deep`) — Below the Fold:** Long-form investigations, research write-ups, and essays (`>= 1,800` words or deep-source tagged), summarised into the same scannable IEEE-abstract format so they remain effortless to browse.

---

## 3. Infrastructure & Hosting Architecture

| Component | Recommended Provider | Cost | Role |
| :--- | :--- | :--- | :--- |
| **Scheduled Pipeline** | GitHub Actions (`17 */4 * * *`) | £0 | Runs `scripts/fetch_and_summarise.py` every 4 hours (~360 mins/month, well within free allowances). |
| **Static Web Host (Recommended)** | Cloudflare Pages | £0 | Deploys `docs/` directly from a **private** GitHub repo with unlimited static bandwidth. |
| **Static Web Host (Single-Account Option)** | GitHub Pages | £0 | Serves `docs/` directly from a **public** GitHub repo with zero extra accounts. |
| **Client Persistence** | Browser `localStorage` | £0 | Stores Read/Saved states, dark/light theme, and font scale privately on the device. |

---

## 4. Verification & Maintenance
* **Automated unit tests:** `python -m unittest discover -s scripts` verifies metric extraction, numeric auditing, extractive summarisation, duplicate suppression, image filtering, and tier classification offline.
* **Source tuning:** Edit `config/feeds.json` or `config/filters.json` directly on GitHub—changes take effect on the next 4-hour run (or immediately via *Actions → Run workflow*).
