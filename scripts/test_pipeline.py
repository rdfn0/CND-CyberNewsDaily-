"""Offline unit tests for the BriefWire v2.2 summarisation and filtering pipeline."""

import unittest

from scripts.fetch_and_summarise import (
    audit_metrics,
    classify_tier,
    extract_cves,
    extract_cvss_inline,
    extract_metrics,
    extract_substantive_images,
    is_blocked_title,
    is_duplicate_title,
    is_low_signal_metric,
    normalise_title_tokens,
    parse_nvd_cvss_response,
    strip_boilerplate,
    summarise_extractive_ieee,
)


class TestBriefWirePipeline(unittest.TestCase):
    def test_extract_metrics_keeps_high_signal_and_drops_software_versions(self):
        sample = (
            "Researchers disclosed CVE-2026-4102 carrying a CVSS 9.1 rating in "
            "OpenSSL 3.4.1 and patched in version 3.4.2 (build 26100). "
            "Approximately 180,000 servers are exposed, with a 42.5% drop in latency "
            "and £2.4 million in estimated losses."
        )
        metrics = extract_metrics(sample)
        joined = " | ".join(metrics)
        self.assertIn("CVE-2026-4102", joined)
        self.assertIn("42.5%", joined)
        self.assertIn("£2.4 million", joined)
        self.assertIn("180,000 servers", joined)
        # Routine software versions and raw CVSS pills must be excluded
        self.assertNotIn("3.4.1", joined)
        self.assertNotIn("3.4.2", joined)
        self.assertNotIn("CVSS", joined)

    def test_low_signal_metric_filter_blocks_versions_dates_and_bare_numbers(self):
        for noisy in [
            "v3.4.2",
            "12.0.1",
            "version 4.5",
            "iOS 19.2",
            "Chrome 132",
            "3.4.0 to 3.4.2",
            "build 26100",
            "CVSS 9.1",
            "2026",
            "Dec 18",
            "42",
            "5 ways",
        ]:
            self.assertTrue(is_low_signal_metric(noisy), f"Should reject noisy metric: {noisy}")

        for valuable in [
            "CVE-2026-4102",
            "180,000 servers",
            "£2.4 million",
            "38% faster",
            "14B parameters",
            "128K context",
            "3 zero-days",
        ]:
            self.assertFalse(is_low_signal_metric(valuable), f"Should keep high-signal metric: {valuable}")

    def test_audit_metrics_rejects_hallucinations_and_software_versions(self):
        source = (
            "The update moves OpenSSL from v3.4.1 to v3.4.2 to fix CVE-2026-4102 "
            "affecting 180,000 servers with a CVSS 9.1 rating."
        )
        candidates = [
            "CVE-2026-4102",
            "180,000 servers",
            "v3.4.1",
            "v3.4.2",
            "CVSS 9.1",
            "999,000 servers",
        ]
        verified = audit_metrics(candidates, source)
        self.assertEqual(verified, ["CVE-2026-4102", "180,000 servers"])

    def test_cvss_inline_and_nvd_parser(self):
        text = "Vendors issued a patch for CVE-2026-9910, which carries a CVSS v3.1 score of 9.8."
        cves = extract_cves(text)
        cvss = extract_cvss_inline(text, cves)
        self.assertEqual(cvss["score"], 9.8)
        self.assertEqual(cvss["severity"], "Critical")
        self.assertEqual(cvss["cve"], "CVE-2026-9910")

        nvd_sample = {
            "vulnerabilities": [
                {
                    "cve": {
                        "metrics": {
                            "cvssMetricV31": [
                                {"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}
                            ]
                        }
                    }
                }
            ]
        }
        parsed = parse_nvd_cvss_response(nvd_sample, "CVE-2026-1234")
        self.assertEqual(parsed["score"], 7.5)
        self.assertEqual(parsed["severity"], "High")
        self.assertEqual(parsed["source"], "nvd")

    def test_extractive_conclusion_avoids_biographical_tail(self):
        text = (
            "Cybersecurity agencies warned today that a zero-day flaw in enterprise VPN "
            "appliances is being exploited to hijack corporate sessions. "
            "Tracked as CVE-2026-5501, the flaw has already impacted 4,200 organisations "
            "across Europe and North America within 48 hours. "
            "Network defenders should apply the emergency mitigation patch immediately and "
            "revoke active session tokens to prevent lateral movement. "
            "The lead researcher who reported the issue previously worked at a bank in "
            "London and graduated in 2018 before joining the threat team. "
            "Earlier in 2021, he formerly served as an analyst covering financial crime history."
        )
        metrics = extract_metrics(text)
        brief = summarise_extractive_ieee("Enterprise VPN Zero-Day Exploited", text, metrics)
        self.assertIn("mitigation patch", brief["conclusion"].lower())
        self.assertNotIn("graduated", brief["conclusion"].lower())
        self.assertNotIn("previously worked", brief["conclusion"].lower())

    def test_duplicate_suppression(self):
        existing = [
            normalise_title_tokens(
                "Critical OpenSSL authentication bypass CVE-2026-4102 patched across servers"
            )
        ]
        self.assertTrue(
            is_duplicate_title(
                "OpenSSL patches critical authentication bypass CVE-2026-4102 on servers",
                existing,
                threshold=0.55,
            )
        )
        self.assertFalse(
            is_duplicate_title(
                "Hugging Face releases new open-weight multimodal benchmark suite",
                existing,
                threshold=0.55,
            )
        )

    def test_blocked_titles_and_boilerplate(self):
        self.assertTrue(
            is_blocked_title("Sponsored: 5 Ways to Secure Cloud Workloads", ["sponsored", "webinar"])
        )
        cleaned = strip_boilerplate(
            "Core technical finding.\nFollow us on X for daily alerts!\nSecond real paragraph.",
            ["(?i)follow us on (x|twitter).*"],
        )
        self.assertNotIn("Follow us", cleaned)
        self.assertIn("Core technical finding.", cleaned)

    def test_image_filtering_prefers_og_image_and_rejects_ad_banners(self):
        html = """
        <html>
        <head>
            <meta property="og:image" content="https://news.example.com/hero-tls.jpg" />
            <meta property="og:image:alt" content="TLS architecture overview" />
        </head>
        <body><article>
            <a href="https://vendor-ads.com/buy-now?utm_source=thn">
                <img src="https://news.example.com/ad-box.jpg" width="800" height="400" alt="Security suite" />
            </a>
        </article></body></html>
        """
        imgs = extract_substantive_images(
            html=html,
            base_url="https://news.example.com/post/1",
            decorative_patterns=["logo", "avatar", "icon", "sponsor"],
            min_width=400,
            min_height=180,
            max_images=1,
        )
        self.assertEqual(len(imgs), 1)
        self.assertEqual(imgs[0]["url"], "https://news.example.com/hero-tls.jpg")

    def test_image_filtering_rejects_external_ad_links_in_body_fallback(self):
        html = """
        <html><body><article>
            <div class="sponsor-slot">
                <img src="/media/banner-clean-name.jpg" width="900" height="400" alt="Cloud tool" />
            </div>
            <a href="https://external-vendor.io/landing">
                <img src="/media/second-image.jpg" width="800" height="450" alt="Webinar" />
            </a>
            <figure>
                <img src="/media/tls-handshake-diagram.png" width="900" height="500" alt="TLS diagram" />
                <figcaption>TLS 1.3 verification flow</figcaption>
            </figure>
        </article></body></html>
        """
        imgs = extract_substantive_images(
            html=html,
            base_url="https://example.com/post/1",
            decorative_patterns=["logo", "avatar", "icon"],
            min_width=400,
            min_height=180,
            max_images=2,
        )
        self.assertEqual(len(imgs), 1)
        self.assertEqual(imgs[0]["url"], "https://example.com/media/tls-handshake-diagram.png")

    def test_tier_classification(self):
        filters = {
            "deep_tier_title_keywords": ["deep dive", "whitepaper"],
            "limits": {"deep_dive_word_threshold": 1800},
        }
        self.assertEqual(classify_tier("quick", "Zero-day patched today", 450, filters), "quick")
        self.assertEqual(classify_tier("quick", "Zero-day patched today", 2200, filters), "deep")
        self.assertEqual(classify_tier("quick", "Deep dive into kernel sandboxing", 600, filters), "deep")
        self.assertEqual(classify_tier("deep", "Short security essay", 500, filters), "deep")


if __name__ == "__main__":
    unittest.main()
