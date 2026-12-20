"""Offline unit tests for the BriefWire summarisation and filtering pipeline."""

import unittest

from scripts.fetch_and_summarise import (
    audit_metrics,
    classify_tier,
    extract_metrics,
    extract_substantive_images,
    is_blocked_title,
    is_duplicate_title,
    normalise_title_tokens,
    strip_boilerplate,
    summarise_extractive_ieee,
)


class TestBriefWirePipeline(unittest.TestCase):
    def test_extract_metrics_captures_cves_cvss_percentages_and_counts(self):
        sample = (
            "Researchers disclosed CVE-2026-4102 carrying a CVSS 9.1 rating. "
            "Approximately 180,000 servers running v3.4.1 are exposed, with "
            "a 42.5% drop in latency and £2.4 million in estimated losses."
        )
        metrics = extract_metrics(sample)
        joined = " | ".join(metrics)
        self.assertIn("CVE-2026-4102", joined)
        self.assertIn("CVSS 9.1", joined)
        self.assertIn("42.5%", joined)
        self.assertIn("£2.4 million", joined)
        self.assertIn("180,000 servers", joined)

    def test_audit_metrics_rejects_hallucinated_numbers(self):
        source = "The patch fixes CVE-2026-4102 affecting 180,000 servers with CVSS 9.1."
        candidates = ["CVE-2026-4102", "CVSS 9.1", "999,000 servers", "CVSS 9.8"]
        verified = audit_metrics(candidates, source)
        self.assertEqual(verified, ["CVE-2026-4102", "CVSS 9.1"])

    def test_extractive_ieee_summariser_preserves_structure_and_numbers(self):
        text = (
            "The OpenSSL Project has released version 3.4.2 to resolve a critical "
            "authentication bypass in TLS 1.3 handshakes. "
            "The flaw tracked as CVE-2026-4102 carries a CVSS 9.1 score and stems "
            "from an unchecked buffer boundary during client certificate parsing. "
            "Internet-wide telemetry shows 180,000 servers are currently exposed "
            "across enterprise proxies worldwide. "
            "Security researchers have also noted minor logging inconsistencies in "
            "legacy debugging scripts. "
            "Administrators should upgrade immediately to version 3.4.2 or disable "
            "client-certificate fallback to mitigate exploitation risk."
        )
        metrics = extract_metrics(text)
        brief = summarise_extractive_ieee("OpenSSL 3.4.2 Patch", text, metrics)
        self.assertTrue(brief["overview"].startswith("The OpenSSL Project"))
        self.assertIn("CVE-2026-4102", brief["details"])
        self.assertIn("upgrade", brief["conclusion"].lower())
        self.assertGreaterEqual(len(brief["metrics"]), 2)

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

    def test_image_filtering_skips_logos_and_small_icons(self):
        html = """
        <html><body><article>
            <img src="/assets/site-logo.png" width="600" height="200" alt="Logo" />
            <img src="/assets/tiny-icon.png" width="48" height="48" alt="Alert" />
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
        self.assertEqual(imgs[0]["caption"], "TLS 1.3 verification flow")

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
