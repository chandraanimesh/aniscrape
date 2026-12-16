from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import patch

import aniscrape
from network_security import UnsafeTargetError, fetch_url_bytes
from aniscrape import (
    CONTRACT_VERSION,
    BusinessContact,
    CompanyDiscoveryResult,
    NetworkPolicy,
    classify_business_contact,
    deep_discover_companies,
    extract_clean_company_name,
    extract_directory_listings,
    filter_official_company_contacts,
    resolve_official_domain,
    verify_geography_and_industry,
)
from aniscrape.contracts import ResearchEvidence
from aniscrape.discovery import _extract_entities_from_snippet_or_news
from aniscrape.extraction_backend import get_extraction_backend


class V271DiscoveryTests(unittest.TestCase):
    def test_1_version_contract_and_zero_mandatory_dependencies(self):
        self.assertEqual(aniscrape.__version__, "2.7.6")
        self.assertEqual(CONTRACT_VERSION, "2.7.6")
        pyproj = (Path(__file__).resolve().parent / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = "2.7.6"', pyproj)
        self.assertIn("dependencies = []", pyproj)
        backend = get_extraction_backend("auto")
        self.assertTrue(hasattr(backend, "extract_page"))
        self.assertTrue(hasattr(backend, "strip_html_for_verify"))

    def test_2_directory_chrome_navigation_footer_and_boilerplate_filtering(self):
        html = """
        <html><head>
          <script type="application/ld+json">
          {"@type":"NewsArticle","headline":"Top SaaS","publisher":{"@type":"Organization","name":"Insider Monkey","url":"https://www.insidermonkey.com/"}}
          </script>
        </head><body>
          <header><nav>
            <a href="https://example-dir.test/post-requirement">Post Requirement</a>
            <a href="https://www.weblink.in/site-directory">Weblink Directory</a>
          </nav></header>
          <main>
            <h1>Top Industrial Machinery Manufacturers in Ahmedabad</h1>
            <div class="listing">
              <h2><a href="https://acme-gears.example/">Acme Gears Pvt. Ltd.</a></h2>
              <p>Precision gearboxes manufactured in Vatva GIDC, Ahmedabad, Gujarat.</p>
            </div>
            <div class="listing">
              <a href="/company/apollo-io"><h2>Apollo.io</h2></a>
              <h2>Zenith Pumps India LLP</h2>
              <h2>AI Engineering</h2>
              <p>Industrial vacuum pumps in Naroda, Ahmedabad. Hotel Rooms by 2030 in Hospitality.</p>
            </div>
            <a href="https://jobs.someportal.com/career">Careers at Portal</a>
          </main>
          <footer>
            <div class="site-footer">
              <a href="https://unrelated-sponsor.com/">About Us</a>
              <h2>Popular Categories</h2>
            </div>
          </footer>
        </body></html>
        """
        candidates = extract_directory_listings(html, "https://example-dir.test/dir")
        names = [c["company_name"] for c in candidates]
        urls = [c.get("outbound_url") or "" for c in candidates]
        self.assertTrue(any(n.startswith("Acme Gears Pvt. Ltd") for n in names), names)
        self.assertIn("Zenith Pumps India LLP", names)
        self.assertIn("Apollo.io", names)
        self.assertNotIn("Insider Monkey", names)
        self.assertNotIn("AI Engineering", names)
        self.assertFalse(any("Hotel Rooms by 2030" in n for n in names), names)
        self.assertFalse(any("Top Industrial Machinery" in n for n in names), names)
        self.assertFalse(any("weblink.in" in u for u in urls))
        self.assertFalse(any("jobs.someportal.com" in u for u in urls))
        self.assertFalse(any("unrelated-sponsor.com" in u for u in urls))
        self.assertFalse(any("Popular Categories" in n or "Post Requirement" in n for n in names))

    def test_3_entity_extraction_from_news_listicles_and_name_normalization(self):
        self.assertEqual(
            extract_clean_company_name("Zoho Corp - Case Study | Official Overview"),
            "Zoho Corp",
        )
        self.assertEqual(
            extract_clean_company_name("Apex Robotics inks deal with European OEM for $20M"),
            "Apex Robotics",
        )
        extracted = _extract_entities_from_snippet_or_news(
            "Top 10 B2B SaaS Companies in India (2026) | Kovai Tech Pvt Ltd announces Series B",
            "1. Freshworks 2. Chargebee Technologies 3. Darwinbox Softwares lead enterprise adoption in India.",
            "https://yourstory.com/2026/top-indian-saas",
        )
        names = {e["company_name"] for e in extracted}
        self.assertIn("Freshworks", names)
        self.assertIn("Chargebee Technologies", names)
        self.assertIn("Kovai Tech Pvt Ltd", names)

    def test_4_resolve_official_domain_subdomains_educational_and_true_conflict(self):
        # Same-apex subdomains must resolve to confirmed, not conflicting
        hits_sub = [
            {"title": "Zoho Docs | Documentation", "url": "https://docs.zoho.com/en/", "snippet": "Zoho official docs", "engine": "DuckDuckGo"},
            {"title": "Zoho Corporation - Cloud Software", "url": "https://www.zoho.com/", "snippet": "Zoho CRM SaaS India", "engine": "Bing"},
        ]
        res_sub = resolve_official_domain("Zoho", search_results=hits_sub, run_web_search=False)
        self.assertEqual(res_sub["resolution_status"], "confirmed")
        self.assertEqual(res_sub["resolved_domain"], "zoho.com")

        # Educational institutions allowed when explicitly enabled; blocked on non-edu commercial lookup; wiki always rejected
        hits_edu = [
            {"title": "IIT Bombay - Wikipedia", "url": "https://en.wikipedia.org/wiki/IIT_Bombay", "snippet": "Encyclopedia", "engine": "DuckDuckGo"},
            {"title": "Indian Institute of Technology Bombay", "url": "https://www.iitb.ac.in/", "snippet": "Official Institute Website Mumbai India", "engine": "Bing"},
        ]
        res_edu_on = resolve_official_domain("IIT Bombay", search_results=hits_edu, run_web_search=False, allow_educational_institutions=True)
        self.assertEqual(res_edu_on["resolved_domain"], "iitb.ac.in")
        self.assertEqual(res_edu_on["resolution_status"], "confirmed")

        hits_non_edu = [
            {"title": "Apex Lab Course", "url": "https://apexsystems.edu/", "snippet": "University dept", "engine": "DuckDuckGo"},
        ]
        res_edu_off = resolve_official_domain("Apex Systems", search_results=hits_non_edu, run_web_search=False, allow_educational_institutions=False)
        self.assertIsNone(res_edu_off["resolved_domain"])

        # True ambiguous two distinct corporate roots stays conflicting
        hits_conflict = [
            {"title": "Apex Industrial India", "url": "https://apexindustrial.com/", "snippet": "Official site", "engine": "Bing"},
            {"title": "Apex Industrial Systems", "url": "https://apexindustrial.in/", "snippet": "Official site", "engine": "DuckDuckGo"},
        ]
        res_conf = resolve_official_domain("Apex Industrial", search_results=hits_conflict, run_web_search=False)
        self.assertEqual(res_conf["resolution_status"], "conflicting")

    def test_5_geography_specificity_country_and_industries(self):
        # Gujarat-only must NOT verify as Ahmedabad
        guj_only = verify_geography_and_industry(
            "Leading CNC machining factory in Surat, Gujarat, India.",
            expected_geography="Ahmedabad, Gujarat",
            expected_industry="manufacturing",
        )
        self.assertFalse(guj_only["geography_verified"])
        self.assertTrue(guj_only["industry_verified"])

        # Vatva GIDC cluster in Ahmedabad must verify Ahmedabad manufacturing
        ahm_ok = verify_geography_and_industry(
            "ISO 9001 precision machine manufacturer located at Vatva GIDC, Gujarat 382445.",
            expected_geography="Ahmedabad",
            expected_industry="industrial machinery",
        )
        self.assertTrue(ahm_ok["geography_verified"])
        self.assertTrue(ahm_ok["industry_verified"])

        # Country-wide India B2B SaaS must pass when domestic Indian markers exist
        india_saas = verify_geography_and_industry(
            "Cloud CRM automation platform built in Bengaluru, India with enterprise API pricing.",
            expected_geography="India",
            expected_industry="B2B SaaS",
            candidate_url="https://clouddesk.in/",
        )
        self.assertTrue(india_saas["geography_verified"])
        self.assertTrue(india_saas["industry_verified"])

        # Austin TX B2B SaaS
        austin_saas = verify_geography_and_industry(
            "Workflow automation software platform headquartered in Austin, TX 78701, USA.",
            expected_geography="Austin, TX",
            expected_industry="B2B SaaS",
        )
        self.assertTrue(austin_saas["geography_verified"])
        self.assertTrue(austin_saas["industry_verified"])

    def test_6_contact_third_party_filtering_and_domain_association(self):
        third_party = classify_business_contact(
            "editorial@techcrunch.com",
            "https://techcrunch.com/article",
            check_mx=False,
            official_domain="acmecloud.io",
        )
        self.assertTrue(third_party.is_third_party_domain)
        self.assertEqual(third_party.verification_status, "THIRD_PARTY_UNVERIFIED")

        official = classify_business_contact(
            "Sales Team (sales@acmecloud.io)",
            "https://acmecloud.io/contact",
            check_mx=False,
            official_domain="acmecloud.io",
        )
        self.assertFalse(official.is_third_party_domain)
        self.assertTrue(official.domain_matches_company)
        self.assertEqual(official.verification_status, "SYNTAX_ONLY")

        spam = classify_business_contact(
            "noreply@acmecloud.io",
            "https://acmecloud.io/",
            check_mx=False,
            official_domain="acmecloud.io",
        )
        kept = filter_official_company_contacts([third_party, official, spam], official_domain="acmecloud.io")
        self.assertEqual([c.value for c in kept], ["sales@acmecloud.io"])

    def test_7_deep_discover_phase3_resolution_dedupe_and_paid_isolation(self):
        # Simulate free search returning a news/listicle hit mentioning 'KovaiSoft Systems'
        # followed by Phase 3 bounded resolution finding https://kovaisoft.in/
        def fake_hits(query: str, max_results: int = 8, policy=None, **kwargs):
            qlow = query.lower()
            if "kovaisoft" in qlow:
                return [
                    {
                        "title": "KovaiSoft Systems - B2B Cloud SaaS India",
                        "url": "https://kovaisoft.in/",
                        "snippet": "Enterprise SaaS workflow software built in Chennai, India.",
                        "engine": "DuckDuckGo",
                    },
                    {
                        "title": "KovaiSoft Systems Products",
                        "url": "https://www.kovaisoft.in/products",
                        "snippet": "Cloud SaaS software platform India.",
                        "engine": "Bing",
                    },
                ]
            return [
                {
                    "title": "Top B2B SaaS Companies in India 2026",
                    "url": "https://inc42.com/features/top-indian-saas-2026/",
                    "snippet": "1. KovaiSoft Systems is scaling enterprise SaaS workflows across India.",
                    "engine": "DuckDuckGo",
                }
            ]

        with (
            patch("aniscrape.discovery.federated_search", side_effect=fake_hits),
            patch("search_engine.search_web_live", side_effect=fake_hits),
        ):
            out = deep_discover_companies(
                industry="B2B SaaS",
                geography="India",
                max_results=5,
                use_directories=False,
                use_registries=False,
                verify_websites=False,
                allow_paid_providers=False,
                timeout_seconds=15.0,
            )
        names = [c["company_name"] for c in out["candidates"]]
        domains = [c.get("resolved_domain") for c in out["candidates"]]
        self.assertIn("KovaiSoft Systems", names)
        self.assertIn("kovaisoft.in", domains)
        self.assertEqual(domains.count("kovaisoft.in"), 1)
        self.assertGreaterEqual(out["diagnostics"]["unlinked_names_resolved"], 1)
        self.assertEqual(out["diagnostics"]["paid_providers_used"], [])
        self.assertIsInstance(out["diagnostics"]["free_providers_used"], list)

    def test_8_ssrf_blocks_private_host_on_directory_extraction_and_contract_defaults(self):
        # Private/loopback blocked by default
        default_policy = NetworkPolicy(allow_private_targets=False, respect_robots=False)
        with self.assertRaises(UnsafeTargetError):
            fetch_url_bytes("http://127.0.0.1:9/dir", policy=default_policy)

        # Backward compatibility of contracts
        ev = ResearchEvidence(
            evidence_id="ev_1",
            source_url="https://acme.example",
            source_type="html",
            snippet="Acme Corp",
        )
        cd = CompanyDiscoveryResult(
            query="acme",
            candidate_name="Acme Corp",
            candidate_url="https://acme.example",
            resolved_domain="acme.example",
            source_provenance={"provider": "DuckDuckGo"},
            evidence=[ev],
        )
        self.assertEqual(cd.to_dict()["source_provenance"], {"provider": "DuckDuckGo"})
        bc = BusinessContact(contact_type="email", value="hi@acme.example")
        self.assertFalse(bc.is_third_party_domain)


if __name__ == "__main__":
    unittest.main()
