"""Slice E acceptance tests: autonomous research loop, mandatory identity/relevance gates, gap detection, and streaming."""

from __future__ import annotations

import unittest

from aniscrape.autonomous_research import (
    AutonomousResearchRunner,
    TerminationReason,
    detect_evidence_gaps,
    evaluate_evidence_quality,
)
from aniscrape.router import ResearchBudget


class SliceETests(unittest.TestCase):
    def test_e1_mandatory_identity_and_relevance_gates(self) -> None:
        # High completeness/description MUST NOT override failed identity gate (missing official_domain)
        no_id = {
            "name": "Phantom SaaS",
            "description": "Cloud billing platform in India",
            "official_domain": "",
            "verification_status": "UNVERIFIED",
        }
        qa = evaluate_evidence_quality(no_id, "India B2B SaaS billing")
        self.assertFalse(qa.identity_gate_passed)
        self.assertFalse(qa.passed)
        self.assertIn("IDENTITY_GATE_FAILED", qa.failure_reasons)

        # Irrelevant entity must fail relevance gate even with verified domain
        irrel = {
            "name": "Local Bakery",
            "description": "Fresh bread and cakes",
            "official_domain": "localbakery.example",
            "verification_status": "VERIFIED",
        }
        qa2 = evaluate_evidence_quality(irrel, "Ahmedabad industrial valve manufacturers")
        self.assertTrue(qa2.identity_gate_passed)
        self.assertFalse(qa2.relevance_gate_passed)
        self.assertFalse(qa2.passed)

    def test_e2_autonomous_loop_enrichment_streaming_and_stop(self) -> None:
        streamed = []

        def discover(q: str):
            return [
                {"name": "Apex Valves", "description": "Industrial valve manufacturer in Ahmedabad", "official_domain": "", "verification_status": "OBSERVED"},
                {"name": "Nova Pumps", "description": "Valve and pump systems in Gujarat", "official_domain": "novapumps.example", "verification_status": "VERIFIED"},
            ]

        def enrich(ent: dict) -> dict:
            if ent["name"] == "Apex Valves":
                ent = dict(ent)
                ent["official_domain"] = "apexvalves.example"
                ent["verification_status"] = "VERIFIED"
                ent["locations"] = ["Ahmedabad"]
            return ent

        runner = AutonomousResearchRunner(discover_fn=discover, enrich_fn=enrich)
        res = runner.run(
            "Ahmedabad valve manufacturers",
            target_count=2,
            budget=ResearchBudget(max_requests=20, max_research_hops=3),
            on_partial_result=streamed.append,
        )
        self.assertEqual(res["termination_reason"], TerminationReason.GOAL_SATISFIED.value)
        self.assertEqual(len(res["verified_results"]), 2)
        self.assertEqual(len(streamed), 2)
        self.assertGreaterEqual(len(res["evidence_graph"]["nodes"]), 2)
        self.assertIn("locations", detect_evidence_gaps({"name": "X", "official_domain": "x.com"}))


if __name__ == "__main__":
    unittest.main()
