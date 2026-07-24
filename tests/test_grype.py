import json
import unittest
from pathlib import Path

from container_opa_auditor.grype import calculate_risk, parse_matches


class GrypeTests(unittest.TestCase):
    def test_prioritizes_kev_and_fix(self):
        doc = json.loads(Path("examples/grype.json").read_text())
        findings = parse_matches(doc)
        self.assertEqual(findings[0].id, "CVE-2026-10001")
        self.assertEqual(findings[0].fixed_versions, ["3.2.1"])
        self.assertTrue(findings[0].kev)
        self.assertEqual(findings[0].risk, 10.0)

    def test_risk_is_bounded(self):
        self.assertEqual(calculate_risk("Critical", 1.0, True, True), 10.0)
        self.assertGreater(calculate_risk("High", None, False, False), 0)
