import tempfile
import unittest
from pathlib import Path

from container_opa_auditor.models import Assessment
from container_opa_auditor.reporting import write_html, write_json


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.report = Assessment(
            "2026-01-01T00:00:00Z", [], [{
                "severity": "Critical", "id": "CVE-X", "package": "<openssl>",
                "container": "web", "image": "demo:1", "installed_version": "1",
                "fixed_versions": ["2"], "risk": 10.0, "kev": True,
            }], {"decision": "DENY", "grade": "F"}, {
                "decision": "DENY", "grade": "F", "container_count": 1,
                "finding_count": 1, "critical": 1, "kev": 1,
            }, "Fix verified findings.")

    def test_html_is_escaped_and_filterable(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"
            write_html(self.report, path)
            text = path.read_text()
            self.assertIn("&lt;openssl&gt;", text)
            self.assertIn('id="filter"', text)

    def test_json_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            write_json(self.report, path)
            self.assertIn('"CVE-X"', path.read_text())
