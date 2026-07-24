import unittest
from pathlib import Path

from container_opa_auditor.engine import assess
from container_opa_auditor.models import Container


class EngineTests(unittest.TestCase):
    def test_assessment_combines_runtime_vulnerability_and_policy(self):
        report = assess(
            Path("policies"),
            discover=lambda: [Container("abc", "web", "demo:1")],
            scanner=lambda _: {"matches": []},
            evaluator=lambda data, _: {"decision": "DENY", "grade": "D", "violations": [
                {"code": "RUNTIME-ROOT", "container": data["containers"][0]["name"]}
            ]},
        )
        self.assertEqual(report.summary["container_count"], 1)
        self.assertEqual(report.summary["decision"], "DENY")
        self.assertEqual(report.summary["grade"], "D")
