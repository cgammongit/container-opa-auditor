import json
import unittest
from pathlib import Path
from unittest.mock import Mock, call

from container_opa_auditor.engine import assess
from container_opa_auditor.models import Container


class EngineTests(unittest.TestCase):
    def test_scans_by_image_id_and_attributes_findings_to_each_container(self):
        evidence = json.loads(Path("examples/grype.json").read_text())
        scanner = Mock(side_effect=[evidence, {"matches": []}])
        report = assess(
            Path("policies"),
            discover=lambda: [
                Container("abc", "web", "demo:latest", image_id="sha256:first"),
                Container("def", "worker", "demo:old", image_id="sha256:first"),
                Container("ghi", "next", "demo:latest", image_id="sha256:second"),
            ],
            scanner=scanner,
            evaluator=lambda data, _: {"decision": "DENY"},
        )

        self.assertEqual(scanner.call_args_list, [call("sha256:first"), call("sha256:second")])
        self.assertEqual(
            {(item["container"], item["image"]) for item in report.findings},
            {("web", "demo:latest"), ("worker", "demo:old")},
        )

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
