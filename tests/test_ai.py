import io
import json
import unittest
from urllib.error import URLError
from unittest.mock import patch

from container_opa_auditor.ai import summarize


FACTS = {
    "summary": {
        "decision": "DENY", "grade": "C", "container_count": 1,
        "finding_count": 2, "critical": 0, "high": 2,
    },
    "violations": [{"code": "RUNTIME-ROOT"}],
    "top_findings": [
        {"id": "CVE-2026-10001", "package": "libfoo", "container": "web",
         "risk": 8.5, "severity": "High", "kev": False, "fixed_versions": []},
        {"id": "CVE-2026-10002", "package": "libbar", "container": "web",
         "risk": 8.25, "severity": "High", "kev": False, "fixed_versions": ["2.0"]},
    ],
}


class NarrativeTests(unittest.TestCase):
    def test_ollama_request_and_response(self):
        response = json.dumps({"response": json.dumps({"priority": "B"})}).encode()
        with patch("urllib.request.urlopen", return_value=io.BytesIO(response)) as open_url:
            narrative = summarize(FACTS, "http://localhost:11434/", "tinyllama")
        self.assertIn("OPA returned DENY (grade C).", narrative)
        self.assertIn("Prioritize CVE-2026-10002 in libbar on web", narrative)
        self.assertIn("Review the fixed versions", narrative)
        self.assertNotIn("CVE-2026-10001", narrative)
        request = open_url.call_args.args[0]
        payload = json.loads(request.data)
        self.assertEqual(request.full_url, "http://localhost:11434/api/generate")
        self.assertEqual(payload["model"], "tinyllama")
        self.assertFalse(payload["stream"])
        self.assertEqual(payload["format"]["properties"]["priority"]["enum"], ["A", "B"])
        self.assertNotIn("CVE-", payload["prompt"])

    def test_invalid_ollama_responses_use_highest_ranked_finding(self):
        invalid_responses = [
            b"bad json",
            b"[]",
            b'{"response":null}',
            json.dumps({"response": '{"priority":"C"}'}).encode(),
            json.dumps({"response": '{"priority":"B","claim":"invented"}'}).encode(),
        ]
        for body in invalid_responses:
            with self.subTest(body=body):
                with patch("urllib.request.urlopen", return_value=io.BytesIO(body)):
                    narrative = summarize(FACTS, "http://localhost", "tinyllama")
                self.assertIn("Prioritize CVE-2026-10001 in libfoo on web", narrative)
                self.assertIn("Ollama selection was unavailable", narrative)
                self.assertNotIn("invented", narrative)

    def test_unreachable_or_invalid_ollama_url_leaves_summary_available(self):
        with patch("urllib.request.urlopen", side_effect=URLError("connection refused")):
            self.assertIn("Prioritize CVE-2026-10001", summarize(FACTS, "http://localhost", "tinyllama"))
        self.assertIn("Prioritize CVE-2026-10001", summarize(FACTS, "invalid-url", "tinyllama"))

    def test_no_findings_still_reports_policy_posture_without_calling_ollama(self):
        facts = {
            **FACTS,
            "summary": {**FACTS["summary"], "finding_count": 0, "high": 0},
            "top_findings": [],
        }
        with patch("urllib.request.urlopen") as open_url:
            narrative = summarize(facts, "http://localhost", "tinyllama")
        open_url.assert_not_called()
        self.assertIn("0 findings across 1 container", narrative)
        self.assertIn("Review the policy violations", narrative)
