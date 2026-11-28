import io
import json
import unittest
from urllib.error import URLError
from unittest.mock import patch

from container_opa_auditor.ai import summarize


class NarrativeTests(unittest.TestCase):
    def test_ollama_request_and_response(self):
        facts = {"summary": {"decision": "DENY"}}
        with patch("urllib.request.urlopen", return_value=io.BytesIO(b'{"response":"  Review policy.  "}')) as open_url:
            self.assertEqual(summarize(facts, "http://localhost:11434/", "tinyllama"), "Review policy.")
        request = open_url.call_args.args[0]
        payload = json.loads(request.data)
        self.assertEqual(request.full_url, "http://localhost:11434/api/generate")
        self.assertEqual(payload["model"], "tinyllama")
        self.assertFalse(payload["stream"])
        self.assertEqual(payload["options"]["num_predict"], 256)
        self.assertEqual(json.loads(payload["prompt"].split("FACTS:\n", 1)[1]), facts)

    def test_ollama_failure_leaves_deterministic_report_available(self):
        for body in (b'[]', b'{"response":null}', b'{"response":" "}', b'bad json'):
            with self.subTest(body=body):
                with patch("urllib.request.urlopen", return_value=io.BytesIO(body)):
                    self.assertIn("AI narrative unavailable", summarize({}, "http://localhost", "tinyllama"))
        with patch("urllib.request.urlopen", side_effect=URLError("connection refused")):
            self.assertIn("AI narrative unavailable", summarize({}, "http://localhost", "tinyllama"))

    def test_invalid_ollama_url_leaves_deterministic_report_available(self):
        self.assertIn("AI narrative unavailable", summarize({}, "invalid-url", "tinyllama"))
