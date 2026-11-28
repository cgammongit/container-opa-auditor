import html
import json
import os
import socket
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from container_opa_auditor import cli, runtime


ALPINE = "alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"


@unittest.skipUnless(
    os.getenv("OPA_AUDITOR_OLLAMA_INTEGRATION") == "1",
    "requires Docker, Grype, OPA, and Ollama with TinyLlama",
)
class OllamaIntegrationTests(unittest.TestCase):
    def test_live_summary_and_unavailable_endpoint_preserve_policy_result(self):
        endpoint = os.getenv("OPA_AUDITOR_OLLAMA_URL", "http://127.0.0.1:11434")
        run = runtime.run
        run(["docker", "pull", ALPINE])
        name = f"opa-auditor-ollama-{uuid4().hex}"
        container_id = run([
            "docker", "run", "-d", "--name", name, "--network", "none", ALPINE, "sleep", "300",
        ]).strip()
        self.addCleanup(run, ["docker", "rm", "-f", container_id])

        def run_scoped(command, **kwargs):
            if command == ["docker", "ps", "-q"]:
                command = [*command, "--filter", f"id={container_id}"]
            return run(command, **kwargs)

        reports = {}
        # Reserve a loopback port without listening so the fallback run cannot reach Ollama.
        with socket.socket() as unavailable, TemporaryDirectory() as directory:
            unavailable.bind(("127.0.0.1", 0))
            unavailable_url = f"http://127.0.0.1:{unavailable.getsockname()[1]}"
            with patch.object(runtime, "run", side_effect=run_scoped), patch.dict(
                os.environ, {"GRYPE_DB_AUTO_UPDATE": "false"},
            ):
                for label, url in (("live", endpoint), ("unavailable", unavailable_url)):
                    output = Path(directory) / label
                    result = cli.main([
                        "--ai", "--model", "tinyllama", "--ollama-url", url,
                        "--fail-on-deny", "--output-dir", str(output),
                    ])
                    self.assertEqual(result, 2, label)
                    report = json.loads((output / "assessment.json").read_text(encoding="utf-8"))
                    self.assertEqual(report["policy"]["decision"], "DENY", label)
                    self.assertEqual(report["summary"]["decision"], "DENY", label)
                    self.assertEqual([c["name"] for c in report["containers"]], [name])
                    page = (output / "assessment.html").read_text(encoding="utf-8")
                    self.assertIn(html.escape(report["narrative"]), page, label)
                    reports[label] = report

        live = reports["live"]
        fallback = reports["unavailable"]
        self.assertTrue(live["findings"], "Alpine must have findings to exercise TinyLlama")
        self.assertIn("OPA returned DENY", live["narrative"])
        self.assertNotIn("Ollama selection was unavailable", live["narrative"])
        self.assertTrue(any(
            f"Prioritize {finding['id']} in {finding['package']} on {name}" in live["narrative"]
            for finding in live["findings"][:3]
        ), live["narrative"])
        self.assertIn("Ollama selection was unavailable", fallback["narrative"])
        first = fallback["findings"][0]
        self.assertIn(f"Prioritize {first['id']} in {first['package']} on {name}", fallback["narrative"])
        for report in (live, fallback):
            del report["generated_at"], report["narrative"]
        self.assertEqual(live, fallback)
