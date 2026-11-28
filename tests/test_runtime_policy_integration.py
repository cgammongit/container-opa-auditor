import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from container_opa_auditor import cli, runtime


ALPINE = "alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
SCAN_EVIDENCE = json.dumps({
    "matches": [{
        "vulnerability": {"id": "TEST-HIGH", "severity": "High"},
        "artifact": {"name": "test-package"},
    }],
})


@unittest.skipUnless(os.getenv("OPA_AUDITOR_INTEGRATION") == "1", "requires Docker and OPA")
class RuntimePolicyIntegrationTests(unittest.TestCase):
    def test_fail_on_deny_for_default_and_hardened_containers(self):
        run = runtime.run
        run(["docker", "pull", ALPINE])
        image_id = run(["docker", "image", "inspect", "--format", "{{.Id}}", ALPINE]).strip()
        cases = [
            ("default", [], "", False, "DENY", 2, {"RUNTIME-ROOT", "RUNTIME-WRITABLE"}),
            ("hardened", ["--user", "1000:1000", "--read-only"], "1000:1000", True, "ALLOW", 0, set()),
        ]
        for label, options, user, read_only, decision, exit_code, violations in cases:
            with self.subTest(configuration=label), TemporaryDirectory() as directory:
                name = f"opa-auditor-policy-{uuid4().hex}"
                container_id = run([
                    "docker", "run", "-d", "--name", name, "--network", "none",
                    *options, ALPINE, "sleep", "300",
                ]).strip()

                def run_scoped(command, **kwargs):
                    if command == ["docker", "ps", "-q"]:
                        command = [*command, "--filter", f"id={container_id}"]
                    if command[0] == "grype":
                        # Keep vulnerability evidence constant as the Grype database changes.
                        return SCAN_EVIDENCE
                    return run(command, **kwargs)

                try:
                    with patch.object(runtime, "run", side_effect=run_scoped):
                        result = cli.main(["--fail-on-deny", "--output-dir", directory])
                finally:
                    run(["docker", "rm", "-f", container_id])

                report = json.loads((Path(directory) / "assessment.json").read_text(encoding="utf-8"))
                container, = report["containers"]
                self.assertEqual(container["image_id"], image_id)
                self.assertEqual(container["user"], user)
                self.assertEqual(container["readonly_rootfs"], read_only)
                self.assertEqual(report["summary"]["high"], 1)
                self.assertEqual(report["summary"]["decision"], decision)
                self.assertEqual(report["policy"]["decision"], decision)
                self.assertEqual({item["code"] for item in report["policy"]["violations"]}, violations)
                self.assertEqual(result, exit_code)
