import json
import os
import unittest
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from container_opa_auditor import cli, runtime
from container_opa_auditor.grype import parse_matches


ORIGINAL = "alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
REPLACEMENT = "busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"


@unittest.skipUnless(os.getenv("OPA_AUDITOR_INTEGRATION") == "1", "requires Docker, Grype, and OPA")
class MovedTagIntegrationTests(unittest.TestCase):
    def test_auditor_scans_running_image_after_its_tag_moves(self):
        suffix = uuid4().hex
        name = f"opa-auditor-integration-{suffix}"
        tag = f"opa-auditor-integration:{suffix}"
        run = runtime.run

        for image in (ORIGINAL, REPLACEMENT):
            run(["docker", "pull", image])
        run(["docker", "tag", ORIGINAL, tag])
        self.addCleanup(run, ["docker", "image", "rm", tag])
        run(["docker", "run", "-d", "--name", name, "--network", "none", tag, "sleep", "300"])
        self.addCleanup(run, ["docker", "rm", "-f", name])
        original_id = run(["docker", "inspect", "--format", "{{.Image}}", name]).strip()

        run(["docker", "tag", REPLACEMENT, tag])
        replacement_id = run(["docker", "image", "inspect", "--format", "{{.Id}}", tag]).strip()
        self.assertNotEqual(original_id, replacement_id)

        def run_scoped(command, **kwargs):
            if command == ["docker", "ps", "-q"]:
                command = [*command, "--filter", f"name=^/{name}$"]
            return run(command, **kwargs)

        # Freeze the vulnerability database across the CLI and reference scans.
        with patch.dict(os.environ, {"GRYPE_DB_AUTO_UPDATE": "false"}):
            with TemporaryDirectory() as directory:
                output = Path(directory)
                policies = Path(__file__).resolve().parents[1] / "policies"
                with patch.object(runtime, "run", side_effect=run_scoped) as command:
                    exit_code = cli.main([
                        "--policy-dir", str(policies), "--output-dir", directory, "--fail-on-deny",
                    ])
                command.assert_any_call(["grype", f"docker:{original_id}", "-o", "json", "--by-cve"])
                self.assertEqual(exit_code, 2)
                self.assertTrue((output / "assessment.html").is_file())
                report = json.loads((output / "assessment.json").read_text(encoding="utf-8"))

            reference = json.loads(run(["grype", f"docker:{original_id}", "-o", "json", "--by-cve"]))

        container, = report["containers"]
        self.assertEqual(container["name"], name)
        self.assertEqual(container["image"], tag)
        self.assertEqual(container["image_id"], original_id)
        self.assertEqual(report["policy"]["decision"], "DENY")
        self.assertCountEqual(report["findings"], [
            dict(asdict(finding), container_id=container["id"], container=name, image=tag)
            for finding in parse_matches(reference)
        ])
