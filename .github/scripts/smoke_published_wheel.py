import html
import json
import os
import re
import shutil
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory


ALPINE = "alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"


def audit(cli, docker, shim, label, docker_options, user, readonly, decision, exit_code):
    report_dir = Path("published-wheel-reports") / label
    container_id = subprocess.check_output([
        docker, "run", "--rm", "-d", "--network", "none", *docker_options,
        ALPINE, "sleep", "300",
    ], text=True).strip()
    try:
        # The auditor ordinarily discovers every workload, including the Ollama server.
        env = {
            **os.environ,
            "PATH": f"{shim}{os.pathsep}{os.environ['PATH']}",
            "SMOKE_DOCKER": docker,
            "SMOKE_CONTAINER_ID": container_id,
        }
        result = subprocess.run([
            cli, "--ai", "--model", "tinyllama", "--fail-on-deny",
            "--output-dir", str(report_dir),
        ], env=env, check=False, timeout=180)
        assert result.returncode == exit_code, (label, result.returncode, exit_code)
    finally:
        subprocess.run([docker, "stop", container_id], check=True)

    report = json.loads((report_dir / "assessment.json").read_text(encoding="utf-8"))
    page = (report_dir / "assessment.html").read_text(encoding="utf-8")
    container, = report["containers"]
    assert container_id.startswith(container["id"])
    assert container["user"] == user and container["readonly_rootfs"] is readonly
    assert report["policy"]["decision"] == report["summary"]["decision"] == decision
    codes = {item["code"] for item in report["policy"]["violations"]}
    assert codes == (set() if readonly else {"RUNTIME-ROOT", "RUNTIME-WRITABLE"}), codes
    assert f"<span>Decision</span><strong>{decision}</strong>" in page
    embedded = re.search(r'<script type="application/json" id="assessment">(.*?)</script>', page)
    assert embedded and json.loads(embedded[1]) == report
    narrative = report["narrative"]
    assert f"OPA returned {decision}" in narrative and "Ollama selection was unavailable" not in narrative
    assert any(
        f"Prioritize {finding['id']} in {finding['package']} on {container['name']}" in narrative
        for finding in report["findings"][:3]
    ), narrative
    assert html.escape(narrative) in page
    print(f"{label}: {decision}, exit {result.returncode}, matching HTML and JSON with live TinyLlama")
    return container["image_id"]


def main():
    assert version("container-opa-auditor") == sys.argv[1]
    cli = Path(sys.executable).with_name("container-opa-auditor")
    docker = shutil.which("docker")
    assert docker, "Docker is required"
    with TemporaryDirectory() as directory:
        shim = Path(directory) / "docker"
        shim.write_text(
            '#!/bin/sh\n'
            'if [ "$#" -eq 2 ] && [ "$1" = ps ] && [ "$2" = -q ]; then\n'
            '    set -- "$@" --filter "id=$SMOKE_CONTAINER_ID"\n'
            'fi\n'
            'exec "$SMOKE_DOCKER" "$@"\n',
            encoding="utf-8",
        )
        shim.chmod(0o755)
        default_image = audit(cli, docker, directory, "default", [], "", False, "DENY", 2)
        hardened_image = audit(
            cli, docker, directory, "hardened",
            ["--user", "1000:1000", "--read-only"], "1000:1000", True, "ALLOW", 0,
        )
        assert default_image == hardened_image


if __name__ == "__main__":
    main()
