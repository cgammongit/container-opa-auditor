from __future__ import annotations

import json
import subprocess
from typing import Any

from .models import Container


class CommandError(RuntimeError):
    pass


def run(command: list[str], *, input_text: str | None = None) -> str:
    try:
        result = subprocess.run(
            command, input=input_text, text=True, capture_output=True, check=False
        )
    except FileNotFoundError as exc:
        raise CommandError(f"Required executable not found: {command[0]}") from exc
    if result.returncode:
        raise CommandError(result.stderr.strip() or f"{command[0]} failed")
    return result.stdout


def discover_containers() -> list[Container]:
    ids = [line for line in run(["docker", "ps", "-q"]).splitlines() if line]
    containers: list[Container] = []
    for container_id in ids:
        raw = json.loads(run(["docker", "inspect", container_id]))[0]
        host = raw.get("HostConfig", {})
        config = raw.get("Config", {})
        containers.append(
            Container(
                id=raw.get("Id", container_id)[:12],
                name=raw.get("Name", "").lstrip("/"),
                image=config.get("Image", ""),
                image_id=raw.get("Image", ""),
                privileged=bool(host.get("Privileged")),
                user=config.get("User", ""),
                readonly_rootfs=bool(host.get("ReadonlyRootfs")),
                capabilities=host.get("CapAdd") or [],
            )
        )
    return containers


def scan_image(image: str) -> dict[str, Any]:
    return json.loads(run(["grype", f"docker:{image}", "-o", "json", "--by-cve"]))
