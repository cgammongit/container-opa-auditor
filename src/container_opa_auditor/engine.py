from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .grype import parse_matches
from .models import Assessment, Container, Vulnerability
from .policy import evaluate
from .runtime import discover_containers, scan_image


def assess(
    policy_dir: Path,
    discover: Callable[[], list[Container]] = discover_containers,
    scanner: Callable[[str], dict] = scan_image,
    evaluator: Callable[[dict, Path], dict] = evaluate,
) -> Assessment:
    containers = discover()
    findings: list[dict] = []
    matches_by_image: dict[str, list[Vulnerability]] = {}
    for container in containers:
        image = container.image_id or container.image
        if image not in matches_by_image:
            matches_by_image[image] = parse_matches(scanner(image))
        for vulnerability in matches_by_image[image]:
            item = asdict(vulnerability)
            item.update({"container_id": container.id, "container": container.name,
                         "image": container.image})
            findings.append(item)
    findings.sort(key=lambda item: (-item["risk"], item["id"]))
    input_data = {
        "containers": [asdict(item) for item in containers],
        "findings": findings,
    }
    policy = evaluator(input_data, policy_dir)
    summary = {
        "container_count": len(containers),
        "finding_count": len(findings),
        "critical": sum(f["severity"] == "Critical" for f in findings),
        "high": sum(f["severity"] == "High" for f in findings),
        "kev": sum(bool(f["kev"]) for f in findings),
        "fixable": sum(bool(f["fixed_versions"]) for f in findings),
        "maximum_risk": max((f["risk"] for f in findings), default=0),
        "decision": policy.get("decision", "UNKNOWN"),
        "grade": policy.get("grade", "N/A"),
    }
    return Assessment(
        generated_at=datetime.now(timezone.utc).isoformat(),
        containers=input_data["containers"], findings=findings,
        policy=policy, summary=summary,
    )
