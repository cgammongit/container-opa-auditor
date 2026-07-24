from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Container:
    id: str
    name: str
    image: str
    image_id: str = ""
    privileged: bool = False
    user: str = ""
    readonly_rootfs: bool = False
    capabilities: list[str] = field(default_factory=list)


@dataclass
class Vulnerability:
    id: str
    package: str
    installed_version: str
    fixed_versions: list[str]
    severity: str
    risk: float
    epss: float | None = None
    kev: bool = False
    match_type: str = ""
    data_source: str = ""


@dataclass
class Assessment:
    generated_at: str
    containers: list[dict[str, Any]]
    findings: list[dict[str, Any]]
    policy: dict[str, Any]
    summary: dict[str, Any]
    narrative: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)
