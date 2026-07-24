from __future__ import annotations

from typing import Any

from .models import Vulnerability

SEVERITY_BASE = {
    "Critical": 9.5, "High": 8.0, "Medium": 5.5, "Low": 2.5, "Negligible": 1.0,
    "Unknown": 0.5,
}


def _epss(vulnerability: dict[str, Any]) -> float | None:
    for item in vulnerability.get("epss", []) or []:
        value = item.get("epss")
        if value is not None:
            return float(value)
    return None


def calculate_risk(severity: str, epss: float | None, kev: bool, fixable: bool) -> float:
    score = SEVERITY_BASE.get(severity, 0.5)
    if epss is not None:
        score += min(2.0, epss * 2.0)
    if kev:
        score += 2.0
    if fixable:
        score += 0.25
    return round(min(score, 10.0), 2)


def parse_matches(document: dict[str, Any]) -> list[Vulnerability]:
    results: list[Vulnerability] = []
    for match in document.get("matches", []):
        vuln = match.get("vulnerability", {})
        artifact = match.get("artifact", {})
        metadata = vuln.get("metadata") or {}
        fixed = list(vuln.get("fix", {}).get("versions") or [])
        epss = _epss(metadata)
        kev = bool(metadata.get("knownExploited") or metadata.get("kev"))
        severity = vuln.get("severity", "Unknown")
        details = match.get("matchDetails") or []
        match_type = details[0].get("type", "") if details else ""
        results.append(Vulnerability(
            id=vuln.get("id", "UNKNOWN"),
            package=artifact.get("name", "unknown"),
            installed_version=artifact.get("version", ""),
            fixed_versions=fixed,
            severity=severity,
            risk=calculate_risk(severity, epss, kev, bool(fixed)),
            epss=epss,
            kev=kev,
            match_type=match_type,
            data_source=vuln.get("dataSource", ""),
        ))
    return sorted(results, key=lambda item: (-item.risk, item.id, item.package))
