from __future__ import annotations

import json
import urllib.request
from typing import Any


def summarize(facts: dict[str, Any], endpoint: str, model: str) -> str:
    summary = facts["summary"]
    containers = summary["container_count"]
    findings = summary["finding_count"]
    posture = (
        f"OPA returned {summary['decision']} (grade {summary['grade']}). "
        f"The audit found {findings} {'finding' if findings == 1 else 'findings'} "
        f"across {containers} {'container' if containers == 1 else 'containers'}, "
        f"including {summary['critical']} critical and {summary['high']} high severity."
    )
    if summary["decision"] == "DENY" and facts["violations"]:
        posture += " Review the policy violations before rerunning the audit."

    candidates = dict(zip("ABC", facts["top_findings"]))
    if not candidates:
        return posture

    priority = _select_priority(candidates, endpoint, model)
    finding = candidates[priority or "A"]
    evidence = (
        f"Prioritize {finding['id']} in {finding['package']} on {finding['container']} "
        f"({finding['severity'].lower()} severity, risk {finding['risk']:g}/10)."
    )
    if finding["kev"]:
        evidence += " Grype flagged it as known exploited."
    if finding["fixed_versions"]:
        evidence += " Review the fixed versions listed for this finding."
    else:
        evidence += " Check the vendor advisory for mitigation."
    if priority is None:
        evidence += " Ollama selection was unavailable, so the audit’s highest-ranked finding is shown."
    return f"{posture}\n\n{evidence}"


def _select_priority(candidates: dict[str, dict], endpoint: str, model: str) -> str | None:
    signals = {
        label: {
            "severity": finding["severity"],
            "risk": finding["risk"],
            "known_exploited": finding["kev"],
            "fix_available": bool(finding["fixed_versions"]),
        }
        for label, finding in candidates.items()
    }
    body = json.dumps({
        "model": model,
        "prompt": (
            "Choose one finding to highlight for a security executive. Favor known "
            "exploitation and higher risk. For similar risk, favor an available fix. "
            "Return the selected label as priority.\nCANDIDATES:\n" + json.dumps(signals)
        ),
        "stream": False,
        "format": {
            "type": "object",
            "properties": {"priority": {"type": "string", "enum": list(candidates)}},
            "required": ["priority"],
            "additionalProperties": False,
        },
        "options": {"num_predict": 32, "temperature": 0},
    }).encode()
    try:
        request = urllib.request.Request(
            endpoint.rstrip("/") + "/api/generate", data=body,
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(request, timeout=45) as response:
            document = json.loads(response.read())
        response = document.get("response") if isinstance(document, dict) else None
        if isinstance(response, str):
            selection = json.loads(response)
            if isinstance(selection, dict) and selection.keys() == {"priority"}:
                priority = selection["priority"]
                if isinstance(priority, str) and priority in candidates:
                    return priority
    except (OSError, ValueError):
        return None
    return None
