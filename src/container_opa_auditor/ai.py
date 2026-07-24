from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any


def summarize(facts: dict[str, Any], endpoint: str, model: str) -> str:
    prompt = (
        "You are a container security report writer. Summarize only the JSON facts "
        "provided. Never add CVEs, versions, scores, causes, or remediation not present. "
        "Use 3 concise paragraphs: posture, highest priorities, next actions.\nFACTS:\n"
        + json.dumps(facts, sort_keys=True)
    )
    body = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode()
    request = urllib.request.Request(
        endpoint.rstrip("/") + "/api/generate", data=body,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            return json.loads(response.read()).get("response", "").strip()
    except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
        return f"AI narrative unavailable ({type(exc).__name__}); deterministic results remain complete."
