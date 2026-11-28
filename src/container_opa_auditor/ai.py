from __future__ import annotations

import json
import urllib.request
from typing import Any


def summarize(facts: dict[str, Any], endpoint: str, model: str) -> str:
    prompt = (
        "You are a container security report writer. Summarize only the JSON facts "
        "provided. Never add CVEs, versions, scores, causes, or remediation not present. "
        "Use 3 concise paragraphs: posture, highest priorities, next actions.\nFACTS:\n"
        + json.dumps(facts, sort_keys=True)
    )
    body = json.dumps({
        "model": model,
        "prompt": prompt,
        "stream": False,
        "options": {"num_predict": 256},
    }).encode()
    try:
        request = urllib.request.Request(
            endpoint.rstrip("/") + "/api/generate", data=body,
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(request, timeout=45) as response:
            document = json.loads(response.read())
        narrative = document.get("response") if isinstance(document, dict) else None
        if not isinstance(narrative, str) or not narrative.strip():
            raise ValueError("Ollama response did not contain narrative text")
        return narrative.strip()
    except (OSError, ValueError) as exc:
        return f"AI narrative unavailable ({type(exc).__name__}); deterministic results remain complete."
