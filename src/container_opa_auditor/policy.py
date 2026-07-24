from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .runtime import run


def evaluate(input_data: dict[str, Any], policy_dir: Path) -> dict[str, Any]:
    output = run(
        ["opa", "eval", "--format=json", "--data", str(policy_dir),
         "--stdin-input", "data.container_audit.assessment"],
        input_text=json.dumps(input_data),
    )
    document = json.loads(output)
    expressions = document.get("result", [{}])[0].get("expressions", [{}])
    return expressions[0].get("value", {}) if expressions else {}
