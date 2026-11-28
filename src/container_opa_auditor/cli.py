from __future__ import annotations

import argparse
import json
from pathlib import Path

from .ai import summarize
from .engine import assess
from .reporting import write_html, write_json


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Assess running containers with Grype and OPA.")
    p.add_argument(
        "--policy-dir", type=Path, default=Path(__file__).resolve().parent / "policies",
        help="Use a custom policy directory instead of the bundled policy",
    )
    p.add_argument("--output-dir", type=Path, default=Path("reports"))
    p.add_argument("--ai", action="store_true", help="Generate a guarded TinyLlama narrative")
    p.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    p.add_argument("--model", default="tinyllama")
    p.add_argument("--fail-on-deny", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    report = assess(args.policy_dir)
    if args.ai:
        report.narrative = summarize(
            {"summary": report.summary, "top_findings": report.findings[:10],
             "violations": report.policy.get("violations", [])},
            args.ollama_url, args.model,
        )
    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_json(report, args.output_dir / "assessment.json")
    write_html(report, args.output_dir / "assessment.html")
    print(json.dumps(report.summary, indent=2))
    return 2 if args.fail_on_deny and report.summary["decision"] == "DENY" else 0
