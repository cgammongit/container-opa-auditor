# Container OPA Auditor

[![CI](https://github.com/cgammongit/container-opa-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/cgammongit/container-opa-auditor/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://python.org)
[![Policy: OPA](https://img.shields.io/badge/policy-OPA-7d4cdb)](https://openpolicyagent.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow)](LICENSE)

A local-first container security assessment pipeline that discovers running
Docker workloads, scans their images with Grype, evaluates vulnerability and
runtime posture with OPA/Rego, and exports an interactive HTML dashboard plus
machine-readable JSON.

TinyLlama is an optional report writer—not a source of security truth. CVE IDs,
versions, remediation, scores, and policy decisions remain deterministic and
traceable to scanner output and Rego policy.

## Why this project

Security teams often receive a flat CVE list without workload context or a
defensible prioritization method. This project connects four concerns:

1. **Runtime context** from Docker inspection.
2. **Vulnerability evidence** from Grype.
3. **Governance decisions** from testable OPA policies.
4. **Human-readable communication** from a constrained local language model.

## Features

- Enumerates running Docker containers without modifying them.
- Scans each distinct running image by Docker image ID with Grype and attributes findings to every container that uses it.
- Preserves installed and fixed package versions, match confidence, EPSS and
  known-exploited status when present.
- Produces a deterministic 0–10 prioritization score.
- Evaluates critical CVEs, KEVs, root users, privileged mode, and writable root
  filesystems with Rego.
- Generates searchable, responsive, self-contained HTML.
- Exports the complete normalized evidence and decisions as JSON.
- Optionally asks a local TinyLlama model through Ollama for a constrained
  executive narrative; failure never blocks the report.
- Supports a policy-denial exit code for CI/CD usage.

## Architecture

```mermaid
flowchart TD
    D[Docker runtime] --> N[Normalized inventory]
    G[Grype JSON] --> N
    N --> O[OPA policy decision]
    O --> R[Risk-ranked assessment]
    R --> J[JSON report]
    R --> H[Interactive HTML]
    R -. verified facts only .-> T[TinyLlama narrative]
    T --> H
```

## Requirements

- Python 3.10+
- Docker Engine with permission to inspect local containers
- [Grype](https://github.com/anchore/grype)
- [OPA](https://openpolicyagent.org/docs/latest/#running-opa)
- Optional: [Ollama](https://ollama.com/) with `tinyllama`

## Quick start

```bash
python -m pip install -e .
container-opa-auditor
```

Reports are written to:

```text
reports/assessment.html
reports/assessment.json
```

Enable the local AI narrative:

```bash
ollama pull tinyllama
container-opa-auditor --ai
```

Use the assessment as a pipeline gate:

```bash
container-opa-auditor --fail-on-deny
```

Exit code `2` means OPA returned `DENY`; operational failures return a normal
Python error and should be treated separately.

## Risk score

The rank is intentionally transparent:

- Severity supplies the base score.
- EPSS contributes up to 2 points.
- Known-exploited status contributes 2 points.
- An available fix contributes 0.25 points to prioritize actionable work.
- The result is capped at 10.

This is an operational prioritization score, not a replacement for CVSS.

## Trust boundaries

- Docker metadata and Grype JSON are treated as untrusted input.
- HTML output escapes all dynamic values.
- The model receives only a bounded summary, the top ten findings, and OPA
  violations.
- Model text cannot change policy decisions, fixed versions, or rank scores.
- No report data leaves the machine unless the configured model endpoint does.
- Synthetic test data is used; no employer or customer telemetry is included.

## Testing

```bash
python -m unittest discover -s tests -v
opa test src/container_opa_auditor/policies -v
opa fmt --fail src/container_opa_auditor/policies
```

The CLI uses its bundled policy from any working directory. Pass `--policy-dir` to evaluate your own policies.

The moved-tag integration test runs in GitHub Actions. To run it locally, use a running Linux Docker engine, Grype and OPA on `PATH`, and a current Grype database. The test pulls two pinned public images, scopes discovery to its own container, and removes the container and temporary tag afterward.

```bash
grype db update
OPA_AUDITOR_INTEGRATION=1 python -m unittest discover -s tests -p 'test_moved_tag_integration.py' -v
```

In PowerShell, set `$env:OPA_AUDITOR_INTEGRATION = '1'` before running the Python command.

## Roadmap

- Podman and Kubernetes workload discovery
- SARIF and CycloneDX exports
- VEX-aware exception workflow
- Signed policy bundles
- Historical scan comparison and remediation SLA tracking

## Disclaimer

This portfolio project is not a production vulnerability-management platform.
Validate scanner matches and remediation guidance against authoritative vendor
advisories before changing production systems.
