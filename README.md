# Container OPA Auditor

[![CI](https://github.com/cgammongit/container-opa-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/cgammongit/container-opa-auditor/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://python.org)
[![Policy: OPA](https://img.shields.io/badge/policy-OPA-7d4cdb)](https://openpolicyagent.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow)](LICENSE)

A local-first container security assessment pipeline that discovers running
Docker workloads, scans their images with Grype, evaluates vulnerability and
runtime posture with OPA/Rego, and exports an interactive HTML dashboard plus
machine-readable JSON.

TinyLlama optionally selects a finding to highlight in the executive summary.
The auditor writes the summary from scanner evidence and Rego policy decisions.

## Why this project

Security teams often receive a flat CVE list without workload context or a
defensible prioritization method. This project connects four concerns:

1. **Runtime context** from Docker inspection.
2. **Vulnerability evidence** from Grype.
3. **Governance decisions** from testable OPA policies.
4. **Human-readable reports** with optional prioritization by a local language model.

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
- Uses TinyLlama through Ollama to highlight a finding in the executive summary.
  If Ollama is unavailable, the summary highlights the highest-ranked finding.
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
- The model receives severity, risk, exploitation, and fix availability for up
  to three top-ranked findings. It selects one to highlight. The auditor writes
  the summary from the original evidence and uses the highest-ranked finding if
  Ollama is unavailable or returns an invalid selection.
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

The integration tests run in GitHub Actions. To run them locally, use a running Linux Docker engine, Grype and OPA on `PATH`, and a current Grype database. The tests pull pinned public images, scope discovery to their own containers, and clean up the containers and temporary tags. The moved-tag test runs Grype against the original image ID. The runtime policy test uses fixed scanner evidence and real Docker and OPA to verify `DENY` with exit code `2` for default Alpine and `ALLOW` with exit code `0` for non-root, read-only Alpine.

```bash
grype db update
OPA_AUDITOR_INTEGRATION=1 python -m unittest discover -s tests -p 'test_*_integration.py' -v
```

In PowerShell, set `$env:OPA_AUDITOR_INTEGRATION = '1'` before running the Python command.

The Ollama integration test also requires a running Ollama server with TinyLlama.
It checks the live summary in both reports and verifies that an unreachable
endpoint preserves the audit evidence, policy decision, and exit code.
On GitHub, run **Ollama integration** from the **Actions** tab using **Run workflow**.

```bash
ollama pull tinyllama
OPA_AUDITOR_OLLAMA_INTEGRATION=1 python -m unittest discover -s tests -p 'test_ollama_integration.py' -v
```

In PowerShell, set `$env:OPA_AUDITOR_OLLAMA_INTEGRATION = '1'` before running the
Python command. Set `OPA_AUDITOR_OLLAMA_URL` if the server uses an address other
than `http://127.0.0.1:11434`.

## Publishing a release

Push a tag in the form `vMAJOR.MINOR.PATCH` that matches the package version in
`pyproject.toml`. The Release packages workflow builds the wheel and source
distribution and smoke-tests the installed wheel against Docker from outside
the checkout. After the smoke test passes, the workflow attaches both files to
the GitHub release. It creates the release with generated notes when needed.
For a test release, use a matching release-candidate version and tag, such as
`0.1.1rc1` and `v0.1.1rc1`. The workflow publishes the candidate as a prerelease.

After publication, the Published wheel smoke tests workflow downloads and
verifies the release wheel, then audits default and hardened Alpine with live
TinyLlama. It uploads the HTML and JSON reports for both runs. To recheck an
existing release, open **Actions → Published wheel smoke tests → Run workflow**
and enter its tag.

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
