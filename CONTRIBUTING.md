# Contributing

Create a focused branch, add tests for behavioral changes, and keep security
facts deterministic. Language-model output must never alter evidence, scores,
fixed versions, or OPA decisions.

Before opening a pull request, run:

```bash
python -m unittest discover -s tests -v
python -m compileall -q src tests
opa fmt --fail src/container_opa_auditor/policies
opa test src/container_opa_auditor/policies -v
```
