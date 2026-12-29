# Contributing

Contributions should improve detection behavior, recovery evidence, or reproducibility while keeping the project's limits visible.

## Local checks

Use a separate Python environment. From the repository root:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt -e .
.venv/bin/python -m ruff check .
.venv/bin/python -m ruff format --check .
.venv/bin/python -m pytest
```

The existing GitHub workflow runs these checks on Ubuntu with its documented Python matrix. It also enforces the coverage threshold configured in `pyproject.toml`. Windows and macOS behavior should not be presented as verified without corresponding test evidence.

## Changes and evidence

- Add a focused regression test for a defect or detection boundary.
- Keep test files synthetic and temporary. Never point test or lab code at a live shared folder.
- Preserve published measurements unless you rerun the relevant evaluation and explain the change.
- Treat model, scoring, threshold, and file-format changes as behavior changes that need suitable tests.
- Document false positives, missed cases, and resource limits alongside results.
- Keep the distinction between local unit tests, synthetic demonstrations, and corpus evaluation explicit.

Large research corpora are optional and are not required for ordinary documentation edits or unit checks. Follow [data/README.md](data/README.md) for provenance and the evaluation documentation before attempting a research run.

## Pull requests and issues

Explain the problem, resulting behavior, and exact validation commands. For a defect report, include the commit, Python and operating-system versions, a sanitized command, and a small synthetic reproduction.

Do not attach private documents, real recovery inventories, credentials, webhook URLs, or organizational incident logs to public issues. Use [SECURITY.md](SECURITY.md) for security reports.
