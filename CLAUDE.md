# Claude Code Guidelines: lastpass-vault-py

## Project Overview
An unofficial Python wrapper for the LastPass CLI (`lpass`). Wraps `lpass` subprocess calls into a clean Python API.

- `src/lastpass_vault/` — core library
- `tests/` — pytest suite (mocks `lpass` subprocess calls)
- `examples/` — usage examples

## Environment Setup
- Virtual env: `.venv/`
- Install for development: `pip install -e ".[dev]"` (from `.venv`)
- Always use `.venv/bin/python` / `.venv/bin/pytest` or activate the venv first

## Running Tests
```bash
.venv/bin/pytest
```
Run tests before any commit. Tests mock the `lpass` command — do not hit a real `lpass` binary in tests.

## Linting
```bash
.venv/bin/ruff check src/ tests/
.venv/bin/ruff format src/ tests/
```

## Coding Standards
- Python 3.7+ compatible (no walrus operator, no `match`, no `3.8+`-only features unless already present)
- PEP 8 style enforced by `ruff`
- Type hints encouraged; use `typing` module for compatibility (`List`, `Dict`, `Optional`)

## Build & Release
```bash
python -m build
twine upload dist/*
```

## Important Notes
- This project wraps a CLI tool (`lpass`). Keep subprocess handling in `_run_command` — do not scatter `subprocess.run` calls.
- Never log or print passwords or credential values.
- The package is GPL v3 licensed.
