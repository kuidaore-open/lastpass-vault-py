# Contributing to LastPass Vault Py

First off, thank you for considering contributing! It's people like you that make it useful for everyone.

## Code of Conduct

Please be respectful and follow our Code of Conduct in all interactions.

## How Can I Contribute?

### Reporting Bugs
- Use the GitHub Issue Tracker.
- Describe the bug and include reproduction steps.

### Suggesting Enhancements
- Open a GitHub Issue to discuss your idea.

### Pull Requests
1. Fork the repo and create your branch from `main`.
2. Install development dependencies: `pip install -e ".[dev]"`
3. Make sure tests pass: `pytest`
4. Follow PEP 8 style guidelines.
5. Update documentation if necessary.

## Development Setup

We use a virtual environment for development.
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### Running Tests
```bash
pytest
```
