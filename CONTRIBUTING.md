# Contributing

Use Python 3.12 or newer and install `.[dev]` in a virtual environment. Run `python -m pytest -q` and `python -m ruff check .` before submitting a change.

Add focused tests for matching rules, format changes and recovery behavior. Use synthetic data and mocked providers; tests must not send real transactions or depend on a live API.

If the public document or bundle verification functions change, regenerate `verifier/verify.py` with `python scripts/sync_verifier.py` and run the standalone-verifier tests.

Keep private state in the app-data directory. Never commit an unlocked database, private signing key, backup, password or API token. Public certificate fixtures are acceptable when explicitly synthetic.

For feature work, describe the user-facing behavior and acceptance checks in an issue or pull request. Consult `docs/ROADMAP.md` to avoid mixing unrelated features into one change.
