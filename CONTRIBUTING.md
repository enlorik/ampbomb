# Contributing

1. Fork and branch off `main`.
2. Run `pip install -e ".[dev]"` to get a dev environment.
3. Make your change, add tests under `tests/`, and add fixtures under `testdata/` if you're touching a check.
4. Run `pytest tests/ -v && ruff check ampbomb/` before opening a PR.
5. Open a PR against `main` using the PR template.

Commit messages should be short, imperative, and describe the change (e.g. `fix: ...`, `feat: ...`).

If you're adding or changing a check under `ampbomb/checks/`, remember findings are heuristic —
flag them with an honest confidence tier rather than a bare "vulnerable" verdict.
