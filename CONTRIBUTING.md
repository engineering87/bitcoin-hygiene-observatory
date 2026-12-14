# Contributing

Thank you for helping build a shared reference for Bitcoin key hygiene.

## Ground rules

- Read [ETHICS.md](ETHICS.md). Contributions that add key recovery, digest computation, or fund movement are out of scope.
- The package has no runtime dependencies. Keep it that way unless a dependency removes substantial risk or complexity, and discuss it in an issue first.
- Every number in a report must be reproducible from the code and a node.

## Development setup

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
pre-commit install
pytest --cov
ruff check .
ruff format --check .
mypy
```

The test suite includes property-based fuzzing of the parsers (Hypothesis) and a 90% coverage gate. `scripts/capture_fixtures.py` stores real mainnet blocks from your node under `tests/fixtures/mainnet/`; the fixture tests run whenever such files exist.

## Adding a rule

1. Open an issue that describes the weakness, its impact, and published references.
2. Add the rule to `CATALOG` in `src/bho/rules.py` with the next free identifier in its category (`NR`, `SIG`, `KEY`, `QX`).
3. Implement the evaluation as a deterministic query over the database. If the rule needs new facts, extend `extract.py` and the schema, and bump `SCHEMA_VERSION`.
4. Add tests with synthetic fixtures built with `tests/chainkit.py`, including at least one negative case.
5. Document the rule in `docs/rules.md`, including known false positives and blind spots.
6. Never change the meaning of an existing rule identifier. Deprecate it and add a new one instead.

## Style

- Code: ruff with the configuration in `pyproject.toml`, type hints on public functions.
- Documentation: English, declarative voice, no contractions.
- Commits: [Conventional Commits](https://www.conventionalcommits.org/), imperative subject of at most 72 characters.
