# BOLA Matrix OpenAPI Auth Tester

API testers need a fast way to prove whether one customer can read or modify another customer record, not just whether security headers exist. BOLA Matrix reads an OpenAPI 3 JSON spec plus role ownership config, builds a cross-role and anonymous probe plan for path-parameter operations, executes read probes by default (writes only with an explicit flag), scores response similarity against the owner baseline, and emits JSON or Markdown findings for BOLA and auth bypasses.

**Stack:** Cyber Security - Pentesting  
**Edition:** Public  
**Maintainer:** Alpha Insiders

## Features
- OpenAPI 3 JSON parser with local $ref resolution, path-level parameter inheritance and server variable defaults
- Role ownership matrix generating deterministic cross-role and anonymous probes with auth headers never written into reports
- Safe-by-default GET execution through a no-redirect urllib client, optional write probes, baseline caching and similarity scoring
- Generic login/error page heuristics, severity-ranked JSON and escaped Markdown reports, CLI list/plan/scan commands and local HTTP test suite

## Quick start
```bash
List operations: python bola_matrix.py list --spec fixtures/shop-openapi.json. Dry-run probes: python bola_matrix.py plan --spec fixtures/shop-openapi.json --config fixtures/roles.json. Run tests against a local fixture API: python bola_matrix.py scan --spec fixtures/shop-openapi.json --config fixtures/roles.json --base-url http://127.0.0.1:8080 --report report.json --markdown report.md. Add --include-writes only for APIs you intend to mutate. Run unit and integration tests with python -m unittest discover -s tests -v.
```

## Project layout
- `CHANGELOG.md`
- `LICENSE`
- `README.md`
- `VERSION`
- `bola_matrix.py`
- `bolamatrix/__init__.py`
- `bolamatrix/config.py`
- `bolamatrix/report.py`
- `bolamatrix/scanner.py`
- `bolamatrix/similarity.py`
- `bolamatrix/spec.py`
- `docs/DEVLOG.md`
- `fixtures/roles.json`
- `fixtures/shop-openapi.json`
- `tests/test_bola.py`

## Versioning
This repository follows a versioned commit timeline: each commit in the history records a concrete milestone, starting from 0.1.0 up to v1.0.0. See `CHANGELOG.md` for the full release timeline.

## License
MIT © 2026 Alpha Insiders
