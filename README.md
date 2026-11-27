# BOLA Matrix OpenAPI Auth Tester

> API testers need a fast way to prove whether one customer can read or modify another customer record, not just whether security headers exist. BOLA Matrix reads an OpenAPI 3 JSON spec plus role ownership config, builds a cross-role and anonymous probe plan for path-parameter operations, executes read probes by default (writes only with an explicit flag), scores response similarity against the owner baseline, and emits JSON or Markdown findings for BOLA and auth bypasses.

**Stack:** Cyber Security - Pentesting

**Status:** v0.19.0 development checkpoint (2026-11-27)

## Recent checkpoints
- v0.14.0 (2025-09-25): outline Add CLI commands and sample shop API and role fixtures implementation notes in DEVLOG
- v0.15.0 (2026-09-07): Add CLI commands and sample shop API and role fixtures
- v0.16.0 (2026-09-12): prepare Add unit tests for spec parsing, config validation, similarity and plan generation implementation...
- v0.17.0 (2026-10-22): Add unit tests for spec parsing, config validation, similarity and plan generation
- v0.18.0 (2026-11-17): Add local API integration and CLI tests for BOLA, auth bypass and review paths
- v0.19.0 (2026-11-27): refine Harden OpenAPI ref, server and parameter validation plus Markdown escaping tests implementation...

## Next milestone
- v1.0.0: Harden OpenAPI ref, server and parameter validation plus Markdown escaping tests
