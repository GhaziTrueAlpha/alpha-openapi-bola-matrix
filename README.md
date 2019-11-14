# BOLA Matrix OpenAPI Auth Tester

> API testers need a fast way to prove whether one customer can read or modify another customer record, not just whether security headers exist. BOLA Matrix reads an OpenAPI 3 JSON spec plus role ownership config, builds a cross-role and anonymous probe plan for path-parameter operations, executes read probes by default (writes only with an explicit flag), scores response similarity against the owner baseline, and emits JSON or Markdown findings for BOLA and auth bypasses.

**Stack:** Cyber Security - Pentesting

**Status:** v0.3.0 development checkpoint (2019-11-14)

## Recent checkpoints
- v0.1.0 (2019-11-05): Create OpenAPI JSON loader with validation and local reference resolution
- v0.2.0 (2019-11-08): outline Extract secured and public operations with resolved path parameters implementation notes in DEVLOG
- v0.3.0 (2019-11-14): clarify Extract secured and public operations with resolved path parameters implementation notes in DEVLOG

## Next milestone
- v0.4.0: Extract secured and public operations with resolved path parameters
