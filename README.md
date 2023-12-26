# BOLA Matrix OpenAPI Auth Tester

> API testers need a fast way to prove whether one customer can read or modify another customer record, not just whether security headers exist. BOLA Matrix reads an OpenAPI 3 JSON spec plus role ownership config, builds a cross-role and anonymous probe plan for path-parameter operations, executes read probes by default (writes only with an explicit flag), scores response similarity against the owner baseline, and emits JSON or Markdown findings for BOLA and auth bypasses.

**Stack:** Cyber Security - Pentesting

**Status:** v0.6.0 development checkpoint (2023-12-26)

## Recent checkpoints
- v0.1.0 (2019-11-05): Create OpenAPI JSON loader with validation and local reference resolution
- v0.2.0 (2019-11-08): outline Extract secured and public operations with resolved path parameters implementation notes in DEVLOG
- v0.3.0 (2019-11-14): clarify Extract secured and public operations with resolved path parameters implementation notes in DEVLOG
- v0.4.0 (2022-07-19): Extract secured and public operations with resolved path parameters
- v0.5.0 (2023-12-24): Add role ownership config with header and resource validation
- v0.6.0 (2023-12-26): tighten Add JSON and text response similarity with generic error page detection implementation notes in DEVLOG

## Next milestone
- v0.7.0: Add JSON and text response similarity with generic error page detection
