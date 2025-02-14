# BOLA Matrix OpenAPI Auth Tester

> API testers need a fast way to prove whether one customer can read or modify another customer record, not just whether security headers exist. BOLA Matrix reads an OpenAPI 3 JSON spec plus role ownership config, builds a cross-role and anonymous probe plan for path-parameter operations, executes read probes by default (writes only with an explicit flag), scores response similarity against the owner baseline, and emits JSON or Markdown findings for BOLA and auth bypasses.

**Stack:** Cyber Security - Pentesting

**Status:** v0.11.0 development checkpoint (2025-02-14)

## Recent checkpoints
- v0.6.0 (2023-12-26): tighten Add JSON and text response similarity with generic error page detection implementation notes in DEVLOG
- v0.7.0 (2024-04-05): Add JSON and text response similarity with generic error page detection
- v0.8.0 (2024-07-06): Generate deterministic cross-role and anonymous probe plan from spec and config
- v0.9.0 (2025-01-23): Add no-redirect urllib request client with bounded response capture
- v0.10.0 (2025-01-27): record Classify read and write probes against cached owner baselines into findings implementation notes in...
- v0.11.0 (2025-02-14): capture Classify read and write probes against cached owner baselines into findings implementation notes...

## Next milestone
- v0.12.0: Classify read and write probes against cached owner baselines into findings
