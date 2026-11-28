# Architecture
```
 Browser (web/, ES modules) ──HTTP/JSON, Bearer token──► Starlette app (snowfx/api/app.py)
                                                          │  roles: viewer < analyst < admin
                              JobManager (thread pool, progress, cancel, batch)  snowfx/jobs/queue.py
                                                          │ verifies evidence SHA-256 BEFORE every run
                         Engine registry (snowfx/core/engine.py)  ──► engines/*.py (independent modules)
                                                          │
                         Store (snowfx/evidence/store.py): SQLite + write-once evidence files
                           tables: users, sessions, investigations, evidence, custody_events, analyses,
                                   exports, audit_log   (migrations/001_initial.sql)
```
**Engine contract** (`BaseEngine`): `name`, `version`, `default_params`, `input_requirements`, `limitations`;
`execute(ctx)` returns an `AnalysisResult` with exec status, processing time, peak RSS, raw measurements,
findings, artifacts (PNG + legend + scale + parameters + sha256), parameters, evidence hash, and an output hash.
**Finding**: id, status (Anomaly Detected / No Anomaly Detected / Inconclusive / Analysis Failed / Unsupported Input),
observation, interpretation (separate, hedged), measurements, regions, methodology, limitations, reproducibility block.
**Integrity**: originals are copied once, chmod read-only, identified by EV-number + hashes; DB triggers refuse
UPDATE/DELETE on evidence, custody and audit rows; audit rows are hash-chained (each entry hashes the previous);
every analysis stores the evidence hash it ran on and the output hash.
**Deviations from the suggested stack** (build environment had no network): Starlette instead of FastAPI/Pydantic-routes,
SQLite instead of PostgreSQL/SQLAlchemy, thread pool instead of Redis workers, vanilla ES-module UI instead of React/TypeScript.
Migrations are plain versioned SQL applied by the store.
