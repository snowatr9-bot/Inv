# Security
Implemented and covered by tests (`tests/test_security.py`, `tests/test_api.py`):
bearer-token sessions with expiry/logout; PBKDF2 password hashing (≥200k iterations), ≥10-char passwords; login throttle
(5 failures / 5 min → 429); role checks on every route; one-shot first-run admin setup; upload size limit enforced while streaming;
signature/extension validation; temp-file cleanup; stored-name sanitisation (no path traversal); artifact/export name allow-lists;
no internal paths in API responses or exported reports; clients cannot supply filesystem paths to engines (evidence IDs are resolved
and hash-verified server-side); decompression-bomb rejection; subprocesses use argument lists, `shell=False`, timeouts, no stdin;
embedded archives are listed, never extracted; carved bytes go to a 0600 quarantine and are never executed;
security headers (CSP, nosniff, frame deny, no-store); UI builds DOM with textContent only (no innerHTML).
**Not done / caveats**: no TLS (use a reverse proxy; bind to localhost by default); in-memory login throttle and job list (lost on restart);
no CPU/memory rlimits per engine (only subprocess timeouts); no formal dependency CVE scan (no network); sessions are bearer tokens in
sessionStorage (XSS would expose them; CSP mitigates); not penetration-tested.
**Legal**: integrity controls are application-level; this is not a certified chain-of-custody system and no admissibility is claimed.

---
## Remediation pass 1 (2026-11-28) — what changed and how it was verified

| ID | Issue found | Fix | Verified by |
|---|---|---|---|
| P0 | First-admin setup was check-then-insert (`user_count()==0` then `create_user`): concurrent requests could create several admins | `Store.setup_first_admin` runs under `BEGIN IMMEDIATE`; table `setup_state` (PK `id=1` + CHECK) makes a second initial admin impossible at DB level | `tests/hardening/check_store.py` (8 racing threads → exactly 1 winner; raw-SQL second row rejected) |
| P0 | Evidence immutability trigger covered only 5 columns (`evidence_no`, `investigation_id`, `acquired_by`, `notes` were editable) | Any `UPDATE` on `evidence` is rejected; `analyses`, `exports`, `notes` are write-once; investigations cannot be deleted or re-identified | `check_store.py` (each column, seeded rows so row-level triggers fire) |
| P0 | No authorization beyond role: any user could list/read every investigation, evidence item, analysis, report and job | Table `investigation_members` (read/write/owner); admins see all; viewer role stays read-only; denials audited as `authz.denied`; "missing" and "forbidden" both return 404 (no existence oracle) | `check_store.py`, `check_api.py` (cross-investigation reads, uploads, jobs, analyses, reports, exports) |
| P0 | Jobs listable/cancellable by anyone; jobs lived only in memory | Jobs persisted in SQLite, scoped to investigation; cancel requires submitter or owner/admin; access re-checked when the job actually runs | `check_queue.py`, `check_api.py` |
| P1 | Upload accepted unknown signatures if the extension looked right; no extension↔format match; 2-byte `BM` BMP sniff; pixel budget 120 MP (Pillow only errors at 2×) | `snowfx/security/upload.py`: signature + extension + parsed-format agreement, pixel/frame/metadata budgets checked from the header before decoding, truncation/malformed rejection, HEIC refused explicitly; budget now 64 MP (`SNOWFX_MAX_PIXELS`) | `check_upload.py` (crafted bomb header, spoofed extension, polyglot text, truncation) |
| P1 | Hash verified for analyses but not for download, preview, report export | `Store.assert_intact` (SHA-256+SHA-512+size) before raw download and preview; report generation re-verifies every evidence file; exports re-hashed on download; failures recorded as `INTEGRITY_FAILURE` custody events | `check_api.py` (tampered file → download/report/analysis refused) |
| P1 | Login throttle in process memory (lost on restart, per ip+user only) | Persisted in SQLite; per (ip,user) 5/15 min **and** per username 15/15 min; `Retry-After` header; session idle timeout 2 h; disabled accounts rejected | `check_store.py`, `check_api.py` |
| P1 | Report/analysis/artifact/export endpoints served to any logged-in user; audit log readable by all | ACL on each; `/api/audit` admin-only (`/api/audit/verify` stays available) | `check_api.py` |
| P2 | Raw exception text leaked (`create_user`, job errors with paths); non-integer query params caused 500 | Generic client errors, detail kept in audit/server log; integer params validated (400) | `check_api.py` |
| P2 | `pydantic` imported but missing from `requirements.txt` | Added (range; **pin once installable**) | file diff |
| P2 | Headers | Added `base-uri 'none'`, `form-action`, `object-src 'none'`, Permissions-Policy, COOP; HSTS when `SNOWFX_BEHIND_TLS=1` | header table only — **not executed** (see limits) |

### Verification limits for this pass (be aware)
* The sandbox used had **no network**: `pytest`, `starlette`, `uvicorn`, `python-multipart` and `pydantic` could not be installed.
  The 111 checks above ran as plain-Python scripts, with API handlers called through fake request objects and
  **sandbox-only stand-ins** for `starlette` and `pydantic` (kept outside the repo). Real Starlette routing, ASGI
  multipart parsing, response headers and middleware were **not** exercised, and the pre-existing 91-test suite was **not** re-run.
* Not yet done in this pass: TLS deployment doc, dependency CVE audit, Docker build, frontend changes
  (the UI does not yet expose membership management, and shows 404 for audit to non-admins), report signing.
