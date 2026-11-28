# Implementation & test status (verified by execution on 2026-11-26)
Suite: **91 automated tests passed** (`python -m pytest -q`, 85 s) on Python 3.13; benchmark executed (`bench/results/RESULTS.md`);
UI exercised end-to-end in headless Chromium (setup, upload, verify, batch analysis, viewer overlay, bit-planes, compare, PDF, self-test,
audit) with zero console errors — that browser run was a manual script, **not** part of the automated suite.

| Area | Status | Notes |
|---|---|---|
| A1 ELA | Implemented, tested | **Weak**: 83% FPR on synthetic clean images (benchmark). Visual aid only. |
| A2 Copy-move | Implemented, tested | SIFT+RANSAC similarity and block-DCT shift voting; rotation/scale via SIFT. **Zernike moments not implemented.** |
| A3 Splicing | Implemented, tested | Blur, Lab colour/illumination, JPEG blocking, edge-boundary cues as separate findings. Noise cue in A6, compression cue in A5/A1. |
| A4 Resampling | Implemented, tested | Gallagher periodicity; global (and tile) spectra. Integer 2x upscales not detectable. |
| A5 Double JPEG | Implemented, tested | Real quantised DCT coefficients, histogram periodicity, grid-offset (cropping) detection. Baseline JPEG only. |
| A6 Noise residual | Implemented, tested | Immerkaer estimator + intensity-regressed outlier regions. |
| A7 CFA | Implemented, tested | Checkerboard modulation of |Laplacian(G)|, data-derived null; phase-shift and resized-patch detection. Validated on synthetic bilinear Bayer data only; reports Inconclusive on JPEG/resized input. |
| A8 Extras | Partly | Entropy, edge density, blur, channel correlation, texture. **Chromatic aberration not implemented** (needs lens calibration). |
| B PRNU | Implemented, tested | Adaptive-Wiener residual (**not** the wavelet denoiser: PyWavelets unavailable), PCE statistic, ≥5 same-size references required, no fingerprint invented, never claims camera identity. No scale/crop search; no model classification. Threshold 60 from literature, not locally validated. |
| C Metadata | Implemented, tested | **ExifTool not installed here → native parser** (fewer tags, no MakerNotes); backend is stated in output. Timeline, GPS plot, timestamp consistency, editing-software and removal indicators, A-vs-B diff, raw export. |
| D Steganography | Implemented, tested | LSB chi-square, WS estimate, bit planes, JSteg-style DCT chi-square, container/trailing/embedded-signature checks, quarantine carving. zsteg/binwalk/foremost wrappers exist but were **not exercised** (tools absent). |
| E File structure | Implemented, tested | JPEG/PNG/TIFF/WebP/BMP/GIF checks. **HEIC/RAW: unsupported** (no decoder). |
| F Comparison lab | Implemented, tested | Synced zoom/pan, alpha overlay, difference blend, coordinate/pixel/region stats (UI); SSIM/PSNR/histograms and ORB+RANSAC registration with recorded matrix (server). |
| G Visualisation | Implemented | Every image is an engine artifact with legend/scale/parameters. DCT-coefficient and frequency-domain views exist only where an engine emits them. |
| H Evidence/custody/audit | Implemented, tested | SHA-256/512, read-only originals, EV numbers, custody + access + export logs, DB triggers + hash-chained audit, verification before every job. |
| Findings framework | Implemented, tested | Five statuses, observation vs interpretation, no combined score. |
| Reports | Implemented, tested | JSON + PDF with images; viewed visually. No signing/encryption of reports. |
| API / auth / jobs | Implemented, tested | Roles, throttle, queue with real progress, cancel, batch. Jobs are in-memory. |
| UI (15 modules) | Implemented, browser-tested manually | Vanilla JS, no React/TS. No accessibility audit beyond labels/focus styles; no mobile testing beyond CSS breakpoints. |
| Benchmark & regression | Implemented, executed | **Synthetic data only**; see docs/validation.md. |
| Docker / Compose | Written, **NOT built or run** | |
| PostgreSQL, Redis, SQLAlchemy, FastAPI, React | **Not used** | Environment had no network; SQLite/Starlette/threads instead. |
| Tiled/streaming for very large images | Partial | Several engines work in tiles; no systematic memory budget; large images load fully. |
| Dependency CVE review, pen-test, TLS | **Not done** | |

## Acceptance criteria honestly assessed
Met: real analysis in all engines; original evidence unchanged and verified; reproducible (deterministic, hash-bound); reports contain stored results;
security/unit/integration tests pass; benchmark from real executions; installation documented; no AI/ML.
**Not fully met**: validation on real-world datasets; Zernike/chromatic aberration/HEIC/RAW; the specified technology stack; Docker verification;
automated UI tests; external-tool integrations beyond ExifTool-absent fallback.

---
## Update 2026-11-28 (remediation pass 1) — read this before trusting the table above
The table above describes the earlier build. Since then: atomic first-admin setup, fully immutable evidence rows,
investigation-level authorization, persisted/recoverable/de-duplicated/bounded jobs, hardened uploads (64 MP budget),
hash re-verification before download/preview/export, persistent login throttling are **implemented**
(details and verification in `security.md`). Their checkers (`tests/hardening/`, wired into `tests/test_hardening.py`)
passed 111/111 **as plain scripts with sandbox stand-ins**; the full pytest suite and real Starlette were **not run**
because the environment had no network. Docker, engine improvements (ELA etc.), real-data validation, report signing and UI changes are **not started**.
