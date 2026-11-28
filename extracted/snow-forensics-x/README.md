# SNOW IMAGE FORENSICS X

Traditional (no AI/ML) digital-image forensic workstation: evidence store with hash verification and a
tamper-evident audit log, 12 forensic engines, background analysis queue, web UI, JSON/PDF reports,
and a benchmark/regression framework. **Read `docs/STATUS.md` first**: it lists exactly what is implemented,
tested, and what is *not*.

## Quick start on your own device (local only)
* **macOS / Linux:** `./run.sh`  **Windows:** double-click `run.bat`. First run installs dependencies (internet needed once), then
  opens http://127.0.0.1:8000. Everything stays on this machine (`./snowfx-data`); the server listens on 127.0.0.1 only.
* **Docker (optional):** `docker compose -f docker/docker-compose.yml up --build -d` (also bound to 127.0.0.1). **Not yet built or run by the author.**
* Backup: stop the app and copy `snowfx-data/` (or `docker run --rm -v snowfx_snowfx-data:/d -v "$PWD":/b alpine tar czf /b/snow-backup.tgz -C /d .`).

## Install (tested path: local Python)
```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt        # pinned; Python 3.13 was used for all testing
python -m pytest -q                        # ~2 min (includes the full benchmark regression)
python -m snowfx --data ./snowfx-data --port 8000
```
Open http://127.0.0.1:8000 → first visit asks you to create the administrator account.
Optional external tools (auto-detected, never required): `exiftool`, `binwalk`, `zsteg`, `foremost`.
Docker files are in `docker/` but were **not built or run** in the development session.

## Use
1. *Investigations* → create a case. 2. *Evidence* → drag-and-drop images (hashed SHA-256/512, stored read-only).
3. Analysis labs → select evidence (multi-select = batch), run, watch real progress, cancel if needed.
4. *Report Generator* → PDF/JSON. 5. *Audit Log* → verify the hash chain.
Interpretation rules: a finding is an **observation** with a measurement; interpretations are hedged and separate.
"No Anomaly Detected" never means "authentic". No authenticity score exists anywhere.

## Layout
`snowfx/core` engine contract + models · `snowfx/engines` detectors · `snowfx/evidence` store/audit/custody ·
`snowfx/jobs` queue · `snowfx/api` HTTP API · `snowfx/reports` PDF/JSON · `web/` UI (no build step) ·
`migrations/` SQL schema · `bench/` benchmark · `tests/` · `docs/` · `examples/`
