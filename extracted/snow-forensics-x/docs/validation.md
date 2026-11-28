# Validation & benchmarking
Run: `python bench/run_benchmark.py` → `bench/results/results.json` + `RESULTS.md` (each detector in its own process; metrics and
memory come from executed runs). `--update-baseline` rewrites `bench/baseline.json`, which `tests/test_regression.py` enforces.
**What exists**: a deterministic *synthetic* dataset (12 positives + 12 negatives per detector, ground truth in
`ground_truth.json`) covering clean, copy-move (plain/scaled/rotated), splice, local noise, local blur, mixed-quality JPEG paste,
double JPEG, resampling, CFA splice, LSB embedding, corrupted/truncated/trailing-data/extension-mismatch files, metadata edits,
and same/different sensor for PRNU. **What it cannot tell you**: real-world accuracy. Engine thresholds were chosen before this
benchmark, but the unit tests use the same image generator family, so the numbers are optimistic. Sample sizes are tiny
(see Wilson 95% intervals). Known weak result: **ELA has a high false-positive rate** (see RESULTS.md) — use it as a visual aid only.
**Real datasets to acquire and evaluate (not bundled; check each licence/terms at the source)**: CASIA v2 and Columbia Uncompressed
(splicing), CoMoFoD (copy-move), RAISE (uncompressed originals for building manipulations), Dresden Image Database (PRNU/camera
identification), BOSSbase (steganalysis). Put images + a ground-truth JSON in the same schema as `bench/datasets.py` and extend
`run_benchmark.py`. Until that is done, do not quote accuracy figures for real casework.
