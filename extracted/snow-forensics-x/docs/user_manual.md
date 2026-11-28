# User manual (short)
**Roles** viewer (read), analyst (upload/analyse/report), admin (+create users, Settings).
**Evidence** originals are never modified; "Original" downloads exact bytes (logged). **Verify** recomputes both hashes and logs the result.
**Labs** choose evidence, tick engines, edit parameters (defaults are documented per engine), *Run analysis*. Every engine lists its limitations.
**Reading a finding** Observation = what was measured. Interpretation = hedged possibilities. Open *Measurements* for raw numbers, methodology
and reproducibility (engine version, parameters, evidence hash). Anomaly ≠ forgery; No Anomaly ≠ authentic; Inconclusive = not informative.
**Viewer** wheel zoom, drag pan, Shift+drag region statistics, overlays from stored findings. **Camera lab** needs ≥5 same-resolution reference
images from the candidate camera; otherwise nothing is computed. **Comparison lab** choose B at the top, A in the engine panel for stored measurements.
**Reports** PDF/JSON for the active investigation; analyst notes are included verbatim; exports are hashed and audit-logged.
