# API (all under /api, JSON, `Authorization: Bearer <token>` except status/setup/login)
GET `/status` · POST `/setup` (first run only) · POST `/login` · POST `/logout` · GET `/me` · POST `/users` (admin)
GET/POST `/investigations` · GET `/evidence?investigation_id=&q=` · POST `/evidence/upload` (multipart: file, investigation_id, notes)
GET `/evidence/{id}` · POST `/evidence/{id}/verify` · GET `/evidence/{id}/custody` · GET `/evidence/{id}/preview[?raw=1]`
GET `/engines` · POST `/jobs/submit` `{engines|engine, evidence_ids|evidence_id, params}` · GET `/jobs` · POST `/jobs/{id}/cancel`
Special params resolved server-side: `other_evidence_id` (compare), `reference_evidence_ids` (prnu).
GET `/analyses?evidence_id=` · GET `/analyses/{id}` (full result JSON) · GET `/analyses/{id}/artifact/{name}.png`
POST `/reports` `{investigation_id, kind: pdf|json, notes}` · GET `/exports` · GET `/exports/{name}`
GET `/audit?q=&limit=` · GET `/audit/verify` · GET `/diagnostics` · POST `/diagnostics/selftest`
Errors: `{"error": "..."}` with 400/401/403/404/409/413/415/422/429.
