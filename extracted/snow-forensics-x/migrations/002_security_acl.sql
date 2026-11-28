-- SNOW IMAGE FORENSICS X : security hardening (P0)
-- Runs inside one transaction so a failed migration leaves the schema untouched.
BEGIN;

-- A. Atomic first-run setup: the PRIMARY KEY + CHECK(id=1) makes a second initial
--    administrator impossible at the database level, whatever the application does.
CREATE TABLE setup_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  admin_user_id INTEGER NOT NULL REFERENCES users(id),
  completed_utc TEXT NOT NULL
);
-- Existing deployments that already have users are treated as set up.
INSERT INTO setup_state(id, admin_user_id, completed_utc)
  SELECT 1, COALESCE((SELECT MIN(id) FROM users WHERE role='admin'), (SELECT MIN(id) FROM users)),
         strftime('%Y-%m-%dT%H:%M:%S+00:00','now')
  WHERE EXISTS (SELECT 1 FROM users);
CREATE TRIGGER setup_state_no_update BEFORE UPDATE ON setup_state
BEGIN SELECT RAISE(ABORT, 'setup state is immutable'); END;
CREATE TRIGGER setup_state_no_delete BEFORE DELETE ON setup_state
BEGIN SELECT RAISE(ABORT, 'setup state is immutable'); END;

-- B. Evidence rows are fully immutable: ANY update is rejected (the old trigger only
--    covered five columns and left evidence_no, investigation_id, acquired_by, notes open).
DROP TRIGGER evidence_no_update;
CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence
BEGIN SELECT RAISE(ABORT, 'evidence records are immutable'); END;
-- Analysis results and exports are hash-bound records: also write-once.
CREATE TRIGGER analyses_no_update BEFORE UPDATE ON analyses
BEGIN SELECT RAISE(ABORT, 'analysis records are immutable'); END;
CREATE TRIGGER analyses_no_delete BEFORE DELETE ON analyses
BEGIN SELECT RAISE(ABORT, 'analysis records cannot be deleted'); END;
CREATE TRIGGER exports_no_update BEFORE UPDATE ON exports
BEGIN SELECT RAISE(ABORT, 'export records are immutable'); END;
CREATE TRIGGER exports_no_delete BEFORE DELETE ON exports
BEGIN SELECT RAISE(ABORT, 'export records cannot be deleted'); END;
CREATE TRIGGER notes_no_update BEFORE UPDATE ON notes
BEGIN SELECT RAISE(ABORT, 'notes are append-only'); END;
CREATE TRIGGER notes_no_delete BEFORE DELETE ON notes
BEGIN SELECT RAISE(ABORT, 'notes are append-only'); END;
-- Investigations may not be re-pointed or deleted once evidence hangs off them.
CREATE TRIGGER investigations_no_delete BEFORE DELETE ON investigations
BEGIN SELECT RAISE(ABORT, 'investigations cannot be deleted'); END;
CREATE TRIGGER investigations_no_case_change BEFORE UPDATE OF case_number, created_by, created_utc ON investigations
BEGIN SELECT RAISE(ABORT, 'investigation identity is immutable'); END;

-- C. Investigation-level access control.
CREATE TABLE investigation_members (
  investigation_id INTEGER NOT NULL REFERENCES investigations(id),
  user_id INTEGER NOT NULL REFERENCES users(id),
  access TEXT NOT NULL CHECK (access IN ('read','write','owner')),
  granted_by INTEGER NOT NULL REFERENCES users(id),
  granted_utc TEXT NOT NULL,
  PRIMARY KEY (investigation_id, user_id)
);
-- Backfill: creators own their investigations. Nobody else is granted access implicitly
-- (administrators always have access through their role).
INSERT INTO investigation_members(investigation_id, user_id, access, granted_by, granted_utc)
  SELECT id, created_by, 'owner', created_by, created_utc FROM investigations;

-- E. Authentication: persistent throttling, account disable, session revocation metadata.
CREATE TABLE login_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username_key TEXT NOT NULL,
  ip TEXT NOT NULL,
  ts_epoch REAL NOT NULL
);
CREATE INDEX idx_login_attempts_user ON login_attempts(username_key, ts_epoch);
CREATE INDEX idx_login_attempts_ip ON login_attempts(ip, ts_epoch);
ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN last_seen_utc TEXT;

-- Jobs: persisted state machine (the 001 table was never used and its CHECK did not match the code).
DROP TABLE jobs;
CREATE TABLE jobs (
  id TEXT PRIMARY KEY,
  evidence_id INTEGER NOT NULL REFERENCES evidence(id),
  investigation_id INTEGER NOT NULL REFERENCES investigations(id),
  engine TEXT NOT NULL,
  params_json TEXT NOT NULL,
  dedupe_key TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('queued','running','completed','failed','cancelled','unsupported','interrupted')),
  progress REAL NOT NULL DEFAULT 0,
  message TEXT NOT NULL DEFAULT '',
  error TEXT,
  analysis_id INTEGER REFERENCES analyses(id),
  submitted_by INTEGER NOT NULL REFERENCES users(id),
  attempts INTEGER NOT NULL DEFAULT 0,
  created_utc TEXT NOT NULL,
  updated_utc TEXT NOT NULL
);
-- Prevents duplicate execution of an identical live job, even across processes.
CREATE UNIQUE INDEX idx_jobs_live_dedupe ON jobs(dedupe_key) WHERE state IN ('queued','running');
CREATE INDEX idx_jobs_state ON jobs(state);

INSERT INTO schema_version VALUES (2);
COMMIT;
