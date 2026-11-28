-- SNOW IMAGE FORENSICS X : initial schema
CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  pw_salt BLOB NOT NULL,
  pw_hash BLOB NOT NULL,
  pw_iter INTEGER NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin','analyst','viewer')),
  created_utc TEXT NOT NULL
);
CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  created_utc TEXT NOT NULL,
  expires_utc TEXT NOT NULL
);
CREATE TABLE investigations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_number TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  created_by INTEGER NOT NULL REFERENCES users(id),
  created_utc TEXT NOT NULL
);
CREATE TABLE evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_no TEXT NOT NULL UNIQUE,
  investigation_id INTEGER NOT NULL REFERENCES investigations(id),
  original_name TEXT NOT NULL,
  stored_rel_path TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  sha512 TEXT NOT NULL,
  acquired_utc TEXT NOT NULL,
  acquired_by INTEGER NOT NULL REFERENCES users(id),
  notes TEXT NOT NULL DEFAULT ''
);
-- Evidence rows are immutable once written.
CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence
  WHEN OLD.sha256 != NEW.sha256 OR OLD.sha512 != NEW.sha512
    OR OLD.stored_rel_path != NEW.stored_rel_path OR OLD.size_bytes != NEW.size_bytes
    OR OLD.acquired_utc != NEW.acquired_utc OR OLD.original_name != NEW.original_name
BEGIN SELECT RAISE(ABORT, 'evidence records are immutable'); END;
CREATE TRIGGER evidence_no_delete BEFORE DELETE ON evidence
BEGIN SELECT RAISE(ABORT, 'evidence records cannot be deleted'); END;

CREATE TABLE analyses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_id INTEGER NOT NULL REFERENCES evidence(id),
  engine TEXT NOT NULL,
  engine_version TEXT NOT NULL,
  status TEXT NOT NULL,
  params_json TEXT NOT NULL,
  evidence_sha256 TEXT NOT NULL,
  output_sha256 TEXT NOT NULL,
  result_rel_path TEXT NOT NULL,
  analyst_id INTEGER NOT NULL REFERENCES users(id),
  started_utc TEXT NOT NULL,
  finished_utc TEXT NOT NULL,
  seconds REAL NOT NULL
);
CREATE TABLE jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_id INTEGER NOT NULL REFERENCES evidence(id),
  engine TEXT NOT NULL,
  params_json TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('queued','running','done','failed','cancelled')),
  progress REAL NOT NULL DEFAULT 0,
  message TEXT NOT NULL DEFAULT '',
  analysis_id INTEGER REFERENCES analyses(id),
  submitted_by INTEGER NOT NULL REFERENCES users(id),
  created_utc TEXT NOT NULL,
  updated_utc TEXT NOT NULL
);
CREATE TABLE custody_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_id INTEGER NOT NULL REFERENCES evidence(id),
  event_type TEXT NOT NULL,
  actor_id INTEGER NOT NULL REFERENCES users(id),
  detail TEXT NOT NULL,
  ts_utc TEXT NOT NULL
);
CREATE TABLE exports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  investigation_id INTEGER NOT NULL REFERENCES investigations(id),
  kind TEXT NOT NULL,
  rel_path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  actor_id INTEGER NOT NULL REFERENCES users(id),
  ts_utc TEXT NOT NULL
);
CREATE TABLE audit_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_utc TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL
);
-- Audit log is append-only at the database layer.
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER custody_no_update BEFORE UPDATE ON custody_events
BEGIN SELECT RAISE(ABORT, 'custody events are append-only'); END;
CREATE TRIGGER custody_no_delete BEFORE DELETE ON custody_events
BEGIN SELECT RAISE(ABORT, 'custody events are append-only'); END;
CREATE TABLE notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_id INTEGER NOT NULL REFERENCES evidence(id),
  author_id INTEGER NOT NULL REFERENCES users(id),
  body TEXT NOT NULL,
  ts_utc TEXT NOT NULL
);
CREATE TABLE schema_version (version INTEGER NOT NULL);
INSERT INTO schema_version VALUES (1);
