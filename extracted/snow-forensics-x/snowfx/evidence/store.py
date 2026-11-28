"""Evidence management: hashing, preservation, custody, tamper-evident audit.

IMPORTANT SCOPE NOTE: these are *application-level* integrity controls
(SHA-256/512 verification, write-once storage, hash-chained audit log). They are
not a legally certified chain-of-custody procedure.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

MIGRATIONS_DIR = Path(__file__).resolve().parents[2] / "migrations"
GENESIS = "0" * 64
PBKDF2_ITER = 240_000
SESSION_HOURS = 8


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def hash_file(path: str) -> tuple[str, str, int]:
    h256, h512, n = hashlib.sha256(), hashlib.sha512(), 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h256.update(chunk); h512.update(chunk); n += len(chunk)
    return h256.hexdigest(), h512.hexdigest(), n


class IntegrityError(Exception):
    pass


class AuthError(Exception):
    pass


class SetupDone(Exception):
    """First-run setup was already completed (raised on the loser of a setup race)."""


class Forbidden(Exception):
    """Authenticated user lacks access to the requested investigation/evidence."""


class Throttled(Exception):
    def __init__(self, retry_after: int):
        super().__init__("too many failed logins"); self.retry_after = retry_after


ACCESS_RANK = {"read": 0, "write": 1, "owner": 2}
# Login throttling: per (ip, username) and per username globally (defeats IP rotation).
THROTTLE_WINDOW_S = 900
THROTTLE_PER_IP_USER = 5
THROTTLE_PER_USER = 15
SESSION_IDLE_HOURS = 2


class Store:
    def __init__(self, root: str, max_upload_bytes: int = 512 * 1024 * 1024):
        self.root = Path(root).resolve()
        self.evidence_dir = self.root / "evidence"
        self.analysis_dir = self.root / "analysis"
        self.export_dir = self.root / "exports"
        for d in (self.evidence_dir, self.analysis_dir, self.export_dir):
            d.mkdir(parents=True, exist_ok=True)
        self.max_upload_bytes = max_upload_bytes
        self.db_path = self.root / "snowfx.db"
        self._lock = threading.RLock()
        self._migrate()

    # ------------------------------------------------------------ database
    @contextmanager
    def conn(self):
        with self._lock:
            c = sqlite3.connect(self.db_path, timeout=30)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA journal_mode=WAL")
            try:
                yield c
                c.commit()
            except Exception:
                c.rollback()
                raise
            finally:
                c.close()

    def _migrate(self) -> None:
        with self.conn() as c:
            have = {r[0] for r in c.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            current = 0
            if "schema_version" in have:
                current = c.execute("SELECT MAX(version) FROM schema_version").fetchone()[0] or 0
            for f in sorted(MIGRATIONS_DIR.glob("*.sql")):
                ver = int(f.name.split("_")[0])
                if ver > current:
                    c.executescript(f.read_text())     # each script is transactional and records its own version

    # --------------------------------------------------------------- audit
    @staticmethod
    def _entry_hash(prev: str, ts: str, actor: str, action: str, detail: str) -> str:
        return hashlib.sha256("\x1f".join([prev, ts, actor, action, detail]).encode()).hexdigest()

    def audit(self, actor: str, action: str, detail: dict | str = "") -> None:
        d = detail if isinstance(detail, str) else json.dumps(detail, sort_keys=True)
        with self.conn() as c:
            row = c.execute("SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row[0] if row else GENESIS
            ts = utcnow()
            c.execute("INSERT INTO audit_log(ts_utc,actor,action,detail,prev_hash,entry_hash) "
                      "VALUES (?,?,?,?,?,?)",
                      (ts, actor, action, d, prev, self._entry_hash(prev, ts, actor, action, d)))

    def verify_audit_chain(self) -> dict:
        with self.conn() as c:
            rows = c.execute("SELECT * FROM audit_log ORDER BY seq").fetchall()
        prev = GENESIS
        for r in rows:
            if r["prev_hash"] != prev or r["entry_hash"] != self._entry_hash(
                    r["prev_hash"], r["ts_utc"], r["actor"], r["action"], r["detail"]):
                return {"ok": False, "entries": len(rows), "first_bad_seq": r["seq"]}
            prev = r["entry_hash"]
        return {"ok": True, "entries": len(rows), "head": prev}

    def audit_entries(self, limit: int = 500, q: str = "") -> list[dict]:
        with self.conn() as c:
            if q:
                like = f"%{q}%"
                rows = c.execute("SELECT * FROM audit_log WHERE action LIKE ? OR actor LIKE ? "
                                 "OR detail LIKE ? ORDER BY seq DESC LIMIT ?",
                                 (like, like, like, limit)).fetchall()
            else:
                rows = c.execute("SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ---------------------------------------------------------------- users
    @staticmethod
    def _pw(password: str, salt: bytes, it: int) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, it)

    def create_user(self, username: str, password: str, role: str = "analyst") -> int:
        self._validate_credentials(username, password)
        salt = secrets.token_bytes(16)
        with self.conn() as c:
            cur = c.execute("INSERT INTO users(username,pw_salt,pw_hash,pw_iter,role,created_utc) "
                            "VALUES (?,?,?,?,?,?)",
                            (username, salt, self._pw(password, salt, PBKDF2_ITER),
                             PBKDF2_ITER, role, utcnow()))
            uid = cur.lastrowid
        self.audit("system", "user.create", {"username": username, "role": role})
        return uid

    def setup_first_admin(self, username: str, password: str) -> int:
        """Create the one-and-only initial administrator atomically.

        BEGIN IMMEDIATE takes the database write lock before the check, and the
        setup_state PRIMARY KEY (id=1) guarantees a single winner even across processes.
        The loser gets SetupDone and creates nothing."""
        self._validate_credentials(username, password)
        salt = secrets.token_bytes(16)
        pw = self._pw(password, salt, PBKDF2_ITER)       # slow hash computed outside the write lock
        with self.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                if c.execute("SELECT 1 FROM setup_state").fetchone() or c.execute("SELECT 1 FROM users").fetchone():
                    raise SetupDone("setup already completed")
                cur = c.execute("INSERT INTO users(username,pw_salt,pw_hash,pw_iter,role,created_utc) "
                                "VALUES (?,?,?,?,'admin',?)", (username, salt, pw, PBKDF2_ITER, utcnow()))
                uid = cur.lastrowid
                c.execute("INSERT INTO setup_state(id,admin_user_id,completed_utc) VALUES (1,?,?)", (uid, utcnow()))
            except sqlite3.IntegrityError as e:
                raise SetupDone("setup already completed") from e
        self.audit("system", "setup.first_admin", {"username": username})
        return uid

    @staticmethod
    def _validate_credentials(username: str, password: str) -> None:
        if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", username):
            raise ValueError("username must be 3-64 chars of letters, digits, _ . -")
        if not isinstance(password, str) or len(password) < 10 or len(password) > 256:
            raise ValueError("password must be 10-256 characters")

    def needs_setup(self) -> bool:
        with self.conn() as c:
            return c.execute("SELECT 1 FROM setup_state").fetchone() is None

    def throttle_check(self, username: str, ip: str) -> None:
        """Raise Throttled when recent failures (persisted in SQLite, survive restarts) exceed limits."""
        now = time.time(); since = now - THROTTLE_WINDOW_S; ukey = username.lower()[:64]
        with self.conn() as c:
            c.execute("DELETE FROM login_attempts WHERE ts_epoch < ?", (since,))
            n_pair = c.execute("SELECT COUNT(*), MIN(ts_epoch) FROM login_attempts WHERE username_key=? AND ip=?",
                               (ukey, ip)).fetchone()
            n_user = c.execute("SELECT COUNT(*), MIN(ts_epoch) FROM login_attempts WHERE username_key=?",
                               (ukey,)).fetchone()
        for n, oldest, limit in ((n_pair[0], n_pair[1], THROTTLE_PER_IP_USER), (n_user[0], n_user[1], THROTTLE_PER_USER)):
            if n >= limit:
                raise Throttled(max(1, int(oldest + THROTTLE_WINDOW_S - now)))

    def throttle_fail(self, username: str, ip: str) -> None:
        with self.conn() as c:
            c.execute("INSERT INTO login_attempts(username_key,ip,ts_epoch) VALUES (?,?,?)",
                      (username.lower()[:64], ip, time.time()))

    def throttle_clear(self, username: str, ip: str) -> None:
        with self.conn() as c:
            c.execute("DELETE FROM login_attempts WHERE username_key=? AND ip=?", (username.lower()[:64], ip))

    def revoke_user_sessions(self, user_id: int) -> int:
        with self.conn() as c:
            return c.execute("DELETE FROM sessions WHERE user_id=?", (user_id,)).rowcount

    def login(self, username: str, password: str) -> str:
        with self.conn() as c:
            u = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if u is None or u["disabled"]:
            self._pw(password, b"\x00" * 16, PBKDF2_ITER)   # equalise timing for unknown/disabled accounts
            self.audit(username[:64], "auth.login_failed", "unknown or disabled user")
            raise AuthError("invalid credentials")
        if not hmac.compare_digest(self._pw(password, u["pw_salt"], u["pw_iter"]), u["pw_hash"]):
            self.audit(username, "auth.login_failed", "bad password")
            raise AuthError("invalid credentials")
        token = secrets.token_urlsafe(32)
        exp = (datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)).isoformat(timespec="seconds")
        with self.conn() as c:
            c.execute("INSERT INTO sessions(token_hash,user_id,created_utc,expires_utc,last_seen_utc) VALUES (?,?,?,?,?)",
                      (hashlib.sha256(token.encode()).hexdigest(), u["id"], utcnow(), exp, utcnow()))
        self.audit(username, "auth.login")
        return token

    def user_for_token(self, token: str | None) -> dict | None:
        if not token:
            return None
        th = hashlib.sha256(token.encode()).hexdigest()
        with self.conn() as c:
            r = c.execute("SELECT u.id,u.username,u.role,u.disabled,s.expires_utc,s.last_seen_utc FROM sessions s "
                          "JOIN users u ON u.id=s.user_id WHERE s.token_hash=?", (th,)).fetchone()
            if not r:
                return None
            idle_limit = (datetime.now(timezone.utc) - timedelta(hours=SESSION_IDLE_HOURS)).isoformat(timespec="seconds")
            if r["expires_utc"] < utcnow() or r["disabled"] or (r["last_seen_utc"] or "") < idle_limit:
                c.execute("DELETE FROM sessions WHERE token_hash=?", (th,))
                return None
            c.execute("UPDATE sessions SET last_seen_utc=? WHERE token_hash=?", (utcnow(), th))
            return {"id": r["id"], "username": r["username"], "role": r["role"]}

    def logout(self, token: str) -> None:
        with self.conn() as c:
            c.execute("DELETE FROM sessions WHERE token_hash=?",
                      (hashlib.sha256(token.encode()).hexdigest(),))

    def user_count(self) -> int:
        with self.conn() as c:
            return c.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    # --------------------------------------------------------- investigations
    def create_investigation(self, user: dict, case_number: str, title: str, description: str = "") -> int:
        if not case_number.strip() or not title.strip():
            raise ValueError("case_number and title are required")
        with self.conn() as c:
            cur = c.execute("INSERT INTO investigations(case_number,title,description,created_by,created_utc) "
                            "VALUES (?,?,?,?,?)",
                            (case_number.strip(), title.strip(), description, user["id"], utcnow()))
            iid = cur.lastrowid
            c.execute("INSERT INTO investigation_members(investigation_id,user_id,access,granted_by,granted_utc) "
                      "VALUES (?,?,'owner',?,?)", (iid, user["id"], user["id"], utcnow()))
        self.audit(user["username"], "investigation.create", {"id": iid, "case": case_number})
        return iid

    # ---- access control -------------------------------------------------
    def access_level(self, user: dict, investigation_id: int) -> str | None:
        """'owner'/'write'/'read' or None. Administrators have owner access everywhere."""
        if user["role"] == "admin":
            return "owner"
        with self.conn() as c:
            r = c.execute("SELECT access FROM investigation_members WHERE investigation_id=? AND user_id=?",
                          (investigation_id, user["id"])).fetchone()
        return r["access"] if r else None

    def require_access(self, user: dict, investigation_id: int, need: str = "read", action: str = "access") -> None:
        """Raise Forbidden (and audit the denial) unless user holds at least `need` on the investigation.
        A user lacking even read access gets the same error as for a missing investigation (no existence oracle)."""
        have = self.access_level(user, investigation_id)
        ok = have is not None and ACCESS_RANK[have] >= ACCESS_RANK[need]
        if not ok:
            self.audit(user["username"], "authz.denied", {"investigation_id": investigation_id, "need": need,
                                                          "have": have, "action": action})
            raise Forbidden("not found or not permitted")
        # viewer role is read-only regardless of membership level
        if need != "read" and user["role"] == "viewer":
            self.audit(user["username"], "authz.denied", {"investigation_id": investigation_id, "need": need,
                                                          "have": "viewer-role", "action": action})
            raise Forbidden("not found or not permitted")

    def evidence_investigation(self, eid: int) -> int:
        with self.conn() as c:
            r = c.execute("SELECT investigation_id FROM evidence WHERE id=?", (eid,)).fetchone()
        if not r:
            raise KeyError("evidence not found")
        return r[0]

    def require_evidence_access(self, user: dict, eid: int, need: str = "read", action: str = "access") -> dict:
        """Load evidence only if the caller may see its investigation; Forbidden covers 'missing' too."""
        try:
            iid = self.evidence_investigation(eid)
        except KeyError:
            self.audit(user["username"], "authz.denied", {"evidence_id": eid, "need": need, "action": action,
                                                          "have": "missing"})
            raise Forbidden("not found or not permitted")
        self.require_access(user, iid, need, action)
        return self.get_evidence(eid)

    def grant_access(self, admin_or_owner: dict, investigation_id: int, target_username: str, access: str) -> None:
        if access not in ACCESS_RANK:
            raise ValueError("access must be read, write or owner")
        self.require_access(admin_or_owner, investigation_id, "owner", "grant_access")
        with self.conn() as c:
            t = c.execute("SELECT id FROM users WHERE username=? AND disabled=0", (target_username,)).fetchone()
            if not t:
                raise ValueError("unknown user")
            c.execute("INSERT INTO investigation_members(investigation_id,user_id,access,granted_by,granted_utc) "
                      "VALUES (?,?,?,?,?) ON CONFLICT(investigation_id,user_id) DO UPDATE SET access=excluded.access, "
                      "granted_by=excluded.granted_by, granted_utc=excluded.granted_utc",
                      (investigation_id, t["id"], access, admin_or_owner["id"], utcnow()))
        self.audit(admin_or_owner["username"], "authz.grant",
                   {"investigation_id": investigation_id, "to": target_username, "access": access})

    def revoke_access(self, admin_or_owner: dict, investigation_id: int, target_username: str) -> None:
        self.require_access(admin_or_owner, investigation_id, "owner", "revoke_access")
        with self.conn() as c:
            t = c.execute("SELECT id FROM users WHERE username=?", (target_username,)).fetchone()
            if not t:
                raise ValueError("unknown user")
            owners = c.execute("SELECT COUNT(*) FROM investigation_members WHERE investigation_id=? AND access='owner'",
                               (investigation_id,)).fetchone()[0]
            mine = c.execute("SELECT access FROM investigation_members WHERE investigation_id=? AND user_id=?",
                             (investigation_id, t["id"])).fetchone()
            if mine and mine["access"] == "owner" and owners <= 1:
                raise ValueError("cannot remove the last owner")
            c.execute("DELETE FROM investigation_members WHERE investigation_id=? AND user_id=?",
                      (investigation_id, t["id"]))
        self.audit(admin_or_owner["username"], "authz.revoke", {"investigation_id": investigation_id, "from": target_username})

    def list_members(self, user: dict, investigation_id: int) -> list[dict]:
        self.require_access(user, investigation_id, "read", "list_members")
        with self.conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT u.username, m.access, m.granted_utc FROM investigation_members m "
                "JOIN users u ON u.id=m.user_id WHERE m.investigation_id=? ORDER BY u.username", (investigation_id,))]

    def _visible_ids_sql(self, user: dict) -> tuple[str, list]:
        if user["role"] == "admin":
            return "SELECT id FROM investigations", []
        return "SELECT investigation_id FROM investigation_members WHERE user_id=?", [user["id"]]

    def list_investigations(self, user: dict | None = None) -> list[dict]:
        if user is None:
            raise TypeError("list_investigations requires the requesting user")
        sub, args = self._visible_ids_sql(user)
        with self.conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT i.*, (SELECT COUNT(*) FROM evidence e WHERE e.investigation_id=i.id) AS evidence_count "
                f"FROM investigations i WHERE i.id IN ({sub}) ORDER BY i.id DESC", args)]

    # --------------------------------------------------------------- evidence
    def ingest(self, user: dict, investigation_id: int, source_path: str,
               original_name: str, notes: str = "") -> dict:
        """Copy an uploaded file into write-once evidence storage and record hashes."""
        self.require_access(user, investigation_id, "write", "ingest")
        size = os.path.getsize(source_path)
        if size == 0:
            raise ValueError("empty file")
        if size > self.max_upload_bytes:
            raise ValueError(f"file exceeds the {self.max_upload_bytes} byte limit")
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(original_name))[:120] or "file"
        sha256, sha512, n = hash_file(source_path)
        with self.conn() as c:
            if not c.execute("SELECT 1 FROM investigations WHERE id=?", (investigation_id,)).fetchone():
                raise ValueError("unknown investigation")
            seq = c.execute("SELECT COALESCE(MAX(id),0)+1 FROM evidence").fetchone()[0]
            evno = f"EV-{datetime.now(timezone.utc):%Y%m%d}-{seq:05d}"
            rel = f"{evno}/{safe}"
            dest = self.evidence_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=False)
            shutil.copyfile(source_path, dest)
            dest.chmod(stat.S_IRUSR | stat.S_IRGRP)       # read-only on disk
            dest.parent.chmod(stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP)
            if hash_file(str(dest))[0] != sha256:
                raise IntegrityError("post-copy hash mismatch")
            cur = c.execute("INSERT INTO evidence(evidence_no,investigation_id,original_name,stored_rel_path,"
                            "size_bytes,sha256,sha512,acquired_utc,acquired_by,notes) VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (evno, investigation_id, original_name[:255], rel, n, sha256, sha512,
                             utcnow(), user["id"], notes))
            eid = cur.lastrowid
        self.custody(eid, user, "ACQUIRED", {"sha256": sha256, "size": n, "original_name": original_name})
        self.audit(user["username"], "evidence.ingest", {"evidence_no": evno, "sha256": sha256})
        return self.get_evidence(eid)

    def get_evidence(self, eid: int) -> dict:
        with self.conn() as c:
            r = c.execute("SELECT * FROM evidence WHERE id=?", (eid,)).fetchone()
        if not r:
            raise KeyError("evidence not found")
        return dict(r)

    def evidence_path(self, ev: dict) -> str:
        p = (self.evidence_dir / ev["stored_rel_path"]).resolve()
        if self.evidence_dir not in p.parents:        # path traversal guard
            raise IntegrityError("evidence path escaped storage root")
        return str(p)

    def list_evidence(self, user: dict, investigation_id: int | None = None, q: str = "") -> list[dict]:
        sub, sargs = self._visible_ids_sql(user)
        sql, args = f"SELECT * FROM evidence WHERE investigation_id IN ({sub})", list(sargs)
        if investigation_id:
            sql += " AND investigation_id=?"; args.append(investigation_id)
        if q:
            sql += " AND (original_name LIKE ? OR evidence_no LIKE ? OR sha256 LIKE ?)"
            esc = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            args += [f"%{esc}%"] * 3
            sql = sql.replace("original_name LIKE ? OR evidence_no LIKE ? OR sha256 LIKE ?",
                              "original_name LIKE ? ESCAPE '\\' OR evidence_no LIKE ? ESCAPE '\\' OR sha256 LIKE ? ESCAPE '\\'")
        with self.conn() as c:
            return [dict(r) for r in c.execute(sql + " ORDER BY id DESC", args)]

    def verify_evidence(self, user: dict, eid: int) -> dict:
        ev = self.get_evidence(eid)
        s256, s512, n = hash_file(self.evidence_path(ev))
        ok = (s256 == ev["sha256"] and s512 == ev["sha512"] and n == ev["size_bytes"])
        self.custody(eid, user, "INTEGRITY_VERIFIED" if ok else "INTEGRITY_FAILURE",
                     {"expected_sha256": ev["sha256"], "computed_sha256": s256})
        self.audit(user["username"], "evidence.verify", {"evidence_no": ev["evidence_no"], "ok": ok})
        return {"ok": ok, "expected_sha256": ev["sha256"], "computed_sha256": s256,
                "expected_sha512": ev["sha512"], "computed_sha512": s512}

    def assert_intact(self, user: dict, ev: dict, context: str) -> None:
        """Recompute SHA-256/SHA-512/size from disk and raise IntegrityError on any mismatch.
        Used before every analysis, comparison, export and download. Success is silent (the caller logs
        the access); a failure is recorded as an INTEGRITY_FAILURE custody event and audited."""
        s256, s512, n = hash_file(self.evidence_path(ev))
        if not (s256 == ev["sha256"] and s512 == ev["sha512"] and n == ev["size_bytes"]):
            self.custody(ev["id"], user, "INTEGRITY_FAILURE", {"during": context, "computed_sha256": s256})
            self.audit(user["username"], "evidence.integrity_failure", {"evidence_no": ev["evidence_no"], "during": context})
            raise IntegrityError(f"evidence {ev['evidence_no']} failed hash verification ({context})")

    def custody(self, eid: int, user: dict, event_type: str, detail: dict | str) -> None:
        d = detail if isinstance(detail, str) else json.dumps(detail, sort_keys=True)
        with self.conn() as c:
            c.execute("INSERT INTO custody_events(evidence_id,event_type,actor_id,detail,ts_utc) "
                      "VALUES (?,?,?,?,?)", (eid, event_type, user["id"], d, utcnow()))

    def custody_events(self, eid: int) -> list[dict]:
        with self.conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT c.*, u.username AS actor FROM custody_events c JOIN users u ON u.id=c.actor_id "
                "WHERE evidence_id=? ORDER BY c.id", (eid,))]

    def log_access(self, user: dict, eid: int, how: str) -> None:
        self.custody(eid, user, "ACCESSED", {"how": how})

    # --------------------------------------------------------------- analyses
    def record_analysis(self, user: dict, ev: dict, result, result_json: str) -> int:
        """Persist an EngineResult. Refuses if evidence hash no longer matches."""
        if result.evidence_sha256 != ev["sha256"]:
            raise IntegrityError("analysis evidence hash does not match evidence record")
        rel = f"{ev['evidence_no']}/{result.engine}-{result.output_sha256[:12]}"
        d = self.analysis_dir / rel
        d.mkdir(parents=True, exist_ok=True)
        (d / "result.json").write_text(result_json)
        with self.conn() as c:
            cur = c.execute(
                "INSERT INTO analyses(evidence_id,engine,engine_version,status,params_json,evidence_sha256,"
                "output_sha256,result_rel_path,analyst_id,started_utc,finished_utc,seconds) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (ev["id"], result.engine, result.version, result.exec_status.value,
                 json.dumps(result.parameters, sort_keys=True, default=str), ev["sha256"],
                 result.output_sha256, rel, user["id"], result.started_utc, result.finished_utc,
                 result.processing_seconds))
            aid = cur.lastrowid
        self.custody(ev["id"], user, "ANALYZED", {"engine": result.engine, "version": result.version,
                                                  "output_sha256": result.output_sha256})
        self.audit(user["username"], "analysis.record", {"analysis_id": aid, "engine": result.engine,
                                                         "evidence_sha256": ev["sha256"]})
        return aid

    def analysis_dir_for(self, ev: dict, engine: str, tag: str) -> str:
        d = self.analysis_dir / ev["evidence_no"] / f"work-{engine}-{tag}"
        d.mkdir(parents=True, exist_ok=True)
        return str(d)

    def list_analyses(self, user: dict, eid: int | None = None) -> list[dict]:
        sub, sargs = self._visible_ids_sql(user)
        base = ("SELECT a.*, e.evidence_no FROM analyses a JOIN evidence e ON e.id=a.evidence_id "
                f"WHERE e.investigation_id IN ({sub})")
        with self.conn() as c:
            if eid:
                rows = c.execute(base + " AND a.evidence_id=? ORDER BY a.id DESC", sargs + [eid])
            else:
                rows = c.execute(base + " ORDER BY a.id DESC LIMIT 500", sargs)
            return [dict(r) for r in rows]

    def analysis_investigation(self, aid: int) -> int:
        with self.conn() as c:
            r = c.execute("SELECT e.investigation_id FROM analyses a JOIN evidence e ON e.id=a.evidence_id "
                          "WHERE a.id=?", (aid,)).fetchone()
        if not r:
            raise KeyError("analysis not found")
        return r[0]

    def get_analysis(self, aid: int) -> dict:
        with self.conn() as c:
            r = c.execute("SELECT * FROM analyses WHERE id=?", (aid,)).fetchone()
        if not r:
            raise KeyError("analysis not found")
        return dict(r)

    def list_exports(self, user: dict) -> list[dict]:
        sub, sargs = self._visible_ids_sql(user)
        with self.conn() as c:
            return [dict(r) for r in c.execute(
                f"SELECT id, investigation_id, kind, rel_path, sha256, ts_utc FROM exports "
                f"WHERE investigation_id IN ({sub}) ORDER BY id DESC", sargs)]

    def export_for_name(self, user: dict, name: str) -> dict:
        """Look up an export by file name and enforce access to its investigation."""
        with self.conn() as c:
            r = c.execute("SELECT * FROM exports WHERE rel_path=? OR rel_path LIKE ? ORDER BY id DESC LIMIT 1",
                          (f"exports/{name}", f"%/{name}")).fetchone()
        if not r:
            raise Forbidden("not found or not permitted")
        self.require_access(user, r["investigation_id"], "read", "download_export")
        return dict(r)

    def record_export(self, user: dict, investigation_id: int, kind: str, path: str) -> None:
        sha, _, _ = hash_file(path)
        with self.conn() as c:
            c.execute("INSERT INTO exports(investigation_id,kind,rel_path,sha256,actor_id,ts_utc) VALUES (?,?,?,?,?,?)",
                      (investigation_id, kind, os.path.relpath(path, self.root), sha, user["id"], utcnow()))
        self.audit(user["username"], "export.create", {"kind": kind, "sha256": sha})
