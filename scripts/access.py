"""Loopback dashboard identities. Sessions belong to one watcher process."""
from contextlib import closing
import hashlib
import hmac
import re
import secrets
import sqlite3
import threading
import time

ROLES = ("viewer", "analyst", "admin")
REQUIRED = {"/remediation": "analyst", "/case": "analyst", "/transition": "analyst", "/hunt": "analyst", "/context": "analyst",
            "/report": "analyst", "/soar": "analyst", "/endpoint": "admin",
            "/users": "admin", "/password": "viewer", "/logout": "viewer"}
TTL = 8 * 3600


def password_hash(value, salt):
    if not isinstance(value, str) or not 15 <= len(value) <= 128 or not value.strip():
        raise ValueError("Use a password of 15 to 128 characters.")
    return hashlib.pbkdf2_hmac("sha256", value.encode(), salt, 600_000)


def username(body):
    name = body.get("name")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{2,31}", name):
        raise ValueError("Use 3 to 32 letters, digits, periods, underscores or hyphens.")
    return name.lower()


def audit(db, actor, action, target=""):
    db.execute("INSERT INTO audit(actor,action,target) VALUES(?,?,?)", (actor, action, target))


class Access:
    def __init__(self, folder):
        self.path = folder / "access.sqlite3"
        self.lock = threading.RLock()
        self.sessions = {}
        self.failures = []
        with closing(self.connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS users(
                    name TEXT PRIMARY KEY, role TEXT NOT NULL, enabled INTEGER DEFAULT 1,
                    salt BLOB NOT NULL, digest BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS audit(
                    id INTEGER PRIMARY KEY, stamp TEXT DEFAULT CURRENT_TIMESTAMP,
                    actor TEXT, action TEXT, target TEXT);
            """)

    def connect(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        return db

    def setup(self):
        with closing(self.connect()) as db:
            return not db.execute("SELECT 1 FROM users LIMIT 1").fetchone()

    def revoke(self, name):
        self.sessions = {k: v for k, v in self.sessions.items() if v[0] != name}

    def session(self, key):
        with self.lock:
            item = self.sessions.get(key)
            if not item or item[2] <= time.monotonic():
                self.sessions.pop(key, None)
                return None
            return dict(name=item[0], role=item[1])

    def login(self, body, bootstrap=False):
        name = username(body)
        password = body.get("password")
        with self.lock, closing(self.connect()) as db:
            now = time.monotonic()
            self.failures = [t for t in self.failures if now - t < 60]
            if len(self.failures) >= 8:
                return 429, "Too many attempts. Wait one minute."
            db.execute("BEGIN IMMEDIATE")
            if bootstrap:
                if db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
                    return 403, "Administrator already configured."
                salt = secrets.token_bytes(16)
                db.execute("INSERT INTO users(name,role,salt,digest) VALUES(?,?,?,?)",
                           (name, "admin", salt, password_hash(password, salt)))
                role = "admin"
                audit(db, name, "setup")
            else:
                row = db.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
                digest = password_hash(password, row["salt"] if row else bytes(16))
                if not row or not row["enabled"] or not hmac.compare_digest(row["digest"], digest):
                    self.failures.append(now)
                    audit(db, name, "login failed")
                    db.commit()
                    return 401, "Sign-in failed."
                role = row["role"]
            audit(db, name, "login")
            db.commit()
            token = secrets.token_urlsafe(32)
            self.sessions = {k:v for k,v in self.sessions.items() if v[2] > now}
            self.sessions["Bearer " + token] = (name, role, now + TTL)
            return 200, dict(token=token)

    def people(self):
        with closing(self.connect()) as db:
            return [r[0] for r in db.execute("""SELECT name FROM users
                    WHERE enabled=1 AND role IN ('admin','analyst') ORDER BY name""")]

    def directory(self):
        with closing(self.connect()) as db:
            return dict(users=[dict(r) for r in db.execute("SELECT name,role,enabled FROM users ORDER BY name")],
                        audit=[dict(r) for r in db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 100")])

    def record(self, actor, action, target=""):
        with closing(self.connect()) as db, db:
            audit(db, actor, action, target)

    def manage(self, actor, body, personal=False):
        name = actor if personal else username(body)
        action = "password" if personal else body.get("action")
        if not personal and name == actor:
            raise ValueError("Use your account panel to change your own password.")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
            if (action == "create") == bool(row):
                raise ValueError("Check the account name.")
            role = body.get("role")
            if action in ("create", "role") and role not in ROLES:
                raise ValueError("Choose a role.")
            if action in ("create", "reset") or personal:
                if personal and not hmac.compare_digest(password_hash(body.get("current"), row["salt"]),
                                                       row["digest"]):
                    raise ValueError("Check your current password.")
                salt = secrets.token_bytes(16)
                digest = password_hash(body.get("password"), salt)
                if action == "create":
                    db.execute("INSERT INTO users(name,role,salt,digest) VALUES(?,?,?,?)",
                               (name, role, salt, digest))
                else:
                    db.execute("UPDATE users SET salt=?,digest=? WHERE name=?", (salt, digest, name))
            elif action == "role":
                db.execute("UPDATE users SET role=? WHERE name=?", (role, name))
            elif action in ("enable", "disable"):
                db.execute("UPDATE users SET enabled=? WHERE name=?", (action == "enable", name))
            elif action != "revoke":
                raise ValueError("Unknown action.")
            audit(db, actor, action, name)
        self.revoke(name)
        return True
