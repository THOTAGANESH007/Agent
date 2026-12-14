"""
db.py — the bot's memory (SQLite).
Stores clients, targets, users, requests, conversation messages, rules and the audit log.
All queries use "?" placeholders, which prevents SQL injection.
"""
import hashlib
import hmac
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).parent / "app.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS clients (
    id                  INTEGER PRIMARY KEY,
    name                TEXT UNIQUE NOT NULL,
    max_ips             INTEGER NOT NULL DEFAULT 5,
    default_expiry_days INTEGER NOT NULL DEFAULT 30,
    created_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS targets (
    id                INTEGER PRIMARY KEY,
    client_id         INTEGER NOT NULL REFERENCES clients(id),
    name              TEXT NOT NULL,
    security_group_id TEXT NOT NULL,
    port              INTEGER NOT NULL,
    UNIQUE (client_id, name)
);

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY,
    email         TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('client', 'admin')),
    client_id     INTEGER REFERENCES clients(id),
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS requests (
    id             INTEGER PRIMARY KEY,
    client_id      INTEGER NOT NULL REFERENCES clients(id),
    user_id        INTEGER NOT NULL REFERENCES users(id),
    status         TEXT NOT NULL DEFAULT 'open'
                   CHECK (status IN ('open', 'pending', 'approved', 'rejected', 'done', 'failed')),
    parsed_form    TEXT,
    result_message TEXT,
    decided_by     INTEGER REFERENCES users(id),
    created_at     TEXT NOT NULL,
    decided_at     TEXT
);

CREATE TABLE IF NOT EXISTS messages (
    id         INTEGER PRIMARY KEY,
    request_id INTEGER NOT NULL REFERENCES requests(id),
    role       TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
    content    TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rules (
    id         INTEGER PRIMARY KEY,
    client_id  INTEGER NOT NULL REFERENCES clients(id),
    target_id  INTEGER NOT NULL REFERENCES targets(id),
    request_id INTEGER REFERENCES requests(id),
    ip         TEXT NOT NULL,
    expires_at TEXT,
    created_at TEXT NOT NULL,
    removed_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    id      INTEGER PRIMARY KEY,
    ts      TEXT NOT NULL,
    actor   TEXT NOT NULL,
    event   TEXT NOT NULL,
    details TEXT
);
"""


# ---------- connection helpers ----------

def now():
    """Current time in UTC as an ISO string, e.g. 2026-12-13T10:30:00+00:00"""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def connect():
    """Open a connection, commit if everything succeeded, always close."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row          # rows behave like dicts: row["name"]
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with connect() as conn:
        conn.executescript(SCHEMA)
    os.chmod(DB_PATH, 0o600)                # only the owner can read/write the file


def _rows(cursor):
    return [dict(r) for r in cursor.fetchall()]


def _row(cursor):
    r = cursor.fetchone()
    return dict(r) if r else None


# ---------- passwords (never stored in plain text) ----------

def _hash_password(password):
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)
    return salt.hex() + ":" + digest.hex()


def _check_password(password, stored):
    salt_hex, digest_hex = stored.split(":")
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 600_000)
    return hmac.compare_digest(digest.hex(), digest_hex)


# ---------- clients & targets ----------

def add_client(name, max_ips=5, default_expiry_days=30):
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO clients (name, max_ips, default_expiry_days, created_at) VALUES (?, ?, ?, ?)",
            (name, max_ips, default_expiry_days, now()),
        )
        return cur.lastrowid


def get_client(client_id):
    with connect() as conn:
        return _row(conn.execute("SELECT * FROM clients WHERE id = ?", (client_id,)))


def get_client_by_name(name):
    with connect() as conn:
        return _row(conn.execute("SELECT * FROM clients WHERE name = ?", (name,)))


def add_target(client_id, name, security_group_id, port):
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO targets (client_id, name, security_group_id, port) VALUES (?, ?, ?, ?)",
            (client_id, name, security_group_id, port),
        )
        return cur.lastrowid


def get_targets(client_id):
    with connect() as conn:
        return _rows(conn.execute("SELECT * FROM targets WHERE client_id = ?", (client_id,)))


def get_target_by_name(client_id, name):
    with connect() as conn:
        return _row(conn.execute(
            "SELECT * FROM targets WHERE client_id = ? AND name = ?", (client_id, name)
        ))


# ---------- users ----------

def create_user(email, password, role, client_id=None):
    if role == "client" and client_id is None:
        raise ValueError("A client user must belong to a client")
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO users (email, password_hash, role, client_id, created_at) VALUES (?, ?, ?, ?, ?)",
            (email.lower().strip(), _hash_password(password), role, client_id, now()),
        )
        return cur.lastrowid


def verify_user(email, password):
    """Return the user (without the password hash) if the login is correct, else None."""
    with connect() as conn:
        user = _row(conn.execute("SELECT * FROM users WHERE email = ?", (email.lower().strip(),)))
    if user and _check_password(password, user["password_hash"]):
        user.pop("password_hash")
        return user
    return None


def get_user(user_id):
    with connect() as conn:
        user = _row(conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)))
    if user:
        user.pop("password_hash")
    return user


# ---------- requests & conversation messages ----------

def create_request(client_id, user_id):
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO requests (client_id, user_id, created_at) VALUES (?, ?, ?)",
            (client_id, user_id, now()),
        )
        return cur.lastrowid


def get_request(request_id):
    with connect() as conn:
        req = _row(conn.execute("SELECT * FROM requests WHERE id = ?", (request_id,)))
    if req and req["parsed_form"]:
        req["parsed_form"] = json.loads(req["parsed_form"])
    return req


_UPDATABLE = {"status", "parsed_form", "result_message", "decided_by", "decided_at"}


def update_request(request_id, **fields):
    """Update only allowed columns, e.g. update_request(5, status='pending')."""
    bad = set(fields) - _UPDATABLE
    if bad:
        raise ValueError(f"Cannot update columns: {bad}")
    if "parsed_form" in fields and not isinstance(fields["parsed_form"], str):
        fields["parsed_form"] = json.dumps(fields["parsed_form"])
    columns = ", ".join(f"{name} = ?" for name in fields)
    with connect() as conn:
        conn.execute(f"UPDATE requests SET {columns} WHERE id = ?", (*fields.values(), request_id))


def list_requests(status=None, client_id=None):
    query, params = "SELECT * FROM requests WHERE 1=1", []
    if status:
        query += " AND status = ?"
        params.append(status)
    if client_id:
        query += " AND client_id = ?"
        params.append(client_id)
    query += " ORDER BY id DESC"
    with connect() as conn:
        rows = _rows(conn.execute(query, params))
    for r in rows:                                   # convert JSON text back into a dict
        if r["parsed_form"]:
            r["parsed_form"] = json.loads(r["parsed_form"])
    return rows


def add_message(request_id, role, content):
    with connect() as conn:
        conn.execute(
            "INSERT INTO messages (request_id, role, content, created_at) VALUES (?, ?, ?, ?)",
            (request_id, role, content, now()),
        )


def get_messages(request_id):
    """The conversation for ONE request — this is exactly what Claude will see."""
    with connect() as conn:
        return _rows(conn.execute(
            "SELECT role, content FROM messages WHERE request_id = ? ORDER BY id", (request_id,)
        ))


# ---------- whitelisted rules ----------

def add_rule(client_id, target_id, request_id, ip, expires_at):
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO rules (client_id, target_id, request_id, ip, expires_at, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (client_id, target_id, request_id, ip, expires_at, now()),
        )
        return cur.lastrowid


def mark_rule_removed(rule_id):
    with connect() as conn:
        conn.execute("UPDATE rules SET removed_at = ? WHERE id = ?", (now(), rule_id))


def list_active_rules(client_id=None):
    query = ("SELECT r.*, t.name AS target_name, t.security_group_id, t.port "
             "FROM rules r JOIN targets t ON t.id = r.target_id WHERE r.removed_at IS NULL")
    params = []
    if client_id:
        query += " AND r.client_id = ?"
        params.append(client_id)
    with connect() as conn:
        return _rows(conn.execute(query, params))


def list_expired_rules():
    with connect() as conn:
        return _rows(conn.execute(
            "SELECT r.*, t.security_group_id, t.port FROM rules r "
            "JOIN targets t ON t.id = r.target_id "
            "WHERE r.removed_at IS NULL AND r.expires_at IS NOT NULL AND r.expires_at <= ?",
            (now(),),
        ))


# ---------- audit log (append-only: we never update or delete) ----------

def audit(actor, event, details=None):
    with connect() as conn:
        conn.execute(
            "INSERT INTO audit_log (ts, actor, event, details) VALUES (?, ?, ?, ?)",
            (now(), actor, event, json.dumps(details or {})),
        )


def list_audit(limit=50):
    with connect() as conn:
        return _rows(conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)))


# ---------- list for the admin "Client logins" page ----------

def list_clients():
    with connect() as conn:
        return _rows(conn.execute("SELECT * FROM clients ORDER BY name"))


# ---------- Slack ----------

def init_slack_tables():
    """Adds the slack_user_id column and the slack_threads table (safe to run many times)."""
    with connect() as conn:
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(users)")]
        if "slack_user_id" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN slack_user_id TEXT")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_slack ON users(slack_user_id)")
        conn.execute("""CREATE TABLE IF NOT EXISTS slack_threads (
            request_id INTEGER PRIMARY KEY REFERENCES requests(id),
            channel    TEXT NOT NULL,
            thread_ts  TEXT NOT NULL,
            UNIQUE (channel, thread_ts))""")


def list_users_with_slack():
    """All users with their client name and Slack member ID. Never selects password_hash."""
    with connect() as conn:
        return _rows(conn.execute(
            "SELECT u.id, u.email, u.role, u.slack_user_id, c.name AS client_name "
            "FROM users u LEFT JOIN clients c ON c.id = u.client_id ORDER BY u.role, u.email"))


def set_slack_id(user_id, slack_user_id):
    """Link (or unlink with None) a Slack member ID to a portal user. Returns rows changed."""
    with connect() as conn:
        cur = conn.execute("UPDATE users SET slack_user_id = ? WHERE id = ?", (slack_user_id, user_id))
        return cur.rowcount


def link_slack_user(email, slack_user_id):
    with connect() as conn:
        cur = conn.execute("UPDATE users SET slack_user_id = ? WHERE email = ?",
                           (slack_user_id, email.lower().strip()))
        return cur.rowcount


def get_user_by_slack_id(slack_user_id):
    with connect() as conn:
        user = _row(conn.execute("SELECT * FROM users WHERE slack_user_id = ?", (slack_user_id,)))
    if user:
        user.pop("password_hash")
    return user


def save_slack_thread(request_id, channel, thread_ts):
    with connect() as conn:
        conn.execute("INSERT INTO slack_threads (request_id, channel, thread_ts) VALUES (?, ?, ?)",
                     (request_id, channel, thread_ts))


def get_request_id_by_thread(channel, thread_ts):
    with connect() as conn:
        row = _row(conn.execute("SELECT request_id FROM slack_threads WHERE channel = ? AND thread_ts = ?",
                                (channel, thread_ts)))
    return row["request_id"] if row else None


def get_slack_thread(request_id):
    with connect() as conn:
        return _row(conn.execute("SELECT channel, thread_ts FROM slack_threads WHERE request_id = ?",
                                 (request_id,)))


if __name__ == "__main__":
    init_db()
    print(f"Database ready at {DB_PATH}")
