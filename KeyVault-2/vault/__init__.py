"""Local, JSON-only API. The browser keeps its bearer token in memory."""

import hashlib
import json
import re
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path

from flask import Flask, abort, g, jsonify, request
from werkzeug.exceptions import HTTPException

from .crypto import generate, seal, unseal, wrapping_key
from .sessions import Sessions

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    name TEXT PRIMARY KEY,
    salt BLOB NOT NULL,
    wrapped_key BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS logins (
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL REFERENCES accounts(name),
    payload BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS by_owner ON logins(owner);
"""


def database():
    if "db" not in g:
        g.db = sqlite3.connect(g.path)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def field(name, limit, *, required=True, trim=True):
    value = g.body.get(name, "")
    if not isinstance(value, str):
        abort(400, "Expected text.")
    if trim:
        value = value.strip()
    if (required and not value) or len(value) > limit or "\x00" in value:
        abort(400, f"Check the {name} field (maximum {limit} characters).")
    try:
        value.encode("utf-8")
    except UnicodeError:
        abort(400, "Invalid text encoding.")
    return value


def entry_data():
    return {
        "service": field("service", 100),
        "username": field("username", 254, required=False, trim=False),
        "password": field("password", 512, trim=False),
        "notes": field("notes", 2000, required=False, trim=False),
    }


def context(entry_id):
    # Including the primary key prevents swapping ciphertexts within a vault.
    return f"kv1:login:{g.session.owner}:{entry_id}"


def revision(payload):
    # A new nonce changes this tag even when the user saves the same fields.
    return hashlib.sha256(payload).hexdigest()


class DamagedLogin(Exception):
    pass


def decode(row):
    try:
        plaintext = unseal(g.session.key, row["payload"], context(row["id"]))
        return json.loads(plaintext)
    except (ValueError, TypeError):
        raise DamagedLogin from None


def create_app(path, origin="http://127.0.0.1:8765"):
    app = Flask(__name__)
    app.config.update(MAX_CONTENT_LENGTH=32768, TRUSTED_HOSTS=["127.0.0.1"])
    sessions = Sessions()
    app.extensions["sessions"] = sessions
    path = Path(path)
    path.parent.mkdir(exist_ok=True, parents=True, mode=0o700)
    with closing(sqlite3.connect(path)) as db:
        db.executescript(SCHEMA)

    @app.teardown_appcontext
    def close_database(error):
        if "db" in g:
            g.db.close()

    @app.after_request
    def security_headers(response):
        if "token" in g and 200 <= response.status_code < 300:
            sessions.lookup(g.token, renew=True)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "Content-Security-Policy": (
                    "default-src 'none'; script-src 'self'; style-src 'self'; "
                    "img-src 'self'; connect-src 'self'; base-uri 'none'; "
                    "frame-ancestors 'none'; form-action 'none'"
                ),
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Cross-Origin-Resource-Policy": "same-origin",
            }
        )
        return response

    @app.errorhandler(DamagedLogin)
    def damaged_login(error):
        return jsonify(error="This login failed its integrity check. Check your backup."), 409

    @app.errorhandler(sqlite3.Error)
    def storage_error(error):
        return jsonify(error="Couldn't access the database. Check your disk and try again."), 503

    @app.errorhandler(HTTPException)
    def error(exc):
        return jsonify(error=exc.description), exc.code

    @app.before_request
    def guard():
        g.path = path
        if not request.path.startswith("/api/"):
            return
        if request.method not in {"GET", "HEAD"}:
            if request.headers.get("Origin") != origin or not request.is_json:
                abort(403, "Expected a same-origin JSON request.")
            try:
                g.body = request.get_json()
            except RecursionError:
                abort(400, "This request is too deeply nested.")
            if not isinstance(g.body, dict):
                abort(400, "Expected a JSON object.")
        if request.endpoint in {"register", "unlock"}:
            if not sessions.allow_attempt():
                abort(429, "Too many attempts. Try again in a minute.")
            return
        auth = request.headers.get("Authorization", "")
        g.token = auth[7:] if auth.startswith("Bearer ") else ""
        g.session = sessions.lookup(g.token)
        if not g.session:
            abort(401, "Your vault is locked.")

    @app.get("/")
    def index():
        return app.send_static_file("index.html")

    def credentials():
        name = field("name", 32).lower()
        if not re.fullmatch(r"[a-z0-9_.-]{3,32}", name):
            abort(
                400, "Use 3–32 letters, numbers, dots, underscores or hyphens for the vault name."
            )
        return name, field("password", 256, trim=False)

    @app.post("/api/register")
    def register():
        name, password = credentials()
        if len(password) < 15 or not password.strip():
            abort(400, "Choose a master password of at least 15 characters.")
        salt, key = secrets.token_bytes(16), secrets.token_bytes(32)
        wrapped = seal(wrapping_key(password, salt), key, f"kv1:key:{name}")
        try:
            with database() as db:
                db.execute("INSERT INTO accounts VALUES (?, ?, ?)", (name, salt, wrapped))
        except sqlite3.IntegrityError:
            abort(409, "That vault name is already in use on this device.")
        return jsonify(name=name, token=sessions.start(name, key)), 201

    @app.post("/api/unlock")
    def unlock():
        name, password = credentials()
        row = database().execute("SELECT * FROM accounts WHERE name = ?", (name,)).fetchone()
        # Do the costly derivation for missing accounts too.
        valid = row and isinstance(row["salt"], bytes) and len(row["salt"]) == 16
        wrapping = wrapping_key(password, row["salt"] if valid else secrets.token_bytes(16))
        try:
            if not valid:
                raise ValueError("No valid vault")
            key = unseal(wrapping, row["wrapped_key"], f"kv1:key:{name}")
        except (ValueError, TypeError):
            abort(401, "Check your vault name and master password.")
        return jsonify(name=name, token=sessions.start(name, key))

    @app.post("/api/lock")
    def lock():
        sessions.revoke(g.token)
        return "", 204

    @app.post("/api/generate")
    def generator():
        length = g.body.get("length", 24)
        symbols = g.body.get("symbols", True)
        if type(length) is not int or not 12 <= length <= 64 or type(symbols) is not bool:
            abort(400, "Choose a length between 12 and 64 and a valid symbols setting.")
        return jsonify(password=generate(length, symbols))

    @app.get("/api/logins")
    def listing():
        rows = database().execute(
            "SELECT id, payload FROM logins WHERE owner = ?", (g.session.owner,)
        )
        items = []
        damaged = 0
        for row in rows:
            try:
                data = decode(row)
            except DamagedLogin:
                damaged += 1
                continue
            items.append(
                {"id": row["id"], "service": data["service"], "username": data["username"]}
            )
        result = jsonify(sorted(items, key=lambda item: item["service"].casefold()))
        result.headers["X-Unreadable-Logins"] = str(damaged)
        return result

    @app.post("/api/logins")
    def add():
        # A retry from the same form may follow a committed write whose reply was lost.
        request_id = g.body.get("request_id")
        if request_id is None:
            entry_id = secrets.token_hex(16)
        else:
            if not isinstance(request_id, str) or not re.fullmatch(r"[a-f0-9]{32}", request_id):
                abort(400, "Invalid save reference.")
            reference = f"{g.session.owner}:{request_id}".encode()
            entry_id = hashlib.sha256(reference).hexdigest()[:32]
        data = entry_data()
        payload = seal(g.session.key, json.dumps(data).encode(), context(entry_id))
        with database() as db:
            result = db.execute(
                "INSERT INTO logins VALUES (?, ?, ?) ON CONFLICT(id) DO NOTHING",
                (entry_id, g.session.owner, payload),
            )
            if not result.rowcount:
                row = db.execute(
                    "SELECT id, payload FROM logins WHERE id = ? AND owner = ?",
                    (entry_id, g.session.owner),
                ).fetchone()
                if row is None or decode(row) != data:
                    abort(409, "This login was already saved. Close the form and reopen it to edit.")
                return jsonify(id=entry_id)
        return jsonify(id=entry_id), 201

    @app.route("/api/logins/<entry_id>", methods=["GET", "PUT", "DELETE"])
    def entry(entry_id):
        params = (entry_id, g.session.owner)
        with database() as db:
            row = db.execute(
                "SELECT id, payload FROM logins WHERE id = ? AND owner = ?", params
            ).fetchone()
            if row is None:
                abort(404, "This login no longer exists. Refresh the list and try again.")
            data = decode(row)
            tag = revision(row["payload"])
            if request.method in {"GET", "HEAD"}:
                result = jsonify(data)
                result.set_etag(tag)
                return result

            # Reject stale forms, including edits committed between SELECT and UPDATE.
            if not request.headers.get("If-Match"):
                abort(428, "Open this login again before saving or deleting it.")
            conflict = "This login changed in another tab. Close it and open it again."
            if request.if_match.star_tag or not request.if_match.contains(tag):
                abort(412, conflict)
            match = (*params, row["payload"])
            if request.method == "PUT":
                payload = seal(g.session.key, json.dumps(entry_data()).encode(), context(entry_id))
                result = db.execute(
                    "UPDATE logins SET payload = ? WHERE id = ? AND owner = ? AND payload = ?",
                    (payload, *match),
                )
            elif request.method == "DELETE":
                result = db.execute(
                    "DELETE FROM logins WHERE id = ? AND owner = ? AND payload = ?", match
                )
            else:
                abort(405)
            if not result.rowcount:
                abort(412, conflict)
        return "", 204

    return app
