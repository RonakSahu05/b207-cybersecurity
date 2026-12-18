import sqlite3
import string
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from vault import create_app

ORIGIN = "http://127.0.0.1:8765"
MASTER = "fictional test passphrase 2026"
ITEM = {
    "service": "Local calendar",
    "username": "user@example.test",
    "password": "a test password",
    "notes": "a private note",
}


class VaultTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "test.sqlite3"
        self.app = create_app(self.path)
        self.app.testing = True
        self.client = self.app.test_client()
        self.token = None

    def call(self, path, method="GET", body=None, origin=ORIGIN, tag=None):
        headers = {"Origin": origin}
        if tag:
            headers["If-Match"] = tag
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        return self.client.open(
            "/api/" + path, method=method, base_url=ORIGIN, headers=headers, json=body
        )

    def register(self, name="one"):
        result = self.call("register", "POST", {"name": name, "password": MASTER})
        self.assertEqual(result.status_code, 201)
        self.token = result.json["token"]

    def add(self, **changes):
        result = self.call("logins", "POST", {**ITEM, **changes})
        self.assertEqual(result.status_code, 201)
        return "logins/" + result.json["id"]

    def test_lock_and_reopen_after_restart(self):
        self.register()
        path = self.add()
        self.assertEqual(self.call("lock", "POST", {}).status_code, 204)
        self.assertEqual(self.call(path).status_code, 401)
        self.client = create_app(self.path).test_client()
        wrong = self.call("unlock", "POST", {"name": "one", "password": "incorrect"})
        self.assertEqual(wrong.status_code, 401)
        unlock = self.call("unlock", "POST", {"name": "ONE", "password": MASTER})
        self.token = unlock.json["token"]
        self.assertEqual(self.call(path).json, ITEM)

    def test_list_excludes_password_and_notes(self):
        self.register()
        self.add()
        self.assertEqual(set(self.call("logins").json[0]), {"service", "username", "id"})

    def test_storage_and_salts(self):
        self.register()
        self.add()
        self.register("two")
        self.add()
        raw = self.path.read_bytes()
        for value in [MASTER, *ITEM.values()]:
            self.assertNotIn(value.encode(), raw)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(
                db.execute("SELECT count(DISTINCT salt) FROM accounts").fetchone()[0], 2
            )
            self.assertEqual(
                db.execute("SELECT count(DISTINCT payload) FROM logins").fetchone()[0], 2
            )

    def test_cross_account_read_write_delete(self):
        self.register()
        first = self.token
        path = self.add()
        self.register("two")
        self.assertEqual(self.call("logins").json, [])
        for method, data in [("GET", None), ("PUT", dict(ITEM, service="Other")), ("DELETE", {})]:
            self.assertEqual(self.call(path, method, data).status_code, 404)
        self.token = first
        self.assertEqual(self.call(path).json, ITEM)

    def test_swapping_ciphertexts_fails(self):
        self.register()
        first = self.add()
        second = self.add(service="Mail")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "UPDATE logins SET payload=(SELECT payload FROM logins WHERE id=?) WHERE id=?",
                (second.split("/")[1], first.split("/")[1]),
            )
        self.assertEqual(self.call(first).status_code, 409)
        listing = self.call("logins")
        self.assertEqual(listing.headers["X-Unreadable-Logins"], "1")
        self.assertEqual([item["service"] for item in listing.json], ["Mail"])
        self.assertEqual(self.call(second).json["service"], "Mail")

    def test_changed_bytes_fail_verification(self):
        self.register()
        path = self.add()
        with closing(sqlite3.connect(self.path)) as db, db:
            blob = db.execute("SELECT payload FROM logins").fetchone()[0]
            changed = blob[:-1] + bytes([blob[-1] ^ 1])
            db.execute("UPDATE logins SET payload=?", (changed,))
        self.assertEqual(self.call(path).status_code, 409)

    def test_edit_and_delete(self):
        self.register()
        path = self.add()
        data = dict(ITEM, service="Alice's <calendar>", notes="  ")
        self.assertEqual(self.call(path, "PUT", data, tag=self.tag(path)).status_code, 204)
        self.assertEqual(self.call(path).json, data)
        self.assertEqual(self.call(path, "DELETE", {}, tag=self.tag(path)).status_code, 204)
        self.assertEqual(self.call(path).status_code, 404)

    def test_origin_and_content_type(self):
        self.register()
        self.assertEqual(
            self.call("logins", "POST", ITEM, "https://other.example").status_code, 403
        )
        self.assertEqual(
            self.client.post(
                "/api/logins", base_url=ORIGIN, data=ITEM, headers={"Origin": ORIGIN}
            ).status_code,
            403,
        )
        self.assertEqual(self.call("logins").json, [])

    def test_unauthenticated_requests_and_headers(self):
        response = self.call("logins")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
        self.assertEqual(self.client.get("/", base_url="http://example.org").status_code, 400)

    def test_invalid_input(self):
        self.assertEqual(
            self.call("register", "POST", {"name": "one", "password": "short"}).status_code, 400
        )
        self.register()
        for invalid in [dict(ITEM, service=" "), dict(ITEM, notes=42), [], dict(ITEM, password="")]:
            self.assertEqual(self.call("logins", "POST", invalid).status_code, 400)
        self.assertEqual(self.call("logins").json, [])

    def test_idle_expiry(self):
        with patch("vault.sessions.monotonic", return_value=100):
            self.register()
        with patch("vault.sessions.monotonic", return_value=701):
            self.assertEqual(self.call("logins").status_code, 401)

    def test_attempt_limit(self):
        for _ in range(12):
            self.call("unlock", "POST", {})
        self.assertEqual(self.call("unlock", "POST", {}).status_code, 429)

    @patch("vault.sessions.monotonic")
    def test_failed_request_does_not_extend_session(self, clock):
        clock.return_value = 0
        self.register()
        clock.return_value = 599
        self.assertEqual(self.call("logins").status_code, 200)
        clock.return_value = 1198
        self.assertEqual(self.call("logins/missing").status_code, 404)
        self.assertEqual(self.call("generate", "POST", {"length": -1}).status_code, 400)
        clock.return_value = 1199
        self.assertEqual(self.call("logins").status_code, 401)

    def test_request_after_restart_needs_a_fresh_token(self):
        self.register()
        path = self.add()
        self.client = create_app(self.path).test_client()
        self.assertEqual(self.call(path).status_code, 401)
        self.assertEqual(self.call("generate", "POST", {}).status_code, 401)

    def test_sql_punctuation_is_saved_as_text(self):
        self.register()
        item = dict(ITEM, service="Drew's photos; --", username="a'b@example.test")
        path = self.add(**item)
        self.assertEqual(self.call(path).json, item)
        self.assertEqual(len(self.call("logins").json), 1)

    def test_invalid_master_password_is_never_truncated(self):
        for password in (" " * 15, "x" * 257, "abc" * 5 + "\x00"):
            result = self.call("register", "POST", {"name": "one", "password": password})
            self.assertEqual(result.status_code, 400)
        self.register()

    def test_rejected_changes_leave_original_intact(self):
        self.register()
        path = self.add()
        tag = self.tag(path)
        for method in ("PUT", "DELETE"):
            self.assertEqual(self.call(path, method, {}, "null", tag).status_code, 403)
            self.assertEqual(self.call(path, method, {}, tag="W/" + tag).status_code, 412)
        self.assertEqual(self.call(path, "PUT", {"service": "lost"}, tag=tag).status_code, 400)
        self.assertEqual(self.call(path).json, ITEM)
        self.assertEqual(self.tag(path), tag)

    def test_retrying_a_save_cannot_duplicate_or_replace_it(self):
        self.register()
        data = dict(ITEM, request_id="1234abcd" * 4)
        path = self.add(**data)
        retry = self.call("logins", "POST", data)
        self.assertEqual(retry.status_code, 200)
        self.assertEqual("logins/" + retry.json["id"], path)
        changed = dict(data, notes="another version")
        self.assertEqual(self.call("logins", "POST", changed).status_code, 409)
        self.assertEqual(len(self.call("logins").json), 1)
        self.assertEqual(self.call(path).json, ITEM)
        self.register("two")
        self.assertNotEqual(self.add(**data), path)
        self.assertEqual(self.call(path).status_code, 404)

    def test_save_reference_validation(self):
        self.register()
        for invalid in ([], 42, "", "z" * 32, "f" * 33):
            result = self.call("logins", "POST", dict(ITEM, request_id=invalid))
            self.assertEqual(result.status_code, 400)
        self.assertEqual(self.call("logins").json, [])

    def test_password_generator(self):
        self.register()
        for symbols in (True, False):
            result = self.call("generate", "POST", {"length": 32, "symbols": symbols})
            value = result.json["password"]
            self.assertEqual(len(value), 32)
            for group in (string.ascii_lowercase, string.ascii_uppercase, string.digits):
                self.assertTrue(set(value).intersection(group))
            self.assertEqual(not value.isalnum(), symbols)
        for invalid in (11, 65, False, "32"):
            self.assertEqual(self.call("generate", "POST", {"length": invalid}).status_code, 400)

    def tag(self, path):
        return self.call(path).headers["ETag"]

    def test_head_never_mutates(self):
        self.register()
        path = self.add()
        before = self.tag(path)
        for data in (None, {}):
            response = self.call(path, "HEAD", data, tag=before)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data, b"")
            self.assertEqual(self.tag(path), before)
        self.assertEqual(self.call(path).json, ITEM)

    def test_stale_edits_and_deletes(self):
        self.register()
        path = self.add()
        old = self.tag(path)
        new = dict(ITEM, service="Updated")
        self.assertEqual(self.call(path, "PUT", new, tag=old).status_code, 204)
        self.assertNotEqual(old, self.tag(path))
        for method in ("PUT", "DELETE"):
            for tag, status in [(None, 428), (old, 412), ("*", 412)]:
                self.assertEqual(self.call(path, method, ITEM, tag=tag).status_code, status)
        self.assertEqual(self.call(path).json, new)

    def test_unicode_password_and_notes(self):
        self.register()
        data = dict(ITEM, service="ईमेल", username=" Zoë ", password="  桜🔑  ", notes="  one\ntwo  ")
        self.assertEqual(self.call(self.add(**data)).json, data)

    def test_case_insensitive_duplicate(self):
        self.register()
        result = self.call("register", "POST", {"name": " ONE ", "password": MASTER})
        self.assertEqual(result.status_code, 409)

    def test_missing_account_and_corrupt_salt(self):
        self.register()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE accounts SET salt=?", (b"short",))
        for name in ("one", "missing"):
            self.assertEqual(
                self.call("unlock", "POST", {"name": name, "password": MASTER}).status_code, 401
            )

    def test_reject_invalid_fields_and_bad_json(self):
        self.register()
        for invalid in ("a", "two words", "ééé", "x" * 33):
            result = self.call("register", "POST", {"name": invalid, "password": MASTER})
            self.assertEqual(result.status_code, 400)
        for item in [
            dict(ITEM, service="v" * 101),
            dict(ITEM, notes="\x00"),
            dict(ITEM, notes=chr(0xD800)),
        ]:
            self.assertEqual(self.call("logins", "POST", item).status_code, 400)
        for text, code in [
            (b'{"missing":', 400),
            (b"[" * 1500 + b"]" * 1500, 400),
            (b" " * 33000, 413),
        ]:
            response = self.client.post(
                "/api/logins",
                data=text,
                content_type="application/json",
                base_url=ORIGIN,
                headers={"Origin": ORIGIN},
            )
            self.assertEqual(response.status_code, code)
        self.assertFalse(self.call("logins").json)

    def test_unknown_origin_and_anonymous_writes(self):
        credentials = {"name": "one", "password": MASTER}
        for origin in ("null", "", "http://127.0.0.1:8766"):
            self.assertEqual(self.call("register", "POST", credentials, origin).status_code, 403)
        for endpoint in ("generate", "lock", "logins"):
            self.assertEqual(self.call(endpoint, "POST", {}).status_code, 401)

    def test_independent_sessions(self):
        self.register()
        first = self.token
        self.token = self.call("unlock", "POST", {"name": "one", "password": MASTER}).json["token"]
        self.assertNotEqual(self.token, first)
        self.call("lock", "POST", {})
        self.assertEqual(self.call("logins").status_code, 401)
        self.token = first
        self.assertEqual(self.call("logins").status_code, 200)

    def test_database_error_is_safe_to_display(self):
        self.register()
        with patch("vault.database", side_effect=sqlite3.OperationalError("private details")):
            result = self.call("logins")
        self.assertEqual(result.status_code, 503)
        self.assertNotIn("private details", result.json["error"])

    def test_limits(self):
        self.register()
        item = {
            "service": "a" * 100,
            "username": "b" * 254,
            "password": "c" * 512,
            "notes": "d" * 2000,
        }
        self.assertEqual(self.call(self.add(**item)).json, item)
        for field, value in item.items():
            self.assertEqual(
                self.call("logins", "POST", {**item, field: value + "x"}).status_code, 400
            )
        for size in (12, 64):
            self.assertEqual(
                len(self.call("generate", "POST", {"length": size}).json["password"]), size
            )

    def test_backup_restore(self):
        self.register()
        path = self.add()
        backup = self.path.with_name("copy.sqlite3")
        with closing(sqlite3.connect(self.path)) as source, closing(sqlite3.connect(backup)) as target:
            source.backup(target)
        self.client = create_app(backup).test_client()
        self.assertEqual(self.call(path).status_code, 401)
        self.token = self.call("unlock", "POST", {"name": "one", "password": MASTER}).json["token"]
        self.assertEqual(self.call(path).json, ITEM)

    def test_simultaneous_saves_preserve_one_complete_revision(self):
        from concurrent.futures import ThreadPoolExecutor

        self.register()
        path = self.add()
        tag = self.tag(path)
        headers = {"Origin": ORIGIN, "Authorization": "Bearer " + self.token, "If-Match": tag}

        def save(index):
            response = self.app.test_client().put(
                "/api/" + path,
                base_url=ORIGIN,
                headers=headers,
                json=dict(ITEM, username=f"user{index}", notes=f"revision {index}"),
            )
            return response.status_code

        with ThreadPoolExecutor(max_workers=8) as workers:
            codes = list(workers.map(save, range(16)))
        self.assertEqual(codes.count(204), 1)
        self.assertEqual(codes.count(412), 15)
        winner = codes.index(204)
        result = self.call(path).json
        self.assertEqual(result["username"], f"user{winner}")
        self.assertEqual(result["notes"], f"revision {winner}")

    def test_saving_identical_fields_changes_the_ciphertext(self):
        self.register()
        path = self.add()
        before = self.tag(path)
        self.assertEqual(self.call(path, "PUT", ITEM, tag=before).status_code, 204)
        self.assertNotEqual(before, self.tag(path))
        self.assertEqual(self.call(path).json, ITEM)

    def test_short_ciphertext_and_invalid_key(self):
        self.register()
        path = self.add()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE logins SET payload=?", (b"truncated",))
            db.execute("UPDATE accounts SET wrapped_key=?", (b"broken",))
        self.assertEqual(self.call(path).status_code, 409)
        response = self.call("unlock", "POST", {"name": "one", "password": MASTER})
        self.assertEqual(response.status_code, 401)
