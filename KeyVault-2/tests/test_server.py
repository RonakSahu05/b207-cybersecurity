"""Exercise the actual loopback server with disposable HTTP and HTTPS vaults."""

import http.client
import json
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from vault.__main__ import HOST, build_server


def local_certificate(directory):
    # The private key and client trust are confined to this test.
    if not shutil.which("openssl"):
        raise unittest.SkipTest("The HTTPS integration test needs the openssl command")
    config = directory / "certificate.cnf"
    config.write_text(
        "[req]\nprompt=no\ndistinguished_name=subject\nx509_extensions=ext\n"
        "[subject]\nCN=127.0.0.1\n[ext]\nsubjectAltName=IP:127.0.0.1\n"
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-new",
            "-x509",
            "-nodes",
            "-days",
            "1",
            "-newkey",
            "rsa:2048",
            "-keyout",
            "localhost-key.pem",
            "-out",
            "localhost.pem",
            "-config",
            config.name,
        ],
        cwd=directory,
        capture_output=True,
        check=True,
    )
    return directory / "localhost.pem"


class ServerTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)

    def start(self):
        with socket.socket() as sock:
            sock.bind((HOST, 0))
            self.port = sock.getsockname()[1]
        server, self.origin = build_server(self.directory, self.port)
        server.prepare()
        thread = threading.Thread(target=server.serve, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.stop)

    def test_http_boot(self):
        self.start()
        conn = http.client.HTTPConnection(HOST, self.port, timeout=5)
        self.addCleanup(conn.close)
        for path in (
            "/",
            "/static/app.js",
            "/static/style.css",
            "/static/mark.svg",
            "/static/engraving.svg",
        ):
            conn.request("GET", path)
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            self.assertTrue(response.read())

    def test_incomplete_tls_config(self):
        (self.directory / "localhost.pem").touch()
        with self.assertRaises(ValueError):
            build_server(self.directory)

    def test_unreadable_database_is_left_alone(self):
        path = self.directory / "vault.sqlite3"
        original = b"not a database" * 20
        path.write_bytes(original)
        with self.assertRaisesRegex(ValueError, "vault.sqlite3"):
            build_server(self.directory)
        self.assertEqual(path.read_bytes(), original)

    def test_https_vault(self):
        cert = local_certificate(self.directory)
        self.start()
        self.assertTrue(self.origin.startswith("https://"))
        ctx = ssl.create_default_context(cafile=str(cert))
        conn = http.client.HTTPSConnection(HOST, self.port, context=ctx, timeout=5)
        self.addCleanup(conn.close)
        conn.connect()
        self.assertIn(conn.sock.version(), {"TLSv1.2", "TLSv1.3"})
        headers = {"Origin": self.origin, "Content-Type": "application/json"}

        def request(method, path, status, data=None):
            conn.request(
                method, "/api/" + path, json.dumps(data) if data is not None else None, headers
            )
            response = conn.getresponse()
            self.assertEqual(response.status, status)
            return json.loads(response.read() or b"{}")

        credentials = {"name": "local", "password": "a test passphrase only"}
        login = request("POST", "register", 201, credentials)
        headers["Authorization"] = "Bearer " + login["token"]
        value = {"service": "Demo", "password": "temporary"}
        entry = request("POST", "logins", 201, value)
        path = "logins/" + entry["id"]
        self.assertEqual(request("GET", path, 200)["password"], value["password"])
        request("POST", "lock", 204, {})
        request("GET", path, 401)
        login = request("POST", "unlock", 200, credentials)
        headers["Authorization"] = "Bearer " + login["token"]
        self.assertEqual(request("GET", path, 200)["password"], value["password"])
