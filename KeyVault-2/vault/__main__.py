"""Loopback server. TLS is enabled only with a local certificate and key."""

import os
import sqlite3
import ssl
import threading
from pathlib import Path

from cheroot.ssl.builtin import BuiltinSSLAdapter
from cheroot.wsgi import Server

from . import create_app

HOST = "127.0.0.1"
PORT = 8765


def build_server(directory, port=PORT):
    cert = directory / "localhost.pem"
    key = directory / "localhost-key.pem"
    tls = cert.exists() or key.exists()
    if tls and not (cert.is_file() and key.is_file()):
        raise ValueError("HTTPS needs both localhost.pem and localhost-key.pem in instance/.")

    origin = f"{'https' if tls else 'http'}://{HOST}:{port}"
    try:
        app = create_app(directory / "vault.sqlite3", origin)
    except sqlite3.Error as exc:
        raise ValueError(
            "Couldn’t open instance/vault.sqlite3. Keep the file, check permissions and try a backup."
        ) from exc
    server = Server((HOST, port), app, numthreads=4, max=4, server_name=HOST)
    server.max_request_body_size = 65536
    server.max_request_header_size = 16384
    if tls:
        adapter = BuiltinSSLAdapter(str(cert), str(key))
        adapter.context.minimum_version = ssl.TLSVersion.TLSv1_2
        server.ssl_adapter = adapter
    return server, origin


def main():
    os.umask(0o077)
    directory = Path(__file__).resolve().parent.parent / "instance"
    try:
        server, origin = build_server(directory)
        server.prepare()
    except (OSError, ValueError) as exc:
        raise SystemExit(f"KeyVault couldn't start. {exc}") from exc

    stop = threading.Event()

    def cleanup():
        while not stop.wait(15):
            server.wsgi_app.extensions["sessions"].sweep()

    threading.Thread(target=cleanup, daemon=True).start()
    print(f"Open {origin} in your browser. Press Ctrl+C here to stop KeyVault.", flush=True)
    try:
        server.serve()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.stop()


if __name__ == "__main__":
    main()
