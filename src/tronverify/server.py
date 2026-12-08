"""Loopback-only desktop web application with CSRF and browser isolation."""

import json
import secrets
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .bundles import strict_json
from .cash_web import CashRouter
from .service import Monitor, PortfolioDesk


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False


def create_server(path, port=8787, client=None, cert=None, key=None):
    token = secrets.token_urlsafe(32)
    desk = PortfolioDesk(path, client)
    router = CashRouter(path, token, desk)
    if bool(cert) != bool(key):
        raise ValueError("Both TLS certificate and key are required")
    scheme = "https" if cert else "http"
    failures = []

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(15)

        def log_message(self, *_):
            pass

        def reply(self, status, body, content_type="application/json; charset=utf-8"):
            payload = (
                body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False, allow_nan=False).encode()
            )
            self.send_response(status)
            for name, value in {
                "Content-Type": content_type,
                "Content-Length": str(len(payload)),
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
                "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            }.items():
                self.send_header(name, value)
            self.end_headers()
            try:
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def valid_host(self):
            actual_port = self.server.server_address[1]
            return self.headers.get("Host") in (f"127.0.0.1:{actual_port}", f"localhost:{actual_port}")

        def do_GET(self):
            if not self.valid_host():
                return self.reply(403, {"error": "Invalid host"})
            path = urlsplit(self.path).path
            if path == "/health":
                return self.reply(200, {"status": "ok", "version": "0.3.0"})
            if path == "/about":
                return self.reply(
                    200,
                    b'<!doctype html><meta charset="utf-8"><title>TRON Verify</title><h1>TRON Verify 0.3</h1><p>Local payment tracking, encrypted storage and ML-DSA signed evidence.</p><p>Documentation and the academic background are in the repository docs directory.</p><a href="/">Back to the app</a>',
                    "text/html; charset=utf-8",
                )
            try:
                result = router.get(path)
                return self.reply(*result) if result else self.reply(404, {"error": "Not found"})
            except (ValueError, KeyError, TypeError, OSError):
                return self.reply(400, {"error": "Unable to read the requested resource"})

        def do_POST(self):
            if not self.valid_host():
                return self.reply(403, {"error": "Invalid host"})
            actual_port = self.server.server_address[1]
            if self.headers.get("Origin") not in (
                None,
                f"{scheme}://127.0.0.1:{actual_port}",
                f"{scheme}://localhost:{actual_port}",
            ):
                return self.reply(403, {"error": "Invalid origin"})
            if self.path != "/cash/api/action" or not secrets.compare_digest(
                self.headers.get("X-CSRF-Token", ""), token
            ):
                return self.reply(403, {"error": "Missing or invalid CSRF token"})
            try:
                if self.headers.get("Content-Type", "").split(";", 1)[0].strip() != "application/json":
                    return self.reply(415, {"error": "Expected application/json"})
                if self.headers.get("Transfer-Encoding"):
                    return self.reply(400, {"error": "Chunked requests are not supported"})
                length = int(self.headers.get("Content-Length", "0"))
                if not 1 <= length <= 18 * 1024 * 1024:
                    return self.reply(413, {"error": "Invalid request size"})
                payload = strict_json(self.rfile.read(length))
                if not isinstance(payload, dict) or not isinstance(payload.get("action"), str):
                    raise ValueError("Expected an action object")
                password_action = payload["action"] in ("vault_open", "vault_create")
                if password_action:
                    now = time.monotonic()
                    failures[:] = [t for t in failures if now - t < 60]
                    if len(failures) >= 5:
                        return self.reply(429, {"error": "Too many unsuccessful attempts. Try again in one minute."})
                try:
                    value = router.post(payload)
                except ValueError:
                    if password_action:
                        failures.append(time.monotonic())
                    raise
                if password_action:
                    failures.clear()
                self.reply(200, value)
            except (ValueError, KeyError, TypeError, OSError) as exc:
                self.reply(400, {"error": str(exc) or "Operation failed"})

    server = LocalServer(("127.0.0.1", port), Handler)
    if cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    server.desk = desk
    server.monitor = Monitor(desk)
    server.scheme = scheme
    return server


def serve(path, port=8787, client=None, cert=None, key=None, browser=False):
    server = create_server(path, port, client, cert, key)
    url = f"{server.scheme}://127.0.0.1:{server.server_address[1]}/"
    server.monitor.start()
    print(f"TRON Verify 0.3.0 | {url}\nKeep this process running. Ctrl+C to stop.", flush=True)
    if browser:
        import webbrowser

        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.monitor.close()
        server.server_close()
        server.desk.vault.close()
