import json
import re
import threading
import urllib.error
import urllib.request

import pytest

from tronverify.server import create_server


@pytest.fixture
def server(tmp_path):
    server = create_server(tmp_path / "vault.sqlite3", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
    thread.join(3)


def request(server, path="/", raw=None, headers=None):
    url = f"http://127.0.0.1:{server.server_address[1]}{path}"
    request = urllib.request.Request(url, data=raw, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read(), dict(response.headers)
    except urllib.error.HTTPError as error:
        return error.code, error.read(), dict(error.headers)


def test_static_assets_and_isolation_headers(server):
    for path in ("/", "/cash/assets/cash.css", "/cash/assets/cash.js", "/health"):
        status, body, headers = request(server, path)
        assert status == 200 and body
        assert headers["X-Frame-Options"] == "DENY"
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert request(server, "/cash/assets/../../cli.py")[0] == 404


def test_host_origin_and_csrf_rejected(server):
    assert request(server, headers={"Host": "evil.example"})[0] == 403
    _, html, _ = request(server)
    token = re.search(rb'data-token="([^"]+)"', html)[1].decode()
    raw = b'{"action":"vault_lock"}'
    assert request(server, "/cash/api/action", raw, {"Content-Type": "application/json"})[0] == 403
    assert (
        request(
            server,
            "/cash/api/action",
            raw,
            {"Content-Type": "application/json", "X-CSRF-Token": token, "Origin": "https://evil.example"},
        )[0]
        == 403
    )


def test_api_duplicate_keys_rejected_and_vault_creation(server):
    _, html, _ = request(server)
    token = re.search(rb'data-token="([^"]+)"', html)[1].decode()
    headers = {"Content-Type": "application/json", "X-CSRF-Token": token}
    assert request(server, "/cash/api/action", b'{"action":"vault_lock","action":"demo"}', headers)[0] == 400
    raw = json.dumps({"action": "vault_create", "password": "IntegrationTestPassword!"}).encode()
    assert request(server, "/cash/api/action", raw, headers)[0] == 200
    assert json.loads(request(server, "/cash/api/state")[1])["unlocked"]
    assert request(server, "/cash/api/action", b'{"action":"vault_lock"}', headers)[0] == 200
    locked = json.loads(request(server, "/cash/api/state")[1])
    assert not locked["unlocked"] and "identity" not in locked


def test_password_attempt_limit(server):
    _, html, _ = request(server)
    token = re.search(rb'data-token="([^"]+)"', html)[1].decode()
    headers = {"Content-Type": "application/json", "X-CSRF-Token": token}
    body = b'{"action":"vault_open","password":"WrongPasswordForTest!"}'
    assert [request(server, "/cash/api/action", body, headers)[0] for _ in range(6)] == [400] * 5 + [429]


def test_local_https_requires_and_uses_a_trusted_certificate(tmp_path):
    import datetime as dt
    import ipaddress
    import ssl
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    pem = certificate.public_bytes(serialization.Encoding.PEM)
    cert_path.write_bytes(pem)
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    server = create_server(tmp_path / "vault.sqlite3", port=0, cert=cert_path, key=key_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        context = ssl.create_default_context(cadata=pem.decode())
        with urllib.request.urlopen(
            f"https://127.0.0.1:{server.server_address[1]}/health", context=context, timeout=5
        ) as response:
            assert response.status == 200 and json.load(response)["status"] == "ok"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(3)
