import base64
import copy
import io
import json
import sqlite3
import threading
from zipfile import ZIP_DEFLATED, ZipFile

import pytest

from tronverify.bundles import make_bundle, strict_json, verify_bundle
from tronverify.cash_crypto import new_authority, sign_document
from tronverify.exchange import decrypt_file, encrypt_file, exchange_keypair
from tronverify.providers import ComparedProviders, Provider
from tronverify.service import PortfolioDesk
from tronverify.storage import SQLiteVault
from test_core import ADDRESS, PASSWORD, invoice, observation


@pytest.fixture
def desk(tmp_path):
    value = PortfolioDesk(tmp_path / "vault.sqlite3")
    value.action({"action": "vault_create", "password": PASSWORD})
    return value


def test_sqlite_records_are_encrypted_and_reopen(desk):
    desk.action(
        {"action": "contact_save", "name": "PrivateNameUnique", "address": ADDRESS, "note": "SensitiveNoteUnique"}
    )
    raw = desk.vault.path.read_bytes()
    assert b"PrivateNameUnique" not in raw and b"SensitiveNoteUnique" not in raw and b"PRIVATE KEY" not in raw
    desk.vault.close()
    desk.vault.open(PASSWORD)
    assert desk.vault.data["contacts"][0]["note"] == "SensitiveNoteUnique"


def test_sqlite_wrong_password_and_last_record_deletion(desk):
    desk.action({"action": "contact_save", "name": "Test", "address": ADDRESS})
    desk.vault.close()
    with pytest.raises(ValueError):
        desk.vault.open("WrongPassword2026!")
    with sqlite3.connect(desk.vault.path) as connection:
        connection.execute("DELETE FROM records WHERE kind='contacts'")
    with pytest.raises(ValueError):
        desk.vault.open(PASSWORD)


def test_sqlite_stale_writer_rejected_without_data_loss(desk):
    second = SQLiteVault(desk.vault.path)
    second.open(PASSWORD)
    desk.action({"action": "contact_save", "name": "Newest", "address": ADDRESS})
    with pytest.raises(ValueError, match="another process"):
        second.save()
    second.close()
    second.open(PASSWORD)
    assert second.data["contacts"][0]["name"] == "Newest"


def test_sqlite_backup_and_rollback(desk):
    invoice(desk)
    desk.vault.save()
    blob = desk.vault.export("DifferentBackupPassword!")
    desk.vault.data["invoices"] = []
    desk.vault.save()
    desk.vault.restore(blob, "DifferentBackupPassword!")
    assert len(desk.vault.data["invoices"]) == 1
    assert desk.vault.path.with_name("before-restore.tvault").exists()
    desk.vault.close()
    desk.vault.open(PASSWORD)
    assert len(desk.vault.data["invoices"]) == 1


def test_partial_payments_sum_and_repeated_check_is_idempotent(desk):
    entry = invoice(desk)
    first = observation(30000000)
    second = observation(20000000)
    identifier = entry["document"]["body"]["id"]
    assert desk.apply_observation(first, identifier)["status"] == "underpaid"
    desk.apply_observation(first, identifier)
    assert entry["received_units"] == 30000000
    assert desk.apply_observation(second, identifier)["status"] == "paid"
    assert entry["received_units"] == 50000000 and len(entry["payments"]) == 2
    state = next(v for v in desk.state()["invoices"] if v["id"] == identifier)
    assert state["remaining"] == "0" and state["payment_count"] == 2


def test_partial_payment_cannot_credit_another_invoice(desk):
    first, second = invoice(desk), invoice(desk)
    payment = observation(10000000)
    desk.apply_observation(payment, first["document"]["body"]["id"])
    assert desk.apply_observation(payment, second["document"]["body"]["id"])["status"] == "already_used"
    assert not second.get("payments")


def test_provider_changed_amount_for_recorded_txid_is_rejected(desk):
    entry = invoice(desk)
    payment = observation(10000000)
    desk.apply_observation(payment, entry["document"]["body"]["id"])
    changed = copy.deepcopy(payment)
    changed["transfers"][0]["amount_units"] = 20000000
    with pytest.raises(ValueError, match="changed"):
        desk.apply_observation(changed, entry["document"]["body"]["id"])
    assert entry["received_units"] == 10000000


def test_failure_cannot_remove_previous_credit(desk):
    entry = invoice(desk)
    identifier = entry["document"]["body"]["id"]
    desk.apply_observation(observation(10000000), identifier)
    bad = observation(30000000)
    bad.update(status="failed", solidified=False)
    desk.apply_observation(bad, identifier)
    assert entry["received_units"] == 10000000 and entry["status"] == "underpaid"


def test_bundle_verifies_and_modified_extra_missing_files_fail(desk):
    entry = invoice(desk)
    identifier = entry["document"]["body"]["id"]
    desk.apply_observation(observation(), identifier)
    result = desk.action({"action": "bundle_export", "id": identifier})
    blob = base64.b64decode(result["file_base64"])
    root = desk.vault.data["authority"]["root"]
    assert verify_bundle(blob, root)["ok"]
    assert not verify_bundle(blob, new_authority()["root"])["ok"]
    with ZipFile(io.BytesIO(blob)) as archive:
        original = {n: archive.read(n) for n in archive.namelist()}
    for mode in ("modified", "extra", "missing", "traversal"):
        files = dict(original)
        if mode == "modified":
            files["invoice.json"] += b" "
        elif mode == "extra":
            files["extra.json"] = b"{}"
        elif mode == "missing":
            files.pop("invoice.json")
        else:
            files["../outside"] = b"no"
        output = io.BytesIO()
        with ZipFile(output, "w", ZIP_DEFLATED) as archive:
            for name, raw in files.items():
                archive.writestr(name, raw)
        assert not verify_bundle(output.getvalue(), root)["ok"], mode


def test_bundle_rejects_signed_observation_bound_to_another_invoice(desk):
    entry = invoice(desk)
    identifier = entry["document"]["body"]["id"]
    check = desk.apply_observation(observation(), identifier)
    body = copy.deepcopy(check["document"]["body"])
    body["invoice_sha256"] = "0" * 64
    malicious = sign_document(body, desk.vault.data["authority"])
    blob = make_bundle(entry["document"], [malicious], desk.vault.data["authority"])
    assert not verify_bundle(blob, desk.vault.data["authority"]["root"])["ok"]


@pytest.mark.parametrize("raw", [b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}'])
def test_strict_json_rejects_ambiguous_values(raw):
    with pytest.raises(ValueError):
        strict_json(raw)


def test_monitor_does_not_extend_idle_timeout(desk):
    entry = invoice(desk)
    desk.client = type(
        "Fake",
        (),
        {"candidates": lambda self, body: [observation()["txid"]], "lookup": lambda self, txid: observation()},
    )()
    idle = desk.vault.last_activity
    result = desk.monitor_once()
    assert result["checked"] == 1 and entry["status"] == "paid"
    assert desk.vault.last_activity == idle
    desk.vault.close()
    assert desk.monitor_once()["skipped"] == "locked"


def test_monitor_releases_mutex_during_network_and_aborts_after_lock(desk):
    invoice(desk)
    started, release = threading.Event(), threading.Event()

    class Slow:
        def candidates(self, body):
            started.set()
            assert release.wait(5)
            return [observation()["txid"]]

        def lookup(self, txid):
            return observation()

    desk.client = Slow()
    worker = threading.Thread(target=desk.monitor_once)
    worker.start()
    assert started.wait(5)
    acquired = desk.vault.lock.acquire(timeout=0.5)
    assert acquired
    try:
        desk.vault.close()
    finally:
        desk.vault.lock.release()
        release.set()
    worker.join(5)
    assert not worker.is_alive() and not desk.vault.unlocked


def test_ambiguous_scan_requires_manual_assignment(desk):
    invoice(desk, "50")
    invoice(desk, "40")
    desk.client = type("Never", (), {"candidates": lambda *_: pytest.fail("Ambiguous scan queried API")})()
    assert desk.scan(desk.state()["invoices"][0]["id"])["ambiguous"]


def test_csv_formula_is_escaped(desk):
    entry = invoice(desk)
    entry["document"]["body"]["title"] = "=1+1"
    assert "'=1+1" in desk.action({"action": "invoices_csv"})["csv"]


def test_explicit_external_root_pin_required(desk):
    root = new_authority()["root"]
    cert = __import__("cryptography").x509.load_pem_x509_certificate(root.encode())
    from tronverify.cash_crypto import fingerprint

    pin = fingerprint(cert)
    with pytest.raises(ValueError, match="fingerprint"):
        desk.action({"action": "trust_add", "label": "Other", "pem": root, "fingerprint": "0" * 64})
    desk.action({"action": "trust_add", "label": "Other", "pem": root, "fingerprint": pin})
    assert desk.state()["trusted_roots"][0]["fingerprint"] == pin


def test_exchange_roundtrip_tamper_and_wrong_recipient():
    private, public = exchange_keypair("RecipientPassword!")
    encrypted = encrypt_file(b"Private evidence", public)
    assert b"Private evidence" not in encrypted
    assert decrypt_file(encrypted, private, "RecipientPassword!") == b"Private evidence"
    changed = json.loads(encrypted)
    cipher = bytearray(base64.b64decode(changed["ciphertext"]))
    cipher[0] ^= 1
    changed["ciphertext"] = base64.b64encode(cipher).decode()
    with pytest.raises(ValueError):
        decrypt_file(json.dumps(changed).encode(), private, "RecipientPassword!")
    wrong, _ = exchange_keypair("OtherPassword!")
    with pytest.raises(ValueError):
        decrypt_file(encrypted, wrong, "OtherPassword!")


def test_compared_providers_fail_closed():
    class Fake:
        def __init__(self, base_url, status="confirmed", fail=False):
            self.base_url, self.status, self.fail = base_url, status, fail

        def lookup(self, txid):
            if self.fail:
                raise ValueError("Offline")
            result = observation()
            result.update(source=self.base_url, status=self.status)
            return result

    a, b = Fake("https://a.example"), Fake("https://b.example")
    assert ComparedProviders(a, b).lookup("0" * 64)["comparison"] == "agree"
    b.status = "failed"
    assert ComparedProviders(a, b).lookup("0" * 64)["status"] == "unknown"
    b.fail = True
    assert not ComparedProviders(a, b).lookup("0" * 64)["solidified"]


@pytest.mark.parametrize(
    "url", ["http://example.com", "https://user:pass@example.com", "https://example.com/path", "file:///tmp/x"]
)
def test_provider_origin_validation(url):
    with pytest.raises(ValueError):
        Provider(url)
