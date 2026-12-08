import base64
import copy
import hashlib
import json

import pytest

from tronverify.cash import CashDesk, match_payment, verify_audit
from tronverify.cash_crypto import new_authority, sign_document, verify_document
from tronverify.ocr import candidates
from tronverify.tron import USDT, TRANSFER_TOPIC, address_hex, address_base58, clean_txid, inspect_transaction, units
from tronverify.vault import unseal

ADDRESS = "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL"
OTHER = USDT
PASSWORD = "TestVaultPassword2026!"


def varint(value):
    out = bytearray()
    while value > 127:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def field(number, value):
    return varint(number * 8 + (2 if isinstance(value, bytes) else 0)) + (
        varint(len(value)) + value if isinstance(value, bytes) else varint(value)
    )


def transaction(kind=1, amount=50000000):
    value = field(1, bytes.fromhex(address_hex(OTHER))) + field(2, bytes.fromhex(address_hex(ADDRESS)))
    if kind == 1:
        value += field(3, amount)
    else:
        value += field(4, b"\xa9\x05\x9c\xbb" + b"\0" * 64)
    raw = field(11, field(1, kind) + field(2, field(2, value)))
    txid = hashlib.sha256(raw).hexdigest()
    return (
        txid,
        {"txID": txid, "raw_data_hex": raw.hex(), "ret": [{"contractRet": "SUCCESS"}]},
        {
            "id": txid,
            "blockNumber": 1234,
            "blockTimeStamp": 100000,
            "receipt": {"result": "SUCCESS", "energy_usage_total": 1},
            "fee": 2,
        },
    )


@pytest.fixture(scope="module")
def authority():
    return new_authority()


@pytest.fixture
def desk(tmp_path):
    desk = CashDesk(tmp_path / "vault.enc")
    desk.action({"action": "vault_create", "password": PASSWORD})
    return desk


def invoice(desk, amount="50"):
    return desk.create_invoice(
        {"title": "Test", "amount": amount, "recipient": ADDRESS, "asset": "TRX"}, created_ms=1000
    )


def observation(amount=50000000, network="mainnet"):
    txid, tx, info = transaction(amount=amount)
    return inspect_transaction(txid, tx, info, network=network)


def test_document_roundtrip_and_domain(authority):
    doc = sign_document({"kind": "invoice", "amount": "50"}, authority)
    assert verify_document(doc, authority["root"])["ok"]
    doc["body"]["amount"] = "500"
    assert not verify_document(doc, authority["root"])["ok"]


def test_wrong_anchor_rejected(authority):
    doc = sign_document({"kind": "invoice"}, authority)
    assert not verify_document(doc, new_authority()["root"])["ok"]


def test_revoked_leaf_rejected(authority):
    from cryptography import x509

    serial = x509.load_pem_x509_certificate(authority["leaf"].encode()).serial_number
    assert not verify_document(sign_document({"kind": "invoice"}, authority), authority["root"], [serial])["ok"]


def test_vault_hides_private_data_and_reopens(desk):
    desk.action({"action": "contact_save", "name": "PrivateClientXYZ", "address": ADDRESS, "note": "SecretNoteXYZ"})
    raw = desk.vault.path.read_bytes()
    assert b"SecretNoteXYZ" not in raw and b"PRIVATE KEY" not in raw
    desk.vault.close()
    desk.vault.open(PASSWORD)
    assert desk.vault.data["contacts"][0]["note"] == "SecretNoteXYZ"


def test_wrong_password_preserves_file(desk):
    raw = desk.vault.path.read_bytes()
    desk.vault.close()
    with pytest.raises(ValueError):
        desk.vault.open("WrongPassword2026!")
    assert desk.vault.path.read_bytes() == raw


def test_vault_tamper_and_kdf_header_rejected(desk):
    raw = json.loads(desk.vault.path.read_bytes())
    encrypted = bytearray(base64.b64decode(raw["ciphertext"]))
    encrypted[0] ^= 1
    raw["ciphertext"] = base64.b64encode(encrypted).decode()
    with pytest.raises(ValueError):
        unseal(json.dumps(raw).encode(), PASSWORD)
    raw["memory_kib"] = 999999999
    with pytest.raises(ValueError, match="format"):
        unseal(json.dumps(raw).encode(), PASSWORD)


def test_backup_different_password_and_atomic_restore(desk):
    entry = invoice(desk)
    desk.vault.save()
    blob = desk.vault.export("BackupPassword2026!")
    desk.vault.data["invoices"] = []
    desk.vault.save()
    with pytest.raises(ValueError):
        desk.vault.restore(blob, "WrongPassword2026!")
    assert not desk.vault.data["invoices"]
    desk.vault.restore(blob, "BackupPassword2026!")
    assert desk.vault.data["invoices"][0]["document"] == entry["document"]
    assert desk.vault.path.with_name("before-restore.enc").exists()


def test_idle_lock(desk):
    desk.vault.last_activity -= 901
    assert not desk.state()["unlocked"]
    with pytest.raises(ValueError):
        desk.action({"action": "demo"})


@pytest.mark.parametrize("value", ["NaN", "-1", "0", "1.0000001", "1e4", "1;rm", "inf"])
def test_invalid_amounts(value):
    with pytest.raises(ValueError):
        units(value)


def test_address_checksum_and_roundtrip():
    assert address_base58(address_hex(ADDRESS)) == ADDRESS
    with pytest.raises(ValueError):
        address_hex(ADDRESS[:-1] + "M")
    assert units("0,000001") == 1


def test_txid_and_raw_hash_binding():
    txid, tx, info = transaction()
    assert inspect_transaction(txid, tx, info)["transfers"][0]["amount_units"] == 50000000
    # The JSON view is not used to determine TRX destination or value.
    tx["raw_data"] = {"contract": [{"parameter": {"value": {"amount": 99999999}}}]}
    assert inspect_transaction(txid, tx, info)["transfers"][0]["amount_units"] == 50000000
    tx["raw_data_hex"] += "00"
    with pytest.raises(ValueError, match="SHA-256"):
        inspect_transaction(txid, tx, info)


def test_pending_and_failed_not_payment(desk):
    body = invoice(desk)["document"]["body"]
    txid, tx, info = transaction()
    assert match_payment(body, inspect_transaction(txid, tx, {}))["status"] == "pending"
    info["receipt"]["result"] = "REVERT"
    assert inspect_transaction(txid, tx, info)["status"] == "failed"
    tx["ret"][0]["contractRet"] = "REVERT"
    assert match_payment(body, inspect_transaction(txid, tx, info))["status"] == "mismatch"


def test_usdt_actual_event_not_input():
    txid, tx, info = transaction(kind=31)
    info["log"] = [
        {
            "address": address_hex(USDT)[2:],
            "topics": [TRANSFER_TOPIC, "0" * 24 + address_hex(OTHER)[2:], "0" * 24 + address_hex(ADDRESS)[2:]],
            "data": f"{1234567:064x}",
        }
    ]
    value = inspect_transaction(txid, tx, info)
    assert value["transfers"][0]["amount_units"] == 1234567
    assert value["transfers"][0]["contract"] == USDT
    info["log"][0]["address"] = address_hex(ADDRESS)[2:]
    assert inspect_transaction(txid, tx, info)["status"] == "unsupported"


def test_wrong_receipt_id_rejected():
    txid, tx, info = transaction()
    info["id"] = "0" * 64
    with pytest.raises(ValueError):
        inspect_transaction(txid, tx, info)


def test_matching_amount_receiver_network_and_time(desk):
    body = invoice(desk)["document"]["body"]
    observed = observation()
    assert match_payment(body, observed)["status"] == "paid"
    assert match_payment(body, observation(49000000))["status"] == "underpaid"
    assert match_payment(body, observation(51000000))["status"] == "overpaid"
    assert match_payment(body, observation(network="demo"))["status"] == "mismatch"
    observed["transfers"][0]["receiver"] = OTHER
    assert match_payment(body, observed)["status"] == "mismatch"
    observed = observation()
    observed["block_timestamp"] = 999
    assert match_payment(body, observed)["status"] == "mismatch"


def test_one_txid_cannot_close_two_invoices(desk):
    first, second = invoice(desk), invoice(desk)
    assert desk.apply_observation(observation(), first["document"]["body"]["id"])["status"] == "paid"
    assert desk.apply_observation(observation(), second["document"]["body"]["id"])["status"] == "already_used"
    assert second["status"] != "paid"


def test_demo_separation_and_idempotence(desk):
    desk.action({"action": "demo"})
    desk.action({"action": "demo"})
    assert len(desk.state()["invoices"]) == 3
    assert all(i["network"] == "demo" for i in desk.state()["invoices"])
    with pytest.raises(ValueError, match="Mainnet"):
        desk.check("0" * 64, desk.state()["invoices"][0]["id"])


def test_rotation_blocks_old_invoice_then_resign(desk):
    entry = invoice(desk)
    old = copy.deepcopy(entry["document"])
    desk.action({"action": "rotate_signer"})
    assert not verify_document(old, desk.vault.data["authority"]["root"], desk.vault.data["authority"]["revoked"])["ok"]
    with pytest.raises(ValueError, match="Podpis"):
        desk.apply_observation(observation(), entry["document"]["body"]["id"])
    desk.action({"action": "invoice_resign", "id": entry["document"]["body"]["id"]})
    assert desk.apply_observation(observation(), entry["document"]["body"]["id"])["status"] == "paid"


def test_audit_changed_entry_detected(desk):
    invoice(desk)
    assert verify_audit(desk.vault.data["audit"])["ok"]
    desk.vault.data["audit"][0]["details"]["id"] = "FAKE"
    assert not verify_audit(desk.vault.data["audit"])["ok"]


def test_ocr_txid_candidates_and_link():
    txid = "abcdef0123456789" * 4
    assert candidates(txid[:32] + "\n" + txid[32:]) == [txid]
    assert clean_txid("https://tronscan.org/#/transaction/" + txid) == txid
