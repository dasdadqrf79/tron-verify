"""Invoices, matching, contacts and encrypted persistence for the local cash desk."""

import base64
import copy
import datetime as dt
import hashlib
import io
import uuid

import qrcode

from .cash_crypto import iso_now, public_identity, rotate_signer, sign_document, verify_document
from .crypto import canonical
from .tron import TronClient, USDT, amount_text, normalize_address, units
from .vault import Vault


def text(value, maximum=200, required=True):
    if not isinstance(value, str) or len(value.strip()) > maximum or (required and not value.strip()):
        raise ValueError(f"Nieprawidłowy tekst (maks. {maximum} znaków)")
    return value.strip()


def audit(data, kind, details):
    entry = {
        "seq": len(data["audit"]) + 1,
        "at": iso_now(),
        "kind": kind,
        "details": details,
        "previous": data["audit"][-1]["hash"] if data["audit"] else "0" * 64,
    }
    entry["hash"] = hashlib.sha256(canonical(entry)).hexdigest()
    data["audit"].append(entry)


def verify_audit(entries):
    previous = "0" * 64
    for i, entry in enumerate(entries, 1):
        content = {k: v for k, v in entry.items() if k != "hash"}
        if (
            entry.get("seq") != i
            or entry.get("previous") != previous
            or hashlib.sha256(canonical(content)).hexdigest() != entry.get("hash")
        ):
            return {"ok": False, "entry": i}
        previous = entry["hash"]
    return {"ok": True, "entries": len(entries), "head": previous}


def match_payment(invoice, observation):
    checks = [
        {"name": "Sieć", "ok": observation.get("network") == invoice["network"]},
        {
            "name": "Potwierdzony wynik wykonania",
            "ok": observation.get("status") == "confirmed" and observation.get("solidified") is True,
        },
        {"name": "Czas po utworzeniu rachunku", "ok": observation.get("block_timestamp", 0) >= invoice["created_ms"]},
    ]
    transfers = [
        t
        for t in observation.get("transfers", [])
        if t["asset"] == invoice["asset"]
        and t["receiver"] == invoice["recipient"]
        and (t.get("contract") == USDT if invoice["asset"] == "USDT" else t.get("contract") is None)
    ]
    checks += [{"name": "Odbiorca i kontrakt tokena", "ok": bool(transfers)}]
    # Sum actual Transfer events to the same recipient within this one transaction.
    received = sum(t["amount_units"] for t in transfers)
    checks += [{"name": "Pełna kwota", "ok": received >= invoice["amount_units"]}]
    if not all(c["ok"] for c in checks[:4]):
        status = "pending" if observation.get("status") == "pending" else "mismatch"
    elif received < invoice["amount_units"]:
        status = "underpaid"
    elif received > invoice["amount_units"]:
        status = "overpaid"
    else:
        status = "paid"
    return {
        "status": status,
        "checks": checks,
        "received_units": received,
        "received": amount_text(received),
        "expected": amount_text(invoice["amount_units"]),
        "late": bool(observation.get("block_timestamp", 0) > invoice["due_ms"]),
    }


class CashDesk:
    def __init__(self, path, client=None):
        self.vault = Vault(path)
        self.client = client or TronClient()

    def state(self):
        result = {
            "exists": self.vault.exists,
            "unlocked": self.vault.unlocked,
            "auto_lock_seconds": 900,
            "api": "https://api.trongrid.io",
            "api_key_configured": bool(__import__("os").environ.get("TRONGRID_API_KEY")),
            "usdt_contract": USDT,
        }
        if self.vault.unlocked:
            data = self.vault.data  # Polling does not renew the idle timer.
            invoices = []
            for entry in reversed(data["invoices"]):
                body = entry["document"]["body"]
                invoices.append(
                    {
                        **body,
                        "status": entry["status"],
                        "last_check": entry.get("last_check"),
                        "signature_valid": verify_document(
                            entry["document"], data["authority"]["root"], data["authority"]["revoked"]
                        )["ok"],
                    }
                )
            result.update(
                invoices=invoices,
                contacts=data["contacts"],
                checks=list(reversed(data["checks"][-30:])),
                identity=public_identity(data["authority"]),
                audit=verify_audit(data["audit"]),
                events=list(reversed(data["audit"][-12:])),
                settings=data["settings"],
            )
        return result

    def invoice(self, invoice_id):
        data = self.vault.require()
        return next((i for i in data["invoices"] if i["document"]["body"]["id"] == invoice_id), None)

    def create_invoice(self, payload, network="mainnet", created_ms=None):
        data = self.vault.require()
        if len(data["invoices"]) >= 1000:
            raise ValueError("Osiągnięto limit 1000 rachunków w lokalnym skarbcu")
        asset = payload.get("asset", "USDT")
        if asset not in ("USDT", "TRX") or network not in ("mainnet", "demo"):
            raise ValueError("Nieobsługiwana waluta lub sieć")
        created = created_ms or int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000)
        days = int(payload.get("days", 7))
        if not 1 <= days <= 365:
            raise ValueError("Termin od 1 do 365 dni")
        body = {
            "kind": "invoice",
            "id": "TV-" + uuid.uuid4().hex[:10].upper(),
            "network": network,
            "title": text(payload.get("title", "")),
            "issuer": text(data["settings"]["issuer"], 100),
            "recipient": normalize_address(payload.get("recipient", "")),
            "asset": asset,
            "token_contract": USDT if asset == "USDT" else None,
            "amount_units": units(payload.get("amount", "")),
            "created_ms": created,
            "due_ms": created + days * 86400000,
            "format": 1,
        }
        body["amount"] = amount_text(body["amount_units"])
        document = sign_document(body, data["authority"])
        entry = {"document": document, "status": "pending"}
        data["invoices"].append(entry)
        audit(
            data,
            "invoice_created",
            {"id": body["id"], "network": network, "document_sha256": hashlib.sha256(canonical(document)).hexdigest()},
        )
        return entry

    def apply_observation(self, observation, invoice_id=None):
        data = self.vault.require()
        entry = self.invoice(invoice_id) if invoice_id else None
        if invoice_id and not entry:
            raise ValueError("Nie znaleziono rachunku")
        matching = None
        if entry:
            if not verify_document(entry["document"], data["authority"]["root"], data["authority"]["revoked"])["ok"]:
                raise ValueError("Podpis rachunku nieważny; wystaw ponownie podpis w sekcji zaufania")
            matching = match_payment(entry["document"]["body"], observation)
            other = next(
                (
                    i
                    for i in data["invoices"]
                    if i is not entry
                    and i.get("paid_txid") == observation["txid"]
                    and i["document"]["body"]["network"] == observation["network"]
                ),
                None,
            )
            if other:
                matching["status"] = "already_used"
                matching["checks"].append({"name": "TxID nie został użyty w innym rachunku", "ok": False})
            if matching["status"] in ("paid", "overpaid"):
                entry["status"] = matching["status"]
                entry["paid_txid"] = observation["txid"]
            elif entry["status"] not in ("paid", "overpaid"):
                entry["status"] = matching["status"]
        body = {
            "kind": "payment-observation",
            "id": "CHK-" + uuid.uuid4().hex[:12],
            "at": iso_now(),
            "observation": observation,
            "invoice_id": invoice_id,
            "matching": matching,
            "invoice_sha256": hashlib.sha256(canonical(entry["document"])).hexdigest() if entry else None,
            "scope": "Signed snapshot of the result reported by TronGrid; not an independent TRON block inclusion proof.",
        }
        document = sign_document(body, data["authority"])
        check = {
            "id": body["id"],
            "at": body["at"],
            "txid": observation["txid"],
            "network": observation["network"],
            "status": matching["status"] if matching else observation["status"],
            "invoice_id": invoice_id,
            "document": document,
        }
        data["checks"].append(check)
        if entry:
            entry["last_check"] = {k: v for k, v in check.items() if k != "document"}
        audit(
            data,
            "payment_checked",
            {
                "id": check["id"],
                "txid": observation["txid"],
                "status": check["status"],
                "network": observation["network"],
            },
        )
        return check

    def check(self, txid, invoice_id=None):
        if invoice_id:
            entry = self.invoice(invoice_id)
            if not entry or entry["document"]["body"]["network"] != "mainnet":
                raise ValueError("Sprawdzenie API jest dostępne dla rachunków Mainnet")
        observation = self.client.lookup(txid)
        result = self.apply_observation(observation, invoice_id)
        self.vault.save()
        return result

    def scan(self, invoice_id):
        entry = self.invoice(invoice_id)
        if not entry or entry["document"]["body"]["network"] != "mainnet":
            raise ValueError("Wybierz rachunek Mainnet")
        body = entry["document"]["body"]
        ambiguous = [
            i
            for i in self.vault.data["invoices"]
            if i["status"] not in ("paid", "overpaid")
            and all(i["document"]["body"][k] == body[k] for k in ("recipient", "asset", "amount_units", "network"))
        ]
        if len(ambiguous) > 1:
            raise ValueError(
                "Kilka rachunków ma te same dane. Wybierz właściwy TxID ręcznie, aby uniknąć błędnego przypisania."
            )
        found = []
        for txid in self.client.candidates(body):
            observation = self.client.lookup(txid)
            matching = match_payment(body, observation)
            if matching["status"] in ("paid", "overpaid"):
                found.append(self.apply_observation(observation, invoice_id))
                break
        self.vault.save()
        return {
            "found": found,
            "message": "Sprawdzono do 50 najnowszych wpisów i do 3 kandydatów. Brak wyniku nie oznacza braku wpłaty; użyj TxID dla starszych lub nietypowych operacji.",
        }

    def demo(self):
        data = self.vault.require()
        if any(i["document"]["body"]["network"] == "demo" for i in data["invoices"]):
            return {"message": "Przykłady DEMO są już dostępne"}
        recipient = "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL"
        start = int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000) - 3600000
        for index, (title, amount, paid) in enumerate(
            (
                ("Projekt strony · przykład", "150", "150"),
                ("Konsultacja · przykład", "50", None),
                ("Wsparcie techniczne · przykład", "80", "60"),
            )
        ):
            entry = self.create_invoice(
                {"title": title, "amount": amount, "recipient": recipient, "asset": "USDT", "days": 7}, "demo", start
            )
            if paid:
                txid = hashlib.sha256(f"TRON-VERIFY-DEMO-{index}".encode()).hexdigest()
                observation = {
                    "txid": txid,
                    "network": "demo",
                    "source": "Lokalny przykład DEMO: brak zapytania do blockchain",
                    "observed_at": iso_now(),
                    "status": "confirmed",
                    "solidified": True,
                    "block": 100 + index,
                    "block_timestamp": start + 60000,
                    "fee_sun": 0,
                    "energy": 0,
                    "bandwidth": 0,
                    "transfers": [
                        {
                            "asset": "USDT",
                            "contract": USDT,
                            "sender": recipient,
                            "receiver": recipient,
                            "amount_units": units(paid),
                            "amount": paid,
                        }
                    ],
                }
                self.apply_observation(observation, entry["document"]["body"]["id"])
        self.vault.save()
        return {"message": "Dodano trzy lokalne przykłady DEMO; nie są to rzeczywiste płatności"}

    def qr(self, invoice_id):
        entry = self.invoice(invoice_id)
        if not entry:
            raise ValueError("Nie znaleziono rachunku")
        image = qrcode.make(entry["document"]["body"]["recipient"], box_size=8, border=3)
        out = io.BytesIO()
        image.save(out, format="PNG")
        return out.getvalue()

    def action(self, payload):
        name = payload.get("action")
        with self.vault.lock:
            if name == "vault_create":
                self.vault.create(payload.get("password"))
                return {"ok": True}
            if name == "vault_open":
                self.vault.open(payload.get("password"))
                return {"ok": True}
            if name == "vault_lock":
                self.vault.close()
                return {"ok": True}
            data = self.vault.require()
            if name == "invoice_create":
                result = self.create_invoice(payload)
            elif name == "check":
                return self.check(payload.get("txid"), payload.get("invoice_id") or None)
            elif name == "scan":
                return self.scan(payload.get("invoice_id"))
            elif name == "demo":
                return self.demo()
            elif name == "contact_save":
                if len(data["contacts"]) >= 100:
                    raise ValueError("Limit 100 kontaktów")
                result = {
                    "id": uuid.uuid4().hex,
                    "name": text(payload.get("name"), 100),
                    "address": normalize_address(payload.get("address", "")),
                    "note": text(payload.get("note", ""), 1000, False),
                }
                data["contacts"].append(result)
                audit(data, "contact_saved", {"id": result["id"]})
            elif name == "contact_delete":
                data["contacts"] = [c for c in data["contacts"] if c["id"] != payload.get("id")]
                audit(data, "contact_deleted", {"id": text(payload.get("id"), 40)})
                result = {"ok": True}
            elif name == "address_compare":
                saved = next((c for c in data["contacts"] if c["id"] == payload.get("id")), None)
                if not saved:
                    raise ValueError("Wybierz zapisany kontakt")
                candidate = normalize_address(payload.get("address", ""))
                return {
                    "ok": candidate == saved["address"],
                    "expected": saved["address"],
                    "actual": candidate,
                    "different_positions": [i for i, (a, b) in enumerate(zip(saved["address"], candidate)) if a != b],
                }
            elif name == "settings":
                data["settings"]["issuer"] = text(payload.get("issuer"), 100)
                audit(data, "settings_changed", {})
                result = {"ok": True}
            elif name in ("invoice_export", "check_export"):
                if name == "invoice_export":
                    entry = self.invoice(payload.get("id"))
                else:
                    entry = next((c for c in data["checks"] if c["id"] == payload.get("id")), None)
                if not entry:
                    raise ValueError("Nie znaleziono dokumentu")
                return {"document": entry["document"]}
            elif name == "verify_document":
                document = payload.get("document")
                result = verify_document(document, data["authority"]["root"], data["authority"]["revoked"])
                if payload.get("tamper"):
                    altered = copy.deepcopy(document)
                    altered["body"]["tamper_test"] = True
                    return verify_document(altered, data["authority"]["root"], data["authority"]["revoked"])
                return result
            elif name == "root_export":
                return {"pem": data["authority"]["root"], "identity": public_identity(data["authority"])}
            elif name == "rotate_signer":
                rotate_signer(data["authority"])
                audit(data, "signer_revoked_and_rotated", {"revoked": len(data["authority"]["revoked"])})
                result = {"ok": True}
            elif name == "invoice_resign":
                entry = self.invoice(payload.get("id"))
                if not entry:
                    raise ValueError("Nie znaleziono rachunku")
                entry["document"] = sign_document(entry["document"]["body"], data["authority"])
                audit(data, "invoice_resigned", {"id": payload["id"]})
                result = {"ok": True}
            elif name == "backup_export":
                audit(data, "backup_exported", {})
                self.vault.save()
                blob = self.vault.export(payload.get("password"))
                return {
                    "file_base64": base64.b64encode(blob).decode(),
                    "bytes": len(blob),
                    "filename": "TRON_Verify_Backup.tvault",
                }
            elif name == "backup_restore":
                blob = base64.b64decode(payload.get("file_base64", ""), validate=True)
                self.vault.restore(blob, payload.get("password"))
                data = self.vault.data
                audit(data, "backup_restored", {})
                result = {"ok": True}
            elif name == "audit_export":
                return {
                    "document": sign_document(
                        {"kind": "audit-checkpoint", "at": iso_now(), "audit": verify_audit(data["audit"])},
                        data["authority"],
                    )
                }
            else:
                raise ValueError("Nieznana operacja")
            self.vault.save()
            return result
