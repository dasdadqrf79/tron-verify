"""Application use cases: partial settlement, monitoring, evidence and pinned trust."""

import base64
import copy
import csv
import hashlib
import io
import time
import threading

from cryptography import x509

from .bundles import make_bundle
from .cash import CashDesk, audit, match_payment, text
from .cash_crypto import fingerprint, iso_now, sign_document, verify_document
from .crypto import canonical
from .providers import Provider
from .storage import SQLiteVault
from .tron import amount_text


class PortfolioDesk(CashDesk):
    def __init__(self, path, client=None):
        self.vault = SQLiteVault(path)
        self.client = client or Provider()
        self.monitor_status = {"running": False, "last_run": None, "error": None}
        self.monitor_lock = threading.Lock()

    def state(self):
        result = super().state()
        result["api"] = getattr(self.client, "base_url", "Compared providers")
        result["version"] = "0.3.0"
        if result["unlocked"]:
            data = self.vault.data
            result["revision"] = self.vault.revision
            result["monitor"] = {
                **self.monitor_status,
                "enabled": data["settings"].get("monitor_enabled", False),
                "interval": data["settings"].get("monitor_interval", 120),
            }
            result["notifications"] = list(reversed(data.get("notifications", [])[-30:]))
            result["trusted_roots"] = [
                {"fingerprint": k, "label": v["label"]} for k, v in data.get("trusted_roots", {}).items()
            ]
            by_id = {i["document"]["body"]["id"]: i for i in data["invoices"]}
            for value in result["invoices"]:
                entry = by_id[value["id"]]
                value["received"] = amount_text(entry.get("received_units", 0))
                value["remaining"] = amount_text(max(0, value["amount_units"] - entry.get("received_units", 0)))
                value["payment_count"] = len(entry.get("payments", []))
        return result

    def notify(self, kind, message, invoice_id=None):
        data = self.vault.data
        notifications = data.setdefault("notifications", [])
        if notifications and all(
            notifications[-1].get(k) == v
            for k, v in {"kind": kind, "message": message, "invoice_id": invoice_id}.items()
        ):
            return
        notifications.append({"at": iso_now(), "kind": kind, "message": message, "invoice_id": invoice_id})
        data["notifications"] = notifications[-100:]

    def apply_observation(self, observation, invoice_id=None):
        data = self.vault.require()
        entry = self.invoice(invoice_id) if invoice_id else None
        if invoice_id and not entry:
            raise ValueError("Nie znaleziono rachunku")
        matching = None
        if entry:
            document = entry["document"]
            if not verify_document(document, data["authority"]["root"], data["authority"]["revoked"])["ok"]:
                raise ValueError("Podpis rachunku niewazny; podpisz rachunek ponownie")
            matching = match_payment(document["body"], observation)
            claims = [
                (i, p)
                for i in data["invoices"]
                for p in i.get("payments", [])
                if p["network"] == observation["network"] and p["txid"] == observation["txid"]
            ]
            other = any(i is not entry for i, _ in claims) or any(
                i is not entry
                and i.get("paid_txid") == observation["txid"]
                and i["document"]["body"]["network"] == observation["network"]
                for i in data["invoices"]
            )
            same = any(i is entry for i, _ in claims)
            eligible = matching["status"] in ("paid", "overpaid", "underpaid") and matching["received_units"] > 0
            if other:
                matching["status"] = "already_used"
                matching["checks"].append({"name": "Przelew nie zostal uzyty w innym rachunku", "ok": False})
            elif eligible:
                if same:
                    previous = next(p for i, p in claims if i is entry)
                    if previous["amount_units"] != matching["received_units"]:
                        raise ValueError("Provider changed an already recorded transfer; manual review required")
                else:
                    entry.setdefault("payments", []).append(
                        {
                            "txid": observation["txid"],
                            "network": observation["network"],
                            "amount_units": matching["received_units"],
                            "block": observation.get("block"),
                            "at": observation["observed_at"],
                            "late": matching["late"],
                        }
                    )
                total = sum(p["amount_units"] for p in entry.get("payments", []))
                expected = document["body"]["amount_units"]
                entry["received_units"] = total
                entry["status"] = "paid" if total == expected else "overpaid" if total > expected else "underpaid"
                matching.update(
                    status=entry["status"],
                    received_units=total,
                    received=amount_text(total),
                    remaining=amount_text(max(0, expected - total)),
                    payment_count=len(entry["payments"]),
                )
                if entry["status"] in ("paid", "overpaid"):
                    entry["paid_txid"] = observation["txid"]
                if not same:
                    self.notify(
                        "payment",
                        f"{invoice_id}: {amount_text(total)} / {document['body']['amount']} {document['body']['asset']}",
                        invoice_id,
                    )
            elif not entry.get("payments") and entry["status"] not in ("paid", "overpaid"):
                entry["status"] = matching["status"]
        body = {
            "kind": "payment-observation",
            "id": "CHK-" + __import__("uuid").uuid4().hex[:12],
            "at": iso_now(),
            "observation": observation,
            "invoice_id": invoice_id,
            "matching": matching,
            "invoice_sha256": hashlib.sha256(canonical(entry["document"])).hexdigest() if entry else None,
            "scope": "Signed saved provider observation, not an independent TRON inclusion or consensus proof.",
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

    def scan(self, invoice_id):
        entry = self.invoice(invoice_id)
        if not entry or entry["document"]["body"]["network"] != "mainnet":
            raise ValueError("Wybierz rachunek Mainnet")
        body = entry["document"]["body"]
        ambiguous = [
            i
            for i in self.vault.data["invoices"]
            if i["status"] not in ("paid", "overpaid")
            and all(i["document"]["body"][k] == body[k] for k in ("recipient", "asset", "network"))
        ]
        if len(ambiguous) > 1:
            self.notify("attention", "Kilka rachunkow dla tego adresu i waluty. Przypisz TxID recznie.", invoice_id)
            self.vault.save()
            return {
                "found": [],
                "ambiguous": True,
                "message": "Kilka rachunkow moze pasowac. Wybierz rachunek i wpisz TxID recznie.",
            }
        found = []
        seen = set(entry.get("scan_seen", [])) | {
            p["txid"]
            for i in self.vault.data["invoices"]
            for p in i.get("payments", [])
            if p["network"] == body["network"]
        }
        candidates = [txid for txid in self.client.candidates(body) if txid not in seen]
        for txid in candidates[:10]:
            observed = self.client.lookup(txid)
            matching = match_payment(body, observed)
            if matching["status"] in ("paid", "overpaid", "underpaid") and matching["received_units"]:
                found.append(self.apply_observation(observed, invoice_id))
                if entry["status"] in ("paid", "overpaid"):
                    break
            if observed.get("solidified") and observed.get("status") != "unknown":
                entry["scan_seen"] = (entry.get("scan_seen", []) + [txid])[-1000:]
        truncated = getattr(self.client, "last_scan_truncated", False)
        message = "Sprawdzono najnowsza historie. Starszy przelew mozna przypisac przez TxID."
        if truncated:
            message = "Limit 150 wpisow historii. Starsze operacje wymagaja recznego TxID."
            self.notify("attention", message, invoice_id)
        elif len(candidates) > 10:
            message = "Sprawdzono do 10 nowych kandydatow. Uruchom ponownie, aby sprawdzic dalsze wpisy."
        self.vault.save()
        return {"found": found, "truncated": truncated, "message": message}

    def monitor_once(self):
        if not self.monitor_lock.acquire(blocking=False):
            return {"skipped": "already_running"}
        try:
            return self._monitor_cycle()
        finally:
            self.monitor_lock.release()

    def _monitor_cycle(self):
        # Never hold the vault mutex during network requests. UI actions can lock
        # or restore the vault while a provider is slow.
        with self.vault.lock:
            if not self.vault.unlocked:
                return {"skipped": "locked"}
            data = self.vault.data
            pending = [
                copy.deepcopy(i["document"])
                for i in data["invoices"]
                if i["status"] not in ("paid", "overpaid") and i["document"]["body"]["network"] == "mainnet"
            ]
            offset = data["settings"].get("monitor_offset", 0) % max(1, len(pending))
            selected = (pending[offset:] + pending[:offset])[:5]
            self.monitor_status.update(running=True, error=None)
        checked = 0
        try:
            for document in selected:
                body = document["body"]
                try:
                    with self.vault.lock:
                        if not self.vault.unlocked:
                            return {"skipped": "locked"}
                        ambiguous = [
                            i
                            for i in self.vault.data["invoices"]
                            if i["status"] not in ("paid", "overpaid")
                            and all(i["document"]["body"][k] == body[k] for k in ("recipient", "asset", "network"))
                        ]
                        if len(ambiguous) > 1:
                            continue
                        entry = next((i for i in self.vault.data["invoices"] if i["document"] == document), None)
                        if not entry:
                            continue
                        seen = set(entry.get("scan_seen", [])) | {
                            p["txid"]
                            for i in self.vault.data["invoices"]
                            for p in i.get("payments", [])
                            if p["network"] == body["network"]
                        }
                    candidates = self.client.candidates(body)
                    txids = [t for t in candidates if t not in seen][:10]
                    for txid in txids:
                        observed = self.client.lookup(txid)
                        with self.vault.lock:
                            if not self.vault.unlocked:
                                return {"skipped": "locked"}
                            idle = self.vault.last_activity
                            try:
                                entry = next(
                                    (i for i in self.vault.data["invoices"] if i["document"] == document), None
                                )
                                if not entry:
                                    break
                                current = [
                                    i
                                    for i in self.vault.data["invoices"]
                                    if i["status"] not in ("paid", "overpaid")
                                    and all(
                                        i["document"]["body"][k] == body[k] for k in ("recipient", "asset", "network")
                                    )
                                ]
                                if len(current) > 1:
                                    self.notify(
                                        "attention", "Niejednoznaczna wplata. Przypisz TxID recznie.", body["id"]
                                    )
                                    break
                                matching = match_payment(body, observed)
                                if (
                                    matching["status"] in ("paid", "overpaid", "underpaid")
                                    and matching["received_units"]
                                ):
                                    self.apply_observation(observed, body["id"])
                                if observed.get("solidified") and observed.get("status") != "unknown":
                                    entry["scan_seen"] = (entry.get("scan_seen", []) + [txid])[-1000:]
                                self.vault.save()
                                if entry["status"] in ("paid", "overpaid"):
                                    break
                            finally:
                                self.vault.last_activity = idle
                    checked += 1
                except (ValueError, OSError) as exc:
                    self.monitor_status["error"] = str(exc)
            with self.vault.lock:
                if self.vault.unlocked:
                    idle = self.vault.last_activity
                    try:
                        self.vault.data["settings"]["monitor_offset"] = offset + len(selected)
                        self.monitor_status["last_run"] = iso_now()
                        if self.monitor_status["error"]:
                            self.notify("error", self.monitor_status["error"])
                        self.vault.save()
                    finally:
                        self.vault.last_activity = idle
            return {"checked": checked, "error": self.monitor_status["error"]}
        finally:
            self.monitor_status["running"] = False

    def export_csv(self):
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["id", "network", "title", "asset", "amount", "received", "remaining", "status", "recipient"])
        for invoice in self.state()["invoices"]:
            values = [
                str(invoice.get(k, ""))
                for k in ("id", "network", "title", "asset", "amount", "received", "remaining", "status", "recipient")
            ]
            # Prevent spreadsheet formula interpretation of user-controlled cells.
            writer.writerow(["'" + v if v.lstrip().startswith(("=", "+", "-", "@")) else v for v in values])
        return {"csv": output.getvalue(), "filename": "TRON_Verify_Invoices.csv"}

    def action(self, payload):
        name = payload.get("action")
        if name == "monitor_now":
            with self.vault.lock:
                self.vault.require()
            return self.monitor_once()
        with self.vault.lock:
            if name in ("vault_create", "vault_open", "vault_lock"):
                return super().action(payload)
            data = self.vault.require()
            if name == "monitor_settings":
                interval = payload.get("interval", 120)
                if type(interval) is not int or not 60 <= interval <= 3600 or type(payload.get("enabled")) is not bool:
                    raise ValueError("Interval must be 60-3600 seconds")
                data["settings"].update(monitor_enabled=payload["enabled"], monitor_interval=interval)
                audit(data, "monitor_settings", {"enabled": payload["enabled"], "interval": interval})
                self.vault.save()
                return {"ok": True}
            if name == "bundle_export":
                entry = self.invoice(payload.get("id"))
                if not entry:
                    raise ValueError("Invoice not found")
                document = entry["document"]
                digest = hashlib.sha256(canonical(document)).hexdigest()
                observations = [
                    c["document"] for c in data["checks"] if c["document"]["body"].get("invoice_sha256") == digest
                ]
                blob = make_bundle(document, observations, data["authority"])
                audit(data, "bundle_exported", {"id": document["body"]["id"]})
                self.vault.save()
                return {"file_base64": base64.b64encode(blob).decode(), "filename": document["body"]["id"] + ".tve"}
            if name == "invoices_csv":
                return self.export_csv()
            if name == "trust_add":
                pem = text(payload.get("pem"), 20000)
                certs = x509.load_pem_x509_certificates(pem.encode())
                if len(certs) != 1 or not certs[0].extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                    raise ValueError("Select one Root CA certificate")
                root = fingerprint(certs[0])
                if text(payload.get("fingerprint"), 64).lower() != root:
                    raise ValueError("Root fingerprint does not match")
                anchors = data.setdefault("trusted_roots", {})
                if len(anchors) >= 50 and root not in anchors:
                    raise ValueError("Trusted root limit reached")
                anchors[root] = {"pem": pem, "label": text(payload.get("label"), 80)}
                audit(data, "trust_added", {"fingerprint": root})
                self.vault.save()
                return {"ok": True, "fingerprint": root}
            if name == "trust_remove":
                data.setdefault("trusted_roots", {}).pop(payload.get("fingerprint"), None)
                audit(data, "trust_removed", {"fingerprint": payload.get("fingerprint")})
                self.vault.save()
                return {"ok": True}
            if name == "verify_document" and payload.get("trusted_root"):
                anchor = data.get("trusted_roots", {}).get(payload["trusted_root"])
                if not anchor:
                    raise ValueError("Unknown trusted Root CA")
                document = copy.deepcopy(payload.get("document"))
                if payload.get("tamper"):
                    document["body"]["tamper_test"] = True
                return verify_document(document, anchor["pem"])
            return super().action(payload)


class Monitor:
    def __init__(self, desk):
        import threading

        self.desk = desk
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self.loop, name="payment-monitor", daemon=True)
        self.last_run = 0

    def start(self):
        self.thread.start()

    def loop(self):
        while not self.stop_event.wait(1):
            try:
                with self.desk.vault.lock:
                    if not self.desk.vault.unlocked:
                        continue
                    settings = self.desk.vault.data["settings"]
                    enabled = settings.get("monitor_enabled", False)
                    interval = settings.get("monitor_interval", 120)
                if enabled and time.monotonic() - self.last_run >= interval:
                    self.last_run = time.monotonic()
                    self.desk.monitor_once()
            except Exception as exc:
                self.desk.monitor_status["error"] = str(exc)

    def close(self):
        self.stop_event.set()
        self.thread.join(timeout=3)
