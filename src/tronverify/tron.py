"""Read-only TRON adapter. No wallet keys, signing or broadcasting endpoints."""

import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from decimal import Decimal, InvalidOperation

from .cash_crypto import iso_now

API = "https://api.trongrid.io"
USDT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
TRANSFER_TOPIC = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def sha256(data):
    return hashlib.sha256(data).digest()


def address_hex(address):
    if not isinstance(address, str):
        raise ValueError("Nieprawidłowy adres TRON")
    if re.fullmatch(r"41[0-9a-fA-F]{40}", address):
        return address.lower()
    if not re.fullmatch(r"T[1-9A-HJ-NP-Za-km-z]{33}", address):
        raise ValueError("Adres TRON powinien zaczynać się od T i mieć 34 znaki")
    value = 0
    for ch in address:
        value = value * 58 + ALPHABET.index(ch)
    raw = value.to_bytes(25, "big")
    if raw[0] != 0x41 or sha256(sha256(raw[:21]))[:4] != raw[21:]:
        raise ValueError("Błędna suma kontrolna adresu TRON")
    return raw[:21].hex()


def address_base58(hex_address):
    if len(hex_address) == 40:
        hex_address = "41" + hex_address
    if not re.fullmatch(r"41[0-9a-fA-F]{40}", hex_address):
        raise ValueError("Nieprawidłowy adres szesnastkowy")
    raw = bytes.fromhex(hex_address)
    value = int.from_bytes(raw + sha256(sha256(raw))[:4], "big")
    result = ""
    while value:
        value, rem = divmod(value, 58)
        result = ALPHABET[rem] + result
    return result


def normalize_address(value):
    return address_base58(address_hex(value.strip()))


def units(value):
    try:
        if not isinstance(value, str) or not re.fullmatch(r"\d{1,15}(?:[.,]\d{1,6})?", value.strip()):
            raise ValueError()
        amount = Decimal(value.strip().replace(",", ".")) * 1000000
        if not amount.is_finite() or amount <= 0 or amount > 10**21:
            raise ValueError()
        return int(amount)
    except (ValueError, InvalidOperation):
        raise ValueError("Podaj dodatnią kwotę, maksymalnie 6 miejsc po przecinku") from None


def amount_text(value):
    whole, fraction = divmod(int(value), 1000000)
    return str(whole) + (f".{fraction:06d}".rstrip("0") if fraction else "")


def clean_txid(value):
    if not isinstance(value, str):
        raise ValueError("Podaj TxID")
    value = value.strip()
    if value.startswith("https://tronscan.org/#/transaction/"):
        value = value.rsplit("/", 1)[-1]
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ValueError("TxID musi mieć dokładnie 64 znaki szesnastkowe")
    return value.lower()


def protobuf_fields(raw):
    """Bounded decoder for the wire fields needed for direct TRX transfers."""
    if not isinstance(raw, bytes) or len(raw) > 131072:
        raise ValueError("Za duża transakcja")
    index = 0

    def varint():
        nonlocal index
        value = 0
        for shift in range(0, 70, 7):
            if index >= len(raw):
                raise ValueError("Ucięte dane protobuf")
            byte = raw[index]
            index += 1
            value |= (byte & 127) << shift
            if not byte & 128:
                return value
        raise ValueError("Błędny varint")

    result = {}
    while index < len(raw):
        tag = varint()
        number, wire = tag >> 3, tag & 7
        if number == 0:
            raise ValueError("Błędny numer pola")
        if wire == 0:
            value = varint()
        elif wire in (1, 2, 5):
            length = varint() if wire == 2 else (8 if wire == 1 else 4)
            if index + length > len(raw):
                raise ValueError("Ucięte pole protobuf")
            value = raw[index : index + length]
            index += length
        else:
            raise ValueError("Nieobsługiwany typ protobuf")
        result.setdefault(number, []).append(value)
    return result


def single(fields, number):
    values = fields.get(number, [])
    if len(values) != 1:
        raise ValueError("Niejednoznaczne pole transakcji")
    return values[0]


def inspect_transaction(txid, tx, info, observed_at=None, network="mainnet"):
    txid = clean_txid(txid)
    result = {
        "txid": txid,
        "network": network,
        "source": API if network == "mainnet" else "Lokalny przykład DEMO",
        "observed_at": observed_at or iso_now(),
        "status": "pending",
        "solidified": False,
        "transfers": [],
        "fee_sun": None,
        "energy": None,
        "bandwidth": None,
    }
    if not tx or not info:
        result["message"] = (
            "Brak kompletnej odpowiedzi stanu solidified. To nie dowodzi błędu ani nieistnienia transakcji."
        )
        return result
    if tx.get("txID", "").lower() != txid or info.get("id", "").lower() != txid:
        raise ValueError("API zwróciło inny identyfikator transakcji")
    raw = bytes.fromhex(tx.get("raw_data_hex", ""))
    if not raw or len(raw) > 131072 or sha256(raw).hex() != txid:
        raise ValueError("SHA-256 raw_data_hex nie zgadza się z TxID")
    block = info.get("blockNumber")
    timestamp = info.get("blockTimeStamp")
    if type(block) is not int or block < 1 or type(timestamp) is not int or timestamp < 1:
        raise ValueError("Brak numeru lub czasu potwierdzonego bloku")
    result.update(
        solidified=True,
        block=block,
        block_timestamp=timestamp,
        fee_sun=info.get("fee", 0),
        energy=info.get("receipt", {}).get("energy_usage_total", 0),
        bandwidth=info.get("receipt", {}).get("net_usage", 0),
        raw_data_sha256=sha256(raw).hex(),
        receipt_sha256=sha256(json.dumps(info, sort_keys=True, separators=(",", ":")).encode()).hex(),
    )
    if (
        info.get("result") not in (None, "SUCCESS")
        or info.get("receipt", {}).get("result") not in (None, "SUCCESS")
        or any(r.get("contractRet") != "SUCCESS" for r in tx.get("ret", []))
    ):
        return {
            **result,
            "status": "failed",
            "message": "Transakcja potwierdzona, ale wykonanie zakończyło się błędem.",
        }
    fields = protobuf_fields(raw)
    contract = protobuf_fields(single(fields, 11))
    kind = single(contract, 1)
    param = protobuf_fields(single(contract, 2))
    value = protobuf_fields(single(param, 2))
    if kind == 1:
        sender = address_base58(single(value, 1).hex())
        receiver = address_base58(single(value, 2).hex())
        amount = single(value, 3)
        if type(amount) is not int or amount <= 0:
            raise ValueError("Nieprawidłowa kwota TRX")
        result["transfers"] = [
            {
                "asset": "TRX",
                "contract": None,
                "sender": sender,
                "receiver": receiver,
                "amount_units": amount,
                "amount": amount_text(amount),
            }
        ]
    elif kind == 31:
        if info.get("receipt", {}).get("result") != "SUCCESS":
            return {**result, "status": "failed", "message": "Brak udanego wyniku wykonania kontraktu."}
        for index, event in enumerate(info.get("log", [])):
            topics = event.get("topics", [])
            if event.get("address", "").lower().removeprefix("41") != address_hex(USDT)[2:]:
                # USDT address starts with a6..., so removeprefix is safe for its 20-byte form.
                continue
            if len(topics) != 3 or topics[0].lower() != TRANSFER_TOPIC:
                continue
            if any(not re.fullmatch(r"0{24}[0-9a-fA-F]{40}", t) for t in topics[1:]):
                raise ValueError("Nieprawidłowe adresy zdarzenia Transfer")
            if not re.fullmatch(r"[0-9a-fA-F]{64}", event.get("data", "")):
                raise ValueError("Nieprawidłowa kwota zdarzenia Transfer")
            amount = int(event["data"], 16)
            result["transfers"].append(
                {
                    "asset": "USDT",
                    "contract": USDT,
                    "sender": address_base58(topics[1][-40:]),
                    "receiver": address_base58(topics[2][-40:]),
                    "amount_units": amount,
                    "amount": amount_text(amount),
                    "event_index": index,
                }
            )
    else:
        return {
            **result,
            "status": "unsupported",
            "message": "Obsługiwane są bezpośrednie przelewy TRX oraz zdarzenia USDT TRC-20.",
        }
    result["status"] = "confirmed" if result["transfers"] else "unsupported"
    result["message"] = (
        "Odczytano potwierdzony wynik z TronGrid. Dane dostawcy nie zastępują własnego pełnego węzła."
        if result["transfers"]
        else "Brak obsługiwanego zdarzenia Transfer z kontraktu USDT."
    )
    return result


class TronClient:
    def __init__(self):
        self.lock = threading.Lock()
        self.last_request = 0
        self.cache = {}

    def request(self, path, payload=None):
        if not path.startswith(("/walletsolidity/", "/v1/accounts/")):
            raise ValueError("Niedozwolony endpoint")
        headers = {"Content-Type": "application/json", "User-Agent": "TRON-Verify-LAB9/2.0"}
        if os.environ.get("TRONGRID_API_KEY"):
            headers["TRON-PRO-API-KEY"] = os.environ["TRONGRID_API_KEY"]
        request = urllib.request.Request(
            API + path, data=json.dumps(payload).encode() if payload is not None else None, headers=headers
        )
        with self.lock:
            delay = 0.3 - (time.monotonic() - self.last_request)
            if delay > 0:
                time.sleep(delay)
            self.last_request = time.monotonic()
        try:
            with urllib.request.urlopen(request, timeout=12) as response:
                if not response.geturl().startswith(API + "/"):
                    raise ValueError("Nieoczekiwane przekierowanie dostawcy API")
                raw = response.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError("Odpowiedź API jest zbyt duża")
            value = json.loads(raw)
            if not isinstance(value, dict) or value.get("Error") or value.get("success") is False:
                raise ValueError("TronGrid nie zwrócił poprawnych danych")
            return value
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403, 429):
                raise ValueError(
                    f"TronGrid HTTP {exc.code}: limit lub wymagany klucz API. Ustaw TRONGRID_API_KEY i spróbuj ponownie."
                ) from None
            raise ValueError(f"TronGrid HTTP {exc.code}; status płatności pozostaje nieznany") from None
        except (urllib.error.URLError, TimeoutError):
            raise ValueError("Brak połączenia z TronGrid. Status płatności pozostaje nieznany.") from None

    def lookup(self, txid):
        txid = clean_txid(txid)
        cached = self.cache.get(txid)
        if cached and time.monotonic() - cached[0] < 15:
            return cached[1]
        tx = self.request("/walletsolidity/gettransactionbyid", {"value": txid})
        info = self.request("/walletsolidity/gettransactioninfobyid", {"value": txid})
        result = inspect_transaction(txid, tx, info)
        if len(self.cache) >= 200:
            self.cache.pop(next(iter(self.cache)))
        self.cache[txid] = (time.monotonic(), result)
        return result

    def candidates(self, invoice):
        query = {
            "only_confirmed": "true",
            "only_to": "true",
            "limit": 50,
            "min_timestamp": invoice["created_ms"],
            "order_by": "block_timestamp,desc",
        }
        suffix = "/trc20" if invoice["asset"] == "USDT" else ""
        if suffix:
            query["contract_address"] = USDT
        result = self.request(
            f"/v1/accounts/{invoice['recipient']}/transactions{suffix}?" + urllib.parse.urlencode(query)
        )
        ids = []
        for item in result.get("data", []):
            if suffix:
                if item.get("to") != invoice["recipient"] or item.get("token_info", {}).get("address") != USDT:
                    continue
                if int(item.get("value", 0)) < invoice["amount_units"]:
                    continue
                txid = item.get("transaction_id", "")
            else:
                txid = item.get("txID", "")
            if re.fullmatch(r"[0-9a-fA-F]{64}", txid) and txid not in ids:
                ids.append(txid)
            if len(ids) == 3:
                break
        return ids
