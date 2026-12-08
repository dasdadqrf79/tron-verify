"""Versioned, authenticated, compressed local vault and portable backups."""

import base64
import json
import os
import threading
import time
import zlib
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from .cash_crypto import iso_now, new_authority
from .crypto import canonical

MAX_PLAIN = 8 * 1024 * 1024
HEADER = {
    "format": "tron-verify-vault-v1",
    "cipher": "AES-256-GCM",
    "compression": "zlib",
    "kdf": "Argon2id",
    "memory_kib": 65536,
    "iterations": 3,
    "lanes": 4,
}


def derive(password, salt):
    if not isinstance(password, str) or not 10 <= len(password) <= 256:
        raise ValueError("Hasło musi mieć od 10 do 256 znaków")
    return Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=65536).derive(password.encode())


def seal(value, key, salt):
    raw = canonical(value)
    if len(raw) > MAX_PLAIN:
        raise ValueError("Skarbiec przekracza limit 8 MiB")
    nonce = os.urandom(12)
    envelope = {**HEADER, "salt": base64.b64encode(salt).decode(), "nonce": base64.b64encode(nonce).decode()}
    envelope["ciphertext"] = base64.b64encode(
        AESGCM(key).encrypt(nonce, zlib.compress(raw, 9), canonical(envelope))
    ).decode()
    return canonical(envelope)


def unseal(blob, password=None, key=None):
    if len(blob) > 12 * 1024 * 1024:
        raise ValueError("Plik jest zbyt duży")
    envelope = json.loads(blob)
    if set(envelope) != set(HEADER) | {"salt", "nonce", "ciphertext"} or any(
        envelope.get(k) != v for k, v in HEADER.items()
    ):
        raise ValueError("Nieobsługiwany format skarbca")
    salt = base64.b64decode(envelope["salt"], validate=True)
    nonce = base64.b64decode(envelope["nonce"], validate=True)
    ciphertext = base64.b64decode(envelope.pop("ciphertext"), validate=True)
    if len(salt) != 16 or len(nonce) != 12:
        raise ValueError("Nieprawidłowy nagłówek skarbca")
    key = key if key is not None else derive(password, salt)
    try:
        compressed = AESGCM(key).decrypt(nonce, ciphertext, canonical(envelope))
    except Exception:
        raise ValueError("Błędne hasło albo zmieniony plik skarbca") from None
    stream = zlib.decompressobj()
    plain = stream.decompress(compressed, MAX_PLAIN + 1)
    if len(plain) > MAX_PLAIN or not stream.eof or stream.unused_data or stream.unconsumed_tail:
        raise ValueError("Nieprawidłowy rozmiar archiwum")
    value = json.loads(plain)
    validate_data(value)
    return value, key, salt


def validate_data(value):
    if not isinstance(value, dict) or value.get("schema") != 1:
        raise ValueError("Nieprawidłowa zawartość skarbca")
    for k in ("invoices", "contacts", "checks", "audit"):
        if not isinstance(value.get(k), list):
            raise ValueError("Nieprawidłowa struktura danych")
    if not isinstance(value.get("authority"), dict):
        raise ValueError("Brak lokalnego CA")
    # Validate that the encrypted backup actually contains a usable signing identity.
    from .cash_crypto import sign_document, DOMAIN
    from cryptography import x509

    proof = sign_document({"kind": "vault-self-test"}, value["authority"])
    try:
        leaf = x509.load_pem_x509_certificate(value["authority"]["leaf"].encode())
        leaf.public_key().verify(base64.b64decode(proof["signature"]), DOMAIN + canonical(proof["body"]))
    except Exception:
        raise ValueError("Uszkodzona tożsamość podpisująca") from None


class Vault:
    def __init__(self, path):
        self.path = Path(path)
        self.data = self.key = self.salt = None
        self.last_activity = 0
        self.lock = threading.RLock()

    @property
    def exists(self):
        return self.path.exists()

    @property
    def unlocked(self):
        if self.data is not None and time.monotonic() - self.last_activity > 900:
            self.close()
        return self.data is not None

    def require(self):
        if not self.unlocked:
            raise ValueError("Odblokuj skarbiec")
        self.last_activity = time.monotonic()
        return self.data

    def create(self, password):
        if self.exists:
            raise ValueError("Skarbiec już istnieje")
        self.salt = os.urandom(16)
        self.key = derive(password, self.salt)
        self.data = {
            "schema": 1,
            "created_at": iso_now(),
            "authority": new_authority(),
            "invoices": [],
            "contacts": [],
            "checks": [],
            "audit": [],
            "settings": {"issuer": "Moja działalność"},
        }
        self.last_activity = time.monotonic()
        self.save()

    def open(self, password):
        data, key, salt = unseal(self.path.read_bytes(), password)
        self.data, self.key, self.salt = data, key, salt
        self.last_activity = time.monotonic()

    def save(self):
        self.require()
        blob = seal(self.data, self.key, self.salt)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_suffix(".tmp")
        temp.write_bytes(blob)
        os.replace(temp, self.path)

    def export(self, password):
        salt = os.urandom(16)
        return seal(self.require(), derive(password, salt), salt)

    def restore(self, blob, backup_password):
        self.require()
        restored, _, _ = unseal(blob, backup_password)
        # Preserve the current file as an encrypted rollback copy.
        previous = self.data
        if self.path.exists():
            rollback = self.path.with_name("before-restore.enc")
            rollback.write_bytes(self.path.read_bytes())
        self.data = restored
        try:
            self.save()
        except Exception:
            self.data = previous
            raise

    def close(self):
        self.data = self.key = self.salt = None
        self.last_activity = 0
