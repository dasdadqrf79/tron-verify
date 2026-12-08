"""Versioned experimental ML-KEM-768 + HKDF + AES-GCM file envelope.

Recipient keys provide confidentiality. The caller must separately authenticate
the recipient public key and use signed evidence for sender authentication.
"""

import base64
import hashlib
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .bundles import MAX_BYTES, strict_json
from .crypto import canonical

FORMAT = "tron-verify-exchange-v1"


def encoded(value):
    return base64.b64encode(value).decode()


def exchange_keypair(password):
    if not isinstance(password, str) or not 10 <= len(password) <= 256:
        raise ValueError("Private key password must contain 10-256 characters")
    key = mlkem.MLKEM768PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode()),
    )
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return private, public


def key_fingerprint(key):
    return hashlib.sha256(
        key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    ).hexdigest()


def encrypt_file(raw, recipient_pem):
    if len(raw) > MAX_BYTES:
        raise ValueError("File exceeds 4 MiB")
    public = serialization.load_pem_public_key(recipient_pem)
    if not isinstance(public, mlkem.MLKEM768PublicKey):
        raise ValueError("Expected an ML-KEM-768 public key")
    shared, ciphertext = public.encapsulate()
    salt, nonce = os.urandom(16), os.urandom(12)
    header = {
        "format": FORMAT,
        "kem": "ML-KEM-768",
        "kdf": "HKDF-SHA256",
        "cipher": "AES-256-GCM",
        "recipient_sha256": key_fingerprint(public),
        "kem_ciphertext": encoded(ciphertext),
        "salt": encoded(salt),
        "nonce": encoded(nonce),
    }
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=FORMAT.encode()).derive(shared)
    return canonical({**header, "ciphertext": encoded(AESGCM(key).encrypt(nonce, raw, canonical(header)))})


def decrypt_file(envelope, private_pem, password):
    if len(envelope) > MAX_BYTES * 2:
        raise ValueError("Encrypted file is too large")
    value = strict_json(envelope)
    if set(value) != {
        "format",
        "kem",
        "kdf",
        "cipher",
        "recipient_sha256",
        "kem_ciphertext",
        "salt",
        "nonce",
        "ciphertext",
    }:
        raise ValueError("Invalid envelope fields")
    if any(
        value[k] != expected
        for k, expected in {
            "format": FORMAT,
            "kem": "ML-KEM-768",
            "kdf": "HKDF-SHA256",
            "cipher": "AES-256-GCM",
        }.items()
    ):
        raise ValueError("Unsupported exchange format")
    private = serialization.load_pem_private_key(private_pem, password.encode())
    if (
        not isinstance(private, mlkem.MLKEM768PrivateKey)
        or key_fingerprint(private.public_key()) != value["recipient_sha256"]
    ):
        raise ValueError("Wrong recipient key")
    cipher = base64.b64decode(value.pop("ciphertext"), validate=True)
    kem = base64.b64decode(value["kem_ciphertext"], validate=True)
    salt = base64.b64decode(value["salt"], validate=True)
    nonce = base64.b64decode(value["nonce"], validate=True)
    if len(kem) != 1088 or len(salt) != 16 or len(nonce) != 12 or not 16 <= len(cipher) <= MAX_BYTES + 16:
        raise ValueError("Invalid exchange parameters")
    shared = private.decapsulate(kem)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=FORMAT.encode()).derive(shared)
    try:
        return AESGCM(key).decrypt(nonce, cipher, canonical(value))
    except Exception:
        raise ValueError("Encrypted file was modified or the key is wrong") from None
