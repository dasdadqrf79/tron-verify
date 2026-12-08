"""Deterministic document encoding and in-memory key serialization."""

import json
from cryptography.hazmat.primitives import serialization


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def private_pem(key):
    # This representation lives inside the encrypted vault, never a public export.
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
