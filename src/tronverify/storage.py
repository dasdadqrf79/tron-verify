"""Encrypted SQLite snapshots with atomic commits and optimistic concurrency.

Only format metadata, row kinds/order and ciphertext lengths are public.
Invoices, contacts, settings and all signing keys are individually AEAD encrypted.
"""

import json
import os
import sqlite3
import time
from contextlib import contextmanager

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .crypto import canonical
from .vault import MAX_PLAIN, Vault, derive, seal, unseal, validate_data

FORMAT = "tron-verify-sqlite-v1"


class SQLiteVault(Vault):
    def __init__(self, path):
        super().__init__(path)
        self.revision = 0

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.path, timeout=5)
        connection.execute("PRAGMA journal_mode=DELETE")
        connection.execute("PRAGMA secure_delete=ON")
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def encrypt(self, kind, key, value):
        nonce = os.urandom(12)
        aad = canonical([FORMAT, kind, key])
        return nonce + AESGCM(self.key).encrypt(nonce, canonical(value), aad)

    def decrypt(self, kind, key, blob):
        if not isinstance(blob, bytes) or len(blob) < 28 or len(blob) > MAX_PLAIN + 28:
            raise ValueError("Invalid encrypted record")
        return json.loads(AESGCM(self.key).decrypt(blob[:12], blob[12:], canonical([FORMAT, kind, key])))

    def save(self):
        self.require()
        if len(canonical(self.data)) > MAX_PLAIN:
            raise ValueError("Vault exceeds 8 MiB")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        list_keys = [k for k, v in self.data.items() if isinstance(v, list)]
        metadata = {k: v for k, v in self.data.items() if k not in list_keys}
        metadata["_list_keys"] = list_keys
        metadata["_record_counts"] = {k: len(self.data[k]) for k in list_keys}
        records = [("metadata", 0, self.encrypt("metadata", 0, metadata))]
        for kind in list_keys:
            records.extend((kind, i, self.encrypt(kind, i, value)) for i, value in enumerate(self.data[kind]))
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS header (id INTEGER PRIMARY KEY CHECK(id=1), format TEXT NOT NULL, salt BLOB NOT NULL, revision INTEGER NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS records (kind TEXT NOT NULL, position INTEGER NOT NULL, ciphertext BLOB NOT NULL, PRIMARY KEY(kind, position))"
            )
            header = connection.execute("SELECT format, salt, revision FROM header WHERE id=1").fetchone()
            if header and (header[0] != FORMAT or header[1] != self.salt or header[2] != self.revision):
                raise ValueError("Vault was changed by another process. Lock and reopen it before saving.")
            if not header and self.revision:
                raise ValueError("Vault header is missing")
            connection.execute("DELETE FROM records")
            connection.executemany("INSERT INTO records VALUES (?,?,?)", records)
            revision = self.revision + 1
            connection.execute("INSERT OR REPLACE INTO header VALUES (1,?,?,?)", (FORMAT, self.salt, revision))
        self.revision = revision
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    def open(self, password):
        if not self.path.is_file():
            raise ValueError("Vault does not exist")
        old = self.data, self.key, self.salt, self.revision, self.last_activity
        try:
            with self.connect() as connection:
                connection.execute("BEGIN")
                header = connection.execute("SELECT format, salt, revision FROM header WHERE id=1").fetchone()
                if not header or header[0] != FORMAT or len(header[1]) != 16:
                    raise ValueError("Unsupported vault format")
                self.salt, self.revision = header[1], header[2]
                self.key = derive(password, self.salt)
                rows = connection.execute(
                    "SELECT kind, position, ciphertext FROM records ORDER BY kind, position"
                ).fetchall()
                if sum(len(r[2]) for r in rows) > MAX_PLAIN * 2:
                    raise ValueError("Vault exceeds the size limit")
                values = {(kind, position): self.decrypt(kind, position, blob) for kind, position, blob in rows}
            metadata = values.pop(("metadata", 0))
            list_keys = metadata.pop("_list_keys")
            if not isinstance(list_keys, list) or len(list_keys) != len(set(list_keys)):
                raise ValueError("Invalid record structure")
            for kind in list_keys:
                items = sorted((position, value) for (k, position), value in values.items() if k == kind)
                if [i for i, _ in items] != list(range(len(items))):
                    raise ValueError("Missing encrypted record")
                metadata[kind] = [value for _, value in items]
            if any(k not in list_keys for k, _ in values):
                raise ValueError("Unexpected encrypted record")
            # Record counts are authenticated, so deleting the final row is detected.
            counts = metadata.pop("_record_counts", None)
            if counts != {k: len(metadata[k]) for k in list_keys}:
                raise ValueError("Missing or modified encrypted records")
            validate_data(metadata)
            self.data = metadata
            self.last_activity = time.monotonic()
        except Exception as exc:
            self.data, self.key, self.salt, self.revision, self.last_activity = old
            raise ValueError("Wrong password, damaged vault or unsupported format") from exc

    def restore(self, blob, backup_password):
        self.require()
        restored, _, _ = unseal(blob, backup_password)
        rollback = self.path.with_name("before-restore.tvault")
        rollback.write_bytes(seal(self.data, self.key, self.salt))
        previous = self.data
        try:
            self.data = restored
            self.save()
        except Exception:
            self.data = previous
            raise

    def close(self):
        super().close()
        self.revision = 0
