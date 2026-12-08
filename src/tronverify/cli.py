import argparse
import getpass
import json
import os
from pathlib import Path
import sys


def default_data():
    if os.name == "nt":
        root = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local"))
    else:
        root = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share"))
    return root / "TRONVerify/vault.sqlite3"


def read_file(path, maximum):
    with Path(path).open("rb") as source:
        raw = source.read(maximum + 1)
    if len(raw) > maximum:
        raise ValueError(f"File exceeds {maximum} bytes")
    return raw


def write_new(path, raw):
    target = Path(path)
    with target.open("xb") as output:
        output.write(raw)
    try:
        target.chmod(0o600)
    except OSError:
        pass


def main(argv=None):
    parser = argparse.ArgumentParser(description="TRON Verify: local payments and signed evidence")
    parser.add_argument("--version", action="version", version="TRON Verify 0.3.0")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="Open the local application")
    serve.add_argument("--data", type=Path, default=default_data())
    serve.add_argument("--port", type=int, default=8787)
    serve.add_argument("--open", action="store_true", dest="browser")
    serve.add_argument("--provider", default="https://api.trongrid.io")
    serve.add_argument("--compare-provider", help="Compare another HTTPS provider; disagreement pauses settlement")
    serve.add_argument("--tls-cert")
    serve.add_argument("--tls-key")
    for command in ("verify-document", "verify-bundle"):
        check = sub.add_parser(command)
        check.add_argument("file", type=Path)
        check.add_argument(
            "--root", required=True, type=Path, help="Root CA obtained from an independently trusted source"
        )
    sub.add_parser("doctor", help="Check the crypto and SQLite runtime")
    worker = sub.add_parser("_ocr-worker", help=argparse.SUPPRESS)
    worker.add_argument("file", type=Path)
    backup = sub.add_parser("backup")
    backup.add_argument("--data", type=Path, default=default_data())
    backup.add_argument("--output", required=True, type=Path)
    restore = sub.add_parser("restore")
    restore.add_argument("file", type=Path)
    restore.add_argument("--data", type=Path, default=default_data())
    upload = sub.add_parser("upload-backup")
    upload.add_argument("file", type=Path)
    for name in ("host", "user", "identity", "known-hosts", "remote-directory"):
        upload.add_argument("--" + name, required=True)
    upload.add_argument("--port", type=int, default=22)
    upload.add_argument("--ask-key-passphrase", action="store_true")
    exchange = sub.add_parser("exchange-keygen")
    exchange.add_argument("--private", required=True, type=Path)
    exchange.add_argument("--public", required=True, type=Path)
    encrypt = sub.add_parser("encrypt-file")
    encrypt.add_argument("file", type=Path)
    encrypt.add_argument("--recipient", required=True, type=Path)
    encrypt.add_argument("--output", required=True, type=Path)
    decrypt = sub.add_parser("decrypt-file")
    decrypt.add_argument("file", type=Path)
    decrypt.add_argument("--private", required=True, type=Path)
    decrypt.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "_ocr-worker":
            import asyncio
            from .ocr_worker import recognize

            print(json.dumps(asyncio.run(recognize(args.file)), ensure_ascii=True))
            return 0
        if args.command == "serve":
            from .providers import ComparedProviders, Provider
            from .server import serve as start

            primary = Provider(args.provider)
            client = (
                ComparedProviders(primary, Provider(args.compare_provider, name="Secondary"))
                if args.compare_provider
                else primary
            )
            start(args.data, args.port, client, args.tls_cert, args.tls_key, args.browser)
            return
        if args.command.startswith("verify-"):
            from .bundles import MAX_BYTES, strict_json, verify_bundle
            from .cash_crypto import verify_document

            root = read_file(args.root, 20000).decode("utf-8")
            raw = read_file(args.file, MAX_BYTES)
            result = (
                verify_bundle(raw, root) if args.command == "verify-bundle" else verify_document(strict_json(raw), root)
            )
            print(json.dumps(result, indent=2, ensure_ascii=True))
            return 0 if result["ok"] else 1
        if args.command == "doctor":
            import cryptography
            import sqlite3
            from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

            key = mldsa.MLDSA65PrivateKey.generate()
            key.public_key().verify(key.sign(b"self-test"), b"self-test")
            kem = mlkem.MLKEM768PrivateKey.generate()
            secret, capsule = kem.public_key().encapsulate()
            assert kem.decapsulate(capsule) == secret
            print(
                json.dumps(
                    {
                        "ok": True,
                        "python": sys.version.split()[0],
                        "cryptography": cryptography.__version__,
                        "sqlite": sqlite3.sqlite_version,
                        "ML-DSA-65": "ok",
                        "ML-KEM-768": "ok",
                        "default_data": str(default_data()),
                    },
                    indent=2,
                )
            )
        elif args.command in ("backup", "restore"):
            from .storage import SQLiteVault

            vault = SQLiteVault(args.data)
            try:
                vault.open(getpass.getpass("Vault password: "))
                password = getpass.getpass("Backup password: ")
                if args.command == "backup":
                    if password != getpass.getpass("Repeat backup password: "):
                        raise ValueError("Passwords do not match")
                    write_new(args.output, vault.export(password))
                    print(f"Encrypted backup saved to {args.output}")
                else:
                    vault.restore(read_file(args.file, 12 * 1024 * 1024), password)
                    print("Backup restored. Previous state saved as before-restore.tvault.")
            finally:
                vault.close()
        elif args.command == "upload-backup":
            from .sftp import upload_backup

            print(
                json.dumps(
                    upload_backup(
                        read_file(args.file, 12 * 1024 * 1024),
                        args.host,
                        args.user,
                        args.identity,
                        args.known_hosts,
                        args.remote_directory,
                        args.port,
                        getpass.getpass("SSH private key passphrase: ") if args.ask_key_passphrase else None,
                    ),
                    indent=2,
                )
            )
        elif args.command == "exchange-keygen":
            from .exchange import exchange_keypair

            if args.private.exists() or args.public.exists() or args.private.resolve() == args.public.resolve():
                raise ValueError("Key paths must be different and must not exist")
            password = getpass.getpass("Private key password: ")
            if password != getpass.getpass("Repeat private key password: "):
                raise ValueError("Passwords do not match")
            private, public = exchange_keypair(password)
            write_new(args.private, private)
            write_new(args.public, public)
            print("Recipient key pair created. Share only the public key through a trusted channel.")
        elif args.command == "encrypt-file":
            from .exchange import encrypt_file

            write_new(
                args.output, encrypt_file(read_file(args.file, 4 * 1024 * 1024), read_file(args.recipient, 20000))
            )
            print(f"Encrypted file saved to {args.output}")
        elif args.command == "decrypt-file":
            from .exchange import decrypt_file

            raw = decrypt_file(
                read_file(args.file, 8 * 1024 * 1024),
                read_file(args.private, 20000),
                getpass.getpass("Private key password: "),
            )
            write_new(args.output, raw)
            print(f"Decrypted file saved to {args.output}")
        return 0
    except (ValueError, OSError, TypeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
