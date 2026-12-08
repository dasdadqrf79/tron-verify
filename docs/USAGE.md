# Usage

## Create and check an invoice

Start the app, create a vault and choose **Nowy rachunek**. Enter a public receiving address, amount and asset. QR codes encode only the receiving address; the amount and asset must be selected separately in a wallet.

For a real payment, use **Sprawdź płatność**, select its invoice and paste the TxID. Confirmed matching partial payments accumulate. A wrong or unavailable result does not remove an earlier credited payment.

Enable automatic invoice checking under **Monitor i ustawienia**. Keep the server running and the vault unlocked. Monitoring does not prevent automatic locking after 15 idle minutes. Desktop notifications also need the browser tab open and browser permission.

## Export evidence

Open an invoice and select **Pakiet potwierdzenia**. Its `.tve` bundle includes the current signed invoice and saved observations bound to that exact signed invoice. Re-signing an invoice changes its digest; older observations remain in history but are not attached to the newly signed invoice's bundle.

Export **Pobierz Root CA** separately. Give the recipient its fingerprint through a channel they already trust.

```bash
python verifier/verify.py invoice.tve --root trusted-root.pem
tron-verify verify-bundle invoice.tve --root trusted-root.pem
tron-verify verify-document invoice.json --root trusted-root.pem
```

The exit code is zero for a valid result and one for rejection. Successful offline verification authenticates saved observations, not the current blockchain state.

## Backups

Use **Archiwum i kopie** to export or restore an encrypted `.tvault`. Restore requires an unlocked vault and the backup's password; it replaces the saved invoices, authority and contacts. It preserves the previous state in `before-restore.tvault`, encrypted with the current vault password.

CLI alternatives prompt for passwords instead of accepting secrets as command-line arguments:

```bash
tron-verify backup --output backup.tvault
tron-verify restore backup.tvault
```

Upload an already encrypted backup to an SSH server you control:

```bash
pip install ".[sftp]"
tron-verify upload-backup backup.tvault --host backup.example --user myuser --identity /path/to/ssh-key --known-hosts /path/to/known_hosts --remote-directory /backups
```

The example hostname and paths are placeholders. The remote directory must exist and its host key must already be verified. For a password-encrypted SSH identity, add `--ask-key-passphrase`; the command prompts without putting the secret in shell history. Prefer a dedicated, restricted backup key.

Scheduling SFTP uploads and automatic remote retention are not implemented in this release. Local encrypted backups can be uploaded by an external scheduler after creation.

## Encrypted file exchange

Create an ML-KEM recipient key pair. The private key is password-encrypted; only share the public key.

```bash
tron-verify exchange-keygen --private recipient.private.pem --public recipient-public.pem
tron-verify encrypt-file invoice.tve --recipient recipient-public.pem --output invoice.tvx
tron-verify decrypt-file invoice.tvx --private recipient.private.pem --output received.tve
```

Authenticate the recipient public key independently. These commands refuse to overwrite existing output files. This is an experimental file-envelope format, not a TLS configuration or a modification of TRON transaction signatures.

## Local HTTPS and SSH access

```bash
tron-verify serve --tls-cert localhost-cert.pem --tls-key localhost.key
```

Use a certificate trusted by your browser; the app never bypasses certificate warnings. The listener remains loopback-only.

An SSH tunnel can forward a trusted remote instance's loopback port:

```bash
ssh -N -L 8787:127.0.0.1:8787 user@your-host
```

Verify the SSH host key normally. Connect to the forwarded local URL, and do not run a second app instance on the same local port.

For full-disk/container encryption, start the app with `--data /mounted/encrypted-volume/vault.sqlite3`. Mount and unlock VeraCrypt outside the app; passwords and mounting privileges are not managed by this project.

## OCR

Windows OCR is an optional dependency:

```bash
pip install ".[ocr-windows]"
```

On Linux, install Tesseract separately. When no OCR engine is available, metadata inspection and manual TxID entry still work. Images are processed locally, limited to 6 MiB/16 megapixels and removed from the temporary directory after processing.

## Development and portable Windows builds

```bash
pip install -e ".[dev,build,sftp,ocr-windows]"
python -m pytest -q
python -m ruff check .
python scripts/sync_verifier.py --check
python scripts/build_windows.py
```

The portable executable is `dist/TRON-Verify.exe`. Double-click it to open the app, or run its CLI commands from a terminal. The default database is in the user's local application-data directory; `--data` selects a different path.
