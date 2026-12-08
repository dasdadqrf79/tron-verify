# TRON Verify

Local payment tracking for TRX and USDT, with encrypted storage and ML-DSA signed evidence.

Create an invoice, find incoming payments, record partial payments and export a signed evidence bundle. A recipient can verify the bundle offline with a separate script and an independently trusted Root CA.

This is a portfolio project derived from a university cryptography exercise. It is an experimental, single-user application; it has not received an independent security audit. It does not hold wallet keys or send transactions.

## Start

Python 3.12 or newer is required. From the repository directory:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\python.exe -m tronverify serve --open
```

On Linux/macOS, use `python3` and `.venv/bin/python`. Windows users can also run `start.bat`.

The app opens at http://127.0.0.1:8787/. Create your own vault password. The sidebar explains when the vault is locked. Use **Przykłady DEMO** for an offline walkthrough; demo entries never settle Mainnet invoices.

The UI is currently Polish. Documentation and CLI help are English.

## Features

- TRX and USDT TRC-20 invoice matching using confirmed provider data.
- Partial payments, overpayments, late-payment information and duplicate-credit protection.
- Opt-in background invoice monitoring while the app runs and the vault is unlocked.
- Optional comparison of two configured HTTPS provider origins; disagreement pauses automatic settlement.
- SQLite transactions with AES-256-GCM encrypted records and Argon2id password derivation.
- Local X.509 Root/Intermediate/signing certificate hierarchy using ML-DSA-65.
- Exportable signed evidence bundles and a standalone offline verifier.
- Explicitly pinned external Root CAs, signing-key rotation and local revocation checks.
- CSV export, printable invoices, QR addresses, contacts and local OCR/metadata tools.
- Encrypted backup/restore and an optional strict-host-key SFTP upload command.
- Experimental ML-KEM-768 encrypted file exchange using HKDF-SHA256 and AES-GCM.
- Saved navigation, dark/light themes, time-zone selection and opt-in desktop notifications.

Provider observations are evidence of what a provider reported. They are not independent TRON block-inclusion or consensus proofs. Two different hostnames may still share an operator. See [the trust model](docs/SECURITY_MODEL.md).

## A five-minute demo

1. Start the app and create a vault. No password is included in this repository.
2. Click **Przykłady DEMO**, open an invoice and export **Podpisany JSON**.
3. In **Podpisy i zaufanie**, verify the document, then run **Przetestuj podmianę**. The modified document must fail.
4. Open an invoice and export **Pakiet potwierdzenia**. Export its Root CA separately from the trust page.
5. Verify the evidence without running the app:

```bash
python verifier/verify.py invoice.tve --root trusted-root.pem
```

The standalone script needs only `cryptography>=51.0.1`. Do not trust a Root CA merely because it arrived with a bundle. Verification uses the current time; it does not establish historical signing time or fresh offline revocation status.

## Mainnet and monitoring

For real usage, configure your own TronGrid API key before starting the process:

```powershell
$env:TRONGRID_API_KEY = "your-own-api-key"
tron-verify serve
```

Create a Mainnet invoice with the intended public receiving address. In **Monitor i ustawienia**, enable periodic checking or click **Sprawdź teraz**. If several unpaid invoices share a receiving address and asset, choose the invoice and TxID manually. One transaction can settle at most one invoice in this release.

Monitoring pauses when the vault locks. Desktop notifications additionally require an open browser tab and browser permission. Each scan has explicit history and work limits; older transfers can be checked directly by TxID. See [usage](docs/USAGE.md).

Custom read-only HTTPS providers can be configured at startup:

```bash
tron-verify serve --provider https://api.trongrid.io --compare-provider https://your-other-provider.example
```

The second URL is a placeholder for a provider you operate or trust. Comparison currently checks normalized transaction observations; it is not a voting or consensus mechanism.

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
python -m tronverify doctor
```

CI checks Windows and Linux, builds the Python package and tests the standalone verifier. Tagged releases build a portable Windows executable.

Read [architecture](docs/ARCHITECTURE.md), [usage](docs/USAGE.md), [security model](docs/SECURITY_MODEL.md), [roadmap](docs/ROADMAP.md) and [contribution notes](CONTRIBUTING.md).

MIT licensed. The TRON name identifies the supported blockchain; this project is not affiliated with TRON or Tether.
