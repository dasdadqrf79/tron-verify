# Architecture

TRON Verify is a local Python application with a browser interface. It listens only on `127.0.0.1`. One server process owns one encrypted vault; multiple browser tabs share that process and unlocked state.

```mermaid
flowchart TD
  UI["Browser interface"] --> Server["Loopback HTTP or HTTPS server"]
  Server --> Desk["Invoices and payment matching"]
  Desk --> Store["Encrypted SQLite records"]
  Desk --> API["Configured read-only TRON providers"]
  Desk --> Bundle["Signed evidence bundle"]
  Bundle --> Verify["Standalone offline verifier"]
```

## Modules

| Module | Responsibility |
| --- | --- |
| `server.py` | Loopback binding, Host/Origin checks, CSRF, size limits and browser headers |
| `service.py` | Partial settlement, monitoring, explicit trust and exports |
| `cash.py` | Invoices, contacts, signed observations and audit events |
| `providers.py` | Bounded HTTPS reads, retry/backoff, pagination and provider comparison |
| `tron.py` | TRON address checksums, integer amounts, raw transaction and USDT event decoding |
| `storage.py` | AEAD-encrypted SQLite rows, atomic writes and stale-writer rejection |
| `vault.py` | Password KDF and encrypted portable backup format |
| `cash_crypto.py` | ML-DSA-65 document signatures and a local X.509 hierarchy |
| `bundles.py` | Bounded evidence archives and complete signed manifests |
| `exchange.py` | Experimental ML-KEM recipient envelopes |
| `sftp.py` | Upload of encrypted backups with SSH host-key verification |
| `verifier/verify.py` | Standalone verification without importing the application |

## Matching rules

An observation can contribute to an invoice only when its network, confirmed execution, creation-time bound, recipient and asset contract match. Amounts are integer base units, never floating point.

An accepted partial transfer is reserved to one invoice. Rechecking it does not add its value again. Further distinct accepted transactions increase the invoice total. Transfers are conservatively reserved by transaction ID and network, so multi-recipient allocation within one transaction is not supported.

Automatic matching is paused if multiple unpaid invoices share a recipient and asset, even when their expected amounts differ. The user must choose an invoice and TxID. Provider comparison also pauses settlement if either provider is unavailable or their normalized observations differ.

## Monitoring

The monitor runs in the server process, not in a remote service. It is opt-in and pauses while locked. Each cycle rotates through up to five unpaid Mainnet invoices and up to ten unseen candidates per invoice. Provider history is bounded to three pages of 50 records. Recent confirmed nonmatching candidates are remembered per invoice; history is not a full-chain index.

Network requests happen outside the vault mutex. After each response, the monitor rechecks that the vault is unlocked and the original signed invoice still exists. Background work preserves the idle timer. Concurrent monitor cycles are excluded by a separate lock.

## Persistence

SQLite stores a format identifier, KDF salt and revision plus encrypted records. Each record gets a fresh 96-bit AES-GCM nonce. Associated data binds its format, record kind and position. Encrypted metadata authenticates list names and record counts, detecting row removal or substitution.

An entire snapshot is written in one SQLite transaction. A revision check rejects stale writers. The application still maintains an in-memory working snapshot and currently limits plaintext to 8 MiB. Row-wise encryption is not a claim of unlimited database scalability.

## Evidence format

A `.tve` file is a ZIP containing a signed `manifest.json`, `invoice.json` and zero or more signed `observation-NNN.json` files. The manifest authenticates the exact file set and SHA-256 digests. Observations bind the full signed invoice digest. The verifier rejects extra/missing files, duplicate entries, paths, oversized archives, changed bytes and invalid signatures.

The verifier is generated from the public verification functions so it can be distributed as one script. It shares the format implementation; it is not an independent cryptographic audit.
