# Security model

## What this release protects

- Confidentiality and integrity of saved vault contents and portable backups, subject to the vault password and cryptographic assumptions.
- Integrity and signer provenance of exported documents relative to an explicitly trusted Root CA.
- Detection of ordinary file modification, duplicate-credit attempts, wrong recipients, wrong USDT contracts and provider disagreement.
- Browser isolation against cross-origin action requests through loopback Host/Origin checks, a process-specific CSRF token and restrictive response headers.

## Trust boundaries

The operating system, Python runtime and running application process are trusted. A compromised computer or process can read unlocked data. The vault is for one local user; it is not a hosted multi-tenant authentication system. Other local processes are outside the browser-origin threat boundary.

TronGrid or configured providers supply blockchain observations. Raw TRX transaction data is hashed and decoded; USDT amounts come from successful Transfer logs of the configured contract. This is still provider-dependent verification. Distinct origins are not proof of distinct operators, and matching provider answers are not a consensus proof.

The local CA is self-managed and does not establish a legal or real-world identity. A recipient must obtain the Root CA or its fingerprint through an independently trusted channel. Import requires an exact SHA-256 pin. A root included inside a document never becomes trusted automatically.

## Cryptographic formats

- Vault: Argon2id, 64 MiB, 3 iterations, 4 lanes; AES-256-GCM; fresh 16-byte salt for new vaults/backups and fresh 12-byte nonces for writes.
- Documents: domain-separated ML-DSA-65 signatures over the version-1 deterministic JSON encoding. Root, Intermediate and leaf certificates are ML-DSA-65. The custom document EKU is an experimental project profile, not a standardized public certificate profile.
- Encrypted exchange: experimental application envelope using ML-KEM-768, HKDF-SHA256 and AES-256-GCM. It requires authenticated recipient public-key distribution. Encryption alone does not authenticate the sender; use a signed evidence bundle inside it.

Algorithms use the `cryptography` implementation. The application formats and compositions have not been independently audited. No custom primitive or claim of unconditional quantum resistance is made.

## Revocation, time and history

The running vault keeps a local leaf-revocation list. The standalone verifier has no fresh revocation service and cannot determine whether a signing certificate was revoked after an export. It checks certificate validity at verification time. There is no qualified timestamp or proof of historical signing time.

The audit hash chain detects modification relative to the stored chain. An independently retained signed checkpoint is needed to compare against older history. A valid older copy of the entire encrypted database cannot be detected from that database alone. SQLite revision checks prevent accidental stale writes, not malicious full-file rollback.

## Files and backups

All sensitive record payloads, including local signing keys, contacts and settings, are encrypted. Database format, record categories/counts, approximate sizes and file timing remain observable. This is application-level encryption, not SQLCipher or full-disk encryption.

Portable backups contain signing keys and need a strong password. Restore validates the encrypted backup and saves a rollback backup before replacing data. OS backup/sync software may keep older encrypted copies. Clearing Python references on lock does not guarantee forensic memory erasure.

SFTP upload accepts only an encrypted backup envelope, rejects unknown SSH host keys and does not create remote directories. It checks uploaded size and renames a temporary file. This is not a remote durability or restore test. Keep and verify `known_hosts` independently.

## Deployment

The default listener is loopback-only. Do not expose it through a public reverse proxy as a multi-user service. Optional local HTTPS accepts an explicitly supplied certificate and private key; certificate trust must be configured by the user. The app does not import CAs into the OS trust store or bypass browser warnings.

For remote access, an SSH tunnel to a trusted machine can preserve the loopback binding. A separate authenticated, multi-user server architecture is a future task.

## Reporting issues

See [SECURITY.md](../SECURITY.md). Do not attach real vaults, private keys, passwords or API credentials to public reports.
