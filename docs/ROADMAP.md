# Roadmap

## 0.3 First standalone release

- [x] Package, CLI, startup script and separate application-data path.
- [x] Clear locked-vault navigation and saved section selection.
- [x] Encrypted SQLite records with atomic snapshots and stale-writer rejection.
- [x] Partial payments, duplicate-credit protection and manual ambiguous matching.
- [x] Opt-in invoice monitoring, notifications and bounded provider history.
- [x] Optional comparison of configured HTTPS providers.
- [x] Signed evidence bundles with a standalone offline verifier.
- [x] Explicit external Root CA pins, local signer rotation and revocation.
- [x] CSV export, themes and time-zone selection.
- [x] Encrypted backups, optional SFTP upload and experimental ML-KEM file exchange.
- [x] Windows/Linux CI definitions and a portable Windows build recipe.

## 0.4 Trust and recovery

- [ ] A documented dual-signature format with independently pinned classical and ML-DSA trust anchors.
- [ ] Signed revocation distribution with explicit freshness and archival policy.
- [ ] Verification policy selection for expired historical documents and trusted timestamps.
- [ ] Scheduled SFTP backups, retention and automated restore checks.
- [ ] Watch-only address monitoring independent of invoices.
- [ ] Broader provider fixtures and full pagination/indexing for long offline periods.

## 0.5 Product polish

- [ ] English/Polish UI translations.
- [ ] Background desktop service and notifications without an open browser tab.
- [ ] Signed desktop releases and an installer/update flow.
- [ ] Accessible keyboard walkthrough and expanded browser automation.
- [ ] Optional hardware-backed signing, selected after a supported-device review.

## 1.0 Gate

A stable documented file format, repeatable cross-platform releases, reviewed recovery paths and an independent security review are prerequisites. A hosted multi-user service would require a separate authentication, tenancy and authorization design.

## Academic origin

The initial exercise covered ML-DSA, X.509 and CA. Later course themes suggested local HTTPS (LAB 10), SSH/SFTP backups (LAB 11) and storing the database on an externally mounted encrypted volume (LAB 12). The distributed ledger simulation and course source files are not included in the standalone app.
