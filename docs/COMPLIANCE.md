# Vault Sync — Data Protection Feature Summary (Kenya Data Protection Act 2019)

> **Legal Caveat:** This document describes technical capabilities built into Vault Sync to support compliance workflows. It is **not legal advice**; a qualified Kenyan advocate will review the legal position before commercial deployment.

## Technical Controls Supporting Compliance

1. **Data minimization & zero-knowledge storage**
   - File contents and filenames are encrypted client-side before upload (`XChaCha20-Poly1305` + encrypted `FileMetadata`).
   - Drive objects use opaque UUID filenames (`<uuid>.vault`).
   - No vendor telemetry, analytics, or vendor-hosted storage is included.
2. **Accountability & tamper-evident audit trail (`audit_log`)**
   - Every key security, retention, export, and sync event is recorded with UTC timestamp, actor, object reference, and result.
   - Entries are keyed BLAKE3 hash-chained (`chain_version` 2, keyed with the `audit` HKDF subkey) and verifiable in the UI (`verify_audit_chain`, which reports the chain head) or exportable to CSV/PDF (`export_audit`). The log is tamper-evident, not tamper-proof, and records only what the app observes.
3. **Retention, soft-delete, and legal hold (`retention/`)**
   - Deletes are soft (`deleted_at` timestamp, default 30-day retention) before permanent purge.
   - Legal hold (`set_legal_hold`) blocks permanent deletion and purge for held matters/folders, and every hold change is audited.
4. **Data-subject request support**
   - Search/list tracked files (`list_files`), restore versions (`list_versions`, `restore_from_trash`), export audit logs (`export_audit`), and perform permanent deletion (`purge`) respecting legal hold.
5. **Breach / incident timestamping**
   - Audit log timestamps provide an immutable timeline to support internal incident investigation and regulatory reporting windows (such as the 72-hour notification expectation).
6. **Cross-border storage awareness**
   - The UI displays a plain-language notice that encrypted ciphertext is stored in the user's active provider account (Google Drive or a configured S3-compatible bucket), which the provider may host outside Kenya.
7. **Shared-PC / access controls**
   - Passphrase-protected vault unlock (`unlock`/`lock`), OS Credential Manager key isolation (`keyring`), and a Kiosk/shared-PC mode toggle in Settings.
