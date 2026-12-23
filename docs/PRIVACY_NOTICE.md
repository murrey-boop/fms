# Privacy Notice Template & Vendor Visibility Statement

## Privacy Notice Template (for Client Organizations)

> Customize the bracketed fields before sharing with clients/patients/employees.

**Vault Sync stores confidential documents locally on our office computers and backs up encrypted copies to our own **[Google Workspace / Google Drive / S3-compatible storage]** account using **Vault Sync**.

- **Encryption:** Documents and file names are encrypted on our computer before upload. Neither Google nor the software vendor can read the contents or file names.
- **Cross-border storage:** Encrypted backups are stored in Google Drive or the configured S3-compatible bucket (Cloudflare R2, Backblaze B2, AWS S3, or Wasabi), which may be hosted outside Kenya.
- **Retention & Legal Hold:** Deleted files are held in Trash for **[30]** days before permanent removal, unless placed under Legal Hold for active matters or statutory retention.
- **Requests & Contact:** To request access, correction, or deletion of your records (subject to legal hold obligations), contact **[Data Protection Contact / Email]**.

---

## What the Vendor Can and Cannot See

- **The vendor CAN see:** Nothing from your installation by default. Vault Sync has no vendor servers, no telemetry, and no analytics.
- **The vendor CANNOT see:** Your files, file names, folder structure, passphrases, recovery keys, master keys, Google OAuth tokens, or audit logs.
- **Optional media publishing (`publish/`):** Disabled by default. If enabled with a user-configured signing endpoint, publishing a photo/video requires explicit per-file confirmation that the published media will be unencrypted.
