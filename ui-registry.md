# UI Registry

## Baseline — Updated 2026-12-12

All UI sections in `src/App.tsx` now consume semantic CSS custom properties defined in `src/index.css` via Tailwind v4 `@theme inline`.

| Property | Correct pattern |
| --- | --- |
| App background | `bg-background` |
| Card background | `bg-card` |
| Card border | `border-border` |
| Card radius | `rounded-lg` |
| Primary text | `text-foreground` |
| Secondary text | `text-muted-foreground` |
| Destructive text | `text-destructive` |
| Primary action | `bg-primary text-primary-foreground border-primary` |
| Card padding | `p-4` |
| Section spacing | `gap-4` |
| Focus state | `focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring` |
| Shadow | None by default |

**Pattern notes:** Semantic variables in `src/index.css` handle light and `prefers-color-scheme: dark` modes uniformly without raw hex classes in components. Interactive buttons and form inputs include `focus-visible:ring-2 focus-visible:ring-ring`.

### Sections covered in `src/App.tsx`

- **Sync status card:** displays `get_sync_status` state, pending count (`N changes not yet backed up`), local sync folder input, optional second backup location input, `Sync now`, `Create backup now`, `Verify vault`, `Restore from Drive` wizard (passphrase/recovery key + `download_all`/`on_demand`), live event status (`sync-progress`, `sync-finished`, `conflict-detected`), and `mass-delete-guard` confirmation prompt.
- **Encryption vault card:** checks `get_vault_status`, runs `create_vault` + `confirm_recovery_key` for new vaults, and provides `unlock` / `lock` controls (`get_vault_lock_state`) for existing vaults.
- **Google Drive card:** displays `get_auth_state` and actions for `sign_in`, `sign_out`, and `create_drive_vault_folder`.
- **Files table card:** renders `list_files` rows with an empty-state placeholder and a `Trash` soft-delete action.
- **Dead-letter errors card:** displays `list_dead_letter_errors` items when sync operations fail permanently.
- **Audit log & verification card:** displays `list_audit_log` entries, `Verify chain` (`verify_audit_chain`), and `Export CSV` / `Export PDF` (`export_audit`).
- **Retention, legal hold & settings card:** manages `set_legal_hold`, `set_retention_policy`, `change_passphrase`, Kiosk/shared-PC toggle, and the cross-border storage notice.
- **Error banner:** surfaces rejected Tauri `invoke` calls and `error` events (`role="alert"`).
