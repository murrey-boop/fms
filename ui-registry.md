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

- **Sync status card:** displays `get_sync_status` state and pending count (`N changes not yet backed up`).
- **Encryption vault card:** checks `get_vault_status`, runs `create_vault` with passphrase input, displays the one-time Base32 recovery key, and confirms via `confirm_recovery_key`.
- **Google Drive card:** displays `get_auth_state` and actions for `sign_in`, `sign_out`, and `create_drive_vault_folder`.
- **Files table card:** renders `list_files` rows with an empty-state placeholder.
- **Error banner:** surfaces rejected Tauri `invoke` calls (`role="alert"`).
