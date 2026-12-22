# UI Registry

## Baseline — Editorial Vault Ledger (Updated 2026-12-18)

The UI uses a bespoke "editorial vault ledger" system defined in `src/index.css` via semantic CSS custom properties and Tailwind v4 `@theme inline`. Dark mode is the default (deep ink + citron); `prefers-color-scheme: light` switches to warm linen + forest. The sidebar remains deep ink/forest in both modes to anchor navigation.

**Typography**
- Display/headings: `font-display` (Iowan Old Style / Palatino stack), often `tracking-[-0.025em]` to `tracking-[-0.04em]`.
- Body/UI: `font-sans` (Segoe UI Variable stack).
- Paths, counts, metadata, keys: `font-mono` (Cascadia Mono stack).
- Eyebrows/overlines: `text-[11px] font-semibold uppercase tracking-[0.2em] text-muted-foreground`.

**Canvas**
- `.app-canvas` wraps every screen: subtle radial glow + 44px grid overlay over `var(--background)`.
- No hardcoded hex/raw colors in components; use semantic tokens only.

**Shared primitives:** `src/components/ui.tsx`
**Icon set:** `src/components/Icon.tsx` (inline stroke SVG icons + `BrandMark`).

### Shell / Sidebar

File: `src/components/Shell.tsx`
Last updated: 2026-12-18

| Property | Class |
| --- | --- |
| Sidebar background | `bg-sidebar` |
| Sidebar border | `border-sidebar-border` |
| Sidebar text | `text-sidebar-foreground` / `text-sidebar-muted` |
| Active nav item | `bg-sidebar-foreground/10 text-sidebar-foreground` + `text-primary` icon + `bg-primary` edge marker |
| Inactive nav hover | `hover:bg-sidebar-foreground/[0.06] hover:text-sidebar-foreground` |
| Nav item radius | `rounded-xl` |
| Nav item spacing | Mobile `grid grid-cols-5 gap-1 px-3 pb-3`; desktop `lg:flex lg:flex-col lg:gap-0.5` |
| Count badge | `rounded-full px-2 py-0.5 font-mono text-[10px]`, primary on Overview when pending, `bg-sidebar-foreground/10` otherwise |
| Drive status chip | `rounded-xl border border-sidebar-border bg-sidebar-foreground/[0.035] p-3` |
| Main content wrapper | `mx-auto max-w-5xl space-y-6`, `px-4 pb-16 pt-6 sm:px-6 lg:px-10 lg:py-9` |

**Pattern notes:** Sidebar is sticky and full-height on desktop (`lg:sticky lg:top-0 lg:h-screen`). Mobile nav shows all five destinations as equal icon-over-label columns with counts pinned top-right. Keep the sidebar dark in both color schemes.

### PageHeader

File: `src/components/ui.tsx`
Last updated: 2026-12-18

| Property | Class |
| --- | --- |
| Layout | `flex flex-col gap-5 pb-2 sm:flex-row sm:items-end sm:justify-between` |
| Eyebrow | `eyebrowClass` + `h-px w-5 bg-primary` rule |
| Title | `mt-2 font-display text-4xl font-medium leading-[1.05] tracking-[-0.025em] text-foreground sm:text-[2.75rem]` |
| Description | `mt-2 max-w-2xl text-sm leading-relaxed text-muted-foreground` |
| Actions slot | `flex shrink-0 flex-wrap items-center gap-2` |

### Card / SectionHeading

File: `src/components/ui.tsx`
Last updated: 2026-12-18

| Property | Class |
| --- | --- |
| Card container | `rounded-2xl border border-border bg-card` |
| Typical padding | `p-5 sm:p-6` |
| Section heading title | `text-[15px] font-semibold tracking-[-0.01em] text-card-foreground` |
| Section icon tile | `mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-border bg-muted text-primary` |
| Section description | `mt-1 max-w-xl text-xs leading-relaxed text-muted-foreground` |
| List dividers | `divide-y divide-border` |
| Inner tiles/wells | `rounded-xl border border-border bg-muted/35` to `bg-muted/55` |

**Pattern notes:** Cards are flat by default (no shadow) and separated with page-level `space-y-6` / `gap-4`. Reserve heavy shadows for overlays and auth cards (`shadow-[0_28px_90px_rgba(0,0,0,0.32)]`).

### Buttons (`btn`)

File: `src/components/ui.tsx`
Last updated: 2026-12-18

| Variant | Class |
| --- | --- |
| Primary | `btn.primary`: `rounded-xl border border-primary bg-primary px-4 py-2.5 text-sm font-semibold text-primary-foreground hover:brightness-105 active:translate-y-px` |
| Secondary | `btn.secondary`: `rounded-xl border border-border-strong bg-card-raised px-4 py-2.5 text-sm font-medium text-foreground hover:border-primary/45 hover:bg-muted` |
| Secondary compact | `btn.secondaryCompact`: `rounded-lg border border-border-strong bg-card-raised px-3 py-2 text-xs font-medium` |
| Ghost | `btn.ghost`: `rounded-xl px-3 py-2 text-sm font-medium text-muted-foreground hover:bg-muted hover:text-foreground` |
| Danger | `btn.danger`: `rounded-xl border border-destructive/35 bg-destructive/10 px-4 py-2.5 text-sm font-medium text-destructive hover:bg-destructive/15` |
| Icon button | `btn.icon`: `size-9 rounded-xl text-muted-foreground hover:border-border hover:bg-muted hover:text-foreground` |
| Danger icon button | `btn.dangerIcon`: same as icon with `hover:border-destructive/30 hover:bg-destructive/10 hover:text-destructive` |
| Focus | `focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring` (`ring-destructive` for danger) with `ring-offset-2 ring-offset-background` on primary/secondary |
| Disabled | `disabled:cursor-not-allowed disabled:opacity-45` |

**Pattern notes:** Buttons share gap `gap-2` (compact `gap-1.5`) and include an `Icon` at 14–16px. Avoid introducing raw button styles; extend `btn` instead. Text links that behave like buttons use an inline ghost pattern.

### Inputs, Selects, Labels

File: `src/components/ui.tsx`
Last updated: 2026-12-18

| Property | Class |
| --- | --- |
| Input/select base | `inputClass`: `w-full rounded-xl border border-input bg-background/70 px-3.5 py-2.5 text-sm text-foreground placeholder:text-muted-foreground/70` |
| Focus | `focus:border-primary/60 focus:outline-none focus:ring-2 focus:ring-ring/70` |
| Search input wrapper | `relative`, input `pl-9 pr-3.5` (or `py-2`) with `Icon` at `pointer-events-none absolute left-3 top-1/2 -translate-y-1/2` |
| Field label | `text-xs font-medium text-muted-foreground` |
| Field helper | `text-[10px] leading-snug text-muted-foreground/80` |
| Filter chips | `rounded-full border px-3.5 py-1.5 text-xs font-medium`; active `border-primary bg-primary text-primary-foreground`; inactive `border-border bg-card text-muted-foreground hover:border-border-strong hover:text-foreground` |

**Pattern notes:** Inputs always rely on semantic tokens. Selects stack vertically inside narrow containers (e.g. restore forms) — do not use viewport breakpoints for columns inside fixed-width cards.

### Badge

File: `src/components/ui.tsx`
Last updated: 2026-12-18

| Property | Class |
| --- | --- |
| Base | `inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-1 text-[11px] font-semibold leading-none` |
| Primary | `border-primary/25 bg-primary/10 text-primary` |
| Accent | `border-accent/25 bg-accent/10 text-accent` |
| Warning | `border-warning/30 bg-warning/10 text-warning` |
| Danger | `border-destructive/30 bg-destructive/10 text-destructive` |
| Neutral | `border-border bg-muted text-muted-foreground` |

**Pattern notes:** File states map through `fileStateMeta()` in `src/lib/format.ts`: synced = primary "In sync", dirty = warning "Pending upload", conflict/error = danger, soft_deleted = warning "Trashed by you", deleted = neutral "Removed elsewhere". Legal hold uses warning tone + `shield` icon.

### Callout

File: `src/components/ui.tsx`
Last updated: 2026-12-18

| Tone | Class |
| --- | --- |
| Info | `border-accent/25 bg-accent/[0.07]`, icon `text-accent` |
| Success | `border-primary/25 bg-primary/[0.07]`, icon `text-primary` |
| Warning | `border-warning/30 bg-warning/[0.08]`, icon `text-warning` |
| Danger | `border-destructive/30 bg-destructive/[0.08]`, icon `text-destructive` |
| Neutral | `border-border bg-muted/60`, icon `text-muted-foreground` |
| Base | `flex gap-3 rounded-xl border p-3.5 text-sm` |

**Pattern notes:** Callouts carry icon + text or a `flex flex-wrap items-center justify-between` row for action buttons. Use warning/success for BitLocker and backup messages.

### Switch

File: `src/components/ui.tsx`
Last updated: 2026-12-18

| Property | Class |
| --- | --- |
| Track | `relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border`; on `border-primary bg-primary`; off `border-border-strong bg-muted` |
| Thumb | `inline-block size-4 rounded-full bg-primary-foreground shadow-sm transition-transform`; on `translate-x-[22px]`; off `translate-x-[3px] bg-muted-foreground` |
| Focus | `focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-card` |

### Modal

File: `src/components/ui.tsx`
Last updated: 2026-12-18

| Property | Class |
| --- | --- |
| Overlay | `fixed inset-0 z-50 flex items-end justify-center overflow-y-auto bg-black/65 p-4 backdrop-blur-sm sm:items-center` |
| Panel | `animate-rise relative my-auto w-full rounded-2xl border border-border-strong bg-card shadow-[0_24px_80px_rgba(0,0,0,0.45)]`, `max-w-2xl` (lg) or `max-w-lg` |
| Header | `border-b border-border px-5 py-4 sm:px-6`, eyebrow + `font-display text-2xl` title + icon close button |
| Body | `max-h-[65vh] overflow-y-auto px-5 py-5 sm:px-6` |
| Footer | `flex flex-wrap justify-end gap-2 border-t border-border px-5 py-4 sm:px-6` |
| Metadata tiles | `rounded-xl border border-border bg-muted/40 p-3`, label `text-[10px] font-semibold uppercase tracking-[0.14em] text-muted-foreground` |

**Pattern notes:** Escape and backdrop click close the modal; confirm destructive actions with Cancel + Danger buttons. Modal panel has `role="dialog"`, `aria-modal`, `aria-label={title}`.

### Sync Pulse / Vault Footprint

File: `src/pages/OverviewPage.tsx`
Last updated: 2026-12-18

| Property | Class |
| --- | --- |
| Pulse card | `Card` with `p-5 sm:p-6`, eyebrow + state badge header |
| Pending number | `font-display text-6xl leading-none tracking-[-0.04em] text-foreground` |
| Orbit visual | Inline SVG circles (`stroke="var(--border)"`) + `.orbit-dash` dashes in `var(--primary)` / `var(--accent)` |
| Orbit center | `flex size-16 items-center justify-center rounded-2xl border bg-card-raised shadow-[0_0_0_6px_var(--card)]`, primary border when busy |
| Footprint rows | `divide-y divide-border`, label `text-sm font-medium`, helper `text-xs text-muted-foreground`, value `font-display text-3xl` |
| Section grid | `grid gap-4 lg:grid-cols-[minmax(0,1.65fr)_minmax(240px,0.85fr)]` |

**Pattern notes:** The orbit visual is the brand signature; reuse `.orbit-dash` rings for auth/locked screens. Dead-letter count turns `text-destructive` when non-zero.

### Data Rows (Files / Trash / Activity)

Files: `src/pages/FilesPage.tsx`, `src/pages/TrashPage.tsx`, `src/pages/ActivityPage.tsx`
Last updated: 2026-12-18

| Property | Class |
| --- | --- |
| Table/list well | `Card` + `overflow-hidden` + `divide-y divide-border` |
| Header row (Files) | `hidden grid-cols-[minmax(0,1fr)_150px_64px_88px] gap-3 border-b border-border px-5 py-3 text-[11px] font-semibold uppercase tracking-[0.14em] text-muted-foreground md:grid` |
| File row | `grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3 px-4 py-3.5 hover:bg-muted/35 sm:px-5 md:grid-cols-[minmax(0,1fr)_150px_64px_88px]` |
| File type avatar | `flex size-10 shrink-0 flex-col items-center justify-center rounded-xl border border-border bg-muted/70 font-mono text-[9px] font-semibold text-muted-foreground` |
| Trash meta | Trashed timestamp + `daysUntilPurge()` countdown; legal hold warning vs destructive "Retention window closed" |
| Audit timeline dot | `size-1.5 rounded-full` with `auditEventTone()` → primary/accent/warning/danger/neutral |
| Audit entry grid | `grid gap-2 px-4 py-3.5 sm:px-5 md:grid-cols-[70px_minmax(0,1fr)_140px] md:gap-4` |
| Search block | `relative` input with leading `search` icon; filters beside it on Files |

**Pattern notes:** Row actions use `IconButton` (details = `history`, trash = `trash` danger). Trash rows show `Restore` + `Delete forever` and disable purge when held or Drive is disconnected. Activity export actions are secondary buttons with `export`/`download` icons.

### Settings Cards

File: `src/pages/SettingsPage.tsx`
Last updated: 2026-12-18

| Property | Class |
| --- | --- |
| Grid | `grid gap-4 lg:grid-cols-2` |
| Card | `Card` + `space-y-4 p-5 sm:p-6` + `SectionHeading` |
| Authorization tile | `flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border bg-muted/35 px-4 py-3` |
| Retention fields | `grid grid-cols-1 gap-3 sm:grid-cols-3`, numeric inputs `inputClass font-mono` |
| Held items list | `space-y-1.5`, `font-mono text-[11px] text-muted-foreground`, warning shield icon |
| Passphrase form | `space-y-3`, current field full width, new/confirm `grid gap-3 sm:grid-cols-2` |

**Pattern notes:** Keep the Google Drive, Device & kiosk, Retention, Legal hold, Change passphrase, and Data residency cards in this two-column rhythm; security warnings pair a `Callout` with the form.

### Access Screens (Onboarding / Locked / Recovery)

File: `src/components/AccessScreens.tsx`
Last updated: 2026-12-18

| Property | Class |
| --- | --- |
| Page shell | `app-canvas min-h-screen`, centered `max-w-6xl px-5 py-6 sm:px-8` |
| Header brand | `BrandMark` + `text-[13px] font-semibold tracking-[0.17em]` wordmark + `text-[11px] text-muted-foreground` tagline |
| Header note | `Badge` neutral with `lock` icon, hidden on small screens |
| Hero title | `font-display text-5xl font-medium leading-[0.98] tracking-[-0.035em] sm:text-6xl`, accent phrase `text-primary` |
| Auth card | `Card p-6 sm:p-7 shadow-[0_28px_90px_rgba(0,0,0,0.32)]` |
| Step indicator | Two `size-7 rounded-full` circles connected by `h-px flex-1`, active/complete `bg-primary text-primary-foreground` |
| Recovery key block | `pre` with `rounded-xl border border-primary/30 bg-primary/[0.08] p-3.5 font-mono text-sm tracking-wide text-foreground select-all` |
| Locked orbit | SVG ring + `.orbit-dash` around `size-14 rounded-2xl` lock tile, `shadow-[0_0_0_6px_var(--background)]` |
| Recovery screen | `max-w-2xl`, destructive icon tile `rounded-2xl border-destructive/30 bg-destructive/10`, callouts + explicit confirm step |

**Pattern notes:** Onboarding is a two-step flow (create passphrase → confirm recovery key). Lock screen presents passphrase first, with restore options collapsed below. Recovery screen exposes retry, restore, and explicit "Start fresh" confirmation. Auth screens do not show file paths or sensitive data.

### Error Banner

File: `src/App.tsx`
Last updated: 2026-12-18

| Property | Class |
| --- | --- |
| Position | `fixed left-1/2 top-4 z-[60] w-[min(94vw,760px)] -translate-x-1/2` |
| Container | `animate-rise flex items-start gap-3 rounded-2xl border border-destructive/40 bg-card/95 p-4 text-sm text-foreground shadow-[0_20px_60px_rgba(0,0,0,0.4)] backdrop-blur` |
| Icon | `alert` in `text-destructive` |
| Dismiss | ghost icon button with `x` |

**Pattern notes:** `role="alert"` is required; messages must never expose passphrases, tokens, keys, or file contents.

### Production Setup Wizard

File: `src/components/SetupWizard.tsx`
Last updated: 2026-12-22

| Property | Class |
| --- | --- |
| Page shell | `app-canvas min-h-screen`, centered `max-w-3xl` content with `BrandMark` wordmark header |
| Header status | `Badge` primary when ready, warning otherwise, with `shield`/`lock` icon and `x of 7 complete` |
| Hero | `font-display text-4xl leading-[1.05] tracking-[-0.03em] sm:text-5xl`, citron accent phrase |
| Progress bar | `h-1.5 overflow-hidden rounded-full bg-border`, inner `bg-primary transition-[width] duration-300` |
| Step card | `rounded-2xl border p-4 sm:p-5`; complete `border-primary/25 bg-primary/[0.04]`, pending `border-border bg-card-raised/60` |
| Step index bubble | `size-7 rounded-full border font-mono text-[11px] font-semibold`; complete `border-primary bg-primary text-primary-foreground`, pending `border-border-strong bg-muted` |
| Disk risk acceptance | `Callout` danger/warning + `rounded-xl border border-border bg-background/50 p-3` checkbox row |
| Footer card | `Card mt-6 flex flex-col gap-4 p-5 sm:flex-row sm:items-center sm:justify-between` with primary complete button |

**Pattern notes:** Reuse `Callout` for success/error per step, keep all real actions backend-backed, and never render a fake/placeholder completion.

### Bulk Import Card (Files)

File: `src/pages/FilesPage.tsx`
Last updated: 2026-12-22

| Property | Class |
| --- | --- |
| Card | `Card space-y-3 p-4 sm:p-5` above the file list |
| Header | `h2` `flex items-center gap-2 text-sm font-semibold` with `plus` primary icon |
| Policy select | `inputClass min-w-32 py-2 text-xs`, label `text-[10px] font-semibold uppercase tracking-[0.12em]` |
| Progress panel | `space-y-1.5 rounded-xl border border-border bg-muted/35 p-3` + `h-1.5` primary progress bar |
| Result message | `Callout icon="checkCircle" tone="success"` |

**Pattern notes:** Default to `Skip existing`; rename option is "Keep both". Cancel appears only while busy. Keep empty-state action wired to folder import.

### Legal Hold Picker & Auto-sync Rows (Settings)

File: `src/pages/SettingsPage.tsx`
Last updated: 2026-12-22

| Property | Class |
| --- | --- |
| Path combobox | `inputClass min-w-52 flex-1 font-mono` + `datalist` of folders in `[...files, ...trash]` plus `/` |
| Picker button | `btn.secondary` "Choose folder" beside input, scoped to local sync folder |
| Auto-sync status | flex row with `refresh` icon, `Badge tone="primary"` `8h` |
| Provider tiles | `rounded-xl border px-3.5 py-3`; Google Drive `border-primary/25 bg-primary/[0.06]` Active/Primary, S3-compatible `border-border bg-muted/35` Planned |

**Pattern notes:** Keep legal-hold input editable for arbitrary relative paths and `/` for all files; do not revert to a select-only list.

### App Icon

File: `src-tauri/icons/app-icon.svg`
Last updated: 2026-12-22

- Source SVG: citron gradient rounded square (`#d7f36b` family) with ink (`#111708`) brand shield/keyhole mark, subtle inner hairline, and corner dot.
- Generate all desktop sizes with `npm run tauri icon -- src-tauri/icons/app-icon.svg`; keep `icon.ico`/`icon.icns`/PNG tiles in sync with this source.
- Canvas layering rule: `.app-canvas > :not(aside)` sets relative/z-index 1; `aside` keeps `lg:sticky` behavior via `.app-canvas > aside { z-index: 2; }`.

## Superseded

The previous flat "Baseline — Updated 2026-12-12" registry (single-page `src/App.tsx` layout with no sidebar, old `rounded-lg` cards, no shadows) has been replaced by the Editorial Vault Ledger system above.
