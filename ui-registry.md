# UI Registry

## Baseline — Established 2026-12-10

This baseline was established from the existing `src/App.tsx` and `src/App.css`
after confirming the UI consistency audit.

| Property | Correct pattern |
| --- | --- |
| App background | `bg-background` |
| Card background | `bg-card` |
| Card border | `border-border` |
| Card radius | `rounded-lg` |
| Primary text | `text-foreground` |
| Secondary text | `text-muted-foreground` |
| Card padding | `p-4` |
| Section spacing | `gap-4` |
| Focus state | `focus-visible:ring-2 focus-visible:ring-ring` |
| Shadow | None by default |

**Pattern notes:** Use shadcn semantic color tokens rather than raw color values.
Preserve the existing neutral light/dark surface intent through theme variables.
Interactive controls must have visible keyboard focus. Add elevation only when a
specific component needs it.

### Google Drive authorization controls

File: `src/App.tsx`, `src/App.css`
Last updated: 2026-12-10

| Property         | Class / value                                  |
| ---------------- | ---------------------------------------------- |
| Background       | `.status-card` surface; `.auth-button` white/dark surface |
| Border           | `1px solid #d1d5db`; dark mode `#4b5563`       |
| Border radius    | `0.5rem`                                       |
| Text — primary   | `#111827`; dark mode `#e5e7eb`                 |
| Text — secondary | `#6b7280`; dark mode `#9ca3af`                 |
| Spacing          | `0.5rem` action gap; `0.5rem 0.75rem` button padding |
| Hover state      | Native button behavior                         |
| Shadow           | None                                           |
| Accent usage     | Primary action uses `#1d4ed8`                  |

**Pattern notes:** Authorization actions reuse the existing status card and
provide an explicit keyboard focus outline. This reflects the current CSS
surface styles; when the shared semantic color tokens are applied across the
app, migrate these raw colors with the rest of the interface.
