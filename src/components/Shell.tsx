import type { ReactNode } from "react";
import type { AuthState, Page } from "../types";
import { driveStateLabel } from "../lib/format";
import { BrandMark, Icon, type IconName } from "./Icon";
import { cx } from "./ui";

const navItems: Array<{ page: Page; label: string; icon: IconName }> = [
  { page: "overview", label: "Overview", icon: "grid" },
  { page: "files", label: "Files", icon: "files" },
  { page: "trash", label: "Trash", icon: "trash" },
  { page: "activity", label: "Activity", icon: "activity" },
  { page: "settings", label: "Settings", icon: "settings" },
];

export function Shell({
  page,
  onNavigate,
  fileCount,
  trashCount,
  pendingChanges,
  authState,
  providerLabel,
  onLock,
  children,
}: {
  page: Page;
  onNavigate: (page: Page) => void;
  fileCount: number;
  trashCount: number;
  pendingChanges: number | null;
  authState: AuthState;
  providerLabel: string;
  onLock: () => void;
  children: ReactNode;
}) {
  const driveConnected = authState === "authorized";

  return (
    <div className="app-canvas min-h-screen lg:grid lg:grid-cols-[252px_minmax(0,1fr)]">
      <aside className="flex flex-col border-b border-sidebar-border bg-sidebar lg:sticky lg:top-0 lg:h-screen lg:border-r lg:border-b-0">
        <div className="flex items-center justify-between gap-3 px-5 py-5 lg:py-7">
          <div className="flex items-center gap-3">
            <BrandMark />
            <div>
              <p className="text-[13px] font-semibold tracking-[0.17em] text-sidebar-foreground">
                VAULT SYNC
              </p>
              <p className="mt-0.5 text-[11px] text-sidebar-muted">Encrypted field ledger</p>
            </div>
          </div>
          <button
            aria-label="Lock vault"
            className="inline-flex size-9 items-center justify-center rounded-xl border border-sidebar-border text-sidebar-muted transition hover:bg-sidebar-foreground/10 hover:text-sidebar-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary lg:hidden"
            onClick={onLock}
            type="button"
          >
            <Icon name="lock" size={17} />
          </button>
        </div>

        <nav
          aria-label="Primary navigation"
          className="grid grid-cols-5 gap-1 px-3 pb-3 lg:flex lg:flex-1 lg:flex-col lg:gap-0.5 lg:pb-0"
        >
          {navItems.map((item) => {
            const active = page === item.page;
            const count =
              item.page === "files"
                ? fileCount
                : item.page === "trash"
                  ? trashCount
                  : item.page === "overview" && pendingChanges
                    ? pendingChanges
                    : null;
            return (
              <button
                aria-current={active ? "page" : undefined}
                className={cx(
                  "group relative flex min-w-0 flex-col items-center justify-center gap-1 rounded-xl px-1.5 py-2 text-[11px] font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary lg:flex-row lg:justify-start lg:gap-3 lg:px-3 lg:py-2.5 lg:text-left lg:text-sm",
                  active
                    ? "bg-sidebar-foreground/10 text-sidebar-foreground"
                    : "text-sidebar-muted hover:bg-sidebar-foreground/[0.06] hover:text-sidebar-foreground"
                )}
                key={item.page}
                onClick={() => onNavigate(item.page)}
                type="button"
              >
                <span
                  className={cx(
                    "absolute bottom-0 left-1/2 hidden h-[2px] w-5 -translate-x-1/2 rounded-full bg-primary lg:left-0 lg:top-1/2 lg:block lg:h-5 lg:w-[2px] lg:-translate-y-1/2 lg:translate-x-0",
                    active ? "opacity-100" : "opacity-0"
                  )}
                />
                <Icon
                  className={active ? "text-primary" : "text-sidebar-muted group-hover:text-sidebar-foreground"}
                  name={item.icon}
                  size={17}
                />
                <span className="truncate">{item.label}</span>
                {count !== null && count > 0 && (
                  <span
                    className={cx(
                      "absolute right-0.5 top-0.5 rounded-full px-1 font-mono text-[9px] leading-4 lg:static lg:ml-auto lg:px-2 lg:py-0.5 lg:text-[10px]",
                      item.page === "overview"
                        ? "bg-primary text-primary-foreground"
                        : "bg-sidebar-foreground/10 text-sidebar-muted"
                    )}
                  >
                    {count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="hidden space-y-3 border-t border-sidebar-border p-4 lg:block">
          <div className="rounded-xl border border-sidebar-border bg-sidebar-foreground/[0.035] p-3">
            <div className="flex items-center gap-2">
              <span
                className={cx(
                  "size-1.5 rounded-full",
                  driveConnected ? "bg-accent" : "bg-warning"
                )}
              />
              <span className="text-[11px] font-semibold uppercase tracking-[0.14em] text-sidebar-foreground">
                {providerLabel}
              </span>
            </div>
            <p className="mt-1.5 text-xs text-sidebar-muted">
              {driveStateLabel(authState)}
            </p>
          </div>
          <button
            className="flex w-full items-center justify-between rounded-xl px-3 py-2 text-xs font-medium text-sidebar-muted transition hover:bg-sidebar-foreground/[0.06] hover:text-sidebar-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            onClick={onLock}
            type="button"
          >
            <span className="flex items-center gap-2">
              <Icon name="lock" size={15} />
              Lock vault
            </span>
            <Icon name="arrowRight" size={14} />
          </button>
          <p className="px-3 font-mono text-[10px] uppercase tracking-[0.14em] text-sidebar-muted/70">
            v0.1.0 · local-first
          </p>
        </div>
      </aside>

      <main className="min-w-0 px-4 pb-16 pt-6 sm:px-6 lg:px-10 lg:py-9">
        <div className="mx-auto max-w-5xl space-y-6">{children}</div>
      </main>
    </div>
  );
}
