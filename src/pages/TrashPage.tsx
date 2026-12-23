import { useState } from "react";
import type { AuthState, FileRow, RetentionPolicy } from "../types";
import {
  daysUntilPurge,
  fileStateMeta,
  formatBytes,
  formatUnix,
  splitPath,
} from "../lib/format";
import { Icon } from "../components/Icon";
import {
  Badge,
  Callout,
  Card,
  EmptyState,
  Modal,
  PageHeader,
  btn,
} from "../components/ui";

type ConfirmTarget =
  | { kind: "item"; path: string }
  | { kind: "expired"; count: number };

export function TrashPage({
  trash,
  trashMessage,
  policy,
  vaultUnlocked,
  authState,
  onRestore,
  onPurge,
  onOpenSettings,
}: {
  trash: FileRow[];
  trashMessage: string | null;
  policy: RetentionPolicy;
  vaultUnlocked: boolean;
  authState: AuthState;
  onRestore: (relPath: string) => Promise<void>;
  onPurge: (relPath: string | null) => Promise<void>;
  onOpenSettings: () => void;
}) {
  const [confirmTarget, setConfirmTarget] = useState<ConfirmTarget | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const now = Date.now() / 1000;
  const authorized = authState === "authorized";
  const purgeReady = authorized && vaultUnlocked;

  const expiredCount = trash.filter((file) => {
    const left = daysUntilPurge(file.deleted_at, policy.trash_days, now);
    return left !== null && left <= 0 && !file.legal_hold;
  }).length;

  async function restoreFile(relPath: string) {
    setBusyKey(`restore:${relPath}`);
    try {
      await onRestore(relPath);
    } finally {
      setBusyKey(null);
    }
  }

  async function confirmAction() {
    if (!confirmTarget) return;
    const key = confirmTarget.kind === "item" ? confirmTarget.path : "expired";
    setBusyKey(`purge:${key}`);
    try {
      await onPurge(confirmTarget.kind === "item" ? confirmTarget.path : null);
      setConfirmTarget(null);
    } finally {
      setBusyKey(null);
    }
  }

  const confirmFile =
    confirmTarget?.kind === "item"
      ? trash.find((file) => file.rel_path === confirmTarget.path) ?? null
      : null;
  const confirmBusy =
    busyKey !== null &&
    confirmTarget !== null &&
    (confirmTarget.kind === "item"
      ? busyKey === `purge:${confirmTarget.path}`
      : busyKey === "purge:expired");

  return (
    <>
      <PageHeader
        actions={
          <button
            className={btn.danger}
            disabled={expiredCount === 0 || !purgeReady}
            onClick={() => setConfirmTarget({ kind: "expired", count: expiredCount })}
            title={
              !authorized
                ? "Connect storage to purge remote objects"
                : expiredCount === 0
                  ? "No expired items are eligible for purge"
                  : undefined
            }
            type="button"
          >
            <Icon name="trash" size={15} />
            Purge expired{expiredCount > 0 ? ` (${expiredCount})` : ""}
          </button>
        }
        description="Deleted items stay recoverable until their retention window closes. Legal holds block permanent deletion and version pruning."
        eyebrow="Reversible deletion"
        title="Trash"
      />

      <Card className="grid divide-y divide-border sm:grid-cols-3 sm:divide-x sm:divide-y-0">
        <div className="p-4 sm:p-5">
          <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-muted-foreground">
            Trash window
          </p>
          <p className="mt-1.5 font-display text-3xl text-foreground">
            {policy.trash_days}
            <span className="ml-1.5 text-sm font-sans text-muted-foreground">days</span>
          </p>
        </div>
        <div className="p-4 sm:p-5">
          <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-muted-foreground">
            Versions retained
          </p>
          <p className="mt-1.5 font-display text-3xl text-foreground">
            {policy.keep_versions}
            <span className="ml-1.5 text-sm font-sans text-muted-foreground">per file</span>
          </p>
        </div>
        <div className="p-4 sm:p-5">
          <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-muted-foreground">
            History window
          </p>
          <p className="mt-1.5 font-display text-3xl text-foreground">
            {policy.keep_days}
            <span className="ml-1.5 text-sm font-sans text-muted-foreground">days</span>
          </p>
        </div>
      </Card>

      {!authorized && trash.length > 0 && (
        <Callout icon="cloudOff" tone="warning">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p>
              Restoring works locally. Permanent purge needs your storage provider connected so remote
              ciphertext can be trashed too.
            </p>
            <button className={btn.secondary} onClick={onOpenSettings} type="button">
              Open Settings
              <Icon name="arrowRight" size={15} />
            </button>
          </div>
        </Callout>
      )}

      {trashMessage && (
        <Callout icon="checkCircle" tone="success">
          {trashMessage}
        </Callout>
      )}

      <Card className="overflow-hidden">
        {trash.length === 0 ? (
          <EmptyState
            description="Soft-deleted files and remotely removed items will appear here with their remaining retention window."
            icon="trash"
            title="Nothing in the bin"
          />
        ) : (
          <div className="divide-y divide-border">
            {trash.map((file) => {
              const { dir, name } = splitPath(file.rel_path);
              const meta = fileStateMeta(file.state);
              const left = daysUntilPurge(file.deleted_at, policy.trash_days, now);
              const expired = left !== null && left <= 0;
              const restoreKey = `restore:${file.rel_path}`;
              const purgeKey = `purge:${file.rel_path}`;
              const restoring = busyKey === restoreKey;
              const purgeBusy = busyKey === purgeKey;
              return (
                <div
                  className="flex flex-col gap-3 px-4 py-4 transition hover:bg-muted/30 sm:px-5 lg:flex-row lg:items-center"
                  key={file.rel_path}
                >
                  <div className="flex min-w-0 flex-1 items-start gap-3">
                    <span className="mt-0.5 flex size-10 shrink-0 items-center justify-center rounded-xl border border-border bg-muted/65 text-muted-foreground">
                      <Icon name="trash" size={17} />
                    </span>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <p
                          className="truncate text-sm font-medium text-foreground"
                          title={file.rel_path}
                        >
                          {name}
                        </p>
                        <Badge tone={meta.tone}>{meta.label}</Badge>
                        {file.legal_hold && (
                          <Badge tone="warning">
                            <Icon name="shield" size={11} />
                            Legal hold
                          </Badge>
                        )}
                      </div>
                      <p className="mt-1 flex flex-wrap items-center gap-x-1.5 text-xs text-muted-foreground">
                        {dir && (
                          <>
                            <span className="break-all font-mono">{dir}</span>
                            <span aria-hidden="true">·</span>
                          </>
                        )}
                        <span>{formatBytes(file.size)}</span>
                        <span aria-hidden="true">·</span>
                        <span>
                          Trashed {file.deleted_at ? formatUnix(file.deleted_at) : "—"}
                        </span>
                      </p>
                      <p className="mt-1.5 text-xs">
                        {file.legal_hold ? (
                          <span className="text-warning">
                            Protected from purge while the legal hold is active.
                          </span>
                        ) : expired ? (
                          <span className="text-destructive">
                            Retention window closed — eligible for purge.
                          </span>
                        ) : left !== null ? (
                          <span className="text-muted-foreground">
                            {left <= 0
                              ? "Retention window closed."
                              : `${left} ${left === 1 ? "day" : "days"} remaining before purge.`}
                          </span>
                        ) : null}
                      </p>
                    </div>
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-2 pl-[52px] lg:pl-0">
                    <button
                      className={btn.secondaryCompact}
                      disabled={busyKey !== null || !vaultUnlocked}
                      onClick={() => void restoreFile(file.rel_path)}
                      type="button"
                    >
                      <Icon name="restore" size={14} />
                      {restoring ? "Restoring…" : "Restore"}
                    </button>
                    <button
                      className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-destructive/30 bg-destructive/[0.08] px-3 py-2 text-xs font-medium text-destructive transition hover:bg-destructive/15 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-destructive disabled:cursor-not-allowed disabled:opacity-40"
                      disabled={file.legal_hold || !purgeReady || busyKey !== null}
                      onClick={() =>
                        setConfirmTarget({ kind: "item", path: file.rel_path })
                      }
                      title={
                        file.legal_hold
                          ? "Clear the legal hold before purging"
                          : !authorized
                            ? "Connect storage to purge"
                            : undefined
                      }
                      type="button"
                    >
                      <Icon name="trash" size={14} />
                      {purgeBusy ? "Purging…" : "Delete forever"}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Card>

      <p className="px-1 text-xs leading-relaxed text-muted-foreground">
        Restoring an item returns it to the active file list and queues it for the next sync.
        Permanent deletion trashes the remote ciphertext and stored version objects.
      </p>

      <Modal
        eyebrow="Irreversible action"
        onClose={() => {
          if (!confirmBusy) setConfirmTarget(null);
        }}
        open={confirmTarget !== null}
        title={
          confirmTarget?.kind === "expired"
            ? "Purge expired trash?"
            : "Delete this item forever?"
        }
        footer={
          <>
            <button
              className={btn.secondary}
              disabled={confirmBusy}
              onClick={() => setConfirmTarget(null)}
              type="button"
            >
              Cancel
            </button>
            <button
              className={btn.danger}
              disabled={confirmBusy}
              onClick={() => void confirmAction()}
              type="button"
            >
              <Icon name="trash" size={15} />
              {confirmBusy ? "Purging…" : "Delete forever"}
            </button>
          </>
        }
      >
        {confirmTarget?.kind === "expired" ? (
          <div className="space-y-2 text-sm leading-relaxed text-muted-foreground">
            <p>
              <strong className="text-foreground">{confirmTarget.count}</strong>{" "}
              {confirmTarget.count === 1 ? "item has" : "items have"} passed the{" "}
              {policy.trash_days}-day trash window and {confirmTarget.count === 1 ? "is" : "are"}{" "}
              not under legal hold.
            </p>
            <p>
              Their remote ciphertext and version records will be trashed. This cannot be undone
              from Vault Sync.
            </p>
          </div>
        ) : (
          <div className="space-y-2 text-sm leading-relaxed text-muted-foreground">
            <p className="break-all font-mono text-xs text-foreground">
              {confirmTarget?.path}
            </p>
            <p>
              {confirmFile?.legal_hold
                ? "This item is under legal hold and cannot be purged."
                : "The active remote ciphertext and all retained versions will be trashed. This cannot be undone from Vault Sync."}
            </p>
          </div>
        )}
      </Modal>
    </>
  );
}
