import { useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { FileRow, FileVersionRow, ImportProgress } from "../types";
import {
  fileStateMeta,
  formatBytes,
  formatUnix,
  initialsForPath,
  splitPath,
} from "../lib/format";
import { Icon } from "../components/Icon";
import {
  Badge,
  Callout,
  Card,
  EmptyState,
  IconButton,
  Modal,
  PageHeader,
  btn,
  cx,
  inputClass,
} from "../components/ui";

type FileFilter = "all" | "attention" | "synced" | "held";
type ImportConflictPolicy = "skip" | "rename";

export function FilesPage({
  files,
  onSoftDelete,
  importBusy,
  importProgress,
  importMessage,
  onImportFiles,
  onImportFolder,
  onCancelImport,
}: {
  files: FileRow[];
  onSoftDelete: (relPath: string) => Promise<void>;
  importBusy: boolean;
  importProgress: ImportProgress | null;
  importMessage: string | null;
  onImportFiles: (policy: ImportConflictPolicy) => void;
  onImportFolder: (policy: ImportConflictPolicy) => void;
  onCancelImport: () => void;
}) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<FileFilter>("all");
  const [conflictPolicy, setConflictPolicy] =
    useState<ImportConflictPolicy>("skip");
  const [selectedFile, setSelectedFile] = useState<FileRow | null>(null);
  const [versions, setVersions] = useState<FileVersionRow[]>([]);
  const [versionsLoading, setVersionsLoading] = useState(false);
  const [versionsError, setVersionsError] = useState<string | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deletingPath, setDeletingPath] = useState<string | null>(null);

  const counts = useMemo(
    () => ({
      all: files.length,
      attention: files.filter((file) =>
        ["dirty", "conflict", "error"].includes(file.state)
      ).length,
      synced: files.filter((file) => file.state === "synced").length,
      held: files.filter((file) => file.legal_hold).length,
    }),
    [files]
  );

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    return files.filter((file) => {
      const matchesQuery =
        !query ||
        file.rel_path.toLowerCase().includes(query) ||
        file.state.toLowerCase().includes(query);
      const matchesFilter =
        filter === "all" ||
        (filter === "attention" &&
          ["dirty", "conflict", "error"].includes(file.state)) ||
        (filter === "synced" && file.state === "synced") ||
        (filter === "held" && file.legal_hold);
      return matchesQuery && matchesFilter;
    });
  }, [files, filter, search]);

  async function openDetails(file: FileRow) {
    setSelectedFile(file);
    setVersions([]);
    setVersionsError(null);
    setVersionsLoading(true);
    try {
      const rows = await invoke<FileVersionRow[]>("list_versions", {
        relPath: file.rel_path,
      });
      setVersions(rows);
    } catch (error) {
      setVersionsError(String(error));
    } finally {
      setVersionsLoading(false);
    }
  }

  async function trashRow(relPath: string) {
    if (deletingPath !== null) return;
    setDeletingPath(relPath);
    try {
      await onSoftDelete(relPath);
    } finally {
      setDeletingPath(null);
    }
  }

  async function trashFromModal() {
    if (!selectedFile) return;
    setDeleteBusy(true);
    try {
      await onSoftDelete(selectedFile.rel_path);
      setSelectedFile(null);
    } finally {
      setDeleteBusy(false);
    }
  }

  const filters: Array<{ id: FileFilter; label: string; count: number }> = [
    { id: "all", label: "All files", count: counts.all },
    { id: "attention", label: "Needs attention", count: counts.attention },
    { id: "synced", label: "In sync", count: counts.synced },
    { id: "held", label: "Legal hold", count: counts.held },
  ];

  return (
    <>
      <PageHeader
        actions={
          <Badge tone="neutral">
            <Icon name="files" size={13} />
            {files.length} tracked
          </Badge>
        }
        description="The local encrypted index of every working file. Import large folders, then let Vault Sync encrypt and upload in the background."
        eyebrow="Working set"
        title="Files"
      />

      <Card className="space-y-3 p-4 sm:p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-foreground">
              <Icon className="text-primary" name="plus" size={16} />
              Bulk import into the vault
            </h2>
            <p className="mt-1 max-w-xl text-xs leading-relaxed text-muted-foreground">
              Copy whole folders or selected files into your local sync folder. Nested paths
              are sanitized for Windows, hidden/system junk and symlinks are skipped, and
              sync starts automatically when the import finishes.
            </p>
          </div>
          <div className="flex flex-wrap items-end gap-2">
            <label className="space-y-1">
              <span className="block text-[10px] font-semibold uppercase tracking-[0.12em] text-muted-foreground">
                If a file exists
              </span>
              <select
                className={cx(inputClass, "min-w-32 py-2 text-xs")}
                disabled={importBusy}
                onChange={(event) =>
                  setConflictPolicy(event.target.value as ImportConflictPolicy)
                }
                value={conflictPolicy}
              >
                <option value="skip">Skip existing</option>
                <option value="rename">Keep both</option>
              </select>
            </label>
            <button
              className={btn.primary}
              disabled={importBusy}
              onClick={() => onImportFiles(conflictPolicy)}
              type="button"
            >
              <Icon name="file" size={15} />
              Import files
            </button>
            <button
              className={btn.secondary}
              disabled={importBusy}
              onClick={() => onImportFolder(conflictPolicy)}
              type="button"
            >
              <Icon name="folder" size={15} />
              Import folder
            </button>
            {importBusy && (
              <button className={btn.ghost} onClick={onCancelImport} type="button">
                Cancel
              </button>
            )}
          </div>
        </div>

        {importBusy && importProgress && (
          <div className="space-y-1.5 rounded-xl border border-border bg-muted/35 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
              <span>
                Importing {importProgress.processed} of {importProgress.total || "…"} files
                {" · "}
                {importProgress.copied} copied
                {importProgress.renamed > 0 ? ` (${importProgress.renamed} renamed)` : ""}
                {importProgress.skipped > 0 ? ` · ${importProgress.skipped} skipped` : ""}
              </span>
              <span className="font-mono text-[10px]">
                {importProgress.total > 0
                  ? `${Math.min(100, Math.round((importProgress.processed / importProgress.total) * 100))}%`
                  : "Scanning…"}
              </span>
            </div>
            <div className="h-1.5 overflow-hidden rounded-full bg-border">
              <div
                className="h-full rounded-full bg-primary transition-[width] duration-200"
                style={{
                  width:
                    importProgress.total > 0
                      ? `${Math.min(100, (importProgress.processed / importProgress.total) * 100)}%`
                      : "12%",
                }}
              />
            </div>
          </div>
        )}

        {importMessage && (
          <Callout icon="checkCircle" tone="success">
            {importMessage}
          </Callout>
        )}
      </Card>

      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="relative w-full max-w-md">
          <Icon
            className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground"
            name="search"
            size={16}
          />
          <input
            aria-label="Search files"
            className="w-full rounded-xl border border-input bg-background/70 py-2.5 pl-9 pr-3.5 text-sm text-foreground placeholder:text-muted-foreground/70 transition focus:border-primary/60 focus:outline-none focus:ring-2 focus:ring-ring/70"
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Search path or state…"
            type="search"
            value={search}
          />
        </div>
        <div className="flex gap-1.5 overflow-x-auto pb-1 lg:pb-0">
          {filters.map((item) => (
            <button
              className={cx(
                "inline-flex shrink-0 items-center gap-2 rounded-full border px-3.5 py-1.5 text-xs font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                filter === item.id
                  ? "border-primary bg-primary text-primary-foreground"
                  : "border-border bg-card text-muted-foreground hover:border-border-strong hover:text-foreground"
              )}
              key={item.id}
              onClick={() => setFilter(item.id)}
              type="button"
            >
              {item.label}
              <span
                className={cx(
                  "font-mono text-[10px]",
                  filter === item.id ? "opacity-70" : "opacity-60"
                )}
              >
                {item.count}
              </span>
            </button>
          ))}
        </div>
      </div>

      <Card className="overflow-hidden">
        {files.length === 0 ? (
          <EmptyState
            action={
              <button
                className={btn.primary}
                disabled={importBusy}
                onClick={() => onImportFolder(conflictPolicy)}
                type="button"
              >
                <Icon name="folder" size={15} />
                Import a folder
              </button>
            }
            description="Place files in your local sync folder, or use Import above. New files are encrypted locally before they are uploaded to your active storage provider."
            icon="files"
            title="No files indexed yet"
          />
        ) : filtered.length === 0 ? (
          <EmptyState
            description="Try a different search, or switch back to All files to see the complete tracked set."
            icon="search"
            title="No files match these filters"
          />
        ) : (
          <>
            <div className="hidden grid-cols-[minmax(0,1fr)_150px_64px_88px] gap-3 border-b border-border px-5 py-3 text-[11px] font-semibold uppercase tracking-[0.14em] text-muted-foreground md:grid">
              <span>File</span>
              <span>State</span>
              <span>Version</span>
              <span className="text-right">Actions</span>
            </div>
            <div className="divide-y divide-border">
              {filtered.map((file) => {
                const meta = fileStateMeta(file.state);
                const { dir, name } = splitPath(file.rel_path);
                return (
                  <div
                    className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3 px-4 py-3.5 transition hover:bg-muted/35 sm:px-5 md:grid-cols-[minmax(0,1fr)_150px_64px_88px]"
                    key={file.rel_path}
                  >
                    <div className="flex min-w-0 items-center gap-3">
                      <span className="relative flex size-10 shrink-0 flex-col items-center justify-center rounded-xl border border-border bg-muted/70 font-mono text-[9px] font-semibold text-muted-foreground">
                        <Icon name="file" size={16} />
                        <span className="mt-0.5">{initialsForPath(file.rel_path)}</span>
                      </span>
                      <div className="min-w-0">
                        <div className="flex min-w-0 items-center gap-2">
                          <p
                            className="truncate text-sm font-medium text-foreground"
                            title={file.rel_path}
                          >
                            {name}
                          </p>
                          {file.legal_hold && (
                            <span title="Under legal hold">
                              <Badge tone="warning">
                                <Icon name="shield" size={11} />
                                Hold
                              </Badge>
                            </span>
                          )}
                        </div>
                        <p className="mt-0.5 flex min-w-0 flex-wrap items-center gap-x-1.5 text-xs text-muted-foreground">
                          {dir && (
                            <>
                              <span className="truncate font-mono">{dir}</span>
                              <span aria-hidden="true">·</span>
                            </>
                          )}
                          <span>{formatBytes(file.size)}</span>
                        </p>
                        <div className="mt-1.5 flex items-center gap-2 md:hidden">
                          <Badge tone={meta.tone}>{meta.label}</Badge>
                          <span className="font-mono text-[11px] text-muted-foreground">
                            v{file.version}
                          </span>
                        </div>
                      </div>
                    </div>
                    <div className="hidden md:block">
                      <Badge tone={meta.tone}>{meta.label}</Badge>
                    </div>
                    <div className="hidden font-mono text-xs text-muted-foreground md:block">
                      v{file.version}
                    </div>
                    <div className="flex items-center justify-end gap-0.5">
                      <IconButton
                        icon="history"
                        label={`View details for ${file.rel_path}`}
                        onClick={() => void openDetails(file)}
                      />
                      <IconButton
                        danger
                        disabled={deletingPath !== null}
                        icon="trash"
                        label={
                          deletingPath === file.rel_path
                            ? `Moving ${file.rel_path} to trash`
                            : `Move ${file.rel_path} to trash`
                        }
                        onClick={() => void trashRow(file.rel_path)}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </>
        )}
      </Card>

      <p className="px-1 text-xs leading-relaxed text-muted-foreground">
        File names and paths never reach remote storage in plaintext. Your provider stores only opaque
        <span className="font-mono"> .vault </span>
        ciphertext objects.
      </p>

      <Modal
        eyebrow="Tracked file"
        onClose={() => setSelectedFile(null)}
        open={selectedFile !== null}
        size="lg"
        title={selectedFile ? splitPath(selectedFile.rel_path).name : "File details"}
      >
        {selectedFile && (
          <div className="space-y-5">
            <div>
              <p className="break-all font-mono text-xs text-muted-foreground">
                {selectedFile.rel_path}
              </p>
              <div className="mt-3 grid gap-2 sm:grid-cols-2">
                <div className="rounded-xl border border-border bg-muted/40 p-3">
                  <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-muted-foreground">
                    State
                  </p>
                  <div className="mt-1.5">
                    <Badge tone={fileStateMeta(selectedFile.state).tone}>
                      {fileStateMeta(selectedFile.state).label}
                    </Badge>
                  </div>
                </div>
                <div className="rounded-xl border border-border bg-muted/40 p-3">
                  <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-muted-foreground">
                    Current version
                  </p>
                  <p className="mt-1 font-mono text-sm text-foreground">
                    v{selectedFile.version}
                  </p>
                </div>
                <div className="rounded-xl border border-border bg-muted/40 p-3">
                  <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-muted-foreground">
                    Size
                  </p>
                  <p className="mt-1 text-sm text-foreground">
                    {formatBytes(selectedFile.size)}
                  </p>
                </div>
                <div className="rounded-xl border border-border bg-muted/40 p-3">
                  <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-muted-foreground">
                    Last indexed
                  </p>
                  <p className="mt-1 text-sm text-foreground">
                    {formatUnix(selectedFile.updated_at)}
                  </p>
                </div>
              </div>
              {selectedFile.legal_hold && (
                <Callout className="mt-3" icon="shield" tone="warning">
                  This file is under legal hold. Permanent deletion and version pruning are
                  blocked until the hold is cleared.
                </Callout>
              )}
            </div>

            <div>
              <h3 className="text-sm font-semibold text-foreground">Version history</h3>
              <p className="mt-0.5 text-xs text-muted-foreground">
                Retained versions are pruned according to the retention policy.
              </p>
              <div className="mt-3 overflow-hidden rounded-xl border border-border">
                <div className="flex items-center justify-between gap-3 border-b border-border bg-muted/40 px-3.5 py-2.5">
                  <span className="flex items-center gap-2 text-xs font-medium text-foreground">
                    <span className="size-1.5 rounded-full bg-primary" />
                    Current · v{selectedFile.version}
                  </span>
                  <span className="text-xs text-muted-foreground">
                    {formatUnix(selectedFile.updated_at)}
                  </span>
                </div>
                {versionsLoading ? (
                  <p className="px-3.5 py-3 text-xs text-muted-foreground">
                    Reading version index…
                  </p>
                ) : versionsError ? (
                  <p className="px-3.5 py-3 text-xs text-destructive">{versionsError}</p>
                ) : versions.length === 0 ? (
                  <p className="px-3.5 py-3 text-xs leading-relaxed text-muted-foreground">
                    No older retained versions are recorded yet. Uploading a new version
                    increments the version counter.
                  </p>
                ) : (
                  versions.map((version) => (
                    <div
                      className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-3.5 py-2.5 text-xs last:border-b-0"
                      key={version.id}
                    >
                      <span className="font-mono text-foreground">
                        v{version.version}
                      </span>
                      <span className="text-muted-foreground">
                        {formatUnix(version.created_at)}
                      </span>
                      <Badge tone={version.pruned_at ? "neutral" : "accent"}>
                        {version.pruned_at ? "Pruned" : "Retained"}
                      </Badge>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        )}
        {selectedFile && (
          <div className="mt-5 flex flex-wrap justify-end gap-2 border-t border-border pt-4">
            <button
              className={btn.secondary}
              onClick={() => setSelectedFile(null)}
              type="button"
            >
              Close
            </button>
            <button
              className={btn.danger}
              disabled={deleteBusy}
              onClick={() => void trashFromModal()}
              type="button"
            >
              <Icon name="trash" size={15} />
              {deleteBusy ? "Moving…" : "Move to trash"}
            </button>
          </div>
        )}
      </Modal>
    </>
  );
}
