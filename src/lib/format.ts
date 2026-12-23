export type Tone = "neutral" | "primary" | "accent" | "warning" | "danger";

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined) return "—";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
  }
  return `${value >= 10 ? value.toFixed(0) : value.toFixed(1)} ${units[index]}`;
}

export function formatUnix(ts: number | null | undefined): string {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

export function relativeTime(ts: number | null | undefined, now = Date.now() / 1000): string {
  if (!ts) return "Never";
  const delta = Math.max(0, Math.floor(now - ts));
  if (delta < 45) return "Just now";
  if (delta < 3600) return `${Math.floor(delta / 60)}m ago`;
  if (delta < 86_400) return `${Math.floor(delta / 3600)}h ago`;
  if (delta < 604_800) return `${Math.floor(delta / 86_400)}d ago`;
  return formatUnix(ts);
}

export function splitPath(path: string): { dir: string; name: string } {
  const parts = path.split("/");
  const name = parts.pop() ?? path;
  return { dir: parts.join("/"), name };
}

export function initialsForPath(path: string): string {
  const { name } = splitPath(path);
  const dot = name.lastIndexOf(".");
  if (dot > 0 && dot < name.length - 1) {
    return name.slice(dot + 1, dot + 4).toUpperCase();
  }
  return "FILE";
}

export function daysUntilPurge(
  deletedAt: number | null,
  trashDays: number,
  now = Date.now() / 1000
): number | null {
  if (deletedAt === null) return null;
  const remaining = deletedAt + trashDays * 86_400 - now;
  return Math.ceil(remaining / 86_400);
}

export function fileStateMeta(state: string): { label: string; tone: Tone } {
  switch (state) {
    case "synced":
      return { label: "In sync", tone: "primary" };
    case "dirty":
      return { label: "Pending upload", tone: "warning" };
    case "conflict":
      return { label: "Conflict", tone: "danger" };
    case "error":
      return { label: "Sync error", tone: "danger" };
    case "soft_deleted":
      return { label: "Trashed by you", tone: "warning" };
    case "deleted":
      return { label: "Removed elsewhere", tone: "neutral" };
    default:
      return { label: state.replace(/_/g, " "), tone: "neutral" };
  }
}

export function syncStateLabel(state: string): string {
  switch (state) {
    case "idle":
      return "Idle";
    case "pending":
      return "Pending";
    default:
      return "Unknown";
  }
}

export const AUTO_SYNC_INTERVAL_SECONDS = 8 * 60 * 60;

export function nextAutoSyncAt(
  lastSyncAt: number | null | undefined,
  now = Math.floor(Date.now() / 1000)
): number {
  return lastSyncAt && lastSyncAt > 0
    ? lastSyncAt + AUTO_SYNC_INTERVAL_SECONDS
    : now;
}

export function autoSyncScheduleLabel(lastSyncAt: number | null | undefined): string {
  if (!lastSyncAt) {
    return "Automatic sync every 8 hours while Vault Sync is open and unlocked.";
  }
  return `Automatic sync every 8 hours · next around ${formatUnix(nextAutoSyncAt(lastSyncAt))}`;
}

export function relativeFolderPrefix(root: string, picked: string): string | null {
  const cleanRoot = root.trim().replace(/\\/g, "/").replace(/\/+$/, "");
  const cleanPicked = picked.trim().replace(/\\/g, "/").replace(/\/+$/, "");
  if (!cleanRoot) return null;
  if (cleanPicked.toLowerCase() === cleanRoot.toLowerCase()) return "/";
  const prefix = `${cleanRoot}/`;
  if (!cleanPicked.toLowerCase().startsWith(prefix.toLowerCase())) return null;
  return cleanPicked.slice(prefix.length);
}

export function driveStateLabel(state: string): string {
  switch (state) {
    case "authorized":
      return "Connected";
    case "refreshing":
      return "Connecting";
    case "auth_required":
      return "Reconnect needed";
    case "signed_out":
      return "Not connected";
    default:
      return state;
  }
}

export function connectionStateLabel(state: string): string {
  return driveStateLabel(state);
}

export const S3_PROVIDER_OPTIONS = [
  { value: "cloudflare_r2", label: "Cloudflare R2" },
  { value: "backblaze_b2", label: "Backblaze B2" },
  { value: "aws_s3", label: "AWS S3" },
  { value: "wasabi", label: "Wasabi" },
] as const;

export function providerLabel(provider: string): string {
  switch (provider) {
    case "google_drive":
      return "Google Drive";
    case "cloudflare_r2":
      return "Cloudflare R2";
    case "backblaze_b2":
      return "Backblaze B2";
    case "aws_s3":
      return "AWS S3";
    case "wasabi":
      return "Wasabi";
    default:
      return provider;
  }
}

export function s3EndpointPreview(
  provider: string,
  region: string,
  accountId: string
): string {
  const cleanRegion = region.trim();
  const cleanAccount = accountId.trim();
  switch (provider) {
    case "cloudflare_r2":
      return cleanAccount
        ? `https://${cleanAccount}.r2.cloudflarestorage.com`
        : "https://<account-id>.r2.cloudflarestorage.com";
    case "backblaze_b2":
      return `https://s3.${cleanRegion || "<region>"}.backblazeb2.com`;
    case "aws_s3":
      return `https://s3.${cleanRegion || "<region>"}.amazonaws.com`;
    case "wasabi":
      return `https://s3.${cleanRegion || "<region>"}.wasabisys.com`;
    default:
      return "";
  }
}

export function auditEventTone(event: string): Tone {
  if (event.includes("purged") || event.includes("tamper") || event.includes("failed")) {
    return "danger";
  }
  if (event.includes("legal_hold") || event.includes("policy_changed")) {
    return "warning";
  }
  if (event.includes("restore") || event.includes("created") || event.includes("sync")) {
    return "primary";
  }
  if (event.includes("delete")) {
    return "neutral";
  }
  return "accent";
}
