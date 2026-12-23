export type SyncStatus = {
  state: "idle" | "pending" | "unknown";
  pending_changes: number | null;
  last_sync_at: number | null;
};

export type DbOpenState =
  | "unopened"
  | "ready"
  | "fresh"
  | "key_missing"
  | "wrong_key"
  | "not_encrypted"
  | "corrupt"
  | "secure_storage_unavailable"
  | "open_failed";

export type DbOpenStatus = {
  state: DbOpenState;
  detail: string | null;
};

export type FileRow = {
  rel_path: string;
  state: string;
  version: number;
  size: number | null;
  legal_hold: boolean;
  deleted_at: number | null;
  updated_at: number;
};

export type FileVersionRow = {
  id: number;
  version: number;
  remote_id: string | null;
  object_uuid: string | null;
  plaintext_hash: string | null;
  created_at: number;
  pruned_at: number | null;
};

export type DeadLetterRow = {
  id: number;
  op: string;
  op_id: string;
  attempts: number;
  last_error: string | null;
};

export type SyncSummaryEvent = {
  uploaded: number;
  downloaded: number;
  conflicts: string[];
  soft_deleted_remote: number;
  trashed_local: number;
  dropped: number;
  recovered_queue_items: number;
};

export type CreateVaultResponse = {
  recovery_key_display: string;
};

export type BackupReport = {
  snapshot_name: string;
  local_path: string;
  secondary_path: string | null;
  manifest_entries: number;
};

export type VerificationReport = {
  db_integrity_ok: boolean;
  checked_objects: number;
  failed_objects: string[];
};

export type RestoreReport = {
  strategy: string;
  restored_index_entries: number;
  downloaded_files: number;
};

export type AuditEntry = {
  id: number;
  ts: number;
  actor: string;
  event: string;
  object_ref: string | null;
  result: string;
  details: string | null;
  chain_version: number;
};

export type AuditVerification = {
  valid: boolean;
  checked_entries: number;
  broken_at_id: number | null;
  chain_head: string;
};

export type DiskEncryptionReport = {
  status: "protected" | "unprotected" | "unknown" | "not_applicable";
  detail: string | null;
};

export type RetentionPolicy = {
  scope: string;
  trash_days: number;
  keep_versions: number;
  keep_days: number;
};

export type AuthState = "signed_out" | "authorized" | "refreshing" | "auth_required";

export type Page = "overview" | "files" | "trash" | "activity" | "settings";

export type ImportProgress = {
  total: number;
  copied: number;
  skipped: number;
  renamed: number;
  processed: number;
};

export type ImportReport = {
  copied: number;
  skipped: number;
  renamed: number;
  cancelled: boolean;
};

export type RestoreCredKind = "passphrase" | "recovery_key";
export type RestoreMode = "download_all" | "on_demand";

export type StorageProvider =
  | "google_drive"
  | "cloudflare_r2"
  | "backblaze_b2"
  | "aws_s3"
  | "wasabi";

export type S3Config = {
  provider: StorageProvider;
  bucket: string;
  key_prefix: string;
  region: string;
  account_id: string | null;
};

export type StorageSettings = {
  provider: StorageProvider;
  provider_label: string;
  s3: S3Config | null;
  s3_has_credentials: boolean;
};
