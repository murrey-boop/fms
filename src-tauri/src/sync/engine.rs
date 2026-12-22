//! Single-flight sync engine, persistent queue recovery, and 9-row matrix runner.

use crate::crypto::{self, FileMetadata};
use crate::db::{self, DbRuntime, TrackedFile, UpsertTrackedFile};
use crate::drive::{self, DriveApi, DriveObject};
use crate::paths;
use crate::sync::matrix::{
    decide_sync_action, is_mass_delete_triggered, LocalChange, RemoteChange, SyncAction,
};
use crate::sync::{
    conflict_filename, hash_bytes, hash_file, is_ignored_filename, Clock, SyncError, TrashHandler,
};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::NamedTempFile;
use tokio::sync::{watch, Mutex};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyncReport {
    pub uploaded: usize,
    pub downloaded: usize,
    pub conflicts: Vec<String>,
    pub soft_deleted_remote: usize,
    pub trashed_local: usize,
    pub dropped: usize,
    pub recovered_queue_items: usize,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SyncOptions {
    pub allow_mass_delete: bool,
}

pub struct SyncController {
    single_flight: Mutex<()>,
    shutdown_tx: watch::Sender<bool>,
}

impl Default for SyncController {
    fn default() -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            single_flight: Mutex::new(()),
            shutdown_tx,
        }
    }
}

impl SyncController {
    pub fn is_shutting_down(&self) -> bool {
        *self.shutdown_tx.borrow()
    }

    pub async fn request_shutdown_and_wait(&self, max_wait: Duration) {
        let _ = self.shutdown_tx.send(true);
        let _ = tokio::time::timeout(max_wait, self.single_flight.lock()).await;
    }

    pub async fn run_exclusive<F, Fut>(&self, work: F) -> Result<SyncReport, SyncError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<SyncReport, SyncError>>,
    {
        let _guard = self.single_flight.lock().await;
        work().await
    }
}

#[derive(Debug, Clone)]
struct LocalFileEntry {
    abs_path: PathBuf,
    size: i64,
    mtime: i64,
    mtime_ns: i64,
    hash: String,
    file_id: Option<String>,
}

#[derive(Debug, Clone)]
struct RemoteChangeEntry {
    removed_or_trashed: bool,
    object: Option<DriveObject>,
}

pub struct SyncContext<'a> {
    pub file_wrap_key: &'a [u8; 32],
    pub vault_folder_id: &'a str,
    pub local_root: &'a Path,
    pub pc_name: &'a str,
    pub clock: &'a dyn Clock,
    pub trash: &'a dyn TrashHandler,
    pub options: SyncOptions,
}

struct PlannedSyncItem {
    rel_path: String,
    tracked: Option<TrackedFile>,
    local: Option<LocalFileEntry>,
    remote: Option<RemoteChangeEntry>,
    action: SyncAction,
}

struct RemoteScan {
    by_id: HashMap<String, RemoteChangeEntry>,
    order: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
struct UploadVersion {
    object_uuid: Uuid,
    version: u64,
    preserve_previous: bool,
}

pub async fn run_sync_once<D: DriveApi>(
    db: &DbRuntime,
    drive: &D,
    ctx: &SyncContext<'_>,
) -> Result<SyncReport, SyncError> {
    std::fs::create_dir_all(ctx.local_root)?;
    let mut report = SyncReport {
        recovered_queue_items: db.with_conn(db::reset_in_progress_queue)?,
        ..Default::default()
    };
    let now = ctx.clock.now_unix();
    let today = ctx.clock.today_yyyy_mm_dd();

    // Replay any pending upload ops from interrupted sessions before scanning new diffs.
    replay_pending_uploads(
        db,
        drive,
        ctx.file_wrap_key,
        ctx.vault_folder_id,
        ctx.local_root,
        ctx.clock,
    )
    .await?;

    let mut tracked_files = db.with_conn(db::list_tracked_files)?;
    let tracked_snapshot: HashMap<String, TrackedFile> = tracked_files
        .iter()
        .cloned()
        .map(|file| (file.rel_path.clone(), file))
        .collect();
    let local_files = scan_local_tree(ctx.local_root, &tracked_snapshot)?;
    let remote_scan = fetch_remote_changes(db, drive).await?;

    // Detect local renames by file identity and update the in-memory tracked
    // view before planning. The database mutation is deferred until after the
    // mass-delete guard passes so a blocked sync never commits a partial rename.
    let rename_pairs = detect_local_renames(&local_files, &tracked_files);
    let mut renamed_paths: HashSet<String> = HashSet::new();
    for (old_rel, new_rel) in &rename_pairs {
        let file_id = local_files
            .get(new_rel)
            .and_then(|entry| entry.file_id.as_deref());
        if let Some(tracked) = tracked_files
            .iter_mut()
            .find(|entry| entry.rel_path == *old_rel)
        {
            tracked.rel_path = new_rel.clone();
            tracked.local_file_id = file_id.map(ToString::to_string);
            tracked.state = "dirty".to_string();
        }
        renamed_paths.insert(new_rel.clone());
    }

    let tracked_by_path: HashMap<String, TrackedFile> = tracked_files
        .iter()
        .cloned()
        .map(|f| (f.rel_path.clone(), f))
        .collect();
    let tracked_by_remote: HashMap<String, TrackedFile> = tracked_files
        .iter()
        .filter_map(|f| f.remote_id.clone().map(|rid| (rid, f.clone())))
        .collect();

    // A real Drive upload creates a new file object with the same stable
    // object UUID in its name rather than mutating the previous object in
    // place. Map those remote objects back to the tracked row so they go
    // through the normal download/conflict matrix instead of being mistaken
    // for brand-new files.
    let tracked_path_by_uuid = unique_tracked_paths_by_uuid(&tracked_files);
    let mut remote_overrides: HashMap<String, RemoteChangeEntry> = HashMap::new();
    for remote_id in &remote_scan.order {
        let Some(change) = remote_scan.by_id.get(remote_id) else {
            continue;
        };
        if tracked_by_remote.contains_key(remote_id) || change.removed_or_trashed {
            continue;
        }
        let Some(obj) = &change.object else {
            continue;
        };
        let Some(uuid) = obj.name.strip_suffix(".vault") else {
            continue;
        };
        let Some(rel_path) = tracked_path_by_uuid.get(uuid) else {
            continue;
        };
        // Drive changes are returned in mutation order. If several new
        // objects for the same vault file arrived while this PC was offline,
        // the last one is the newest and must win.
        remote_overrides.insert(rel_path.clone(), change.clone());
    }

    let mut all_paths: BTreeSet<String> = BTreeSet::new();
    all_paths.extend(local_files.keys().cloned());
    all_paths.extend(tracked_by_path.keys().cloned());

    // Include newly discovered remote objects not yet tracked locally.
    let mut untracked_remote: Vec<DriveObject> = Vec::new();
    for remote_id in &remote_scan.order {
        let Some(change) = remote_scan.by_id.get(remote_id) else {
            continue;
        };
        if !tracked_by_remote.contains_key(remote_id) && !change.removed_or_trashed {
            if let Some(obj) = &change.object {
                if obj.name.ends_with(".vault") {
                    let known_uuid = obj
                        .name
                        .strip_suffix(".vault")
                        .is_some_and(|uuid| tracked_path_by_uuid.contains_key(uuid));
                    if !known_uuid {
                        untracked_remote.push(obj.clone());
                    }
                }
            }
        }
    }

    // Plan actions and enforce mass-delete guard before mutating state.
    let mut planned: Vec<PlannedSyncItem> = Vec::new();
    let mut planned_delete_count = 0usize;

    for rel_path in all_paths {
        let tracked = tracked_by_path.get(&rel_path).cloned();
        let local = local_files.get(&rel_path).cloned();
        let remote = tracked
            .as_ref()
            .and_then(|t| t.remote_id.as_ref())
            .and_then(|rid| remote_scan.by_id.get(rid))
            .cloned()
            .or_else(|| remote_overrides.get(&rel_path).cloned());

        let (local_state, remote_state, same_hash) =
            classify_pair(tracked.as_ref(), local.as_ref(), remote.as_ref());
        let action = decide_sync_action(local_state, remote_state, same_hash);
        if matches!(
            action,
            SyncAction::MarkDeletedInVault | SyncAction::SendLocalToTrash
        ) {
            planned_delete_count += 1;
        }
        planned.push(PlannedSyncItem {
            rel_path,
            tracked,
            local,
            remote,
            action,
        });
    }

    if !ctx.options.allow_mass_delete
        && is_mass_delete_triggered(planned_delete_count, tracked_files.len())
    {
        return Err(SyncError::MassDeleteGuard {
            delete_count: planned_delete_count,
            total_count: tracked_files.len(),
        });
    }

    for (old_rel, new_rel) in &rename_pairs {
        let file_id = local_files
            .get(new_rel)
            .and_then(|entry| entry.file_id.as_deref());
        db.with_conn(|conn| db::rename_tracked_file(conn, old_rel, new_rel, file_id, now))?;
    }
    for (rel_path, local_entry) in &local_files {
        if renamed_paths.contains(rel_path) {
            continue;
        }
        if let Some(tracked) = tracked_by_path.get(rel_path) {
            if tracked.local_file_id != local_entry.file_id {
                db.with_conn(|conn| {
                    db::set_local_file_id(conn, rel_path, local_entry.file_id.as_deref())
                })?;
            }
        }
    }

    for item in planned {
        let rel_path = item.rel_path;
        let tracked = item.tracked;
        let local = item.local;
        let remote = item.remote;
        let action = item.action;
        match action {
            SyncAction::NoOp => {}
            SyncAction::Upload | SyncAction::ReuploadOverRemoteDelete => {
                if let Some(local_entry) = local {
                    let is_plain_upload = matches!(action, SyncAction::Upload);
                    let preserve_previous = is_plain_upload
                        && !renamed_paths.contains(&rel_path)
                        && tracked.as_ref().is_some_and(|t| {
                            t.deleted_at.is_none() && t.state != "deleted" && t.remote_id.is_some()
                        });
                    let object_uuid = tracked
                        .as_ref()
                        .and_then(|t| t.object_uuid.as_deref())
                        .and_then(|u| Uuid::parse_str(u).ok())
                        .unwrap_or_else(Uuid::new_v4);
                    let next_version = tracked.as_ref().map(|t| t.version + 1).unwrap_or(1);
                    let old_remote_id = tracked.as_ref().and_then(|t| t.remote_id.clone());
                    let uploaded = upload_local_file(
                        db,
                        drive,
                        ctx,
                        &rel_path,
                        &local_entry,
                        UploadVersion {
                            object_uuid,
                            version: next_version,
                            preserve_previous,
                        },
                    )
                    .await?;
                    if renamed_paths.contains(&rel_path) {
                        if let Some(old_remote_id) =
                            old_remote_id.filter(|old_id| old_id != &uploaded.id)
                        {
                            drive.trash(&old_remote_id).await?;
                        }
                    }
                    report.uploaded += 1;
                }
            }
            SyncAction::Download | SyncAction::RestoreRemoteOverLocalDelete => {
                if let Some(remote_obj) = remote.and_then(|r| r.object) {
                    let next_version = tracked.as_ref().map(|t| t.version + 1).unwrap_or(1);
                    download_remote_file(db, drive, ctx, &rel_path, &remote_obj, next_version)
                        .await?;
                    report.downloaded += 1;
                }
            }
            SyncAction::UpdateBaseOnly => {
                if let (Some(local_entry), Some(remote_obj)) =
                    (local, remote.and_then(|r| r.object))
                {
                    let version = tracked.as_ref().map(|t| t.version).unwrap_or(1);
                    let object_uuid = tracked
                        .as_ref()
                        .and_then(|t| t.object_uuid.clone())
                        .or_else(|| uuid_from_object_name(&remote_obj.name));
                    db.with_conn(|conn| {
                        db::upsert_tracked_file(
                            conn,
                            &UpsertTrackedFile {
                                rel_path: &rel_path,
                                remote_id: Some(&remote_obj.id),
                                object_uuid: object_uuid.as_deref(),
                                size: Some(local_entry.size),
                                mtime: Some(local_entry.mtime),
                                mtime_ns: Some(local_entry.mtime_ns),
                                base_hash: Some(&local_entry.hash),
                                remote_md5: remote_obj.md5_checksum.as_deref(),
                                remote_rev: remote_obj.head_revision_id.as_deref(),
                                version,
                                state: "synced",
                                deleted_at: None,
                                updated_at: now,
                            },
                        )?;
                        db::set_local_file_id(conn, &rel_path, local_entry.file_id.as_deref())?;
                        Ok(())
                    })?;
                }
            }
            SyncAction::KeepBothConflict => {
                if let (Some(local_entry), Some(remote_obj)) =
                    (local, remote.and_then(|r| r.object))
                {
                    let conflict_rel = conflict_filename(&rel_path, ctx.pc_name, &today);
                    let conflict_abs = ctx.local_root.join(&conflict_rel);
                    if let Some(parent) = conflict_abs.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::rename(&local_entry.abs_path, &conflict_abs)?;

                    let next_version = tracked.as_ref().map(|t| t.version + 1).unwrap_or(1);
                    download_remote_file(db, drive, ctx, &rel_path, &remote_obj, next_version)
                        .await?;

                    let conflict_entry = LocalFileEntry {
                        abs_path: conflict_abs,
                        size: local_entry.size,
                        mtime: local_entry.mtime,
                        mtime_ns: local_entry.mtime_ns,
                        hash: local_entry.hash,
                        file_id: local_entry.file_id,
                    };
                    upload_local_file(
                        db,
                        drive,
                        ctx,
                        &conflict_rel,
                        &conflict_entry,
                        UploadVersion {
                            object_uuid: Uuid::new_v4(),
                            version: 1,
                            preserve_previous: false,
                        },
                    )
                    .await?;
                    report.conflicts.push(conflict_rel);
                    report.uploaded += 1;
                    report.downloaded += 1;
                }
            }
            SyncAction::MarkDeletedInVault => {
                if let Some(t) = tracked {
                    if let Some(rid) = t.remote_id.as_deref() {
                        drive.trash(rid).await?;
                    }
                    db.with_conn(|conn| {
                        db::upsert_tracked_file(
                            conn,
                            &UpsertTrackedFile {
                                rel_path: &rel_path,
                                remote_id: t.remote_id.as_deref(),
                                object_uuid: t.object_uuid.as_deref(),
                                size: t.size,
                                mtime: t.mtime,
                                mtime_ns: t.mtime_ns,
                                base_hash: t.base_hash.as_deref(),
                                remote_md5: t.remote_md5.as_deref(),
                                remote_rev: t.remote_rev.as_deref(),
                                version: t.version,
                                state: "deleted",
                                deleted_at: Some(now),
                                updated_at: now,
                            },
                        )?;
                        db::set_local_file_id(conn, &rel_path, None)?;
                        Ok(())
                    })?;
                    report.soft_deleted_remote += 1;
                }
            }
            SyncAction::SendLocalToTrash => {
                if let Some(local_entry) = local {
                    ctx.trash.trash_file(&local_entry.abs_path)?;
                }
                if let Some(t) = tracked {
                    db.with_conn(|conn| {
                        db::upsert_tracked_file(
                            conn,
                            &UpsertTrackedFile {
                                rel_path: &rel_path,
                                remote_id: t.remote_id.as_deref(),
                                object_uuid: t.object_uuid.as_deref(),
                                size: t.size,
                                mtime: t.mtime,
                                mtime_ns: t.mtime_ns,
                                base_hash: t.base_hash.as_deref(),
                                remote_md5: t.remote_md5.as_deref(),
                                remote_rev: t.remote_rev.as_deref(),
                                version: t.version,
                                state: "deleted",
                                deleted_at: Some(now),
                                updated_at: now,
                            },
                        )?;
                        db::set_local_file_id(conn, &rel_path, None)?;
                        Ok(())
                    })?;
                }
                report.trashed_local += 1;
            }
            SyncAction::DropMapping => {
                db.with_conn(|conn| db::delete_tracked_file(conn, &rel_path))?;
                report.dropped += 1;
            }
        }
    }

    // Download newly discovered untracked remote objects.
    for remote_obj in untracked_remote {
        let ciphertext = drive.download(&remote_obj.id).await?;
        let decrypted = match crypto::decrypt_file(
            ctx.file_wrap_key,
            &crypto::EncryptedVaultFile {
                bytes: ciphertext.clone(),
            },
        ) {
            Ok(decrypted) => decrypted,
            Err(error) => {
                quarantine_ciphertext(ctx, &ciphertext);
                return Err(SyncError::Crypto(error));
            }
        };
        let safe_rel = paths::sanitize_relative_path(&decrypted.metadata.rel_path)?;
        let actual_hash = hash_bytes(&decrypted.plaintext);
        if actual_hash != decrypted.metadata.plaintext_hash {
            quarantine_ciphertext(ctx, &ciphertext);
            return Err(SyncError::Crypto(crypto::CryptoError::Aead));
        }
        let target_path = ctx.local_root.join(&safe_rel);
        write_atomic_file(&target_path, &decrypted.plaintext)?;
        let file_id = path_identity(&target_path);
        let written_mtime_ns = path_mtime_ns(&target_path);
        db.with_conn(|conn| {
            db::upsert_tracked_file(
                conn,
                &UpsertTrackedFile {
                    rel_path: &safe_rel,
                    remote_id: Some(&remote_obj.id),
                    object_uuid: uuid_from_object_name(&remote_obj.name).as_deref(),
                    size: Some(decrypted.metadata.size as i64),
                    mtime: Some(decrypted.metadata.plaintext_mtime),
                    mtime_ns: written_mtime_ns,
                    base_hash: Some(&actual_hash),
                    remote_md5: remote_obj.md5_checksum.as_deref(),
                    remote_rev: remote_obj.head_revision_id.as_deref(),
                    version: 1,
                    state: "synced",
                    deleted_at: None,
                    updated_at: now,
                },
            )?;
            db::set_local_file_id(conn, &safe_rel, file_id.as_deref())
        })?;
        report.downloaded += 1;
    }

    db.with_conn(|conn| db::set_sync_state(conn, "last_sync_at", &now.to_string()))?;
    Ok(report)
}

async fn replay_pending_uploads<D: DriveApi>(
    db: &DbRuntime,
    drive: &D,
    file_wrap_key: &[u8; 32],
    vault_folder_id: &str,
    local_root: &Path,
    clock: &dyn Clock,
) -> Result<(), SyncError> {
    let now = clock.now_unix();
    let pending = db.with_conn(|conn| db::list_pending_queue(conn, now))?;
    if pending.is_empty() {
        return Ok(());
    }
    let tracked = db.with_conn(db::list_tracked_files)?;
    let by_id: HashMap<i64, TrackedFile> = tracked.into_iter().map(|f| (f.id, f)).collect();

    for item in pending {
        if item.op != "upload" {
            continue;
        }
        let Some(file_id) = item.file_id else {
            db.with_conn(|conn| {
                db::set_queue_status(conn, item.id, "done", item.attempts, None, None, None)
            })?;
            continue;
        };
        let Some(file) = by_id.get(&file_id) else {
            db.with_conn(|conn| {
                db::set_queue_status(conn, item.id, "done", item.attempts, None, None, None)
            })?;
            continue;
        };

        // Check idempotency tag on Drive before uploading again.
        if let Some(existing) = drive.find_by_op_id(vault_folder_id, &item.op_id).await? {
            let local_path = local_root.join(&file.rel_path);
            let file_id = path_identity(&local_path);
            let hash = if local_path.exists() {
                Some(hash_bytes(&std::fs::read(&local_path)?))
            } else {
                file.base_hash.clone()
            };
            let mtime_ns = if local_path.exists() {
                path_mtime_ns(&local_path)
            } else {
                file.mtime_ns
            };
            db.with_conn(|conn| {
                db::upsert_tracked_file(
                    conn,
                    &UpsertTrackedFile {
                        rel_path: &file.rel_path,
                        remote_id: Some(&existing.id),
                        object_uuid: uuid_from_object_name(&existing.name).as_deref(),
                        size: file.size,
                        mtime: file.mtime,
                        mtime_ns,
                        base_hash: hash.as_deref(),
                        remote_md5: existing.md5_checksum.as_deref(),
                        remote_rev: existing.head_revision_id.as_deref(),
                        version: file.version,
                        state: "synced",
                        deleted_at: None,
                        updated_at: now,
                    },
                )?;
                db::set_local_file_id(conn, &file.rel_path, file_id.as_deref())?;
                db::set_queue_status(conn, item.id, "done", item.attempts, None, None, None)
            })?;
            continue;
        }

        let local_path = local_root.join(&file.rel_path);
        if !local_path.exists() {
            db.with_conn(|conn| {
                db::set_queue_status(conn, item.id, "done", item.attempts, None, None, None)
            })?;
            continue;
        }
        let bytes = std::fs::read(&local_path)?;
        let hash = hash_bytes(&bytes);
        let object_uuid = file
            .object_uuid
            .as_deref()
            .and_then(|u| Uuid::parse_str(u).ok())
            .unwrap_or_else(Uuid::new_v4);
        let metadata = FileMetadata {
            rel_path: file.rel_path.clone(),
            original_name: Path::new(&file.rel_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file")
                .to_string(),
            size: bytes.len() as u64,
            plaintext_mtime: file.mtime.unwrap_or(now),
            plaintext_hash: hash.clone(),
        };
        let encrypted = crypto::encrypt_file(file_wrap_key, &metadata, &bytes)?;
        let uploaded = drive::upload_encrypted_object(
            drive,
            object_uuid,
            vault_folder_id.to_string(),
            item.op_id.clone(),
            encrypted.bytes,
        )
        .await?;
        let file_id = path_identity(&local_path);
        let mtime_ns = path_mtime_ns(&local_path);
        db.with_conn(|conn| {
            db::upsert_tracked_file(
                conn,
                &UpsertTrackedFile {
                    rel_path: &file.rel_path,
                    remote_id: Some(&uploaded.id),
                    object_uuid: Some(&object_uuid.to_string()),
                    size: Some(bytes.len() as i64),
                    mtime: file.mtime,
                    mtime_ns,
                    base_hash: Some(&hash),
                    remote_md5: uploaded.md5_checksum.as_deref(),
                    remote_rev: uploaded.head_revision_id.as_deref(),
                    version: file.version,
                    state: "synced",
                    deleted_at: None,
                    updated_at: now,
                },
            )?;
            db::set_local_file_id(conn, &file.rel_path, file_id.as_deref())?;
            db::set_queue_status(conn, item.id, "done", item.attempts, None, None, None)
        })?;
    }
    Ok(())
}

async fn upload_local_file<D: DriveApi>(
    db: &DbRuntime,
    drive: &D,
    ctx: &SyncContext<'_>,
    rel_path: &str,
    local: &LocalFileEntry,
    upload: UploadVersion,
) -> Result<DriveObject, SyncError> {
    let UploadVersion {
        object_uuid,
        version,
        preserve_previous,
    } = upload;
    let now = ctx.clock.now_unix();
    let op_id = Uuid::new_v4().to_string();
    let file_id = db.with_conn(|conn| {
        if preserve_previous {
            db::record_current_version(conn, rel_path, None, now)?;
        }
        let fid = db::upsert_tracked_file(
            conn,
            &UpsertTrackedFile {
                rel_path,
                remote_id: None,
                object_uuid: Some(&object_uuid.to_string()),
                size: Some(local.size),
                mtime: Some(local.mtime),
                mtime_ns: Some(local.mtime_ns),
                base_hash: Some(&local.hash),
                remote_md5: None,
                remote_rev: None,
                version,
                state: "dirty",
                deleted_at: None,
                updated_at: now,
            },
        )?;
        let qid = db::enqueue_sync_op(conn, Some(fid), "upload", &op_id, None)?;
        db::set_queue_status(conn, qid, "in_progress", 0, None, None, None)?;
        db::set_local_file_id(conn, rel_path, local.file_id.as_deref())?;
        Ok(fid)
    })?;

    let plaintext = std::fs::read(&local.abs_path)?;
    let metadata = FileMetadata {
        rel_path: rel_path.to_string(),
        original_name: Path::new(rel_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
            .to_string(),
        size: plaintext.len() as u64,
        plaintext_mtime: local.mtime,
        plaintext_hash: local.hash.clone(),
    };
    let encrypted = crypto::encrypt_file(ctx.file_wrap_key, &metadata, &plaintext)?;
    let uploaded = drive::upload_encrypted_object(
        drive,
        object_uuid,
        ctx.vault_folder_id.to_string(),
        op_id.clone(),
        encrypted.bytes,
    )
    .await?;

    db.with_conn(|conn| {
        db::upsert_tracked_file(
            conn,
            &UpsertTrackedFile {
                rel_path,
                remote_id: Some(&uploaded.id),
                object_uuid: Some(&object_uuid.to_string()),
                size: Some(local.size),
                mtime: Some(local.mtime),
                mtime_ns: Some(local.mtime_ns),
                base_hash: Some(&local.hash),
                remote_md5: uploaded.md5_checksum.as_deref(),
                remote_rev: uploaded.head_revision_id.as_deref(),
                version,
                state: "synced",
                deleted_at: None,
                updated_at: now,
            },
        )?;
        conn.execute(
            "UPDATE sync_queue SET status = 'done' WHERE file_id = ?1 AND op_id = ?2",
            rusqlite::params![file_id, op_id],
        )?;
        db::set_local_file_id(conn, rel_path, local.file_id.as_deref())?;
        Ok(())
    })?;
    Ok(uploaded)
}

async fn download_remote_file<D: DriveApi>(
    db: &DbRuntime,
    drive: &D,
    ctx: &SyncContext<'_>,
    rel_path: &str,
    remote_obj: &DriveObject,
    version: u64,
) -> Result<(), SyncError> {
    let now = ctx.clock.now_unix();
    let ciphertext = drive.download(&remote_obj.id).await?;
    let decrypted = match crypto::decrypt_file(
        ctx.file_wrap_key,
        &crypto::EncryptedVaultFile {
            bytes: ciphertext.clone(),
        },
    ) {
        Ok(decrypted) => decrypted,
        Err(error) => {
            quarantine_ciphertext(ctx, &ciphertext);
            return Err(SyncError::Crypto(error));
        }
    };
    let actual_hash = hash_bytes(&decrypted.plaintext);
    if actual_hash != decrypted.metadata.plaintext_hash {
        quarantine_ciphertext(ctx, &ciphertext);
        return Err(SyncError::Crypto(crypto::CryptoError::Aead));
    }
    let target_path = ctx.local_root.join(rel_path);
    write_atomic_file(&target_path, &decrypted.plaintext)?;
    let file_id = path_identity(&target_path);
    let written_mtime_ns = path_mtime_ns(&target_path);
    db.with_conn(|conn| {
        db::record_current_version(conn, rel_path, Some(&remote_obj.id), now)?;
        db::upsert_tracked_file(
            conn,
            &UpsertTrackedFile {
                rel_path,
                remote_id: Some(&remote_obj.id),
                object_uuid: uuid_from_object_name(&remote_obj.name).as_deref(),
                size: Some(decrypted.metadata.size as i64),
                mtime: Some(decrypted.metadata.plaintext_mtime),
                mtime_ns: written_mtime_ns,
                base_hash: Some(&actual_hash),
                remote_md5: remote_obj.md5_checksum.as_deref(),
                remote_rev: remote_obj.head_revision_id.as_deref(),
                version,
                state: "synced",
                deleted_at: None,
                updated_at: now,
            },
        )?;
        db::set_local_file_id(conn, rel_path, file_id.as_deref())
    })?;
    Ok(())
}

fn write_atomic_file(target_path: &Path, bytes: &[u8]) -> Result<(), SyncError> {
    let target_path = paths::platform_fs_path(target_path);
    let parent = target_path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "target has no parent")
    })?;
    std::fs::create_dir_all(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    persist_with_sharing_retry(tmp, &target_path)
}

fn persist_with_sharing_retry(mut tmp: NamedTempFile, target_path: &Path) -> Result<(), SyncError> {
    let mut attempts = 0u32;
    loop {
        match tmp.persist(target_path) {
            Ok(_) => return Ok(()),
            Err(error)
                if attempts < 4 && paths::is_retryable_sharing_violation(error.error.kind()) =>
            {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(50 * u64::from(attempts)));
                tmp = error.file;
            }
            Err(error) => return Err(SyncError::Io(error.error)),
        }
    }
}

/// Best-effort quarantine of ciphertext that failed decryption or hash
/// verification. The bytes are moved outside the sync folder into app-managed
/// quarantine so nothing untrusted is written into the user's vault tree or
/// the OS Recycle Bin.
fn quarantine_ciphertext(ctx: &SyncContext<'_>, ciphertext: &[u8]) {
    let temp_path =
        std::env::temp_dir().join(format!("vault-sync-quarantine-{}.vault", Uuid::new_v4()));
    if std::fs::write(&temp_path, ciphertext).is_ok()
        && ctx.trash.quarantine_file(&temp_path).is_err()
    {
        let _ = std::fs::remove_file(&temp_path);
    }
}

fn classify_pair(
    tracked: Option<&TrackedFile>,
    local: Option<&LocalFileEntry>,
    remote: Option<&RemoteChangeEntry>,
) -> (LocalChange, RemoteChange, bool) {
    let Some(tracked) = tracked else {
        return match (local, remote) {
            (Some(_), None) => (LocalChange::Changed, RemoteChange::Unchanged, false),
            _ => (LocalChange::Unchanged, RemoteChange::Unchanged, false),
        };
    };

    let local_change = match local {
        Some(entry) => {
            // A row left in `deleted` state by the sync engine (OS local delete
            // or remote-delete trash) that now has a local file again means the
            // user restored or recreated it; re-upload it as a new version.
            // App-level soft deletes use `soft_deleted` so they stay hidden
            // while their local copy is unchanged.
            if tracked.state == "deleted" {
                LocalChange::Changed
            } else if tracked.state != "dirty"
                && tracked.base_hash.as_deref() == Some(entry.hash.as_str())
            {
                LocalChange::Unchanged
            } else {
                LocalChange::Changed
            }
        }
        None => {
            if tracked.deleted_at.is_some() {
                LocalChange::Unchanged
            } else {
                LocalChange::Deleted
            }
        }
    };

    let remote_change = match remote {
        Some(change) => {
            if change.removed_or_trashed {
                RemoteChange::Deleted
            } else if let Some(obj) = &change.object {
                let rev_same =
                    tracked.remote_rev.is_some() && tracked.remote_rev == obj.head_revision_id;
                let md5_same =
                    tracked.remote_md5.is_some() && tracked.remote_md5 == obj.md5_checksum;
                if rev_same || md5_same {
                    RemoteChange::Unchanged
                } else {
                    RemoteChange::Changed
                }
            } else {
                RemoteChange::Unchanged
            }
        }
        None => RemoteChange::Unchanged,
    };

    (local_change, remote_change, false)
}

async fn fetch_remote_changes<D: DriveApi>(
    db: &DbRuntime,
    drive: &D,
) -> Result<RemoteScan, SyncError> {
    let mut token = match db.with_conn(|conn| db::get_sync_state(conn, "changes_page_token"))? {
        Some(tok) => tok,
        None => {
            let start = drive.get_start_page_token().await?;
            db.with_conn(|conn| db::set_sync_state(conn, "changes_page_token", &start))?;
            start
        }
    };

    let mut by_id = HashMap::new();
    let mut order = Vec::new();
    loop {
        let page = drive.list_changes(&token).await?;
        for ch in page.changes {
            let removed_or_trashed = ch.removed || ch.file.as_ref().is_some_and(|f| f.trashed);
            order.push(ch.file_id.clone());
            by_id.insert(
                ch.file_id,
                RemoteChangeEntry {
                    removed_or_trashed,
                    object: ch.file,
                },
            );
        }
        if let Some(next) = page.next_page_token {
            token = next;
        } else {
            if let Some(new_start) = page.new_start_page_token {
                db.with_conn(|conn| db::set_sync_state(conn, "changes_page_token", &new_start))?;
            }
            break;
        }
    }
    Ok(RemoteScan { by_id, order })
}

fn unique_tracked_paths_by_uuid(tracked_files: &[TrackedFile]) -> HashMap<String, String> {
    let mut paths: HashMap<String, String> = HashMap::new();
    let mut ambiguous: HashSet<String> = HashSet::new();
    for tracked in tracked_files {
        let Some(uuid) = tracked
            .object_uuid
            .as_deref()
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        if paths
            .insert(uuid.to_string(), tracked.rel_path.clone())
            .is_some()
        {
            ambiguous.insert(uuid.to_string());
        }
    }
    for uuid in ambiguous {
        paths.remove(&uuid);
    }
    paths
}

fn detect_local_renames(
    local_files: &HashMap<String, LocalFileEntry>,
    tracked_files: &[TrackedFile],
) -> Vec<(String, String)> {
    let tracked_paths: HashSet<&str> = tracked_files
        .iter()
        .map(|file| file.rel_path.as_str())
        .collect();

    let mut missing_tracked: HashMap<&str, Vec<&TrackedFile>> = HashMap::new();
    for tracked in tracked_files {
        if tracked.deleted_at.is_some() || local_files.contains_key(&tracked.rel_path) {
            continue;
        }
        let Some(file_id) = tracked.local_file_id.as_deref().filter(|id| !id.is_empty()) else {
            continue;
        };
        missing_tracked.entry(file_id).or_default().push(tracked);
    }

    let mut untracked_local: HashMap<&str, Vec<&str>> = HashMap::new();
    for (rel_path, local) in local_files {
        if tracked_paths.contains(rel_path.as_str()) {
            continue;
        }
        let Some(file_id) = local.file_id.as_deref().filter(|id| !id.is_empty()) else {
            continue;
        };
        untracked_local
            .entry(file_id)
            .or_default()
            .push(rel_path.as_str());
    }

    let mut pairs = Vec::new();
    for (file_id, missing) in missing_tracked {
        if missing.len() != 1 {
            continue;
        }
        let Some(candidates) = untracked_local.get(file_id) else {
            continue;
        };
        if candidates.len() != 1 {
            continue;
        }
        pairs.push((missing[0].rel_path.clone(), candidates[0].to_string()));
    }
    pairs.sort();
    pairs
}

#[cfg(target_os = "windows")]
fn windows_file_identity(path: &Path) -> Option<String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let file = std::fs::File::open(path).ok()?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` keeps the handle open for the duration of the call and
    // `info` points to a valid writable structure.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        return None;
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    if index == 0 {
        return None;
    }
    Some(format!(
        "ntfs:{:08x}:{index:016x}",
        info.dwVolumeSerialNumber
    ))
}

#[cfg(target_os = "windows")]
fn local_file_identity(path: &Path, _meta: &std::fs::Metadata) -> Option<String> {
    windows_file_identity(path)
}

#[cfg(unix)]
fn local_file_identity(_path: &Path, meta: &std::fs::Metadata) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    Some(format!("unix:{:x}:{:x}", meta.dev(), meta.ino()))
}

#[cfg(not(any(target_os = "windows", unix)))]
fn local_file_identity(_path: &Path, _meta: &std::fs::Metadata) -> Option<String> {
    None
}

fn path_identity(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    local_file_identity(path, &meta)
}

fn path_mtime_ns(path: &Path) -> Option<i64> {
    let meta = std::fs::metadata(path).ok()?;
    meta.modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_nanos().min(i64::MAX as u128) as i64)
}

fn scan_local_tree(
    root: &Path,
    tracked: &HashMap<String, TrackedFile>,
) -> Result<HashMap<String, LocalFileEntry>, SyncError> {
    let mut out = HashMap::new();
    scan_dir(root, root, tracked, &mut out)?;
    Ok(out)
}

fn scan_dir(
    root: &Path,
    dir: &Path,
    tracked: &HashMap<String, TrackedFile>,
    out: &mut HashMap<String, LocalFileEntry>,
) -> Result<(), SyncError> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if is_ignored_filename(&name_str) {
            continue;
        }
        let path = entry.path();
        let meta = entry.metadata()?;
        if meta.is_dir() {
            scan_dir(root, &path, tracked, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            let safe_rel = paths::sanitize_relative_path(&rel_str)?;
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
            let mtime = modified.map(|d| d.as_secs() as i64).unwrap_or(0);
            let mtime_ns = modified
                .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
                .unwrap_or(0);
            let size = meta.len().min(i64::MAX as u64) as i64;
            let file_id = local_file_identity(&path, &meta);
            // Reuse the recorded content hash only when the file identity,
            // byte size, and nanosecond mtime all still match. This avoids
            // rereading unchanged files on every sync while still hashing any
            // touched, replaced, or resized file.
            let hash = match tracked.get(&safe_rel) {
                Some(row)
                    if row.base_hash.is_some()
                        && row.local_file_id == file_id
                        && row.size == Some(size)
                        && row.mtime == Some(mtime)
                        && row.mtime_ns == Some(mtime_ns) =>
                {
                    row.base_hash.clone().unwrap_or_default()
                }
                _ => hash_file(&path)?,
            };
            out.insert(
                safe_rel,
                LocalFileEntry {
                    abs_path: path,
                    size,
                    mtime,
                    mtime_ns,
                    hash,
                    file_id,
                },
            );
        }
    }
    Ok(())
}

fn uuid_from_object_name(name: &str) -> Option<String> {
    name.strip_suffix(".vault").map(ToString::to_string)
}

#[cfg(test)]
mod tests {
    use super::{run_sync_once, SyncContext, SyncController, SyncOptions};
    use crate::crypto::{self, FileMetadata};
    use crate::db::{self, DbKeyStore, DbRuntime, UpsertTrackedFile};
    use crate::drive::{ChangesPage, DriveApi, DriveChange, DriveError, DriveObject, NewDriveFile};
    use crate::sync::{hash_bytes, Clock, LocalVaultTrash, SyncError, TrashHandler};
    use async_trait::async_trait;
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::Mutex;
    use zeroize::Zeroizing;

    struct StaticKeyStore;
    impl DbKeyStore for StaticKeyStore {
        fn load_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, db::DbError> {
            Ok(Some(Zeroizing::new([0x44u8; 32])))
        }

        fn store_key(&self, _key: &[u8; 32]) -> Result<(), db::DbError> {
            Ok(())
        }

        fn delete_key(&self) -> Result<(), db::DbError> {
            Ok(())
        }

        fn self_test(&self) -> Result<(), db::DbError> {
            Ok(())
        }

        fn backend_name(&self) -> &'static str {
            "test"
        }
    }

    struct FixedClock(i64);
    impl Clock for FixedClock {
        fn now_unix(&self) -> i64 {
            self.0
        }
        fn today_yyyy_mm_dd(&self) -> String {
            "2026-12-12".to_string()
        }
    }

    #[derive(Default)]
    struct ScenarioDrive {
        objects: Mutex<HashMap<String, (DriveObject, Vec<u8>)>>,
        changes: Mutex<Vec<DriveChange>>,
        trashed: Mutex<Vec<String>>,
        next_id: Mutex<u64>,
    }

    impl ScenarioDrive {
        fn push_encrypted_object(
            &self,
            key: &[u8; 32],
            rel_path: &str,
            plaintext: &[u8],
            rev: &str,
        ) -> DriveObject {
            self.push_encrypted_object_with_uuid(
                key,
                rel_path,
                uuid::Uuid::new_v4(),
                plaintext,
                rev,
            )
        }

        fn push_encrypted_object_with_uuid(
            &self,
            key: &[u8; 32],
            rel_path: &str,
            obj_uuid: uuid::Uuid,
            plaintext: &[u8],
            rev: &str,
        ) -> DriveObject {
            let mut id_guard = self.next_id.lock().expect("id");
            *id_guard += 1;
            let id = format!("drive-{}", *id_guard);
            let metadata = FileMetadata {
                rel_path: rel_path.to_string(),
                original_name: rel_path.rsplit('/').next().unwrap_or(rel_path).to_string(),
                size: plaintext.len() as u64,
                plaintext_mtime: 100,
                plaintext_hash: hash_bytes(plaintext),
            };
            let encrypted = crypto::encrypt_file(key, &metadata, plaintext).expect("encrypt");
            let obj = DriveObject {
                id: id.clone(),
                name: format!("{obj_uuid}.vault"),
                mime_type: "application/octet-stream".to_string(),
                md5_checksum: Some(format!("md5-{rev}")),
                head_revision_id: Some(rev.to_string()),
                size: Some(encrypted.bytes.len().to_string()),
                parents: vec!["vault-folder".to_string()],
                trashed: false,
                app_properties: HashMap::new(),
            };
            self.objects
                .lock()
                .expect("objects")
                .insert(id.clone(), (obj.clone(), encrypted.bytes));
            self.changes.lock().expect("changes").push(DriveChange {
                file_id: id,
                removed: false,
                file: Some(obj.clone()),
            });
            obj
        }

        fn mark_remote_deleted(&self, file_id: &str) {
            self.changes.lock().expect("changes").push(DriveChange {
                file_id: file_id.to_string(),
                removed: true,
                file: None,
            });
        }
    }

    #[async_trait]
    impl DriveApi for ScenarioDrive {
        async fn find_vault_folder(&self) -> Result<Option<DriveObject>, DriveError> {
            Ok(Some(DriveObject {
                id: "vault-folder".to_string(),
                name: "VaultSync".to_string(),
                mime_type: "application/vnd.google-apps.folder".to_string(),
                md5_checksum: None,
                head_revision_id: None,
                size: None,
                parents: vec![],
                trashed: false,
                app_properties: HashMap::new(),
            }))
        }

        async fn create(&self, metadata: NewDriveFile) -> Result<DriveObject, DriveError> {
            let mut id_guard = self.next_id.lock().expect("id");
            *id_guard += 1;
            let id = format!("drive-{}", *id_guard);
            let obj = DriveObject {
                id: id.clone(),
                name: metadata.name,
                mime_type: metadata.mime_type,
                md5_checksum: Some(format!("md5-{id}")),
                head_revision_id: Some(format!("rev-{id}")),
                size: None,
                parents: metadata.parents,
                trashed: false,
                app_properties: metadata.app_properties,
            };
            self.objects
                .lock()
                .expect("objects")
                .insert(id, (obj.clone(), Vec::new()));
            Ok(obj)
        }

        async fn upload_resumable(
            &self,
            metadata: NewDriveFile,
            encrypted_content: Vec<u8>,
        ) -> Result<DriveObject, DriveError> {
            let mut obj = self.create(metadata).await?;
            obj.size = Some(encrypted_content.len().to_string());
            self.objects
                .lock()
                .expect("objects")
                .insert(obj.id.clone(), (obj.clone(), encrypted_content));
            Ok(obj)
        }

        async fn download(&self, file_id: &str) -> Result<Vec<u8>, DriveError> {
            self.objects
                .lock()
                .expect("objects")
                .get(file_id)
                .map(|(_, b)| b.clone())
                .ok_or(DriveError::InvalidResponse)
        }

        async fn list_children(&self, parent_id: &str) -> Result<Vec<DriveObject>, DriveError> {
            Ok(self
                .objects
                .lock()
                .expect("objects")
                .values()
                .map(|(obj, _)| obj)
                .filter(|obj| obj.parents.iter().any(|p| p == parent_id) && !obj.trashed)
                .cloned()
                .collect())
        }

        async fn list_changes(&self, _page_token: &str) -> Result<ChangesPage, DriveError> {
            let changes = std::mem::take(&mut *self.changes.lock().expect("changes"));
            Ok(ChangesPage {
                changes,
                next_page_token: None,
                new_start_page_token: Some("tok-next".to_string()),
            })
        }

        async fn get_start_page_token(&self) -> Result<String, DriveError> {
            Ok("tok-1".to_string())
        }

        async fn find_by_op_id(
            &self,
            _parent_id: &str,
            op_id: &str,
        ) -> Result<Option<DriveObject>, DriveError> {
            Ok(self
                .objects
                .lock()
                .expect("objects")
                .values()
                .map(|(obj, _)| obj)
                .find(|obj| obj.app_properties.get("op_id").map(String::as_str) == Some(op_id))
                .cloned())
        }

        async fn trash(&self, file_id: &str) -> Result<(), DriveError> {
            self.trashed
                .lock()
                .expect("trashed")
                .push(file_id.to_string());
            Ok(())
        }
    }

    fn setup_env() -> (tempfile::TempDir, DbRuntime, [u8; 32], ScenarioDrive) {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = DbRuntime::default();
        db.open_if_needed(&dir.path().join("vault.db"), &StaticKeyStore)
            .expect("open db");
        let key = [0x77u8; 32];
        let drive = ScenarioDrive::default();
        (dir, db, key, drive)
    }

    #[tokio::test]
    async fn local_rename_reuses_tracked_row_and_updates_remote_metadata() {
        let (dir, db, key, drive) = setup_env();
        let root = dir.path().join("MyFiles");
        let trash = LocalVaultTrash::new(dir.path().join("Trash"));
        let clock = FixedClock(4_500);
        std::fs::create_dir_all(&root).expect("mkdir");
        std::fs::write(root.join("alpha.txt"), b"rename-me").expect("write alpha");

        let first = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("initial sync");
        assert_eq!(first.uploaded, 1);

        let before = db
            .with_conn(db::list_tracked_files)
            .expect("tracked")
            .into_iter()
            .find(|file| file.rel_path == "alpha.txt")
            .expect("alpha tracked");
        assert!(before.local_file_id.is_some());
        let old_remote_id = before.remote_id.clone().expect("remote id");

        std::fs::rename(root.join("alpha.txt"), root.join("renamed.txt")).expect("rename");

        let second = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("rename sync");
        assert_eq!(second.uploaded, 1);
        assert_eq!(second.soft_deleted_remote, 0);
        assert_eq!(second.trashed_local, 0);

        let tracked = db.with_conn(db::list_tracked_files).expect("tracked");
        assert_eq!(tracked.len(), 1);
        let after = &tracked[0];
        assert_eq!(after.id, before.id);
        assert_eq!(after.rel_path, "renamed.txt");
        assert_eq!(after.local_file_id, before.local_file_id);
        assert_eq!(after.version, before.version + 1);
        assert_ne!(after.remote_id.as_deref(), Some(old_remote_id.as_str()));
        assert!(drive
            .trashed
            .lock()
            .expect("trashed")
            .contains(&old_remote_id));

        let new_remote_id = after.remote_id.clone().expect("new remote id");
        let ciphertext = drive.download(&new_remote_id).await.expect("download");
        let decrypted =
            crypto::decrypt_file(&key, &crypto::EncryptedVaultFile { bytes: ciphertext })
                .expect("decrypt");
        assert_eq!(decrypted.metadata.rel_path, "renamed.txt");
        assert_eq!(decrypted.plaintext, b"rename-me");

        let third = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("post-rename sync");
        assert_eq!(third.uploaded, 0);
        assert_eq!(third.downloaded, 0);
    }

    #[tokio::test]
    async fn restored_local_file_is_reuploaded_after_local_delete() {
        let (dir, db, key, drive) = setup_env();
        let root = dir.path().join("MyFiles");
        let trash = LocalVaultTrash::new(dir.path().join("Trash"));
        let clock = FixedClock(5_000);
        std::fs::create_dir_all(&root).expect("mkdir");
        std::fs::write(root.join("alpha.txt"), b"restore-me").expect("write");

        let initial = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions {
                    allow_mass_delete: true,
                },
            },
        )
        .await
        .expect("initial sync");
        assert_eq!(initial.uploaded, 1);
        let before = db
            .with_conn(db::list_tracked_files)
            .expect("tracked")
            .into_iter()
            .find(|file| file.rel_path == "alpha.txt")
            .expect("alpha tracked");
        let old_remote_id = before.remote_id.clone().expect("remote id");

        std::fs::remove_file(root.join("alpha.txt")).expect("delete local");
        let deleted = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions {
                    allow_mass_delete: true,
                },
            },
        )
        .await
        .expect("delete sync");
        assert_eq!(deleted.soft_deleted_remote, 1);
        assert!(drive
            .trashed
            .lock()
            .expect("trashed")
            .contains(&old_remote_id));

        std::fs::write(root.join("alpha.txt"), b"restore-me").expect("restore local");
        let restored = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions {
                    allow_mass_delete: true,
                },
            },
        )
        .await
        .expect("restore sync");
        assert_eq!(restored.uploaded, 1);
        assert_eq!(restored.trashed_local, 0);
        assert_eq!(restored.soft_deleted_remote, 0);

        let tracked = db.with_conn(db::list_tracked_files).expect("tracked");
        assert_eq!(tracked.len(), 1);
        let after = &tracked[0];
        assert_eq!(after.state, "synced");
        assert!(after.deleted_at.is_none());
        assert_eq!(after.version, before.version + 1);
        assert_ne!(after.remote_id.as_deref(), Some(old_remote_id.as_str()));

        let new_remote_id = after.remote_id.clone().expect("new remote id");
        let ciphertext = drive.download(&new_remote_id).await.expect("download");
        let decrypted =
            crypto::decrypt_file(&key, &crypto::EncryptedVaultFile { bytes: ciphertext })
                .expect("decrypt");
        assert_eq!(decrypted.plaintext, b"restore-me");

        let steady = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions {
                    allow_mass_delete: true,
                },
            },
        )
        .await
        .expect("steady sync");
        assert_eq!(steady.uploaded, 0);
        assert_eq!(steady.trashed_local, 0);
    }

    #[tokio::test]
    async fn modified_file_records_prior_versions_for_upload_and_new_remote_object() {
        let (dir, db, key, drive) = setup_env();
        let root = dir.path().join("MyFiles");
        let trash = LocalVaultTrash::new(dir.path().join("Trash"));
        let clock = FixedClock(6_000);
        std::fs::create_dir_all(&root).expect("mkdir");
        std::fs::write(root.join("alpha.txt"), b"local-v1").expect("write");

        let first = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("initial sync");
        assert_eq!(first.uploaded, 1);

        let before = db
            .with_conn(db::list_tracked_files)
            .expect("tracked")
            .into_iter()
            .find(|file| file.rel_path == "alpha.txt")
            .expect("alpha tracked");
        let remote_v1 = before.remote_id.clone().expect("remote v1");
        let object_uuid = before.object_uuid.clone().expect("object uuid");

        std::fs::write(root.join("alpha.txt"), b"local-v2").expect("modify");
        let second = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("upload v2");
        assert_eq!(second.uploaded, 1);

        let after_upload = db
            .with_conn(db::list_tracked_files)
            .expect("tracked")
            .into_iter()
            .find(|file| file.rel_path == "alpha.txt")
            .expect("alpha tracked");
        assert_eq!(after_upload.version, before.version + 1);
        let remote_v2 = after_upload.remote_id.clone().expect("remote v2");
        assert_ne!(remote_v2, remote_v1);
        assert!(!drive.trashed.lock().expect("trashed").contains(&remote_v1));

        let versions = db
            .with_conn(|conn| {
                crate::retention::list_versions(conn, "alpha.txt")
                    .map_err(|error| db::DbError::Integrity(error.to_string()))
            })
            .expect("versions");
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version, before.version);
        assert_eq!(versions[0].remote_id.as_deref(), Some(remote_v1.as_str()));
        assert!(versions[0].pruned_at.is_none());

        // Real Drive uploads create a new file id with the same stable object
        // UUID in the name; that must update the tracked row and preserve v2.
        let remote_v3 = drive.push_encrypted_object_with_uuid(
            &key,
            "alpha.txt",
            object_uuid.parse().expect("uuid"),
            b"remote-v3",
            "rev-v3",
        );
        let third = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("download v3");
        assert_eq!(third.downloaded, 1);
        assert_eq!(third.uploaded, 0);
        assert_eq!(
            std::fs::read(root.join("alpha.txt")).expect("read"),
            b"remote-v3"
        );

        let after_download = db
            .with_conn(db::list_tracked_files)
            .expect("tracked")
            .into_iter()
            .find(|file| file.rel_path == "alpha.txt")
            .expect("alpha tracked");
        assert_eq!(after_download.version, before.version + 2);
        assert_eq!(
            after_download.remote_id.as_deref(),
            Some(remote_v3.id.as_str())
        );
        assert!(!drive.trashed.lock().expect("trashed").contains(&remote_v2));

        let versions = db
            .with_conn(|conn| {
                crate::retention::list_versions(conn, "alpha.txt")
                    .map_err(|error| db::DbError::Integrity(error.to_string()))
            })
            .expect("versions");
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[0].version, after_upload.version);
        assert_eq!(versions[0].remote_id.as_deref(), Some(remote_v2.as_str()));
        assert_eq!(versions[1].version, before.version);
        assert_eq!(versions[1].remote_id.as_deref(), Some(remote_v1.as_str()));

        // Multiple new objects for the same vault file can arrive while the PC
        // is offline. Change order is mutation order, so the latest object
        // must win instead of an arbitrary map entry.
        let parsed_uuid = object_uuid.parse().expect("uuid");
        let remote_v4 = drive.push_encrypted_object_with_uuid(
            &key,
            "alpha.txt",
            parsed_uuid,
            b"remote-v4",
            "rev-v4",
        );
        let remote_v5 = drive.push_encrypted_object_with_uuid(
            &key,
            "alpha.txt",
            parsed_uuid,
            b"remote-v5",
            "rev-v5",
        );
        let fourth = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("download latest");
        assert_eq!(fourth.downloaded, 1);
        assert_eq!(fourth.uploaded, 0);
        assert_eq!(
            std::fs::read(root.join("alpha.txt")).expect("read"),
            b"remote-v5"
        );
        let after_latest = db
            .with_conn(db::list_tracked_files)
            .expect("tracked")
            .into_iter()
            .find(|file| file.rel_path == "alpha.txt")
            .expect("alpha tracked");
        assert_eq!(after_latest.version, after_download.version + 1);
        assert_eq!(
            after_latest.remote_id.as_deref(),
            Some(remote_v5.id.as_str())
        );
        assert_ne!(
            after_latest.remote_id.as_deref(),
            Some(remote_v4.id.as_str())
        );
        let versions = db
            .with_conn(|conn| {
                crate::retention::list_versions(conn, "alpha.txt")
                    .map_err(|error| db::DbError::Integrity(error.to_string()))
            })
            .expect("versions");
        assert_eq!(versions.len(), 3);
        assert_eq!(versions[0].version, after_download.version);
        assert_eq!(
            versions[0].remote_id.as_deref(),
            Some(remote_v3.id.as_str())
        );
    }

    #[tokio::test]
    async fn new_remote_object_conflicts_with_local_edit_using_stable_uuid() {
        let (dir, db, key, drive) = setup_env();
        let root = dir.path().join("MyFiles");
        let trash = LocalVaultTrash::new(dir.path().join("Trash"));
        let clock = FixedClock(6_500);
        std::fs::create_dir_all(&root).expect("mkdir");
        std::fs::write(root.join("alpha.txt"), b"local-v1").expect("write");

        run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("initial sync");
        let before = db
            .with_conn(db::list_tracked_files)
            .expect("tracked")
            .into_iter()
            .find(|file| file.rel_path == "alpha.txt")
            .expect("alpha tracked");
        let object_uuid = before.object_uuid.clone().expect("object uuid");

        drive.push_encrypted_object_with_uuid(
            &key,
            "alpha.txt",
            object_uuid.parse().expect("uuid"),
            b"remote-v2",
            "rev-v2",
        );
        std::fs::write(root.join("alpha.txt"), b"local-v2").expect("local edit");

        let report = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("conflict sync");
        assert_eq!(
            report.conflicts,
            vec!["alpha (conflict OFFICE-PC 2026-12-12).txt"]
        );
        assert_eq!(report.downloaded, 1);
        assert_eq!(report.uploaded, 1);
        assert_eq!(
            std::fs::read(root.join("alpha.txt")).expect("alpha"),
            b"remote-v2"
        );
        assert_eq!(
            std::fs::read(root.join("alpha (conflict OFFICE-PC 2026-12-12).txt"))
                .expect("conflict"),
            b"local-v2"
        );
        let conflict = db
            .with_conn(db::list_tracked_files)
            .expect("tracked")
            .into_iter()
            .find(|file| file.rel_path == "alpha (conflict OFFICE-PC 2026-12-12).txt")
            .expect("conflict tracked");
        assert_eq!(conflict.version, 1);
        let versions = db
            .with_conn(|conn| {
                crate::retention::list_versions(conn, "alpha.txt")
                    .map_err(|error| db::DbError::Integrity(error.to_string()))
            })
            .expect("versions");
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version, before.version);
    }

    #[tokio::test]
    async fn soft_deleted_file_is_not_resurrected_by_unchanged_local_copy() {
        let (dir, db, key, drive) = setup_env();
        let root = dir.path().join("MyFiles");
        let trash = LocalVaultTrash::new(dir.path().join("Trash"));
        let clock = FixedClock(5_500);
        std::fs::create_dir_all(&root).expect("mkdir");
        std::fs::write(root.join("alpha.txt"), b"soft-delete").expect("write");

        run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("initial sync");

        let audit_key = [0x55u8; 32];
        db.with_conn(|conn| {
            crate::retention::soft_delete_file(conn, "alpha.txt", 5_600, "admin", &audit_key)
                .map_err(|error| db::DbError::Integrity(error.to_string()))
        })
        .expect("soft delete");

        let after_soft_delete = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("sync after soft delete");
        assert_eq!(after_soft_delete.uploaded, 0);
        assert_eq!(after_soft_delete.trashed_local, 0);

        let tracked = db.with_conn(db::list_tracked_files).expect("tracked");
        let row = tracked
            .iter()
            .find(|file| file.rel_path == "alpha.txt")
            .expect("tracked row");
        assert_eq!(row.state, "soft_deleted");
        assert!(row.deleted_at.is_some());
        assert!(root.join("alpha.txt").exists());
    }

    #[tokio::test]
    async fn scenario_matrix_handles_upload_download_conflict_and_deletes() {
        let (dir, db, key, drive) = setup_env();
        let root = dir.path().join("MyFiles");
        let trash = LocalVaultTrash::new(dir.path().join("Trash"));
        let clock = FixedClock(1_000);
        std::fs::create_dir_all(&root).expect("mkdir");

        // 1. Local new -> Upload
        std::fs::write(root.join("alpha.txt"), b"local-v1").expect("write alpha");
        let r1 = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("sync 1");
        assert_eq!(r1.uploaded, 1);

        // 2. Remote new -> Download
        drive.push_encrypted_object(&key, "beta.txt", b"remote-v1", "rev-b1");
        let r2 = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("sync 2");
        assert_eq!(r2.downloaded, 1);
        assert_eq!(
            std::fs::read(root.join("beta.txt")).expect("read beta"),
            b"remote-v1"
        );

        // 3. Conflict: both alpha.txt local & remote changed differently
        let alpha_remote_id = db
            .with_conn(db::list_tracked_files)
            .expect("tracked")
            .into_iter()
            .find(|f| f.rel_path == "alpha.txt")
            .expect("alpha tracked")
            .remote_id
            .expect("remote_id");
        std::fs::write(root.join("alpha.txt"), b"local-edit").expect("local conflict");
        {
            let metadata = FileMetadata {
                rel_path: "alpha.txt".to_string(),
                original_name: "alpha.txt".to_string(),
                size: 11,
                plaintext_mtime: 200,
                plaintext_hash: hash_bytes(b"remote-edit"),
            };
            let enc = crypto::encrypt_file(&key, &metadata, b"remote-edit").expect("enc");
            let mut objs = drive.objects.lock().expect("objs");
            let mut obj = objs.get(&alpha_remote_id).expect("existing").0.clone();
            obj.head_revision_id = Some("rev-a2".to_string());
            obj.md5_checksum = Some("md5-a2".to_string());
            objs.insert(alpha_remote_id.clone(), (obj.clone(), enc.bytes));
            drive.changes.lock().expect("chg").push(DriveChange {
                file_id: alpha_remote_id.clone(),
                removed: false,
                file: Some(obj),
            });
        }
        let r3 = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("sync 3");
        assert_eq!(
            r3.conflicts,
            vec!["alpha (conflict OFFICE-PC 2026-12-12).txt"]
        );
        assert_eq!(
            std::fs::read(root.join("alpha.txt")).expect("remote wins name"),
            b"remote-edit"
        );
        assert_eq!(
            std::fs::read(root.join("alpha (conflict OFFICE-PC 2026-12-12).txt"))
                .expect("conflict copy"),
            b"local-edit"
        );

        // 4. Remote deleted while local unchanged -> SendLocalToTrash
        let beta_remote_id = db
            .with_conn(db::list_tracked_files)
            .expect("tracked")
            .into_iter()
            .find(|f| f.rel_path == "beta.txt")
            .expect("beta tracked")
            .remote_id
            .expect("beta remote id");
        drive.mark_remote_deleted(&beta_remote_id);
        let r4 = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions {
                    allow_mass_delete: true,
                },
            },
        )
        .await
        .expect("sync 4");
        assert_eq!(r4.trashed_local, 1);
        assert!(!root.join("beta.txt").exists());

        // 5. User restores the locally trashed copy -> re-upload as a new version
        std::fs::write(root.join("beta.txt"), b"remote-v1").expect("restore beta");
        let r5 = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions {
                    allow_mass_delete: true,
                },
            },
        )
        .await
        .expect("sync 5");
        assert_eq!(r5.uploaded, 1);
        assert_eq!(r5.trashed_local, 0);
        let beta_restored = db
            .with_conn(db::list_tracked_files)
            .expect("tracked")
            .into_iter()
            .find(|f| f.rel_path == "beta.txt")
            .expect("restored beta tracked");
        assert_eq!(beta_restored.state, "synced");
        assert!(beta_restored.deleted_at.is_none());
    }

    #[derive(Default)]
    struct RecordingTrash {
        moved: Mutex<Vec<Vec<u8>>>,
    }

    impl TrashHandler for RecordingTrash {
        fn trash_file(&self, path: &Path) -> Result<(), SyncError> {
            if !path.exists() {
                return Ok(());
            }
            let bytes = std::fs::read(path)?;
            self.moved.lock().expect("moved").push(bytes);
            std::fs::remove_file(path)?;
            Ok(())
        }
    }

    #[tokio::test]
    async fn truncated_remote_ciphertext_is_quarantined_and_not_written() {
        let (dir, db, key, drive) = setup_env();
        let root = dir.path().join("MyFiles");
        let trash = RecordingTrash::default();
        let clock = FixedClock(4_000);
        std::fs::create_dir_all(&root).expect("mkdir");
        let obj = drive.push_encrypted_object(&key, "broken.pdf", b"important", "rev-broken");
        {
            let mut objects = drive.objects.lock().expect("objects");
            let bytes = &mut objects.get_mut(&obj.id).expect("object").1;
            bytes.truncate(bytes.len() / 2);
        }

        let result = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await;
        assert!(matches!(result, Err(SyncError::Crypto(_))));
        assert!(!root.join("broken.pdf").exists());
        assert_eq!(trash.moved.lock().expect("moved").len(), 1);
        let tracked = db.with_conn(db::list_tracked_files).expect("tracked");
        assert!(tracked.is_empty());
    }

    #[tokio::test]
    async fn tampered_remote_ciphertext_is_quarantined_and_not_written() {
        let (dir, db, key, drive) = setup_env();
        let root = dir.path().join("MyFiles");
        let trash = RecordingTrash::default();
        let clock = FixedClock(4_100);
        std::fs::create_dir_all(&root).expect("mkdir");
        let obj = drive.push_encrypted_object(&key, "tampered.pdf", b"important", "rev-tamper");
        {
            let mut objects = drive.objects.lock().expect("objects");
            let bytes = &mut objects.get_mut(&obj.id).expect("object").1;
            let last = bytes.len() - 1;
            bytes[last] ^= 0xFF;
        }

        let result = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await;
        assert!(matches!(result, Err(SyncError::Crypto(_))));
        assert!(!root.join("tampered.pdf").exists());
        assert_eq!(trash.moved.lock().expect("moved").len(), 1);
        let tracked = db.with_conn(db::list_tracked_files).expect("tracked");
        assert!(tracked.is_empty());
    }

    #[tokio::test]
    async fn kill_mid_upload_recovery_reuses_op_id_without_duplicating() {
        let (dir, db, key, drive) = setup_env();
        let root = dir.path().join("MyFiles");
        let trash = LocalVaultTrash::new(dir.path().join("Trash"));
        let clock = FixedClock(2_000);
        std::fs::create_dir_all(&root).expect("mkdir");
        std::fs::write(root.join("doc.pdf"), b"important-contract").expect("write");

        // Simulate crash mid-upload: DB has dirty file + in_progress op_id, and Drive already received the object.
        let op_id = "op-crash-123";
        let mut app_props = HashMap::new();
        app_props.insert("op_id".to_string(), op_id.to_string());
        let uploaded_before_crash = drive
            .upload_resumable(
                NewDriveFile {
                    name: format!("{}.vault", uuid::Uuid::new_v4()),
                    mime_type: "application/octet-stream".to_string(),
                    parents: vec!["vault-folder".to_string()],
                    app_properties: app_props,
                },
                b"cipher".to_vec(),
            )
            .await
            .expect("pre-crash upload");

        db.with_conn(|conn| {
            let fid = db::upsert_tracked_file(
                conn,
                &UpsertTrackedFile {
                    rel_path: "doc.pdf",
                    remote_id: None,
                    object_uuid: None,
                    size: Some(18),
                    mtime: Some(2000),
                    mtime_ns: None,
                    base_hash: Some(&hash_bytes(b"important-contract")),
                    remote_md5: None,
                    remote_rev: None,
                    version: 1,
                    state: "dirty",
                    deleted_at: None,
                    updated_at: 2000,
                },
            )?;
            let qid = db::enqueue_sync_op(conn, Some(fid), "upload", op_id, None)?;
            db::set_queue_status(conn, qid, "in_progress", 0, None, None, None)
        })
        .expect("seed crash state");

        let count_before = drive.objects.lock().expect("objs").len();
        let report = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("recover sync");
        let count_after = drive.objects.lock().expect("objs").len();

        assert_eq!(report.recovered_queue_items, 1);
        assert_eq!(count_before, count_after);
        let tracked = db
            .with_conn(db::list_tracked_files)
            .expect("tracked")
            .into_iter()
            .find(|f| f.rel_path == "doc.pdf")
            .expect("doc tracked");
        assert_eq!(
            tracked.remote_id.as_deref(),
            Some(uploaded_before_crash.id.as_str())
        );
        assert_eq!(tracked.state, "synced");
    }

    #[tokio::test]
    async fn mass_delete_guard_pauses_when_threshold_exceeded() {
        let (dir, db, key, drive) = setup_env();
        let root = dir.path().join("MyFiles");
        let trash = LocalVaultTrash::new(dir.path().join("Trash"));
        let clock = FixedClock(3_000);
        std::fs::create_dir_all(&root).expect("mkdir");

        for i in 0..4 {
            std::fs::write(root.join(format!("f{i}.txt")), b"content").expect("write");
        }
        run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("initial upload");

        // Delete 2 of 4 files (50% > 30%) -> mass-delete guard must block.
        std::fs::remove_file(root.join("f0.txt")).expect("rm 0");
        std::fs::remove_file(root.join("f1.txt")).expect("rm 1");
        let res = run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &key,
                vault_folder_id: "vault-folder",
                local_root: &root,
                pc_name: "OFFICE-PC",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await;
        assert!(matches!(res, Err(SyncError::MassDeleteGuard { .. })));
        assert!(drive.trashed.lock().expect("trashed").is_empty());

        let _ctrl = SyncController::default();
    }
}
