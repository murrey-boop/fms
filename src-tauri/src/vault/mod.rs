//! Vault layout, encrypted snapshots, manifest, verification, and disaster recovery.

use crate::crypto::{self, EncryptedVaultFile, FileMetadata, VaultKeys};
use crate::db::{self, DbKeyStore, DbRuntime, UpsertTrackedFile};
use crate::drive::{self, DriveApi, DriveObject, NewDriveFile};
use crate::paths;
use crate::sync;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::path::Path;
use tempfile::NamedTempFile;
use thiserror::Error;
use zeroize::Zeroizing;

pub const VAULT_KEYS_FILENAME: &str = "vault.keys.json";
const SNAPSHOT_MAGIC_REL_PATH: &str = "_meta/db-snapshots/vault.db";
const MANIFEST_MAGIC_REL_PATH: &str = "_meta/manifest/segment.json";

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] crypto::CryptoError),
    #[error("database error: {0}")]
    Db(#[from] db::DbError),
    #[error("drive error: {0}")]
    Drive(#[from] drive::DriveError),
    #[error("path error: {0}")]
    Path(#[from] paths::PathError),
    #[error("VaultSync folder was not found in Google Drive")]
    VaultFolderMissing,
    #[error("vault.keys.json was not found in Google Drive")]
    VaultKeysMissing,
    #[error("invalid restore credential")]
    InvalidCredential,
}

#[derive(Debug, Clone)]
pub struct DriveLayout {
    pub root_id: String,
    pub data_id: String,
    pub meta_id: String,
    pub manifest_id: String,
    pub db_snapshots_id: String,
    pub audit_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestEntry {
    pub rel_path: String,
    pub remote_id: Option<String>,
    pub object_uuid: Option<String>,
    pub plaintext_hash: Option<String>,
    pub version: u64,
    pub size: Option<i64>,
    pub mtime: Option<i64>,
    pub deleted_at: Option<i64>,
    #[serde(default)]
    pub legal_hold: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestSegment {
    pub created_at: i64,
    pub entries: Vec<ManifestEntry>,
    #[serde(default)]
    pub retention_policy: Option<crate::retention::RetentionPolicy>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreMode {
    DownloadAll,
    OnDemand,
}

pub enum RestoreCredential {
    Passphrase(Zeroizing<String>),
    RecoveryKey(Zeroizing<String>),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct BackupReport {
    pub snapshot_name: String,
    pub local_path: String,
    pub secondary_path: Option<String>,
    pub manifest_entries: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct RestoreReport {
    pub strategy: String,
    pub restored_index_entries: usize,
    pub downloaded_files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct VerificationReport {
    pub db_integrity_ok: bool,
    pub checked_objects: usize,
    pub failed_objects: Vec<String>,
}

pub fn write_vault_keys(path: &Path, keys: &VaultKeys) -> Result<(), VaultError> {
    let payload = serde_json::to_vec_pretty(keys)?;
    write_atomic_noclobber(path, &payload)
}

pub fn read_vault_keys(path: &Path) -> Result<VaultKeys, VaultError> {
    let bytes = std::fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub async fn ensure_drive_layout<D: DriveApi>(drive: &D) -> Result<DriveLayout, VaultError> {
    let root = drive::create_vault_folder(drive).await?;
    let data = drive::ensure_subfolder(drive, &root.id, "data").await?;
    let meta = drive::ensure_subfolder(drive, &root.id, "_meta").await?;
    let manifest = drive::ensure_subfolder(drive, &meta.id, "manifest").await?;
    let db_snapshots = drive::ensure_subfolder(drive, &meta.id, "db-snapshots").await?;
    let audit = drive::ensure_subfolder(drive, &meta.id, "audit").await?;
    Ok(DriveLayout {
        root_id: root.id,
        data_id: data.id,
        meta_id: meta.id,
        manifest_id: manifest.id,
        db_snapshots_id: db_snapshots.id,
        audit_id: audit.id,
    })
}

pub async fn upload_vault_keys<D: DriveApi>(
    drive: &D,
    root_id: &str,
    keys: &VaultKeys,
) -> Result<DriveObject, VaultError> {
    let children = drive.list_children(root_id).await?;
    if let Some(existing) = children.into_iter().find(|c| c.name == VAULT_KEYS_FILENAME) {
        return Ok(existing);
    }
    let payload = serde_json::to_vec_pretty(keys)?;
    let obj = drive
        .upload_resumable(
            NewDriveFile::named_blob(VAULT_KEYS_FILENAME, root_id),
            payload,
        )
        .await?;
    Ok(obj)
}

pub async fn create_backup_snapshot<D: DriveApi>(
    db: &DbRuntime,
    drive: &D,
    master_key: &[u8; 32],
    local_backups_dir: &Path,
    secondary_backups_dir: Option<&Path>,
    now: i64,
) -> Result<BackupReport, VaultError> {
    let layout = ensure_drive_layout(drive).await?;
    let db_snapshot_key = crypto::derive_subkey(master_key, b"db-snapshot")?;
    let manifest_key = crypto::derive_subkey(master_key, b"manifest")?;

    // 1. Export consistent DB snapshot via VACUUM INTO and encrypt it.
    let temp_dir = tempfile::tempdir()?;
    let raw_snap_path = temp_dir.path().join("snapshot.db");
    db.with_conn(|conn| db::vacuum_into_snapshot(conn, &raw_snap_path))?;
    let raw_bytes = std::fs::read(&raw_snap_path)?;
    let snap_meta = FileMetadata {
        rel_path: SNAPSHOT_MAGIC_REL_PATH.to_string(),
        original_name: "vault.db".to_string(),
        size: raw_bytes.len() as u64,
        plaintext_mtime: now,
        plaintext_hash: sync::hash_bytes(&raw_bytes),
    };
    let encrypted_snap = crypto::encrypt_file(&db_snapshot_key, &snap_meta, &raw_bytes)?;

    let snapshot_name = format!("snapshot-{now}.vdb");
    let local_snap_path = local_backups_dir.join(&snapshot_name);
    write_atomic_replace(&local_snap_path, &encrypted_snap.bytes)?;

    let secondary_path = if let Some(sec_dir) = secondary_backups_dir {
        let sec_path = sec_dir.join(&snapshot_name);
        write_atomic_replace(&sec_path, &encrypted_snap.bytes)?;
        Some(sec_path.to_string_lossy().into_owned())
    } else {
        None
    };

    drive
        .upload_resumable(
            NewDriveFile::named_blob(&snapshot_name, &layout.db_snapshots_id),
            encrypted_snap.bytes,
        )
        .await?;

    // 2. Build and upload encrypted manifest segment.
    let tracked = db.with_conn(db::list_tracked_files)?;
    let entries: Vec<ManifestEntry> = tracked
        .into_iter()
        .map(|t| ManifestEntry {
            rel_path: t.rel_path,
            remote_id: t.remote_id,
            object_uuid: t.object_uuid,
            plaintext_hash: t.base_hash,
            version: t.version,
            size: t.size,
            mtime: t.mtime,
            deleted_at: t.deleted_at,
            legal_hold: t.legal_hold,
        })
        .collect();
    let manifest_entries = entries.len();
    let retention_policy = db.with_conn(|conn| {
        crate::retention::get_retention_policy(conn, "default")
            .map_err(|error| db::DbError::Integrity(error.to_string()))
    })?;
    let segment = ManifestSegment {
        created_at: now,
        entries,
        retention_policy: Some(retention_policy),
    };
    let segment_bytes = serde_json::to_vec(&segment)?;
    let manifest_meta = FileMetadata {
        rel_path: MANIFEST_MAGIC_REL_PATH.to_string(),
        original_name: "segment.json".to_string(),
        size: segment_bytes.len() as u64,
        plaintext_mtime: now,
        plaintext_hash: sync::hash_bytes(&segment_bytes),
    };

    let encrypted_manifest = crypto::encrypt_file(&manifest_key, &manifest_meta, &segment_bytes)?;
    let manifest_name = format!("manifest-{now}.vman");
    drive
        .upload_resumable(
            NewDriveFile::named_blob(&manifest_name, &layout.manifest_id),
            encrypted_manifest.bytes,
        )
        .await?;

    // 3. Upload a keyed, encrypted audit-chain segment so the audit log can be
    // restored even when the DB snapshot and manifest are unavailable.
    let audit_entries = db.with_conn(|conn| {
        crate::audit::list_audit_entries_ascending(conn)
            .map_err(|error| db::DbError::Integrity(error.to_string()))
    })?;
    if !audit_entries.is_empty() {
        let audit_key = crypto::derive_subkey(master_key, b"audit")?;
        let audit_payload = serde_json::to_vec(&audit_entries)?;
        let audit_meta = FileMetadata {
            rel_path: format!("_meta/audit/audit-{now}.json"),
            original_name: format!("audit-{now}.json"),
            size: audit_payload.len() as u64,
            plaintext_mtime: now,
            plaintext_hash: sync::hash_bytes(&audit_payload),
        };
        let encrypted_audit = crypto::encrypt_file(&audit_key, &audit_meta, &audit_payload)?;
        drive
            .upload_resumable(
                NewDriveFile::named_blob(format!("audit-{now}.vaud"), &layout.audit_id),
                encrypted_audit.bytes,
            )
            .await?;
    }

    Ok(BackupReport {
        snapshot_name,
        local_path: local_snap_path.to_string_lossy().into_owned(),
        secondary_path,
        manifest_entries,
    })
}

/// Keeps the newest 14 daily snapshots and 8 weekly snapshots.
pub fn select_retained_snapshots(timestamps: &[i64]) -> BTreeSet<i64> {
    let mut sorted: Vec<i64> = timestamps.to_vec();
    sorted.sort_unstable_by(|a, b| b.cmp(a));

    let mut retained = BTreeSet::new();
    let mut daily_buckets = BTreeSet::new();
    let mut weekly_buckets = BTreeSet::new();

    for ts in sorted {
        let day_bucket = ts.div_euclid(86_400);
        let week_bucket = ts.div_euclid(86_400 * 7);
        if (daily_buckets.len() < 14 && daily_buckets.insert(day_bucket))
            || (weekly_buckets.len() < 8 && weekly_buckets.insert(week_bucket))
        {
            retained.insert(ts);
        }
    }
    retained
}

pub async fn restore_vault_from_drive<D: DriveApi>(
    drive: &D,
    db_path: &Path,
    db_key_store: &dyn DbKeyStore,
    keys_path: &Path,
    local_root: &Path,
    credential: RestoreCredential,
    mode: RestoreMode,
) -> Result<(RestoreReport, Zeroizing<[u8; 32]>), VaultError> {
    let root_folder = drive
        .find_vault_folder()
        .await?
        .ok_or(VaultError::VaultFolderMissing)?;
    let root_children = drive.list_children(&root_folder.id).await?;
    let keys_obj = root_children
        .iter()
        .find(|obj| obj.name == VAULT_KEYS_FILENAME)
        .ok_or(VaultError::VaultKeysMissing)?;
    let keys_bytes = drive.download(&keys_obj.id).await?;
    let keys: VaultKeys = serde_json::from_slice(&keys_bytes)?;

    let master_key = match &credential {
        RestoreCredential::Passphrase(pass) => {
            crypto::unwrap_master_key_with_passphrase(&keys, pass.as_str())
                .map_err(|_| VaultError::InvalidCredential)?
        }
        RestoreCredential::RecoveryKey(rec) => {
            crypto::unwrap_master_key_with_recovery_key(&keys, rec.as_str())
                .map_err(|_| VaultError::InvalidCredential)?
        }
    };

    let db_key = match db_key_store.load_key()? {
        Some(key) => key,
        None if db_path.exists() => return Err(db::DbError::KeyMissing.into()),
        None => {
            let mut key = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(key.as_mut());
            db_key_store.store_key(&key)?;
            key
        }
    };

    write_atomic_replace(keys_path, &keys_bytes)?;
    let db_snapshot_key = crypto::derive_subkey(&master_key, b"db-snapshot")?;
    let manifest_key = crypto::derive_subkey(&master_key, b"manifest")?;
    let file_wrap_key = crypto::derive_subkey(&master_key, b"file-wrap")?;

    let meta_folder = root_children
        .iter()
        .find(|obj| obj.name == "_meta" && !obj.trashed);
    let meta_children = match meta_folder {
        Some(meta) => Some(drive.list_children(&meta.id).await?),
        None => None,
    };

    let mut strategy = "index_rebuild";
    let mut restored_entries = 0usize;

    // 1. Try restoring from the newest valid encrypted DB snapshot.
    if let Some(meta_children) = meta_children.as_ref() {
        if let Some(snaps_folder) = meta_children
            .iter()
            .find(|obj| obj.name == "db-snapshots" && !obj.trashed)
        {
            let mut snaps = drive.list_children(&snaps_folder.id).await?;
            snaps.sort_by(|a, b| b.name.cmp(&a.name));
            for snap in snaps {
                if let Ok(enc_bytes) = drive.download(&snap.id).await {
                    if let Ok(dec) = crypto::decrypt_file(
                        &db_snapshot_key,
                        &EncryptedVaultFile { bytes: enc_bytes },
                    ) {
                        if sync::hash_bytes(&dec.plaintext) == dec.metadata.plaintext_hash {
                            let parent = db_path.parent().ok_or(db::DbError::InvalidPath)?;
                            std::fs::create_dir_all(parent)?;
                            let mut candidate = NamedTempFile::new_in(parent)?;
                            candidate.write_all(&dec.plaintext)?;
                            candidate.as_file().sync_all()?;
                            if let Ok(conn) = db::open_or_create(candidate.path(), &db_key) {
                                restored_entries = db::list_tracked_files(&conn)?.len();
                                drop(conn);
                                candidate
                                    .persist(db_path)
                                    .map_err(|error| VaultError::Io(error.error))?;
                                strategy = "db_snapshot";
                                break;
                            }
                        }
                    }
                }
            }
        }

        // 2. Fallback: rebuild index from encrypted manifest segments.
        if strategy != "db_snapshot" {
            if let Some(manifest_folder) = meta_children
                .iter()
                .find(|obj| obj.name == "manifest" && !obj.trashed)
            {
                let mut segments = drive.list_children(&manifest_folder.id).await?;
                segments.sort_by(|a, b| b.name.cmp(&a.name));
                for seg_obj in segments {
                    if let Ok(enc_bytes) = drive.download(&seg_obj.id).await {
                        if let Ok(dec) = crypto::decrypt_file(
                            &manifest_key,
                            &EncryptedVaultFile { bytes: enc_bytes },
                        ) {
                            if let Ok(segment) =
                                serde_json::from_slice::<ManifestSegment>(&dec.plaintext)
                            {
                                let conn = db::open_or_create(db_path, &db_key)?;
                                for entry in &segment.entries {
                                    db::upsert_tracked_file(
                                        &conn,
                                        &UpsertTrackedFile {
                                            rel_path: &entry.rel_path,
                                            remote_id: entry.remote_id.as_deref(),
                                            object_uuid: entry.object_uuid.as_deref(),
                                            size: entry.size,
                                            mtime: entry.mtime,
                                            mtime_ns: None,
                                            base_hash: entry.plaintext_hash.as_deref(),
                                            remote_md5: None,
                                            remote_rev: None,
                                            version: entry.version,
                                            state: if entry.deleted_at.is_some() {
                                                "deleted"
                                            } else {
                                                "synced"
                                            },
                                            deleted_at: entry.deleted_at,
                                            updated_at: segment.created_at,
                                        },
                                    )?;
                                    conn.execute(
                                        "UPDATE files SET legal_hold = ?1 WHERE rel_path = ?2",
                                        rusqlite::params![
                                            if entry.legal_hold { 1 } else { 0 },
                                            &entry.rel_path
                                        ],
                                    )
                                    .map_err(db::DbError::from)?;
                                }
                                if let Some(policy) = segment.retention_policy.as_ref() {
                                    conn.execute(
                                        "INSERT INTO retention_policy (scope, trash_days, keep_versions, keep_days)
                                         VALUES (?1, ?2, ?3, ?4)
                                         ON CONFLICT(scope) DO UPDATE SET
                                           trash_days = excluded.trash_days,
                                           keep_versions = excluded.keep_versions,
                                           keep_days = excluded.keep_days",
                                        rusqlite::params![
                                            &policy.scope,
                                            policy.trash_days,
                                            policy.keep_versions,
                                            policy.keep_days
                                        ],
                                    )
                                    .map_err(db::DbError::from)?;
                                }
                                restored_entries = segment.entries.len();
                                strategy = "manifest";
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Final fallback: scan data/*.vault and VaultSync/*.vault object headers.
    if strategy == "index_rebuild" {
        let conn = db::open_or_create(db_path, &db_key)?;
        let mut vault_objects: Vec<DriveObject> = root_children
            .iter()
            .filter(|o| o.name.ends_with(".vault"))
            .cloned()
            .collect();
        if let Some(data_folder) = root_children
            .iter()
            .find(|o| o.name == "data" && !o.trashed)
        {
            let data_children = drive.list_children(&data_folder.id).await?;
            vault_objects.extend(
                data_children
                    .into_iter()
                    .filter(|o| o.name.ends_with(".vault")),
            );
        }
        let mut seen = HashMap::new();
        for obj in vault_objects {
            if let Ok(enc_bytes) = drive.download(&obj.id).await {
                if let Ok(dec) =
                    crypto::decrypt_file(&file_wrap_key, &EncryptedVaultFile { bytes: enc_bytes })
                {
                    if let Ok(safe_rel) = paths::sanitize_relative_path(&dec.metadata.rel_path) {
                        seen.insert(safe_rel, (obj, dec));
                    }
                }
            }
        }
        for (safe_rel, (obj, dec)) in &seen {
            db::upsert_tracked_file(
                &conn,
                &UpsertTrackedFile {
                    rel_path: safe_rel,
                    remote_id: Some(&obj.id),
                    object_uuid: obj.name.strip_suffix(".vault"),
                    size: Some(dec.metadata.size as i64),
                    mtime: Some(dec.metadata.plaintext_mtime),
                    mtime_ns: None,
                    base_hash: Some(&dec.metadata.plaintext_hash),
                    remote_md5: obj.md5_checksum.as_deref(),
                    remote_rev: obj.head_revision_id.as_deref(),
                    version: 1,
                    state: "synced",
                    deleted_at: None,
                    updated_at: dec.metadata.plaintext_mtime,
                },
            )?;
        }
        restored_entries = seen.len();
    }

    // 4. Restore the keyed audit chain from the newest valid encrypted audit
    // segment when it is available; entries already present from a DB snapshot
    // are left unchanged.
    if let Some(meta_children) = meta_children.as_ref() {
        if let Some(audit_folder) = meta_children
            .iter()
            .find(|obj| obj.name == "audit" && !obj.trashed)
        {
            let mut segments = drive.list_children(&audit_folder.id).await?;
            segments.sort_by(|a, b| b.name.cmp(&a.name));
            let audit_key = crypto::derive_subkey(&master_key, b"audit")?;
            let mut restored_audit: Option<Vec<crate::audit::AuditEntry>> = None;
            for seg in segments {
                if !seg.name.ends_with(".vaud") {
                    continue;
                }
                if let Ok(enc_bytes) = drive.download(&seg.id).await {
                    if let Ok(dec) =
                        crypto::decrypt_file(&audit_key, &EncryptedVaultFile { bytes: enc_bytes })
                    {
                        if sync::hash_bytes(&dec.plaintext) == dec.metadata.plaintext_hash {
                            if let Ok(entries) = serde_json::from_slice::<
                                Vec<crate::audit::AuditEntry>,
                            >(&dec.plaintext)
                            {
                                restored_audit = Some(entries);
                                break;
                            }
                        }
                    }
                }
            }
            if let Some(entries) = restored_audit {
                let conn = db::open_or_create(db_path, &db_key)?;
                crate::audit::restore_audit_entries(&conn, &entries)
                    .map_err(|error| db::DbError::Integrity(error.to_string()))?;
            }
        }
    }

    let mut downloaded_files = 0usize;
    if mode == RestoreMode::DownloadAll {
        std::fs::create_dir_all(local_root)?;
        let conn = db::open_or_create(db_path, &db_key)?;
        let tracked = db::list_tracked_files(&conn)?;
        for file in tracked {
            if file.deleted_at.is_some() {
                continue;
            }
            if let Some(remote_id) = file.remote_id.as_deref() {
                let enc_bytes = drive.download(remote_id).await?;
                let dec =
                    crypto::decrypt_file(&file_wrap_key, &EncryptedVaultFile { bytes: enc_bytes })?;
                if sync::hash_bytes(&dec.plaintext) != dec.metadata.plaintext_hash {
                    return Err(VaultError::Crypto(crypto::CryptoError::Aead));
                }
                let safe_rel = paths::sanitize_relative_path(&file.rel_path)?;
                write_atomic_replace(&local_root.join(safe_rel), &dec.plaintext)?;
                downloaded_files += 1;
            }
        }
    }

    Ok((
        RestoreReport {
            strategy: strategy.to_string(),
            restored_index_entries: restored_entries,
            downloaded_files,
        },
        master_key,
    ))
}

pub async fn verify_vault<D: DriveApi>(
    db: &DbRuntime,
    drive: &D,
    master_key: &[u8; 32],
    sample_limit: usize,
) -> Result<VerificationReport, VaultError> {
    let db_integrity_ok = db.with_conn(db::verify_integrity).is_ok();
    let file_wrap_key = crypto::derive_subkey(master_key, b"file-wrap")?;
    let tracked = db.with_conn(db::list_tracked_files)?;

    let mut checked_objects = 0usize;
    let mut failed_objects = Vec::new();
    for file in tracked
        .into_iter()
        .filter(|f| f.deleted_at.is_none())
        .take(sample_limit)
    {
        let Some(remote_id) = file.remote_id else {
            continue;
        };
        checked_objects += 1;
        match drive.download(&remote_id).await {
            Ok(bytes) => {
                match crypto::decrypt_file(&file_wrap_key, &EncryptedVaultFile { bytes }) {
                    Ok(dec) if sync::hash_bytes(&dec.plaintext) == dec.metadata.plaintext_hash => {}
                    _ => failed_objects.push(file.rel_path),
                }
            }
            Err(_) => failed_objects.push(file.rel_path),
        }
    }

    Ok(VerificationReport {
        db_integrity_ok,
        checked_objects,
        failed_objects,
    })
}

fn write_atomic_noclobber(path: &Path, payload: &[u8]) -> Result<(), VaultError> {
    let path = paths::platform_fs_path(path);
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "vault key path has no parent",
        )
    })?;
    std::fs::create_dir_all(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(payload)?;
    tmp.as_file().sync_all()?;
    let mut attempts = 0u32;
    loop {
        match tmp.persist_noclobber(&path) {
            Ok(_) => return Ok(()),
            Err(error)
                if attempts < 4 && paths::is_retryable_sharing_violation(error.error.kind()) =>
            {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(50 * u64::from(attempts)));
                tmp = error.file;
            }
            Err(error) => return Err(VaultError::Io(error.error)),
        }
    }
}

fn write_atomic_replace(path: &Path, payload: &[u8]) -> Result<(), VaultError> {
    let path = paths::platform_fs_path(path);
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent")
    })?;
    std::fs::create_dir_all(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(payload)?;
    tmp.as_file().sync_all()?;
    let mut attempts = 0u32;
    loop {
        match tmp.persist(&path) {
            Ok(_) => return Ok(()),
            Err(error)
                if attempts < 4 && paths::is_retryable_sharing_violation(error.error.kind()) =>
            {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(50 * u64::from(attempts)));
                tmp = error.file;
            }
            Err(error) => return Err(VaultError::Io(error.error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        create_backup_snapshot, ensure_drive_layout, restore_vault_from_drive,
        select_retained_snapshots, upload_vault_keys, verify_vault, write_vault_keys,
        RestoreCredential, RestoreMode,
    };
    use crate::crypto;
    use crate::db::{self, DbKeyStore, DbRuntime};
    use crate::drive::{ChangesPage, DriveApi, DriveChange, DriveError, DriveObject, NewDriveFile};
    use crate::sync::engine::{run_sync_once, SyncContext, SyncOptions};
    use crate::sync::{Clock, LocalVaultTrash};
    use async_trait::async_trait;
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::Mutex;
    use zeroize::Zeroizing;

    struct StaticDbKeyStore([u8; 32]);
    impl DbKeyStore for StaticDbKeyStore {
        fn load_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, db::DbError> {
            Ok(Some(Zeroizing::new(self.0)))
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
    struct MockDrive {
        objects: Mutex<HashMap<String, (DriveObject, Vec<u8>)>>,
        changes: Mutex<Vec<DriveChange>>,
        next_id: Mutex<u64>,
    }

    #[async_trait]
    impl DriveApi for MockDrive {
        async fn find_vault_folder(&self) -> Result<Option<DriveObject>, DriveError> {
            Ok(self
                .objects
                .lock()
                .expect("objs")
                .values()
                .map(|(o, _)| o)
                .find(|o| o.name == "VaultSync" && !o.trashed)
                .cloned())
        }

        async fn create(&self, metadata: NewDriveFile) -> Result<DriveObject, DriveError> {
            let mut id_g = self.next_id.lock().expect("id");
            *id_g += 1;
            let id = format!("obj-{}", *id_g);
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
                .expect("objs")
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
                .expect("objs")
                .insert(obj.id.clone(), (obj.clone(), encrypted_content));
            Ok(obj)
        }

        async fn download(&self, file_id: &str) -> Result<Vec<u8>, DriveError> {
            self.objects
                .lock()
                .expect("objs")
                .get(file_id)
                .map(|(_, b)| b.clone())
                .ok_or(DriveError::InvalidResponse)
        }

        async fn list_children(&self, parent_id: &str) -> Result<Vec<DriveObject>, DriveError> {
            Ok(self
                .objects
                .lock()
                .expect("objs")
                .values()
                .map(|(o, _)| o)
                .filter(|o| o.parents.iter().any(|p| p == parent_id) && !o.trashed)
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
                .expect("objs")
                .values()
                .map(|(o, _)| o)
                .find(|o| o.app_properties.get("op_id").map(String::as_str) == Some(op_id))
                .cloned())
        }

        async fn trash(&self, file_id: &str) -> Result<(), DriveError> {
            if let Some((obj, _)) = self.objects.lock().expect("objs").get_mut(file_id) {
                obj.trashed = true;
            }
            Ok(())
        }
    }

    #[test]
    fn retention_keeps_14_daily_and_8_weekly_snapshots() {
        let mut timestamps = Vec::new();
        for day in 0..80 {
            timestamps.push(day * 86_400 + 3600);
        }
        let retained = select_retained_snapshots(&timestamps);
        assert!(retained.len() >= 14);
        assert!(retained.len() <= 22);
    }

    #[tokio::test]
    async fn total_wipe_restore_succeeds_with_and_without_snapshot() {
        let drive = MockDrive::default();
        let clock = FixedClock(1_700_000_000);
        let db_key_store = StaticDbKeyStore([0x55u8; 32]);

        // --- Original PC ---
        let pc1 = tempfile::tempdir().expect("pc1");
        let pc1_keys = pc1.path().join("vault.keys.json");
        let pc1_db_path = pc1.path().join("vault.db");
        let pc1_files = pc1.path().join("MyFiles");
        let pc1_backups = pc1.path().join("backups");
        let pc1_usb = pc1.path().join("usb_backups");
        std::fs::create_dir_all(pc1_files.join("clients/acme")).expect("mkdir");
        std::fs::write(pc1_files.join("deed.pdf"), b"land-title-deed").expect("write");
        std::fs::write(pc1_files.join("notes.txt"), b"client-notes").expect("write");
        std::fs::write(
            pc1_files.join("deed (conflict PC1 2026-12-12).pdf"),
            b"conflict-deed-copy",
        )
        .expect("write conflict");
        std::fs::write(
            pc1_files.join("clients/acme/contract.pdf"),
            b"held-contract",
        )
        .expect("write contract");

        let creation = crypto::create_vault("strong-correct horse battery").expect("create vault");
        write_vault_keys(&pc1_keys, &creation.keys).expect("write keys");
        let mk = crypto::unwrap_master_key_with_passphrase(
            &creation.keys,
            "strong-correct horse battery",
        )
        .expect("unwrap");
        let file_wrap_key = crypto::derive_subkey(&mk, b"file-wrap").expect("file-wrap");

        let layout = ensure_drive_layout(&drive).await.expect("layout");
        upload_vault_keys(&drive, &layout.root_id, &creation.keys)
            .await
            .expect("upload keys");

        let db = DbRuntime::default();
        db.open_if_needed(&pc1_db_path, &db_key_store)
            .expect("open db");
        let trash = LocalVaultTrash::new(pc1.path().join("trash"));
        run_sync_once(
            &db,
            &drive,
            &SyncContext {
                file_wrap_key: &file_wrap_key,
                vault_folder_id: &layout.data_id,
                local_root: &pc1_files,
                pc_name: "PC1",
                clock: &clock,
                trash: &trash,
                options: SyncOptions::default(),
            },
        )
        .await
        .expect("initial sync");

        let audit_key = crate::audit::audit_key_from_master(&mk).expect("audit key");
        db.with_conn(|conn| {
            crate::audit::append_audit_entry(
                conn,
                &audit_key,
                clock.now_unix(),
                "PC1",
                "vault_created",
                None,
                "ok",
                None,
            )
            .map_err(|error| db::DbError::Integrity(error.to_string()))?;
            crate::audit::append_audit_entry(
                conn,
                &audit_key,
                clock.now_unix(),
                "PC1",
                "file_created",
                Some("deed.pdf"),
                "ok",
                None,
            )
            .map_err(|error| db::DbError::Integrity(error.to_string()))?;
            crate::retention::set_retention_policy(
                conn,
                &crate::retention::RetentionPolicy {
                    scope: "default".to_string(),
                    trash_days: 45,
                    keep_versions: 7,
                    keep_days: 120,
                },
                clock.now_unix(),
                "PC1",
                &audit_key,
            )
            .map_err(|error| db::DbError::Integrity(error.to_string()))?;
            crate::retention::set_legal_hold(
                conn,
                "clients/acme",
                true,
                clock.now_unix(),
                "PC1",
                &audit_key,
            )
            .map_err(|error| db::DbError::Integrity(error.to_string()))?;
            crate::retention::soft_delete_file(
                conn,
                "notes.txt",
                clock.now_unix(),
                "PC1",
                &audit_key,
            )
            .map_err(|error| db::DbError::Integrity(error.to_string()))?;
            Ok(())
        })
        .expect("seed retention, legal hold, audit");

        let backup = create_backup_snapshot(
            &db,
            &drive,
            &mk,
            &pc1_backups,
            Some(&pc1_usb),
            clock.now_unix(),
        )
        .await
        .expect("backup");
        assert!(Path::new(&backup.local_path).exists());
        assert!(Path::new(backup.secondary_path.as_ref().expect("usb")).exists());

        let verify = verify_vault(&db, &drive, &mk, 10).await.expect("verify");
        assert!(verify.db_integrity_ok);
        assert_eq!(verify.checked_objects, 3);
        assert!(verify.failed_objects.is_empty());

        // --- Total Wipe: Fresh PC2 restores from DB snapshot ---
        let pc2 = tempfile::tempdir().expect("pc2");
        let pc2_db_path = pc2.path().join("vault.db");
        let (report_snap, restored_mk) = restore_vault_from_drive(
            &drive,
            &pc2_db_path,
            &db_key_store,
            &pc2.path().join("vault.keys.json"),
            &pc2.path().join("MyFiles"),
            RestoreCredential::Passphrase(Zeroizing::new(
                "strong-correct horse battery".to_string(),
            )),
            RestoreMode::DownloadAll,
        )
        .await
        .expect("restore via snapshot");
        assert_eq!(report_snap.strategy, "db_snapshot");
        assert_eq!(report_snap.downloaded_files, 3);
        assert_eq!(
            std::fs::read(pc2.path().join("MyFiles/deed.pdf")).expect("read deed"),
            b"land-title-deed"
        );
        assert_eq!(
            std::fs::read(
                pc2.path()
                    .join("MyFiles/deed (conflict PC1 2026-12-12).pdf")
            )
            .expect("read conflict"),
            b"conflict-deed-copy"
        );
        assert_eq!(
            std::fs::read(pc2.path().join("MyFiles/clients/acme/contract.pdf"))
                .expect("read contract"),
            b"held-contract"
        );
        assert!(!pc2.path().join("MyFiles/notes.txt").exists());
        let restored_mk_audit_key =
            crate::audit::audit_key_from_master(&restored_mk).expect("restored audit key");
        {
            let conn = db::open_or_create(&pc2_db_path, &[0x55u8; 32]).expect("open restored");
            let (state, deleted_at, legal_hold): (String, Option<i64>, i64) = conn
                .query_row(
                    "SELECT state, deleted_at, legal_hold FROM files WHERE rel_path = 'notes.txt'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .expect("notes row");
            assert_eq!(state, "soft_deleted");
            assert!(deleted_at.is_some());
            assert_eq!(legal_hold, 0);
            let held: i64 = conn
                .query_row(
                    "SELECT legal_hold FROM files WHERE rel_path = 'clients/acme/contract.pdf'",
                    [],
                    |row| row.get(0),
                )
                .expect("held row");
            assert_eq!(held, 1);
            let policy = crate::retention::get_retention_policy(&conn, "default").expect("policy");
            assert_eq!(policy.trash_days, 45);
            assert_eq!(policy.keep_versions, 7);
            assert_eq!(policy.keep_days, 120);
            let verification =
                crate::audit::verify_audit_chain(&conn, Some(&restored_mk_audit_key))
                    .expect("verify audit");
            assert!(verification.valid);
            assert!(verification.checked_entries >= 2);
        }

        // --- Wipe DB snapshots on Drive: Fresh PC3 restores via Manifest ---
        for snap in drive
            .list_children(&layout.db_snapshots_id)
            .await
            .expect("list snaps")
        {
            drive.trash(&snap.id).await.expect("trash snap");
        }
        let pc3 = tempfile::tempdir().expect("pc3");
        let pc3_db_path = pc3.path().join("vault.db");
        let (report_manifest, manifest_mk) = restore_vault_from_drive(
            &drive,
            &pc3_db_path,
            &db_key_store,
            &pc3.path().join("vault.keys.json"),
            &pc3.path().join("MyFiles"),
            RestoreCredential::RecoveryKey(Zeroizing::new(creation.recovery_key_display.clone())),
            RestoreMode::DownloadAll,
        )
        .await
        .expect("restore via manifest");
        assert_eq!(report_manifest.strategy, "manifest");
        assert_eq!(report_manifest.downloaded_files, 3);
        assert_eq!(
            std::fs::read(
                pc3.path()
                    .join("MyFiles/deed (conflict PC1 2026-12-12).pdf")
            )
            .expect("read conflict"),
            b"conflict-deed-copy"
        );
        {
            let conn = db::open_or_create(&pc3_db_path, &[0x55u8; 32]).expect("open manifest");
            let (state, legal_hold): (String, i64) = conn
                .query_row(
                    "SELECT state, legal_hold FROM files WHERE rel_path = 'clients/acme/contract.pdf'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .expect("contract row");
            assert_eq!(state, "synced");
            assert_eq!(legal_hold, 1);
            let notes_deleted: Option<i64> = conn
                .query_row(
                    "SELECT deleted_at FROM files WHERE rel_path = 'notes.txt'",
                    [],
                    |row| row.get(0),
                )
                .expect("notes row");
            assert!(notes_deleted.is_some());
            let policy = crate::retention::get_retention_policy(&conn, "default").expect("policy");
            assert_eq!(policy.trash_days, 45);
            let manifest_audit_key =
                crate::audit::audit_key_from_master(&manifest_mk).expect("manifest audit key");
            let verification = crate::audit::verify_audit_chain(&conn, Some(&manifest_audit_key))
                .expect("verify audit");
            assert!(verification.valid);
            assert!(verification.checked_entries >= 2);
        }

        // --- Wipe Manifests too: Fresh PC4 rebuilds from data/*.vault objects ---
        for man in drive
            .list_children(&layout.manifest_id)
            .await
            .expect("list manifests")
        {
            drive.trash(&man.id).await.expect("trash manifest");
        }
        let pc4 = tempfile::tempdir().expect("pc4");
        let pc4_db_path = pc4.path().join("vault.db");
        let (report_rebuild, rebuild_mk) = restore_vault_from_drive(
            &drive,
            &pc4_db_path,
            &db_key_store,
            &pc4.path().join("vault.keys.json"),
            &pc4.path().join("MyFiles"),
            RestoreCredential::Passphrase(Zeroizing::new(
                "strong-correct horse battery".to_string(),
            )),
            RestoreMode::DownloadAll,
        )
        .await
        .expect("restore via header rebuild");
        assert_eq!(report_rebuild.strategy, "index_rebuild");
        assert_eq!(report_rebuild.downloaded_files, 4);
        assert_eq!(
            std::fs::read(pc4.path().join("MyFiles/notes.txt")).expect("read notes"),
            b"client-notes"
        );
        assert_eq!(
            std::fs::read(pc4.path().join("MyFiles/clients/acme/contract.pdf"))
                .expect("read contract"),
            b"held-contract"
        );
        {
            let conn = db::open_or_create(&pc4_db_path, &[0x55u8; 32]).expect("open rebuild");
            let rebuild_audit_key =
                crate::audit::audit_key_from_master(&rebuild_mk).expect("rebuild audit key");
            let verification = crate::audit::verify_audit_chain(&conn, Some(&rebuild_audit_key))
                .expect("verify audit");
            assert!(verification.valid);
            assert!(verification.checked_entries >= 2);
        }
    }
}
