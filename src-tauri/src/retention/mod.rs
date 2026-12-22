//! Retention policy, soft-delete trash, version history, legal hold, and scheduler.

use crate::audit;
use crate::db::{self, DbRuntime};
use crate::drive::DriveApi;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use thiserror::Error;

pub const DEFAULT_TRASH_DAYS: i64 = 30;
pub const DEFAULT_KEEP_VERSIONS: i64 = 10;
pub const DEFAULT_KEEP_DAYS: i64 = 90;

#[derive(Debug, Error)]
pub enum RetentionError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("runtime database error: {0}")]
    RuntimeDb(#[from] db::DbError),
    #[error("drive error: {0}")]
    Drive(#[from] crate::drive::DriveError),
    #[error("audit error: {0}")]
    Audit(#[from] audit::AuditError),
    #[error("item is under legal hold and cannot be purged or pruned")]
    LegalHoldActive,
    #[error("file or version not found")]
    NotFound,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct FileVersionRow {
    pub id: i64,
    pub version: u64,
    pub remote_id: Option<String>,
    pub object_uuid: Option<String>,
    pub plaintext_hash: Option<String>,
    pub created_at: i64,
    pub pruned_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct RetentionPolicy {
    pub scope: String,
    pub trash_days: i64,
    pub keep_versions: i64,
    pub keep_days: i64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            scope: "default".to_string(),
            trash_days: DEFAULT_TRASH_DAYS,
            keep_versions: DEFAULT_KEEP_VERSIONS,
            keep_days: DEFAULT_KEEP_DAYS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub struct MaintenanceReport {
    pub purged_files: usize,
    pub pruned_versions: usize,
}

pub fn set_retention_policy(
    conn: &Connection,
    policy: &RetentionPolicy,
    now: i64,
    actor: &str,
    audit_key: &[u8; 32],
) -> Result<(), RetentionError> {
    conn.execute(
        "INSERT INTO retention_policy (scope, trash_days, keep_versions, keep_days)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(scope) DO UPDATE SET
           trash_days = excluded.trash_days,
           keep_versions = excluded.keep_versions,
           keep_days = excluded.keep_days",
        params![
            policy.scope,
            policy.trash_days,
            policy.keep_versions,
            policy.keep_days
        ],
    )?;
    audit::append_audit_entry(
        conn,
        audit_key,
        now,
        actor,
        "retention_policy_changed",
        Some(&policy.scope),
        "ok",
        Some(&format!(
            "trash_days={},keep_versions={},keep_days={}",
            policy.trash_days, policy.keep_versions, policy.keep_days
        )),
    )?;
    Ok(())
}

pub fn get_retention_policy(
    conn: &Connection,
    scope: &str,
) -> Result<RetentionPolicy, RetentionError> {
    match conn.query_row(
        "SELECT scope, COALESCE(trash_days, 30), COALESCE(keep_versions, 10), COALESCE(keep_days, 90)
         FROM retention_policy WHERE scope = ?1",
        [scope],
        |row| {
            Ok(RetentionPolicy {
                scope: row.get(0)?,
                trash_days: row.get(1)?,
                keep_versions: row.get(2)?,
                keep_days: row.get(3)?,
            })
        },
    ) {
        Ok(p) => Ok(p),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(RetentionPolicy::default()),
        Err(e) => Err(RetentionError::Db(e)),
    }
}

pub fn soft_delete_file(
    conn: &Connection,
    rel_path: &str,
    now: i64,
    actor: &str,
    audit_key: &[u8; 32],
) -> Result<(), RetentionError> {
    let changed = conn.execute(
        "UPDATE files SET state = 'soft_deleted', deleted_at = ?1, updated_at = ?1 WHERE rel_path = ?2",
        params![now, rel_path],
    )?;
    if changed == 0 {
        return Err(RetentionError::NotFound);
    }
    audit::append_audit_entry(
        conn,
        audit_key,
        now,
        actor,
        "delete_soft",
        Some(rel_path),
        "ok",
        None,
    )?;
    Ok(())
}

pub fn restore_from_trash(
    conn: &Connection,
    rel_path: &str,
    now: i64,
    actor: &str,
    audit_key: &[u8; 32],
) -> Result<(), RetentionError> {
    let changed = conn.execute(
        "UPDATE files SET state = 'dirty', deleted_at = NULL, updated_at = ?1 WHERE rel_path = ?2 AND deleted_at IS NOT NULL",
        params![now, rel_path],
    )?;
    if changed == 0 {
        return Err(RetentionError::NotFound);
    }
    audit::append_audit_entry(
        conn,
        audit_key,
        now,
        actor,
        "restored_version",
        Some(rel_path),
        "ok",
        Some("restored_from_trash"),
    )?;
    Ok(())
}

pub fn set_legal_hold(
    conn: &Connection,
    path_prefix: &str,
    hold: bool,
    now: i64,
    actor: &str,
    audit_key: &[u8; 32],
) -> Result<usize, RetentionError> {
    let flag = if hold { 1 } else { 0 };
    let normalized = path_prefix.trim().replace('\\', "/");
    let normalized = normalized.trim_matches('/').to_string();
    let updated = if normalized.is_empty() || normalized == "." {
        conn.execute(
            "UPDATE files SET legal_hold = ?1, updated_at = ?2",
            params![flag, now],
        )?
    } else {
        let escaped = normalized
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let pattern = format!("{escaped}/%");
        conn.execute(
            "UPDATE files SET legal_hold = ?1, updated_at = ?2 WHERE rel_path = ?3 OR rel_path LIKE ?4 ESCAPE '\\'",
            params![flag, now, normalized, pattern],
        )?
    };
    let event = if hold {
        "legal_hold_set"
    } else {
        "legal_hold_cleared"
    };
    audit::append_audit_entry(
        conn,
        audit_key,
        now,
        actor,
        event,
        Some(if normalized.is_empty() {
            "/"
        } else {
            &normalized
        }),
        "ok",
        Some(&format!("affected={updated}")),
    )?;
    Ok(updated)
}

pub fn list_versions(
    conn: &Connection,
    rel_path: &str,
) -> Result<Vec<FileVersionRow>, RetentionError> {
    let mut stmt = conn.prepare(
        "SELECT fv.id, COALESCE(fv.version, 1), fv.remote_id, fv.object_uuid, fv.plaintext_hash, COALESCE(fv.created_at, 0), fv.pruned_at
         FROM file_versions fv
         JOIN files f ON f.id = fv.file_id
         WHERE f.rel_path = ?1
         ORDER BY fv.version DESC",
    )?;
    let rows = stmt.query_map([rel_path], |row| {
        let version: i64 = row.get(1)?;
        Ok(FileVersionRow {
            id: row.get(0)?,
            version: version.max(1) as u64,
            remote_id: row.get(2)?,
            object_uuid: row.get(3)?,
            plaintext_hash: row.get(4)?,
            created_at: row.get(5)?,
            pruned_at: row.get(6)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(RetentionError::from)
}

pub async fn permanent_delete_file<D: DriveApi>(
    conn: &Connection,
    drive: &D,
    rel_path: &str,
    now: i64,
    actor: &str,
    audit_key: &[u8; 32],
) -> Result<(), RetentionError> {
    let (file_id, remote_id, legal_hold): (i64, Option<String>, i64) = conn
        .query_row(
            "SELECT id, remote_id, legal_hold FROM files WHERE rel_path = ?1",
            [rel_path],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|_| RetentionError::NotFound)?;

    if legal_hold != 0 {
        return Err(RetentionError::LegalHoldActive);
    }

    if let Some(rid) = remote_id.as_deref() {
        drive.trash(rid).await?;
    }
    let mut stmt = conn
        .prepare("SELECT remote_id FROM file_versions WHERE file_id = ?1 AND pruned_at IS NULL")?;
    let version_remotes: Vec<Option<String>> = stmt
        .query_map([file_id], |row| row.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for rid in version_remotes.into_iter().flatten() {
        drive.trash(&rid).await?;
    }

    conn.execute("DELETE FROM sync_queue WHERE file_id = ?1", [file_id])?;
    conn.execute("DELETE FROM file_versions WHERE file_id = ?1", [file_id])?;
    conn.execute("DELETE FROM files WHERE id = ?1", [file_id])?;

    audit::append_audit_entry(
        conn,
        audit_key,
        now,
        actor,
        "delete_purged",
        Some(rel_path),
        "ok",
        None,
    )?;
    Ok(())
}

pub async fn purge_expired_trash<D: DriveApi>(
    conn: &Connection,
    drive: &D,
    now: i64,
    actor: &str,
    audit_key: &[u8; 32],
) -> Result<usize, RetentionError> {
    let policy = get_retention_policy(conn, "default")?;
    let cutoff = now - policy.trash_days * 86_400;
    let mut stmt = conn.prepare(
        "SELECT rel_path FROM files WHERE deleted_at IS NOT NULL AND deleted_at <= ?1 AND legal_hold = 0",
    )?;
    let candidates: Vec<String> = stmt
        .query_map([cutoff], |row| row.get(0))?
        .collect::<Result<Vec<_>, _>>()?;

    let mut purged = 0usize;
    for rel_path in candidates {
        permanent_delete_file(conn, drive, &rel_path, now, actor, audit_key).await?;
        purged += 1;
    }
    Ok(purged)
}

#[derive(Debug, Clone)]
struct VersionCandidate {
    id: i64,
    file_id: i64,
    rel_path: String,
    legal_hold: bool,
    version: u64,
    created_at: i64,
    remote_id: Option<String>,
}

fn select_versions_to_prune(
    mut rows: Vec<VersionCandidate>,
    policy: &RetentionPolicy,
    now: i64,
) -> Vec<VersionCandidate> {
    rows.sort_by(|a, b| {
        a.file_id
            .cmp(&b.file_id)
            .then_with(|| b.version.cmp(&a.version))
            .then_with(|| b.created_at.cmp(&a.created_at))
    });
    let keep_versions = policy.keep_versions.max(1) as usize;
    let cutoff = now - policy.keep_days * 86_400;
    let mut selected = Vec::new();
    let mut current_file: Option<i64> = None;
    let mut rank = 0usize;
    for row in rows {
        if current_file != Some(row.file_id) {
            current_file = Some(row.file_id);
            rank = 0;
        }
        let index = rank;
        rank += 1;
        if row.legal_hold {
            continue;
        }
        if index >= keep_versions || row.created_at < cutoff {
            selected.push(row);
        }
    }
    selected
}

fn load_version_candidates(conn: &Connection) -> Result<Vec<VersionCandidate>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT fv.id, f.id, f.rel_path, f.legal_hold, COALESCE(fv.version, 1), COALESCE(fv.created_at, 0), fv.remote_id
         FROM file_versions fv
         JOIN files f ON f.id = fv.file_id
         WHERE fv.pruned_at IS NULL",
    )?;
    let rows = stmt.query_map([], |row| {
        let version: i64 = row.get(4)?;
        let legal_hold: i64 = row.get(3)?;
        Ok(VersionCandidate {
            id: row.get(0)?,
            file_id: row.get(1)?,
            rel_path: row.get(2)?,
            legal_hold: legal_hold != 0,
            version: version.max(1) as u64,
            created_at: row.get(5)?,
            remote_id: row.get(6)?,
        })
    })?;
    rows.collect()
}

/// Prunes version rows beyond `keep_versions` or older than `keep_days`,
/// trashing their Drive objects. Any file under legal hold is skipped.
pub async fn prune_expired_versions<D: DriveApi>(
    conn: &Connection,
    drive: &D,
    now: i64,
    actor: &str,
    audit_key: &[u8; 32],
) -> Result<usize, RetentionError> {
    let policy = get_retention_policy(conn, "default")?;
    let candidates = load_version_candidates(conn)?;
    let pruned = select_versions_to_prune(candidates, &policy, now);
    let mut count = 0usize;
    for row in pruned {
        if let Some(remote_id) = row.remote_id.as_deref() {
            drive.trash(remote_id).await?;
        }
        conn.execute(
            "UPDATE file_versions SET pruned_at = ?1 WHERE id = ?2",
            params![now, row.id],
        )?;
        audit::append_audit_entry(
            conn,
            audit_key,
            now,
            actor,
            "version_pruned",
            Some(&row.rel_path),
            "ok",
            Some(&format!("version={}", row.version)),
        )?;
        count += 1;
    }
    Ok(count)
}

/// Runs trash purge and version pruning for the background scheduler using the
/// managed `DbRuntime` (which never holds its connection lock across awaits).
pub async fn run_maintenance_once<D: DriveApi>(
    db: &DbRuntime,
    drive: &D,
    now: i64,
    actor: &str,
    audit_key: &[u8; 32],
) -> Result<MaintenanceReport, RetentionError> {
    let purged_files = purge_expired_trash_runtime(db, drive, now, actor, audit_key).await?;
    let pruned_versions = prune_expired_versions_runtime(db, drive, now, actor, audit_key).await?;
    Ok(MaintenanceReport {
        purged_files,
        pruned_versions,
    })
}

async fn purge_expired_trash_runtime<D: DriveApi>(
    db: &DbRuntime,
    drive: &D,
    now: i64,
    actor: &str,
    audit_key: &[u8; 32],
) -> Result<usize, RetentionError> {
    let candidates: Vec<String> = db
        .with_conn(|conn| {
            let policy = get_retention_policy(conn, "default")
                .map_err(|error| db::DbError::Integrity(error.to_string()))?;
            let cutoff = now - policy.trash_days * 86_400;
            let mut stmt = conn.prepare(
                "SELECT rel_path FROM files WHERE deleted_at IS NOT NULL AND deleted_at <= ?1 AND legal_hold = 0",
            )?;
            let rows = stmt.query_map([cutoff], |row| row.get(0))?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })
        .map_err(RetentionError::RuntimeDb)?;

    let mut purged = 0usize;
    for rel_path in candidates {
        let (file_id, remote_ids): (i64, Vec<String>) = db
            .with_conn(|conn| {
                let (file_id, remote_id): (i64, Option<String>) = conn.query_row(
                    "SELECT id, remote_id FROM files WHERE rel_path = ?1",
                    [&rel_path],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                let mut ids: Vec<String> = remote_id.into_iter().collect();
                let mut stmt = conn.prepare(
                    "SELECT remote_id FROM file_versions WHERE file_id = ?1 AND pruned_at IS NULL",
                )?;
                let version_ids = stmt
                    .query_map([file_id], |row| row.get::<_, Option<String>>(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                ids.extend(version_ids.into_iter().flatten());
                Ok((file_id, ids))
            })
            .map_err(RetentionError::RuntimeDb)?;
        for remote_id in remote_ids {
            drive.trash(&remote_id).await?;
        }
        db.with_conn(|conn| {
            conn.execute("DELETE FROM sync_queue WHERE file_id = ?1", [file_id])?;
            conn.execute("DELETE FROM file_versions WHERE file_id = ?1", [file_id])?;
            conn.execute("DELETE FROM files WHERE id = ?1", [file_id])?;
            audit::append_audit_entry(
                conn,
                audit_key,
                now,
                actor,
                "delete_purged",
                Some(&rel_path),
                "ok",
                None,
            )
            .map_err(|error| db::DbError::Integrity(error.to_string()))?;
            Ok(())
        })
        .map_err(RetentionError::RuntimeDb)?;
        purged += 1;
    }
    Ok(purged)
}

async fn prune_expired_versions_runtime<D: DriveApi>(
    db: &DbRuntime,
    drive: &D,
    now: i64,
    actor: &str,
    audit_key: &[u8; 32],
) -> Result<usize, RetentionError> {
    let candidates: Vec<VersionCandidate> = db
        .with_conn(|conn| {
            let policy = get_retention_policy(conn, "default")
                .map_err(|error| db::DbError::Integrity(error.to_string()))?;
            let candidates = load_version_candidates(conn)?;
            Ok(select_versions_to_prune(candidates, &policy, now))
        })
        .map_err(RetentionError::RuntimeDb)?;

    let mut count = 0usize;
    for row in candidates {
        if let Some(remote_id) = row.remote_id.as_deref() {
            drive.trash(remote_id).await?;
        }
        db.with_conn(|conn| {
            conn.execute(
                "UPDATE file_versions SET pruned_at = ?1 WHERE id = ?2",
                params![now, row.id],
            )?;
            audit::append_audit_entry(
                conn,
                audit_key,
                now,
                actor,
                "version_pruned",
                Some(&row.rel_path),
                "ok",
                Some(&format!("version={}", row.version)),
            )
            .map_err(|error| db::DbError::Integrity(error.to_string()))?;
            Ok(())
        })
        .map_err(RetentionError::RuntimeDb)?;
        count += 1;
    }
    Ok(count)
}

/// Runs `tick` immediately at startup and then every `interval` until
/// `max_ticks` invocations have completed. Returns the number of ticks run.
pub async fn run_scheduler_loop<F, Fut>(interval: Duration, max_ticks: usize, mut tick: F) -> usize
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut ticks = 0usize;
    while ticks < max_ticks {
        tick().await;
        ticks += 1;
        if ticks < max_ticks {
            tokio::time::sleep(interval).await;
        }
    }
    ticks
}

#[cfg(test)]
mod tests {
    use super::{
        permanent_delete_file, prune_expired_versions, purge_expired_trash, restore_from_trash,
        run_maintenance_once, run_scheduler_loop, set_legal_hold, set_retention_policy,
        soft_delete_file, RetentionError, RetentionPolicy,
    };
    use crate::db::{self, DbKeyStore, DbRuntime, UpsertTrackedFile};
    use crate::drive::{ChangesPage, DriveApi, DriveError, DriveObject, NewDriveFile};
    use async_trait::async_trait;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use zeroize::Zeroizing;

    const AUDIT_KEY: [u8; 32] = [0x77u8; 32];

    #[derive(Default)]
    struct MockTrashDrive(Mutex<Vec<String>>);

    #[async_trait]
    impl DriveApi for MockTrashDrive {
        async fn find_vault_folder(&self) -> Result<Option<DriveObject>, DriveError> {
            Ok(None)
        }
        async fn create(&self, _m: NewDriveFile) -> Result<DriveObject, DriveError> {
            Err(DriveError::InvalidResponse)
        }
        async fn upload_resumable(
            &self,
            _m: NewDriveFile,
            _c: Vec<u8>,
        ) -> Result<DriveObject, DriveError> {
            Err(DriveError::InvalidResponse)
        }
        async fn download(&self, _id: &str) -> Result<Vec<u8>, DriveError> {
            Err(DriveError::InvalidResponse)
        }
        async fn list_children(&self, _p: &str) -> Result<Vec<DriveObject>, DriveError> {
            Ok(vec![])
        }
        async fn get_start_page_token(&self) -> Result<String, DriveError> {
            Ok("1".to_string())
        }
        async fn list_changes(&self, _t: &str) -> Result<ChangesPage, DriveError> {
            Err(DriveError::InvalidResponse)
        }
        async fn find_by_op_id(
            &self,
            _p: &str,
            _o: &str,
        ) -> Result<Option<DriveObject>, DriveError> {
            Ok(None)
        }
        async fn trash(&self, file_id: &str) -> Result<(), DriveError> {
            self.0.lock().expect("trash").push(file_id.to_string());
            Ok(())
        }
    }

    struct TestKeyStore;
    impl DbKeyStore for TestKeyStore {
        fn load_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, db::DbError> {
            Ok(Some(Zeroizing::new([0x33u8; 32])))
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

    fn upsert_file(conn: &rusqlite::Connection, rel_path: &str, remote_id: &str) {
        db::upsert_tracked_file(
            conn,
            &UpsertTrackedFile {
                rel_path,
                remote_id: Some(remote_id),
                object_uuid: None,
                size: Some(10),
                mtime: Some(10),
                mtime_ns: None,
                base_hash: Some("h"),
                remote_md5: None,
                remote_rev: None,
                version: 1,
                state: "synced",
                deleted_at: None,
                updated_at: 10,
            },
        )
        .expect("upsert");
    }

    fn insert_version(
        conn: &rusqlite::Connection,
        rel_path: &str,
        version: i64,
        created_at: i64,
        remote_id: &str,
    ) {
        let file_id: i64 = conn
            .query_row(
                "SELECT id FROM files WHERE rel_path = ?1",
                [rel_path],
                |row| row.get(0),
            )
            .expect("file id");
        conn.execute(
            "INSERT INTO file_versions (file_id, version, remote_id, object_uuid, plaintext_hash, created_at)
             VALUES (?1, ?2, ?3, NULL, 'h', ?4)",
            rusqlite::params![file_id, version, remote_id, created_at],
        )
        .expect("insert version");
    }

    #[tokio::test]
    async fn legal_hold_blocks_purge_and_unheld_expired_trash_purges() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conn = db::open_or_create(&dir.path().join("ret.db"), &[0x33u8; 32]).expect("open");
        let drive = MockTrashDrive::default();

        upsert_file(&conn, "clients/held/contract.pdf", "r-held");
        upsert_file(&conn, "clients/old/note.txt", "r-old");

        set_legal_hold(&conn, "clients/held", true, 100, "admin", &AUDIT_KEY).expect("hold");
        soft_delete_file(&conn, "clients/held/contract.pdf", 100, "admin", &AUDIT_KEY)
            .expect("soft held");
        soft_delete_file(&conn, "clients/old/note.txt", 100, "admin", &AUDIT_KEY)
            .expect("soft old");

        let blocked = permanent_delete_file(
            &conn,
            &drive,
            "clients/held/contract.pdf",
            200,
            "admin",
            &AUDIT_KEY,
        )
        .await;
        assert!(matches!(blocked, Err(RetentionError::LegalHoldActive)));

        // Advance past 30 days
        let purged = purge_expired_trash(&conn, &drive, 100 + 31 * 86_400, "admin", &AUDIT_KEY)
            .await
            .expect("purge");
        assert_eq!(purged, 1);
        assert_eq!(drive.0.lock().expect("trashed").as_slice(), &["r-old"]);

        // Held file can still be restored from trash
        restore_from_trash(&conn, "clients/held/contract.pdf", 200, "admin", &AUDIT_KEY)
            .expect("restore");
    }

    #[test]
    fn legal_hold_prefix_escapes_like_wildcards_and_root_holds_all() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conn = db::open_or_create(&dir.path().join("ret.db"), &[0x35u8; 32]).expect("open");
        upsert_file(&conn, "clients/acme/contract.pdf", "r-acme");
        upsert_file(&conn, "clients/acme_hold/note.txt", "r-acme-hold");
        upsert_file(&conn, "clients/other/note.txt", "r-other");

        let held = set_legal_hold(&conn, "clients/acme_%", true, 100, "admin", &AUDIT_KEY)
            .expect("literal hold");
        assert_eq!(held, 0);

        let held = set_legal_hold(&conn, "clients/acme", true, 110, "admin", &AUDIT_KEY)
            .expect("folder hold");
        assert_eq!(held, 1);
        let acme_held: i64 = conn
            .query_row(
                "SELECT legal_hold FROM files WHERE rel_path = 'clients/acme/contract.pdf'",
                [],
                |row| row.get(0),
            )
            .expect("query acme");
        let acme_hold_held: i64 = conn
            .query_row(
                "SELECT legal_hold FROM files WHERE rel_path = 'clients/acme_hold/note.txt'",
                [],
                |row| row.get(0),
            )
            .expect("query acme hold");
        let other_held: i64 = conn
            .query_row(
                "SELECT legal_hold FROM files WHERE rel_path = 'clients/other/note.txt'",
                [],
                |row| row.get(0),
            )
            .expect("query other");
        assert_eq!((acme_held, acme_hold_held, other_held), (1, 0, 0));

        let all = set_legal_hold(&conn, "/", true, 120, "admin", &AUDIT_KEY).expect("root hold");
        assert_eq!(all, 3);
    }

    #[tokio::test]
    async fn version_pruning_respects_keep_versions_keep_days_and_legal_hold() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conn = db::open_or_create(&dir.path().join("ret.db"), &[0x34u8; 32]).expect("open");
        let drive = MockTrashDrive::default();
        let now = 10_000_000i64;

        upsert_file(&conn, "clients/active/doc.pdf", "r-main");
        upsert_file(&conn, "clients/held/doc.pdf", "r-held-main");
        for version in 1..=4 {
            insert_version(
                &conn,
                "clients/active/doc.pdf",
                version,
                now - 10,
                &format!("r-a-{version}"),
            );
            insert_version(
                &conn,
                "clients/held/doc.pdf",
                version,
                now - 10,
                &format!("r-h-{version}"),
            );
        }
        set_legal_hold(&conn, "clients/held", true, now, "admin", &AUDIT_KEY).expect("hold");
        set_retention_policy(
            &conn,
            &RetentionPolicy {
                scope: "default".to_string(),
                trash_days: 30,
                keep_versions: 2,
                keep_days: 90,
            },
            now,
            "admin",
            &AUDIT_KEY,
        )
        .expect("policy");

        let pruned = prune_expired_versions(&conn, &drive, now, "admin", &AUDIT_KEY)
            .await
            .expect("prune");
        assert_eq!(pruned, 2);
        let trashed = drive.0.lock().expect("trashed").clone();
        assert!(trashed.contains(&"r-a-1".to_string()));
        assert!(trashed.contains(&"r-a-2".to_string()));
        assert!(!trashed.iter().any(|id| id.starts_with("r-h-")));

        let active_pruned: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM file_versions fv JOIN files f ON f.id = fv.file_id WHERE f.rel_path = 'clients/active/doc.pdf' AND fv.pruned_at IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .expect("count");
        assert_eq!(active_pruned, 2);
        let held_pruned: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM file_versions fv JOIN files f ON f.id = fv.file_id WHERE f.rel_path = 'clients/held/doc.pdf' AND fv.pruned_at IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .expect("count");
        assert_eq!(held_pruned, 0);
    }

    #[tokio::test]
    async fn runtime_maintenance_runs_purge_and_version_pruning() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = DbRuntime::default();
        db.open_if_needed(&dir.path().join("ret.db"), &TestKeyStore)
            .expect("open");
        let drive = MockTrashDrive::default();
        let now = 10_000_000i64;

        db.with_conn(|conn| {
            upsert_file(conn, "old/note.txt", "r-old");
            insert_version(conn, "old/note.txt", 1, now - 100, "r-old-v1");
            insert_version(conn, "old/note.txt", 2, now - 90, "r-old-v2");
            insert_version(conn, "old/note.txt", 3, now - 80, "r-old-v3");
            set_retention_policy(
                conn,
                &RetentionPolicy {
                    scope: "default".to_string(),
                    trash_days: 30,
                    keep_versions: 1,
                    keep_days: 90,
                },
                now,
                "admin",
                &AUDIT_KEY,
            )
            .map_err(|error| db::DbError::Integrity(error.to_string()))?;
            soft_delete_file(conn, "old/note.txt", now - 31 * 86_400, "admin", &AUDIT_KEY)
                .map_err(|error| db::DbError::Integrity(error.to_string()))?;
            Ok(())
        })
        .expect("seed");

        let report = run_maintenance_once(&db, &drive, now, "admin", &AUDIT_KEY)
            .await
            .expect("maintenance");
        assert_eq!(report.purged_files, 1);
        assert_eq!(report.pruned_versions, 0);
        let trashed = drive.0.lock().expect("trashed").clone();
        assert!(trashed.contains(&"r-old".to_string()));
        assert!(trashed.contains(&"r-old-v1".to_string()));
    }

    #[tokio::test]
    async fn scheduler_runs_at_startup_and_on_timer() {
        let ticks = Arc::new(Mutex::new(0usize));
        let counter = Arc::clone(&ticks);
        let ran = run_scheduler_loop(Duration::from_millis(1), 3, move || {
            let counter = Arc::clone(&counter);
            async move {
                *counter.lock().expect("count") += 1;
            }
        })
        .await;
        assert_eq!(ran, 3);
        assert_eq!(*ticks.lock().expect("count"), 3);
    }
}
