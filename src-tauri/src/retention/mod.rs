//! Retention policy, soft-delete trash, version history, and legal hold.

use crate::audit;
use crate::drive::DriveApi;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DEFAULT_TRASH_DAYS: i64 = 30;
pub const DEFAULT_KEEP_VERSIONS: i64 = 10;
pub const DEFAULT_KEEP_DAYS: i64 = 90;

#[derive(Debug, Error)]
pub enum RetentionError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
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

pub fn set_retention_policy(
    conn: &Connection,
    policy: &RetentionPolicy,
    now: i64,
    actor: &str,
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

pub fn get_retention_policy(conn: &Connection, scope: &str) -> Result<RetentionPolicy, RetentionError> {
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
) -> Result<(), RetentionError> {
    let changed = conn.execute(
        "UPDATE files SET state = 'deleted', deleted_at = ?1, updated_at = ?1 WHERE rel_path = ?2",
        params![now, rel_path],
    )?;
    if changed == 0 {
        return Err(RetentionError::NotFound);
    }
    audit::append_audit_entry(conn, now, actor, "delete_soft", Some(rel_path), "ok", None)?;
    Ok(())
}

pub fn restore_from_trash(
    conn: &Connection,
    rel_path: &str,
    now: i64,
    actor: &str,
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
) -> Result<usize, RetentionError> {
    let pattern = if path_prefix.ends_with('/') {
        format!("{path_prefix}%")
    } else {
        format!("{path_prefix}/%")
    };
    let flag = if hold { 1 } else { 0 };
    let updated = conn.execute(
        "UPDATE files SET legal_hold = ?1, updated_at = ?2 WHERE rel_path = ?3 OR rel_path LIKE ?4",
        params![flag, now, path_prefix, pattern],
    )?;
    let event = if hold {
        "legal_hold_set"
    } else {
        "legal_hold_cleared"
    };
    audit::append_audit_entry(
        conn,
        now,
        actor,
        event,
        Some(path_prefix),
        "ok",
        Some(&format!("affected={updated}")),
    )?;
    Ok(updated)
}

pub fn list_versions(conn: &Connection, rel_path: &str) -> Result<Vec<FileVersionRow>, RetentionError> {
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
    rows.collect::<Result<Vec<_>, _>>().map_err(RetentionError::from)
}

pub async fn permanent_delete_file<D: DriveApi>(
    conn: &Connection,
    drive: &D,
    rel_path: &str,
    now: i64,
    actor: &str,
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
    let mut stmt = conn.prepare("SELECT remote_id FROM file_versions WHERE file_id = ?1")?;
    let version_remotes: Vec<Option<String>> = stmt
        .query_map([file_id], |row| row.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for rid in version_remotes.into_iter().flatten() {
        drive.trash(&rid).await?;
    }

    conn.execute("DELETE FROM sync_queue WHERE file_id = ?1", [file_id])?;
    conn.execute("DELETE FROM file_versions WHERE file_id = ?1", [file_id])?;
    conn.execute("DELETE FROM files WHERE id = ?1", [file_id])?;

    audit::append_audit_entry(conn, now, actor, "delete_purged", Some(rel_path), "ok", None)?;
    Ok(())
}

pub async fn purge_expired_trash<D: DriveApi>(
    conn: &Connection,
    drive: &D,
    now: i64,
    actor: &str,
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
        permanent_delete_file(conn, drive, &rel_path, now, actor).await?;
        purged += 1;
    }
    Ok(purged)
}

#[cfg(test)]
mod tests {
    use super::{
        permanent_delete_file, purge_expired_trash, restore_from_trash, set_legal_hold,
        soft_delete_file, RetentionError,
    };
    use crate::db::{self, UpsertTrackedFile};
    use crate::drive::{ChangesPage, DriveApi, DriveError, DriveObject, NewDriveFile};
    use async_trait::async_trait;
    use std::sync::Mutex;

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
        async fn upload_resumable(&self, _m: NewDriveFile, _c: Vec<u8>) -> Result<DriveObject, DriveError> {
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
        async fn find_by_op_id(&self, _p: &str, _o: &str) -> Result<Option<DriveObject>, DriveError> {
            Ok(None)
        }
        async fn trash(&self, file_id: &str) -> Result<(), DriveError> {
            self.0.lock().expect("trash").push(file_id.to_string());
            Ok(())
        }
    }

    #[tokio::test]
    async fn legal_hold_blocks_purge_and_unheld_expired_trash_purges() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conn = db::open_or_create(&dir.path().join("ret.db"), &[0x33u8; 32]).expect("open");
        let drive = MockTrashDrive::default();

        db::upsert_tracked_file(
            &conn,
            &UpsertTrackedFile {
                rel_path: "clients/held/contract.pdf",
                remote_id: Some("r-held"),
                object_uuid: None,
                size: Some(10),
                mtime: Some(10),
                base_hash: Some("h1"),
                remote_md5: None,
                remote_rev: None,
                version: 1,
                state: "synced",
                deleted_at: None,
                updated_at: 10,
            },
        )
        .expect("held");
        db::upsert_tracked_file(
            &conn,
            &UpsertTrackedFile {
                rel_path: "clients/old/note.txt",
                remote_id: Some("r-old"),
                object_uuid: None,
                size: Some(10),
                mtime: Some(10),
                base_hash: Some("h2"),
                remote_md5: None,
                remote_rev: None,
                version: 1,
                state: "synced",
                deleted_at: None,
                updated_at: 10,
            },
        )
        .expect("old");

        set_legal_hold(&conn, "clients/held", true, 100, "admin").expect("hold");
        soft_delete_file(&conn, "clients/held/contract.pdf", 100, "admin").expect("soft held");
        soft_delete_file(&conn, "clients/old/note.txt", 100, "admin").expect("soft old");

        let blocked = permanent_delete_file(&conn, &drive, "clients/held/contract.pdf", 200, "admin").await;
        assert!(matches!(blocked, Err(RetentionError::LegalHoldActive)));

        // Advance past 30 days
        let purged = purge_expired_trash(&conn, &drive, 100 + 31 * 86_400, "admin")
            .await
            .expect("purge");
        assert_eq!(purged, 1);
        assert_eq!(drive.0.lock().expect("trashed").as_slice(), &["r-old"]);

        // Held file can still be restored from trash
        restore_from_trash(&conn, "clients/held/contract.pdf", 200, "admin").expect("restore");
    }
}
