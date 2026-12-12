//! Database connection, SQLCipher encryption, migrations, and queries.

use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::Connection;
use rusqlite_migration::{Migrations, M};
use std::path::Path;
use std::sync::Mutex;
use thiserror::Error;
use zeroize::Zeroizing;

const DB_KEY_SERVICE: &str = "com.murrey.vault-sync.db";
const DB_KEY_ACCOUNT: &str = "sqlcipher-key";

fn migrations() -> Migrations<'static> {
    Migrations::new(vec![M::up(
        "
CREATE TABLE IF NOT EXISTS files (
  id INTEGER PRIMARY KEY,
  rel_path TEXT NOT NULL UNIQUE,
  remote_id TEXT,
  object_uuid TEXT,
  local_key TEXT,
  size INTEGER,
  mtime INTEGER,
  base_hash TEXT,
  remote_md5 TEXT,
  remote_rev TEXT,
  version INTEGER NOT NULL DEFAULT 1,
  state TEXT NOT NULL,
  deleted_at INTEGER,
  legal_hold INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS file_versions (
  id INTEGER PRIMARY KEY,
  file_id INTEGER REFERENCES files(id),
  version INTEGER,
  remote_id TEXT,
  object_uuid TEXT,
  plaintext_hash TEXT,
  created_at INTEGER,
  pruned_at INTEGER
);
CREATE TABLE IF NOT EXISTS sync_queue (
  id INTEGER PRIMARY KEY,
  file_id INTEGER REFERENCES files(id),
  op TEXT NOT NULL,
  op_id TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt INTEGER,
  last_error TEXT,
  upload_url TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  actor TEXT,
  event TEXT NOT NULL,
  object_ref TEXT,
  result TEXT,
  details TEXT,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS retention_policy (
  scope TEXT PRIMARY KEY,
  trash_days INTEGER,
  keep_versions INTEGER,
  keep_days INTEGER
);
CREATE TABLE IF NOT EXISTS sync_state (
  key TEXT PRIMARY KEY,
  value TEXT
);
",
    )])
}

#[derive(Debug, Error)]
pub enum DbError {
    #[error("database open failed: {0}")]
    Open(#[from] rusqlite::Error),
    #[error("database migration failed: {0}")]
    Migrate(#[from] rusqlite_migration::Error),
    #[error("database key storage failed: {0}")]
    KeyStorage(String),
    #[error("database integrity check failed: {0}")]
    Integrity(String),
    #[error("database state lock is unavailable")]
    LockUnavailable,
    #[error("database path has no parent directory")]
    InvalidPath,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    pub rel_path: String,
    pub state: String,
    pub version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedFile {
    pub id: i64,
    pub rel_path: String,
    pub remote_id: Option<String>,
    pub object_uuid: Option<String>,
    pub size: Option<i64>,
    pub mtime: Option<i64>,
    pub base_hash: Option<String>,
    pub remote_md5: Option<String>,
    pub remote_rev: Option<String>,
    pub version: u64,
    pub state: String,
    pub deleted_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueItem {
    pub id: i64,
    pub file_id: Option<i64>,
    pub op: String,
    pub op_id: String,
    pub status: String,
    pub attempts: u32,
    pub next_attempt: Option<i64>,
    pub last_error: Option<String>,
    pub upload_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncStatusRecord {
    pub state: String,
    pub pending_changes: u64,
    pub last_sync_at: Option<i64>,
}

pub trait DbKeyStore: Send + Sync {
    fn load_or_create_key(&self) -> Result<Zeroizing<[u8; 32]>, DbError>;
}

pub struct CredentialManagerDbKeyStore;

impl CredentialManagerDbKeyStore {
    fn entry() -> Result<keyring::Entry, DbError> {
        keyring::Entry::new(DB_KEY_SERVICE, DB_KEY_ACCOUNT)
            .map_err(|error| DbError::KeyStorage(error.to_string()))
    }
}

impl DbKeyStore for CredentialManagerDbKeyStore {
    fn load_or_create_key(&self) -> Result<Zeroizing<[u8; 32]>, DbError> {
        let entry = Self::entry()?;
        match entry.get_password() {
            Ok(hex_key) => decode_hex_key(&Zeroizing::new(hex_key)),
            Err(keyring::Error::NoEntry) => {
                let mut raw = Zeroizing::new([0u8; 32]);
                OsRng.fill_bytes(raw.as_mut());
                let hex = encode_hex_key(&raw);
                entry
                    .set_password(&hex)
                    .map_err(|error| DbError::KeyStorage(error.to_string()))?;
                Ok(raw)
            }
            Err(error) => Err(DbError::KeyStorage(error.to_string())),
        }
    }
}

#[derive(Default)]
pub struct DbRuntime(Mutex<Option<Connection>>);

impl DbRuntime {
    pub fn open_if_needed(&self, path: &Path, key_store: &dyn DbKeyStore) -> Result<(), DbError> {
        let mut guard = self.0.lock().map_err(|_| DbError::LockUnavailable)?;
        if guard.is_some() {
            return Ok(());
        }
        let key = key_store.load_or_create_key()?;
        let conn = open_or_create(path, &key)?;
        *guard = Some(conn);
        Ok(())
    }

    pub fn sync_status(&self) -> Result<SyncStatusRecord, DbError> {
        let guard = self.0.lock().map_err(|_| DbError::LockUnavailable)?;
        let conn = guard.as_ref().ok_or(DbError::LockUnavailable)?;
        query_sync_status(conn)
    }

    pub fn list_files(&self) -> Result<Vec<FileRecord>, DbError> {
        let guard = self.0.lock().map_err(|_| DbError::LockUnavailable)?;
        let conn = guard.as_ref().ok_or(DbError::LockUnavailable)?;
        query_files(conn)
    }

    pub fn with_conn<F, R>(&self, f: F) -> Result<R, DbError>
    where
        F: FnOnce(&Connection) -> Result<R, DbError>,
    {
        let guard = self.0.lock().map_err(|_| DbError::LockUnavailable)?;
        let conn = guard.as_ref().ok_or(DbError::LockUnavailable)?;
        f(conn)
    }
}

pub fn open_or_create(path: &Path, key: &[u8; 32]) -> Result<Connection, DbError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut conn = Connection::open(path)?;
    apply_sqlcipher_key(&conn, key)?;
    apply_pragmas(&conn)?;
    verify_integrity(&conn)?;
    migrations().to_latest(&mut conn)?;
    Ok(conn)
}

pub fn verify_integrity(conn: &Connection) -> Result<(), DbError> {
    let result: String = conn.query_row("PRAGMA integrity_check;", [], |row| row.get(0))?;
    if result.eq_ignore_ascii_case("ok") {
        Ok(())
    } else {
        Err(DbError::Integrity(result))
    }
}

/// Exports a consistent SQLite snapshot to `dest_path` using `VACUUM INTO`.
pub fn vacuum_into_snapshot(conn: &Connection, dest_path: &Path) -> Result<(), DbError> {
    if dest_path.exists() {
        std::fs::remove_file(dest_path)?;
    }
    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let escaped = dest_path.to_string_lossy().replace('\'', "''");
    conn.execute_batch(&format!("VACUUM INTO '{escaped}';"))?;
    Ok(())
}

pub fn query_sync_status(conn: &Connection) -> Result<SyncStatusRecord, DbError> {
    let pending_files: i64 = conn.query_row(
        "SELECT COUNT(*) FROM files WHERE state IN ('dirty', 'conflict', 'error')",
        [],
        |row| row.get(0),
    )?;
    let pending_queue: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sync_queue WHERE status IN ('pending', 'in_progress')",
        [],
        |row| row.get(0),
    )?;
    let last_sync_at: Option<String> = conn
        .query_row(
            "SELECT value FROM sync_state WHERE key = 'last_sync_at'",
            [],
            |row| row.get(0),
        )
        .ok();
    let parsed_last_sync = last_sync_at.and_then(|v| v.parse::<i64>().ok());
    let pending_changes = pending_files.max(pending_queue).max(0) as u64;
    let state = if pending_changes > 0 {
        "pending".to_string()
    } else {
        "idle".to_string()
    };

    Ok(SyncStatusRecord {
        state,
        pending_changes,
        last_sync_at: parsed_last_sync,
    })
}

pub fn query_files(conn: &Connection) -> Result<Vec<FileRecord>, DbError> {
    let mut stmt = conn.prepare(
        "SELECT rel_path, state, version FROM files WHERE deleted_at IS NULL ORDER BY rel_path ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        let version: i64 = row.get(2)?;
        Ok(FileRecord {
            rel_path: row.get(0)?,
            state: row.get(1)?,
            version: version.max(0) as u64,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
}

pub fn list_tracked_files(conn: &Connection) -> Result<Vec<TrackedFile>, DbError> {
    let mut stmt = conn.prepare(
        "SELECT id, rel_path, remote_id, object_uuid, size, mtime, base_hash, remote_md5, remote_rev, version, state, deleted_at FROM files ORDER BY rel_path ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        let version: i64 = row.get(9)?;
        Ok(TrackedFile {
            id: row.get(0)?,
            rel_path: row.get(1)?,
            remote_id: row.get(2)?,
            object_uuid: row.get(3)?,
            size: row.get(4)?,
            mtime: row.get(5)?,
            base_hash: row.get(6)?,
            remote_md5: row.get(7)?,
            remote_rev: row.get(8)?,
            version: version.max(0) as u64,
            state: row.get(10)?,
            deleted_at: row.get(11)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
}

pub struct UpsertTrackedFile<'a> {
    pub rel_path: &'a str,
    pub remote_id: Option<&'a str>,
    pub object_uuid: Option<&'a str>,
    pub size: Option<i64>,
    pub mtime: Option<i64>,
    pub base_hash: Option<&'a str>,
    pub remote_md5: Option<&'a str>,
    pub remote_rev: Option<&'a str>,
    pub version: u64,
    pub state: &'a str,
    pub deleted_at: Option<i64>,
    pub updated_at: i64,
}

pub fn upsert_tracked_file(
    conn: &Connection,
    file: &UpsertTrackedFile<'_>,
) -> Result<i64, DbError> {
    conn.execute(
        "INSERT INTO files (rel_path, remote_id, object_uuid, size, mtime, base_hash, remote_md5, remote_rev, version, state, deleted_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT(rel_path) DO UPDATE SET
           remote_id = excluded.remote_id,
           object_uuid = excluded.object_uuid,
           size = excluded.size,
           mtime = excluded.mtime,
           base_hash = excluded.base_hash,
           remote_md5 = excluded.remote_md5,
           remote_rev = excluded.remote_rev,
           version = excluded.version,
           state = excluded.state,
           deleted_at = excluded.deleted_at,
           updated_at = excluded.updated_at",
        rusqlite::params![
            file.rel_path,
            file.remote_id,
            file.object_uuid,
            file.size,
            file.mtime,
            file.base_hash,
            file.remote_md5,
            file.remote_rev,
            file.version as i64,
            file.state,
            file.deleted_at,
            file.updated_at
        ],
    )?;
    let id: i64 = conn.query_row(
        "SELECT id FROM files WHERE rel_path = ?1",
        [file.rel_path],
        |row| row.get(0),
    )?;
    Ok(id)
}

pub fn delete_tracked_file(conn: &Connection, rel_path: &str) -> Result<(), DbError> {
    conn.execute(
        "DELETE FROM sync_queue WHERE file_id IN (SELECT id FROM files WHERE rel_path = ?1)",
        [rel_path],
    )?;
    conn.execute("DELETE FROM files WHERE rel_path = ?1", [rel_path])?;
    Ok(())
}

pub fn reset_in_progress_queue(conn: &Connection) -> Result<usize, DbError> {
    let changed = conn.execute(
        "UPDATE sync_queue SET status = 'pending' WHERE status = 'in_progress'",
        [],
    )?;
    Ok(changed)
}

pub fn enqueue_sync_op(
    conn: &Connection,
    file_id: Option<i64>,
    op: &str,
    op_id: &str,
    upload_url: Option<&str>,
) -> Result<i64, DbError> {
    conn.execute(
        "INSERT OR IGNORE INTO sync_queue (file_id, op, op_id, status, attempts, upload_url) VALUES (?1, ?2, ?3, 'pending', 0, ?4)",
        rusqlite::params![file_id, op, op_id, upload_url],
    )?;
    let id: i64 = conn.query_row(
        "SELECT id FROM sync_queue WHERE op_id = ?1",
        [op_id],
        |row| row.get(0),
    )?;
    Ok(id)
}

pub fn list_pending_queue(conn: &Connection, now: i64) -> Result<Vec<QueueItem>, DbError> {
    let mut stmt = conn.prepare(
        "SELECT id, file_id, op, op_id, status, attempts, next_attempt, last_error, upload_url
         FROM sync_queue
         WHERE status = 'pending' AND (next_attempt IS NULL OR next_attempt <= ?1)
         ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([now], map_queue_item)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
}

pub fn list_dead_letter_queue(conn: &Connection) -> Result<Vec<QueueItem>, DbError> {
    let mut stmt = conn.prepare(
        "SELECT id, file_id, op, op_id, status, attempts, next_attempt, last_error, upload_url
         FROM sync_queue
         WHERE status = 'dead_letter'
         ORDER BY id DESC",
    )?;
    let rows = stmt.query_map([], map_queue_item)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
}

pub fn set_queue_status(
    conn: &Connection,
    id: i64,
    status: &str,
    attempts: u32,
    next_attempt: Option<i64>,
    last_error: Option<&str>,
    upload_url: Option<&str>,
) -> Result<(), DbError> {
    conn.execute(
        "UPDATE sync_queue SET status = ?1, attempts = ?2, next_attempt = ?3, last_error = ?4, upload_url = ?5 WHERE id = ?6",
        rusqlite::params![status, attempts as i64, next_attempt, last_error, upload_url, id],
    )?;
    Ok(())
}

pub fn get_sync_state(conn: &Connection, key: &str) -> Result<Option<String>, DbError> {
    match conn.query_row("SELECT value FROM sync_state WHERE key = ?1", [key], |row| row.get(0)) {
        Ok(value) => Ok(Some(value)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(error) => Err(DbError::Open(error)),
    }
}

pub fn set_sync_state(conn: &Connection, key: &str, value: &str) -> Result<(), DbError> {
    conn.execute(
        "INSERT INTO sync_state (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [key, value],
    )?;
    Ok(())
}

fn map_queue_item(row: &rusqlite::Row<'_>) -> Result<QueueItem, rusqlite::Error> {
    let attempts: i64 = row.get(5)?;
    Ok(QueueItem {
        id: row.get(0)?,
        file_id: row.get(1)?,
        op: row.get(2)?,
        op_id: row.get(3)?,
        status: row.get(4)?,
        attempts: attempts.max(0) as u32,
        next_attempt: row.get(6)?,
        last_error: row.get(7)?,
        upload_url: row.get(8)?,
    })
}

fn apply_sqlcipher_key(conn: &Connection, key: &[u8; 32]) -> Result<(), DbError> {
    let hex = encode_hex_key(key);
    let pragma = Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", hex.as_str()));
    conn.execute_batch(&pragma)?;
    let cipher_version: String = conn.query_row("PRAGMA cipher_version;", [], |row| row.get(0))?;
    if cipher_version.trim().is_empty() {
        return Err(DbError::Integrity("SQLCipher is not active".to_string()));
    }
    Ok(())
}

fn apply_pragmas(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    Ok(())
}

fn encode_hex_key(key: &[u8; 32]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(64));
    for byte in key {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn decode_hex_key(hex: &str) -> Result<Zeroizing<[u8; 32]>, DbError> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(DbError::KeyStorage(
            "stored SQLCipher key has invalid length".to_string(),
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for (idx, chunk) in trimmed.as_bytes().chunks_exact(2).enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| DbError::KeyStorage("stored SQLCipher key is not UTF-8".to_string()))?;
        out[idx] = u8::from_str_radix(s, 16)
            .map_err(|_| DbError::KeyStorage("stored SQLCipher key is not hex".to_string()))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{open_or_create, query_files, query_sync_status, DbKeyStore, DbRuntime};
    use zeroize::Zeroizing;

    struct StaticKeyStore([u8; 32]);

    impl DbKeyStore for StaticKeyStore {
        fn load_or_create_key(&self) -> Result<Zeroizing<[u8; 32]>, super::DbError> {
            Ok(Zeroizing::new(self.0))
        }
    }

    #[test]
    fn sqlcipher_encrypts_database_and_rejects_wrong_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("vault.db");
        let key_a = [0x11u8; 32];
        let key_b = [0x22u8; 32];

        {
            let conn = open_or_create(&db_path, &key_a).expect("open db with key A");
            conn.execute(
                "INSERT INTO files (rel_path, version, state, updated_at) VALUES (?1, 2, 'dirty', 100)",
                ["clients/acme.pdf"],
            )
            .expect("insert file row");
        }

        let raw_bytes = std::fs::read(&db_path).expect("read db file");
        assert!(!raw_bytes.starts_with(b"SQLite format 3"));
        assert!(open_or_create(&db_path, &key_b).is_err());

        let reopened = open_or_create(&db_path, &key_a).expect("reopen with key A");
        let files = query_files(&reopened).expect("query files");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].rel_path, "clients/acme.pdf");
        assert_eq!(files[0].version, 2);

        let status = query_sync_status(&reopened).expect("query status");
        assert_eq!(status.state, "pending");
        assert_eq!(status.pending_changes, 1);
    }

    #[test]
    fn db_runtime_opens_once_and_queries_empty_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("nested").join("vault.db");
        let runtime = DbRuntime::default();
        let store = StaticKeyStore([0xABu8; 32]);

        runtime.open_if_needed(&db_path, &store).expect("open");
        let status = runtime.sync_status().expect("status");
        assert_eq!(status.state, "idle");
        assert_eq!(status.pending_changes, 0);
        assert!(runtime.list_files().expect("list").is_empty());
    }
}
