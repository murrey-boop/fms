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
