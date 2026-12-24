//! Database connection, SQLCipher encryption, migrations, and queries.

use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::Connection;
use rusqlite_migration::{Migrations, M};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use zeroize::Zeroizing;

const DB_KEY_SERVICE: &str = "com.murrey.vault-sync.db";
const DB_KEY_ACCOUNT: &str = "sqlcipher-key";

fn migrations() -> Migrations<'static> {
    Migrations::new(vec![
        M::up(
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
        ),
        M::up("ALTER TABLE audit_log ADD COLUMN chain_version INTEGER NOT NULL DEFAULT 1;"),
        M::up("ALTER TABLE files ADD COLUMN local_file_id TEXT;"),
        M::up("ALTER TABLE files ADD COLUMN mtime_ns INTEGER;"),
    ])
}

#[derive(Debug, Error)]
pub enum DbError {
    #[error("database open failed: {0}")]
    Open(#[from] rusqlite::Error),
    #[error("database migration failed: {0}")]
    Migrate(#[from] rusqlite_migration::Error),
    #[error("database key storage failed: {0}")]
    KeyStorage(String),
    #[error("database encryption key is missing for an existing database")]
    KeyMissing,
    #[error("database integrity check failed: {0}")]
    Integrity(String),
    #[error("database state lock is unavailable")]
    LockUnavailable,
    #[error("database path has no parent directory")]
    InvalidPath,
    #[error("database could not be opened: {0}")]
    CachedOpenFailure(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    pub rel_path: String,
    pub state: String,
    pub version: u64,
    pub size: Option<i64>,
    pub legal_hold: bool,
    pub deleted_at: Option<i64>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedFile {
    pub id: i64,
    pub rel_path: String,
    pub remote_id: Option<String>,
    pub object_uuid: Option<String>,
    pub local_file_id: Option<String>,
    pub size: Option<i64>,
    pub mtime: Option<i64>,
    pub mtime_ns: Option<i64>,
    pub base_hash: Option<String>,
    pub remote_md5: Option<String>,
    pub remote_rev: Option<String>,
    pub version: u64,
    pub state: String,
    pub deleted_at: Option<i64>,
    pub legal_hold: bool,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbOpenState {
    Unopened,
    Ready,
    Fresh,
    KeyMissing,
    WrongKey,
    NotEncrypted,
    Corrupt,
    SecureStorageUnavailable,
    OpenFailed,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DbOpenStatus {
    pub state: DbOpenState,
    pub detail: Option<String>,
}

pub trait DbKeyStore: Send + Sync {
    fn load_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, DbError>;
    fn store_key(&self, key: &[u8; 32]) -> Result<(), DbError>;
    fn delete_key(&self) -> Result<(), DbError>;
    fn self_test(&self) -> Result<(), DbError>;
    fn backend_name(&self) -> &'static str;
}

pub struct CredentialManagerDbKeyStore;

impl CredentialManagerDbKeyStore {
    fn entry() -> Result<keyring::Entry, DbError> {
        keyring::Entry::new(DB_KEY_SERVICE, DB_KEY_ACCOUNT)
            .map_err(|error| DbError::KeyStorage(error.to_string()))
    }
}

impl DbKeyStore for CredentialManagerDbKeyStore {
    fn load_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, DbError> {
        let entry = Self::entry()?;
        match entry.get_password() {
            Ok(hex_key) => decode_hex_key(&Zeroizing::new(hex_key)).map(Some),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(DbError::KeyStorage(error.to_string())),
        }
    }

    fn store_key(&self, key: &[u8; 32]) -> Result<(), DbError> {
        let hex = encode_hex_key(key);
        Self::entry()?
            .set_password(&hex)
            .map_err(|error| DbError::KeyStorage(error.to_string()))
    }

    fn delete_key(&self) -> Result<(), DbError> {
        match Self::entry()?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(DbError::KeyStorage(error.to_string())),
        }
    }

    fn self_test(&self) -> Result<(), DbError> {
        let account = format!("db-storage-probe-{}", uuid::Uuid::new_v4());
        let entry = keyring::Entry::new(DB_KEY_SERVICE, &account)
            .map_err(|error| DbError::KeyStorage(error.to_string()))?;
        let mut probe = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(probe.as_mut());
        let secret = encode_hex_key(&probe);
        entry
            .set_password(&secret)
            .map_err(|error| DbError::KeyStorage(error.to_string()))?;
        let read_result = entry
            .get_password()
            .map_err(|error| DbError::KeyStorage(error.to_string()));
        let delete_result = entry
            .delete_credential()
            .or_else(|error| match error {
                keyring::Error::NoEntry => Ok(()),
                error => Err(error),
            })
            .map_err(|error| DbError::KeyStorage(error.to_string()));
        let read_back = Zeroizing::new(read_result?);
        delete_result?;
        if read_back.as_str() != secret.as_str() {
            return Err(DbError::KeyStorage(
                "secure storage probe did not round-trip".to_string(),
            ));
        }
        Ok(())
    }

    fn backend_name(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        {
            "Linux Secret Service"
        }
        #[cfg(target_os = "windows")]
        {
            "Windows Credential Store"
        }
        #[cfg(target_os = "macos")]
        {
            "macOS Keychain"
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            "platform keyring"
        }
    }
}

#[derive(Default)]
struct DbRuntimeInner {
    conn: Option<Connection>,
    status: DbOpenStatus,
}

impl Default for DbOpenStatus {
    fn default() -> Self {
        Self {
            state: DbOpenState::Unopened,
            detail: None,
        }
    }
}

#[derive(Default)]
pub struct DbRuntime(Mutex<DbRuntimeInner>);

impl DbRuntime {
    pub fn open_if_needed(&self, path: &Path, key_store: &dyn DbKeyStore) -> Result<(), DbError> {
        let mut guard = self.0.lock().map_err(|_| DbError::LockUnavailable)?;
        if guard.conn.is_some() {
            return Ok(());
        }
        if guard.status.state != DbOpenState::Unopened {
            return Err(DbError::CachedOpenFailure(
                guard
                    .status
                    .detail
                    .clone()
                    .unwrap_or_else(|| state_message(guard.status.state).to_string()),
            ));
        }

        match open_database(path, key_store) {
            Ok((conn, state)) => {
                guard.conn = Some(conn);
                guard.status = DbOpenStatus {
                    state,
                    detail: None,
                };
                Ok(())
            }
            Err((state, detail)) => {
                guard.status = DbOpenStatus {
                    state,
                    detail: Some(detail.clone()),
                };
                Err(DbError::CachedOpenFailure(detail))
            }
        }
    }

    pub fn status(&self) -> Result<DbOpenStatus, DbError> {
        let guard = self.0.lock().map_err(|_| DbError::LockUnavailable)?;
        Ok(guard.status.clone())
    }

    /// Closes the connection and removes the cached database key from secure
    /// storage (used by kiosk/shared-PC mode). The encrypted database file is
    /// left untouched and will report `KeyMissing` until restored or re-keyed.
    pub fn forget_key_and_close(&self, key_store: &dyn DbKeyStore) -> Result<(), DbError> {
        {
            let mut guard = self.0.lock().map_err(|_| DbError::LockUnavailable)?;
            guard.conn = None;
            guard.status = DbOpenStatus::default();
        }
        key_store.delete_key()
    }

    pub fn retry_open(&self, path: &Path, key_store: &dyn DbKeyStore) -> Result<(), DbError> {
        {
            let mut guard = self.0.lock().map_err(|_| DbError::LockUnavailable)?;
            if guard.conn.is_some() {
                return Ok(());
            }
            guard.status = DbOpenStatus::default();
        }
        self.open_if_needed(path, key_store)
    }

    pub fn move_aside_and_start_fresh(
        &self,
        path: &Path,
        key_store: &dyn DbKeyStore,
    ) -> Result<PathBuf, DbError> {
        {
            let guard = self.0.lock().map_err(|_| DbError::LockUnavailable)?;
            if guard.conn.is_some()
                || !matches!(
                    guard.status.state,
                    DbOpenState::KeyMissing
                        | DbOpenState::WrongKey
                        | DbOpenState::NotEncrypted
                        | DbOpenState::Corrupt
                        | DbOpenState::OpenFailed
                )
            {
                return Err(DbError::CachedOpenFailure(
                    "database is not in a recoverable failed state".to_string(),
                ));
            }
        }

        let backup_path = self
            .archive_database_for_restore(path)?
            .ok_or_else(|| DbError::CachedOpenFailure("database file is missing".to_string()))?;
        self.open_if_needed(path, key_store)?;
        Ok(backup_path)
    }

    pub fn archive_database_for_restore(&self, path: &Path) -> Result<Option<PathBuf>, DbError> {
        {
            let mut guard = self.0.lock().map_err(|_| DbError::LockUnavailable)?;
            guard.conn = None;
            guard.status = DbOpenStatus::default();
        }
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let mut backup_name = path
            .file_name()
            .unwrap_or_else(|| std::ffi::OsStr::new("vault.db"))
            .to_os_string();
        backup_name.push(format!(".damaged-{suffix}"));
        let backup_path = path.with_file_name(backup_name);
        if !path.exists() {
            return Ok(None);
        }
        for sidecar in ["-wal", "-shm"] {
            let mut sidecar_name = path.as_os_str().to_os_string();
            sidecar_name.push(sidecar);
            let sidecar_path = PathBuf::from(sidecar_name);
            if sidecar_path.exists() {
                let mut backup_sidecar_name = backup_path.as_os_str().to_os_string();
                backup_sidecar_name.push(sidecar);
                let backup_sidecar = PathBuf::from(backup_sidecar_name);
                std::fs::rename(sidecar_path, backup_sidecar)?;
            }
        }
        std::fs::rename(path, &backup_path)?;
        {
            let mut guard = self.0.lock().map_err(|_| DbError::LockUnavailable)?;
            guard.status = DbOpenStatus::default();
        }
        Ok(Some(backup_path))
    }

    pub fn sync_status(&self) -> Result<SyncStatusRecord, DbError> {
        let guard = self.0.lock().map_err(|_| DbError::LockUnavailable)?;
        let conn = guard.conn.as_ref().ok_or(DbError::LockUnavailable)?;
        query_sync_status(conn)
    }

    pub fn list_files(&self) -> Result<Vec<FileRecord>, DbError> {
        let guard = self.0.lock().map_err(|_| DbError::LockUnavailable)?;
        let conn = guard.conn.as_ref().ok_or(DbError::LockUnavailable)?;
        query_files(conn)
    }

    pub fn list_trash_files(&self) -> Result<Vec<FileRecord>, DbError> {
        let guard = self.0.lock().map_err(|_| DbError::LockUnavailable)?;
        let conn = guard.conn.as_ref().ok_or(DbError::LockUnavailable)?;
        query_trash_files(conn)
    }

    pub fn with_conn<F, R>(&self, f: F) -> Result<R, DbError>
    where
        F: FnOnce(&Connection) -> Result<R, DbError>,
    {
        let guard = self.0.lock().map_err(|_| DbError::LockUnavailable)?;
        let conn = guard.conn.as_ref().ok_or(DbError::LockUnavailable)?;
        f(conn)
    }
}

fn state_message(state: DbOpenState) -> &'static str {
    match state {
        DbOpenState::Unopened => "database has not been opened",
        DbOpenState::Ready => "database is ready",
        DbOpenState::Fresh => "a new database was created",
        DbOpenState::KeyMissing => "database exists but its encryption key is missing",
        DbOpenState::WrongKey => "database does not authenticate with the stored key",
        DbOpenState::NotEncrypted => "database file is not SQLCipher-encrypted",
        DbOpenState::Corrupt => "database integrity check failed",
        DbOpenState::SecureStorageUnavailable => "secure storage is unavailable",
        DbOpenState::OpenFailed => "database could not be opened",
    }
}

fn open_database(
    path: &Path,
    key_store: &dyn DbKeyStore,
) -> Result<(Connection, DbOpenState), (DbOpenState, String)> {
    let exists = match path.try_exists() {
        Ok(exists) => exists,
        Err(error) => {
            return Err((DbOpenState::OpenFailed, error.to_string()));
        }
    };
    let header = if exists {
        match std::fs::File::open(path).and_then(|mut file| {
            use std::io::Read;
            let mut header = [0u8; 16];
            file.read_exact(&mut header)?;
            Ok(header)
        }) {
            Ok(bytes) => Some(bytes == *b"SQLite format 3\0"),
            Err(error) => return Err((DbOpenState::OpenFailed, error.to_string())),
        }
    } else {
        None
    };
    let key_status = if !exists {
        "database file does not exist"
    } else if header == Some(true) {
        "plaintext SQLite header detected"
    } else {
        "key lookup pending"
    };
    log_db_diagnostics(path, key_store.backend_name(), key_status);

    if let Err(error) = key_store.self_test() {
        let detail = format!("secure storage unavailable: {error}");
        eprintln!("Vault Sync DB keyring self-test: failed");
        return Err((DbOpenState::SecureStorageUnavailable, detail));
    }
    eprintln!("Vault Sync DB keyring self-test: passed");

    if header == Some(true) {
        return Err((
            DbOpenState::NotEncrypted,
            state_message(DbOpenState::NotEncrypted).to_string(),
        ));
    }

    let key = match key_store.load_key() {
        Ok(Some(key)) => {
            eprintln!("Vault Sync DB keyring result: loaded existing key");
            key
        }
        Ok(None) if exists => {
            eprintln!("Vault Sync DB keyring result: missing key for existing database");
            return Err((
                DbOpenState::KeyMissing,
                state_message(DbOpenState::KeyMissing).to_string(),
            ));
        }
        Ok(None) => {
            eprintln!("Vault Sync DB keyring result: generated key for new database");
            let mut key = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(key.as_mut());
            if let Err(error) = key_store.store_key(&key) {
                return Err((
                    DbOpenState::SecureStorageUnavailable,
                    format!("secure storage unavailable: {error}"),
                ));
            }
            key
        }
        Err(error) => {
            eprintln!("Vault Sync DB keyring result: lookup failed");
            return Err((
                DbOpenState::SecureStorageUnavailable,
                format!("secure storage unavailable: {error}"),
            ));
        }
    };

    match open_or_create(path, &key) {
        Ok(conn) => Ok((
            conn,
            if exists {
                DbOpenState::Ready
            } else {
                DbOpenState::Fresh
            },
        )),
        Err(error) => {
            let state = match &error {
                DbError::Open(rusqlite::Error::SqliteFailure(code, _))
                    if code.code == rusqlite::ErrorCode::NotADatabase =>
                {
                    DbOpenState::WrongKey
                }
                DbError::Integrity(detail)
                    if detail.contains("unreadable with the current key") =>
                {
                    DbOpenState::WrongKey
                }
                DbError::Integrity(_) | DbError::Migrate(_) => DbOpenState::Corrupt,
                _ => DbOpenState::OpenFailed,
            };
            Err((state, format!("{}: {error}", state_message(state))))
        }
    }
}

fn log_db_diagnostics(path: &Path, backend: &str, key_status: &str) {
    let absolute_path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let metadata = std::fs::metadata(path).ok();
    let size = metadata
        .as_ref()
        .map(|m| m.len().to_string())
        .unwrap_or_else(|| "missing".to_string());
    let modified = metadata
        .and_then(|m| m.modified().ok())
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_millis().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let header = std::fs::File::open(path)
        .ok()
        .and_then(|mut file| {
            use std::io::Read;
            let mut bytes = [0u8; 16];
            file.read_exact(&mut bytes).ok().map(|_| bytes)
        })
        .map(|bytes| {
            if &bytes == b"SQLite format 3\0" {
                "plaintext-sqlite"
            } else {
                "non-plaintext-header"
            }
        })
        .unwrap_or("missing-or-unreadable");
    eprintln!(
        "Vault Sync DB diagnostics: backend={backend}; mock_or_in_memory={}; path={}; size={size}; modified_unix_ms={modified}; header={header}; key_status={key_status}",
        cfg!(not(any(
            target_os = "linux",
            target_os = "windows",
            target_os = "macos"
        ))),
        absolute_path.display()
    );
}

pub fn open_or_create(path: &Path, key: &[u8; 32]) -> Result<Connection, DbError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut conn = Connection::open(path)?;
    apply_sqlcipher_key(&conn, key)?;
    verify_integrity(&conn)?;
    apply_pragmas(&conn)?;
    migrations().to_latest(&mut conn)?;
    Ok(conn)
}

pub fn verify_integrity(conn: &Connection) -> Result<(), DbError> {
    let result: String = conn
        .query_row("PRAGMA integrity_check;", [], |row| row.get(0))
        .map_err(|error| match error {
            rusqlite::Error::SqliteFailure(code, _)
                if code.code == rusqlite::ErrorCode::NotADatabase =>
            {
                DbError::Integrity(
                    "database is unreadable with the current key; it may be damaged".to_string(),
                )
            }
            error => DbError::Open(error),
        })?;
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
    query_file_records(
        conn,
        "SELECT rel_path, state, version, size, legal_hold, deleted_at, updated_at
         FROM files WHERE deleted_at IS NULL ORDER BY rel_path ASC",
    )
}

pub fn query_trash_files(conn: &Connection) -> Result<Vec<FileRecord>, DbError> {
    query_file_records(
        conn,
        "SELECT rel_path, state, version, size, legal_hold, deleted_at, updated_at
         FROM files WHERE deleted_at IS NOT NULL
         ORDER BY COALESCE(deleted_at, updated_at) DESC, rel_path ASC",
    )
}

fn query_file_records(conn: &Connection, sql: &str) -> Result<Vec<FileRecord>, DbError> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], |row| {
        let version: i64 = row.get(2)?;
        let legal_hold: i64 = row.get(4)?;
        Ok(FileRecord {
            rel_path: row.get(0)?,
            state: row.get(1)?,
            version: version.max(0) as u64,
            size: row.get(3)?,
            legal_hold: legal_hold != 0,
            deleted_at: row.get(5)?,
            updated_at: row.get(6)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
}

pub fn list_tracked_files(conn: &Connection) -> Result<Vec<TrackedFile>, DbError> {
    let mut stmt = conn.prepare(
        "SELECT id, rel_path, remote_id, object_uuid, local_file_id, size, mtime, base_hash, remote_md5, remote_rev, version, state, deleted_at, legal_hold, mtime_ns FROM files ORDER BY rel_path ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        let version: i64 = row.get(10)?;
        let legal_hold: i64 = row.get(13)?;
        Ok(TrackedFile {
            id: row.get(0)?,
            rel_path: row.get(1)?,
            remote_id: row.get(2)?,
            object_uuid: row.get(3)?,
            local_file_id: row.get(4)?,
            size: row.get(5)?,
            mtime: row.get(6)?,
            mtime_ns: row.get(14)?,
            base_hash: row.get(7)?,
            remote_md5: row.get(8)?,
            remote_rev: row.get(9)?,
            version: version.max(0) as u64,
            state: row.get(11)?,
            deleted_at: row.get(12)?,
            legal_hold: legal_hold != 0,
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
    pub mtime_ns: Option<i64>,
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
        "INSERT INTO files (rel_path, remote_id, object_uuid, size, mtime, base_hash, remote_md5, remote_rev, version, state, deleted_at, updated_at, mtime_ns)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
         ON CONFLICT(rel_path) DO UPDATE SET
           remote_id = excluded.remote_id,
           object_uuid = excluded.object_uuid,
           size = excluded.size,
           mtime = excluded.mtime,
           mtime_ns = excluded.mtime_ns,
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
            file.updated_at,
            file.mtime_ns
        ],
    )?;
    let id: i64 = conn.query_row(
        "SELECT id FROM files WHERE rel_path = ?1",
        [file.rel_path],
        |row| row.get(0),
    )?;
    Ok(id)
}

pub fn set_local_file_id(
    conn: &Connection,
    rel_path: &str,
    local_file_id: Option<&str>,
) -> Result<(), DbError> {
    conn.execute(
        "UPDATE files SET local_file_id = ?1 WHERE rel_path = ?2",
        rusqlite::params![local_file_id, rel_path],
    )?;
    Ok(())
}

/// Preserves the currently tracked remote version in `file_versions` before the
/// row is replaced by a newer upload or download. Deleted rows and rows whose
/// remote object was already trashed are skipped, and an existing version row
/// for `(file_id, version)` is never duplicated.
pub fn record_current_version(
    conn: &Connection,
    rel_path: &str,
    superseded_by_remote_id: Option<&str>,
    now: i64,
) -> Result<(), DbError> {
    conn.execute(
        "INSERT INTO file_versions (file_id, version, remote_id, object_uuid, plaintext_hash, created_at)
         SELECT id, version, remote_id, object_uuid, base_hash, ?2
         FROM files
         WHERE rel_path = ?1
           AND remote_id IS NOT NULL
           AND state != 'deleted'
           AND deleted_at IS NULL
           AND (?3 IS NULL OR remote_id != ?3)
           AND NOT EXISTS (
             SELECT 1 FROM file_versions fv
             WHERE fv.file_id = files.id AND fv.version = files.version
           )",
        rusqlite::params![rel_path, now, superseded_by_remote_id],
    )?;
    Ok(())
}

/// Updates a tracked file's relative path in place, preserving its row id,
/// version history, legal-hold flag, and remote mapping. The row is marked
/// `dirty` so a rename that fails before its upload begins is retried on the
/// next sync instead of silently becoming a no-op.
pub fn rename_tracked_file(
    conn: &Connection,
    old_rel_path: &str,
    new_rel_path: &str,
    local_file_id: Option<&str>,
    updated_at: i64,
) -> Result<(), DbError> {
    let changed = conn.execute(
        "UPDATE files SET rel_path = ?1, local_file_id = ?2, state = 'dirty', updated_at = ?3 WHERE rel_path = ?4",
        rusqlite::params![new_rel_path, local_file_id, updated_at, old_rel_path],
    )?;
    if changed == 0 {
        return Err(DbError::Integrity(
            "tracked file no longer exists for rename".to_string(),
        ));
    }
    Ok(())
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

/// Clears provider-specific sync state and remote mappings before switching
/// storage providers. Active local files are marked dirty so they upload to
/// the newly selected provider; soft-deleted and remotely deleted rows keep
/// their deletion state but drop stale remote identifiers.
pub fn reset_remote_mappings(conn: &Connection) -> Result<(), DbError> {
    let tx = conn.unchecked_transaction()?;
    tx.execute("DELETE FROM sync_state", [])?;
    tx.execute("DELETE FROM sync_queue", [])?;
    tx.execute(
        "UPDATE files SET remote_id = NULL, remote_md5 = NULL, remote_rev = NULL,
         state = CASE WHEN deleted_at IS NULL THEN 'dirty' ELSE state END",
        [],
    )?;
    tx.execute("UPDATE file_versions SET remote_id = NULL", [])?;
    tx.commit()?;
    Ok(())
}

pub fn get_sync_state(conn: &Connection, key: &str) -> Result<Option<String>, DbError> {
    match conn.query_row(
        "SELECT value FROM sync_state WHERE key = ?1",
        [key],
        |row| row.get(0),
    ) {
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
    conn.execute_batch(
        "PRAGMA cipher_compatibility = 4;
         PRAGMA cipher_page_size = 4096;
         PRAGMA kdf_iter = 256000;
         PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
         PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;",
    )?;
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
    for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| DbError::KeyStorage("stored SQLCipher key is not UTF-8".to_string()))?;
        out[idx] = u8::from_str_radix(s, 16)
            .map_err(|_| DbError::KeyStorage("stored SQLCipher key is not hex".to_string()))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{
        open_or_create, query_files, query_sync_status, query_trash_files,
        CredentialManagerDbKeyStore, DbKeyStore, DbOpenState, DbRuntime, DB_KEY_SERVICE,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, Mutex};
    use zeroize::Zeroizing;

    struct StaticKeyStore([u8; 32]);

    impl DbKeyStore for StaticKeyStore {
        fn load_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, super::DbError> {
            Ok(Some(Zeroizing::new(self.0)))
        }

        fn store_key(&self, _key: &[u8; 32]) -> Result<(), super::DbError> {
            Ok(())
        }

        fn delete_key(&self) -> Result<(), super::DbError> {
            Ok(())
        }

        fn self_test(&self) -> Result<(), super::DbError> {
            Ok(())
        }

        fn backend_name(&self) -> &'static str {
            "test"
        }
    }

    struct TestKeyStore {
        key: Mutex<Option<[u8; 32]>>,
        loads: AtomicUsize,
        stores: AtomicUsize,
        tests: AtomicUsize,
    }

    struct ScopedNativeKeyStore {
        entry: keyring::Entry,
    }

    impl ScopedNativeKeyStore {
        fn new() -> Result<Self, super::DbError> {
            let service = format!("{DB_KEY_SERVICE}.test");
            let account = format!("db-key-{}", uuid::Uuid::new_v4());
            let entry = keyring::Entry::new(&service, &account)
                .map_err(|error| super::DbError::KeyStorage(error.to_string()))?;
            Ok(Self { entry })
        }
    }

    impl DbKeyStore for ScopedNativeKeyStore {
        fn load_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, super::DbError> {
            match self.entry.get_password() {
                Ok(value) => super::decode_hex_key(&Zeroizing::new(value)).map(Some),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(error) => Err(super::DbError::KeyStorage(error.to_string())),
            }
        }

        fn store_key(&self, key: &[u8; 32]) -> Result<(), super::DbError> {
            let hex = super::encode_hex_key(key);
            self.entry
                .set_password(&hex)
                .map_err(|error| super::DbError::KeyStorage(error.to_string()))
        }

        fn delete_key(&self) -> Result<(), super::DbError> {
            match self.entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(error) => Err(super::DbError::KeyStorage(error.to_string())),
            }
        }

        fn self_test(&self) -> Result<(), super::DbError> {
            CredentialManagerDbKeyStore.self_test()
        }

        fn backend_name(&self) -> &'static str {
            CredentialManagerDbKeyStore.backend_name()
        }
    }

    impl Drop for ScopedNativeKeyStore {
        fn drop(&mut self) {
            let _ = self.entry.delete_credential();
        }
    }

    impl TestKeyStore {
        fn new(key: Option<[u8; 32]>) -> Self {
            Self {
                key: Mutex::new(key),
                loads: AtomicUsize::new(0),
                stores: AtomicUsize::new(0),
                tests: AtomicUsize::new(0),
            }
        }
    }

    impl DbKeyStore for TestKeyStore {
        fn load_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, super::DbError> {
            self.loads.fetch_add(1, Ordering::SeqCst);
            Ok(self.key.lock().expect("test key lock").map(Zeroizing::new))
        }

        fn store_key(&self, key: &[u8; 32]) -> Result<(), super::DbError> {
            self.stores.fetch_add(1, Ordering::SeqCst);
            *self.key.lock().expect("test key lock") = Some(*key);
            Ok(())
        }

        fn delete_key(&self) -> Result<(), super::DbError> {
            *self.key.lock().expect("test key lock") = None;
            Ok(())
        }

        fn self_test(&self) -> Result<(), super::DbError> {
            self.tests.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn backend_name(&self) -> &'static str {
            "test persistent backend"
        }
    }

    #[test]
    fn file_queries_split_active_and_trash_metadata() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conn = open_or_create(&dir.path().join("vault.db"), &[0x33u8; 32]).expect("open db");
        conn.execute(
            "INSERT INTO files (rel_path, version, state, size, legal_hold, updated_at)
             VALUES ('active/doc.txt', 3, 'synced', 128, 1, 500)",
            [],
        )
        .expect("insert active");
        conn.execute(
            "INSERT INTO files (rel_path, version, state, size, legal_hold, deleted_at, updated_at)
             VALUES ('old/note.txt', 2, 'soft_deleted', 64, 0, 300, 400)",
            [],
        )
        .expect("insert trash");

        let active = query_files(&conn).expect("active files");
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].rel_path, "active/doc.txt");
        assert_eq!(active[0].size, Some(128));
        assert!(active[0].legal_hold);
        assert!(active[0].deleted_at.is_none());

        let trash = query_trash_files(&conn).expect("trash files");
        assert_eq!(trash.len(), 1);
        assert_eq!(trash[0].rel_path, "old/note.txt");
        assert_eq!(trash[0].size, Some(64));
        assert!(!trash[0].legal_hold);
        assert_eq!(trash[0].deleted_at, Some(300));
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
        assert!(matches!(
            open_or_create(&db_path, &key_b),
            Err(super::DbError::Integrity(_))
        ));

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

        assert_eq!(
            runtime.status().expect("initial status").state,
            DbOpenState::Unopened
        );
        runtime.open_if_needed(&db_path, &store).expect("open");
        assert_eq!(runtime.status().expect("status").state, DbOpenState::Fresh);
        let status = runtime.sync_status().expect("status");
        assert_eq!(status.state, "idle");
        assert_eq!(status.pending_changes, 0);
        assert!(runtime.list_files().expect("list").is_empty());
    }

    #[test]
    fn db_key_persists_across_runtime_instances() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.db");
        let native_store = ScopedNativeKeyStore::new();
        if let Ok(native_store) = native_store {
            if native_store.self_test().is_ok() {
                let first_launch = DbRuntime::default();
                let native_available = match first_launch.open_if_needed(&path, &native_store) {
                    Ok(()) => true,
                    Err(super::DbError::CachedOpenFailure(detail))
                        if detail.contains("secure storage unavailable") =>
                    {
                        false
                    }
                    Err(error) => panic!("first native-backed open failed: {error:?}"),
                };
                if native_available {
                    assert_eq!(
                        first_launch.status().expect("status").state,
                        DbOpenState::Fresh
                    );
                    drop(first_launch);
                    let second_launch = DbRuntime::default();
                    second_launch
                        .open_if_needed(&path, &native_store)
                        .expect("second native-backed open");
                    assert_eq!(
                        second_launch.status().expect("status").state,
                        DbOpenState::Ready
                    );
                    return;
                }
                let _ = std::fs::remove_file(&path);
            }
        }

        let key_store = TestKeyStore::new(None);
        let first_launch = DbRuntime::default();
        first_launch
            .open_if_needed(&path, &key_store)
            .expect("first fake-backed open");
        assert_eq!(
            first_launch.status().expect("status").state,
            DbOpenState::Fresh
        );
        drop(first_launch);
        let second_launch = DbRuntime::default();
        second_launch
            .open_if_needed(&path, &key_store)
            .expect("second fake-backed open");
        assert_eq!(
            second_launch.status().expect("status").state,
            DbOpenState::Ready
        );
        assert_eq!(key_store.stores.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn existing_database_without_key_is_key_missing_not_rekeyed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.db");
        open_or_create(&path, &[0x15; 32]).expect("create fixture");
        let key_store = TestKeyStore::new(None);
        let runtime = DbRuntime::default();
        assert!(runtime.open_if_needed(&path, &key_store).is_err());
        assert_eq!(
            runtime.status().expect("status").state,
            DbOpenState::KeyMissing
        );
        assert_eq!(key_store.stores.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn wrong_key_is_reported_without_replacing_database() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.db");
        open_or_create(&path, &[0x21; 32]).expect("create fixture");
        let original = std::fs::read(&path).expect("read fixture");
        let runtime = DbRuntime::default();
        runtime
            .open_if_needed(&path, &TestKeyStore::new(Some([0x22; 32])))
            .expect_err("wrong key");
        assert_eq!(
            runtime.status().expect("status").state,
            DbOpenState::WrongKey
        );
        assert_eq!(std::fs::read(&path).expect("read unchanged"), original);
    }

    #[test]
    fn plaintext_database_is_detected_before_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.db");
        std::fs::write(&path, b"SQLite format 3\0plaintext").expect("write fixture");
        let runtime = DbRuntime::default();
        runtime
            .open_if_needed(&path, &TestKeyStore::new(None))
            .expect_err("plaintext database");
        assert_eq!(
            runtime.status().expect("status").state,
            DbOpenState::NotEncrypted
        );
    }

    #[test]
    fn corruption_after_successful_key_is_reported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.db");
        open_or_create(&path, &[0x31; 32]).expect("create fixture");
        let mut bytes = std::fs::read(&path).expect("read fixture");
        let damaged_at = 4096 + 80;
        bytes[damaged_at] ^= 0xFF;
        std::fs::write(&path, bytes).expect("damage page");
        let runtime = DbRuntime::default();
        runtime
            .open_if_needed(&path, &TestKeyStore::new(Some([0x31; 32])))
            .expect_err("corrupted database");
        assert_eq!(
            runtime.status().expect("status").state,
            DbOpenState::Corrupt
        );
    }

    #[test]
    fn failed_open_is_cached_until_explicit_retry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.db");
        open_or_create(&path, &[0x41; 32]).expect("create fixture");
        let key_store = TestKeyStore::new(Some([0x42; 32]));
        let runtime = DbRuntime::default();
        runtime
            .open_if_needed(&path, &key_store)
            .expect_err("wrong key");
        runtime
            .open_if_needed(&path, &key_store)
            .expect_err("cached failure");
        assert_eq!(key_store.loads.load(Ordering::SeqCst), 1);
        assert_eq!(key_store.tests.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn concurrent_open_attempts_are_serialized_to_one_attempt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = Arc::new(dir.path().join("vault.db"));
        let runtime = Arc::new(DbRuntime::default());
        let key_store = Arc::new(TestKeyStore::new(None));
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let path = Arc::clone(&path);
                let runtime = Arc::clone(&runtime);
                let key_store = Arc::clone(&key_store);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    runtime.open_if_needed(&path, key_store.as_ref())
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("thread").expect("open");
        }
        assert_eq!(key_store.tests.load(Ordering::SeqCst), 1);
        assert_eq!(key_store.loads.load(Ordering::SeqCst), 1);
        assert_eq!(key_store.stores.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn secure_storage_self_test_failure_blocks_database_creation() {
        struct FailingStore;
        impl DbKeyStore for FailingStore {
            fn load_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, super::DbError> {
                panic!("key lookup must not follow failed self-test");
            }
            fn store_key(&self, _key: &[u8; 32]) -> Result<(), super::DbError> {
                panic!("key storage must not follow failed self-test");
            }
            fn delete_key(&self) -> Result<(), super::DbError> {
                Ok(())
            }
            fn self_test(&self) -> Result<(), super::DbError> {
                Err(super::DbError::KeyStorage("probe failed".to_string()))
            }
            fn backend_name(&self) -> &'static str {
                "failing test backend"
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.db");
        let runtime = DbRuntime::default();
        runtime
            .open_if_needed(&path, &FailingStore)
            .expect_err("storage unavailable");
        assert_eq!(
            runtime.status().expect("status").state,
            DbOpenState::SecureStorageUnavailable
        );
        assert!(!path.exists());
    }

    #[test]
    fn filesystem_open_failure_has_its_own_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        let non_directory = dir.path().join("file");
        std::fs::write(&non_directory, b"block").expect("write blocker");
        let path = non_directory.join("vault.db");
        let runtime = DbRuntime::default();
        runtime
            .open_if_needed(&path, &TestKeyStore::new(None))
            .expect_err("open failure");
        assert_eq!(
            runtime.status().expect("status").state,
            DbOpenState::OpenFailed
        );
    }

    #[test]
    fn reset_remote_mappings_clears_sync_state_versions_and_active_remote_ids() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.db");
        let conn = open_or_create(&path, &[0x61; 32]).expect("create fixture");
        conn.execute(
            "INSERT INTO files (id, rel_path, remote_id, remote_md5, remote_rev, state, updated_at)
             VALUES (1, 'active.txt', 'obj:active', 'md5-a', 'rev-a', 'synced', 1)",
            [],
        )
        .expect("insert active");
        conn.execute(
            "INSERT INTO files (id, rel_path, remote_id, remote_md5, remote_rev, state, deleted_at, updated_at)
             VALUES (2, 'deleted.txt', 'obj:old', 'md5-b', 'rev-b', 'deleted', 5, 1)",
            [],
        )
        .expect("insert deleted");
        conn.execute(
            "INSERT INTO file_versions (file_id, version, remote_id, created_at)
             VALUES (1, 1, 'obj:version', 1)",
            [],
        )
        .expect("insert version");
        conn.execute(
            "INSERT INTO sync_state (key, value) VALUES ('changes_page_token', 'tok')",
            [],
        )
        .expect("insert state");
        conn.execute(
            "INSERT INTO sync_queue (file_id, op, op_id, status) VALUES (1, 'upload', 'op-1', 'pending')",
            [],
        )
        .expect("insert queue");

        super::reset_remote_mappings(&conn).expect("reset");

        let active: (Option<String>, Option<String>, Option<String>, String) = conn
            .query_row(
                "SELECT remote_id, remote_md5, remote_rev, state FROM files WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .expect("active row");
        assert_eq!(active, (None, None, None, "dirty".to_string()));
        let deleted: (Option<String>, String) = conn
            .query_row(
                "SELECT remote_id, state FROM files WHERE id = 2",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("deleted row");
        assert_eq!(deleted, (None, "deleted".to_string()));
        let version_remote: Option<String> = conn
            .query_row("SELECT remote_id FROM file_versions LIMIT 1", [], |row| {
                row.get(0)
            })
            .expect("version row");
        assert_eq!(version_remote, None);
        let state_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM sync_state", [], |row| row.get(0))
            .expect("state count");
        assert_eq!(state_count, 0);
        let queue_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM sync_queue", [], |row| row.get(0))
            .expect("queue count");
        assert_eq!(queue_count, 0);
    }

    #[test]
    fn move_aside_preserves_old_database_and_creates_a_fresh_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.db");
        open_or_create(&path, &[0x51; 32]).expect("create fixture");
        let original = std::fs::read(&path).expect("read fixture");
        let key_store = TestKeyStore::new(Some([0x52; 32]));
        let runtime = DbRuntime::default();
        runtime
            .open_if_needed(&path, &key_store)
            .expect_err("wrong key");
        let archived = runtime
            .move_aside_and_start_fresh(&path, &key_store)
            .expect("move aside");
        assert_eq!(runtime.status().expect("status").state, DbOpenState::Fresh);
        assert_eq!(std::fs::read(archived).expect("read archived"), original);
        assert!(path.exists());
    }
}
