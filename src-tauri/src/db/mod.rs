//! Database connection, migrations, and snapshot module.

use rusqlite::Connection;
use rusqlite_migration::{Migrations, M};
use std::path::Path;
use thiserror::Error;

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
}

pub fn open_or_create(path: &Path) -> Result<Connection, DbError> {
    let mut conn = Connection::open(path)?;
    apply_pragmas(&conn)?;
    migrations().to_latest(&mut conn)?;
    Ok(conn)
}

fn apply_pragmas(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    Ok(())
}
