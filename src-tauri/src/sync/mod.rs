//! Sync queue, scheduler, and conflict policy module.

pub mod engine;
pub mod matrix;
pub mod retry;

use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::Path;
use std::sync::mpsc::Sender;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("watcher initialization failed: {0}")]
    Watcher(#[from] notify::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database error: {0}")]
    Db(#[from] crate::db::DbError),
    #[error("crypto error: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),
    #[error("drive error: {0}")]
    Drive(#[from] crate::drive::DriveError),
    #[error("path error: {0}")]
    Path(#[from] crate::paths::PathError),
    #[error("mass delete guard triggered ({delete_count} of {total_count} files)")]
    MassDeleteGuard {
        delete_count: usize,
        total_count: usize,
    },
    #[error("vault is locked")]
    VaultLocked,
}

pub trait Clock: Send + Sync {
    fn now_unix(&self) -> i64;
    fn today_yyyy_mm_dd(&self) -> String;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    }

    fn today_yyyy_mm_dd(&self) -> String {
        let secs = self.now_unix().max(0);
        let days = secs / 86_400;
        // Howard Hinnant civil-from-days algorithm (UTC).
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = y + if m <= 2 { 1 } else { 0 };
        format!("{year:04}-{m:02}-{d:02}")
    }
}

pub trait TrashHandler: Send + Sync {
    fn trash_file(&self, path: &Path) -> Result<(), SyncError>;
}

/// Moves deleted files into a local `.vault-trash` staging directory (or OS trash when integrated).
pub struct LocalVaultTrash {
    trash_root: std::path::PathBuf,
}

impl LocalVaultTrash {
    pub fn new(trash_root: impl Into<std::path::PathBuf>) -> Self {
        Self {
            trash_root: trash_root.into(),
        }
    }
}

impl TrashHandler for LocalVaultTrash {
    fn trash_file(&self, path: &Path) -> Result<(), SyncError> {
        if !path.exists() {
            return Ok(());
        }
        std::fs::create_dir_all(&self.trash_root)?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("trashed");
        let target = self
            .trash_root
            .join(format!("{}_{file_name}", uuid::Uuid::new_v4()));
        std::fs::rename(path, target)?;
        Ok(())
    }
}

pub fn hash_bytes(input: &[u8]) -> String {
    blake3::hash(input).to_hex().to_string()
}

pub fn hash_file(path: &Path) -> Result<String, SyncError> {
    let bytes = std::fs::read(path)?;
    Ok(hash_bytes(&bytes))
}

pub fn is_ignored_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    name.starts_with("~$")
        || lower.ends_with(".tmp")
        || lower.ends_with(".part")
        || lower == "thumbs.db"
        || lower == "desktop.ini"
        || name == ".vault-trash"
}

pub fn conflict_filename(rel_path: &str, pc_name: &str, date_yyyy_mm_dd: &str) -> String {
    let clean_pc: String = pc_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let host = if clean_pc.is_empty() { "PC" } else { &clean_pc };
    match rel_path.rsplit_once('/') {
        Some((dir, file)) => format!("{dir}/{}", conflict_leaf(file, host, date_yyyy_mm_dd)),
        None => conflict_leaf(rel_path, host, date_yyyy_mm_dd),
    }
}

fn conflict_leaf(file: &str, host: &str, date_yyyy_mm_dd: &str) -> String {
    match file.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => {
            format!("{stem} (conflict {host} {date_yyyy_mm_dd}).{ext}")
        }
        _ => format!("{file} (conflict {host} {date_yyyy_mm_dd})"),
    }
}

pub fn start_watcher(path: &Path, tx: Sender<Event>) -> Result<RecommendedWatcher, SyncError> {
    let mut watcher = RecommendedWatcher::new(
        move |result| {
            if let Ok(event) = result {
                let _ = tx.send(event);
            }
        },
        Config::default(),
    )?;
    watcher.watch(path, RecursiveMode::Recursive)?;
    Ok(watcher)
}

#[cfg(test)]
mod tests {
    use super::{conflict_filename, hash_bytes, hash_file, is_ignored_filename};

    #[test]
    fn hash_is_deterministic_for_same_input() {
        let a = hash_bytes(b"vault-sync");
        let b = hash_bytes(b"vault-sync");
        assert_eq!(a, b);
    }

    #[test]
    fn hash_changes_for_different_input() {
        let a = hash_bytes(b"alpha");
        let b = hash_bytes(b"beta");
        assert_ne!(a, b);
    }

    #[test]
    fn file_hash_matches_buffer_hash() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sample.bin");
        std::fs::write(&path, b"evidence").expect("write");

        let expected = hash_bytes(b"evidence");
        let from_file = hash_file(&path).expect("file hash");
        assert_eq!(expected, from_file);
    }

    #[test]
    fn ignored_and_conflict_names_follow_rules() {
        assert!(is_ignored_filename("~$report.docx"));
        assert!(is_ignored_filename("temp.TMP"));
        assert!(is_ignored_filename("Thumbs.db"));
        assert!(is_ignored_filename("desktop.ini"));
        assert!(!is_ignored_filename("contract.pdf"));

        assert_eq!(
            conflict_filename("clients/contract.pdf", "OFFICE-PC", "2026-12-12"),
            "clients/contract (conflict OFFICE-PC 2026-12-12).pdf"
        );
    }
}
