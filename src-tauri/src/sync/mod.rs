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

    /// Moves untrusted ciphertext into app-managed quarantine. Handlers that
    /// delegate `trash_file` to the OS Recycle Bin must override this so
    /// untrusted ciphertext never lands in the user's Recycle Bin.
    fn quarantine_file(&self, path: &Path) -> Result<(), SyncError> {
        self.trash_file(path)
    }
}

/// Moves deleted files into an app-managed `.vault-trash` staging directory.
/// Used as the deterministic fallback when the OS recycle bin is unavailable.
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

/// Moves deleted files to the operating system's Recycle Bin / Trash using the
/// `trash` crate. If the platform trash integration is unavailable, falls back
/// to the app-managed staging directory so deletion never silently fails.
pub struct RecycleBinTrash {
    fallback: LocalVaultTrash,
    mover: fn(&Path) -> Result<(), String>,
}

fn delete_to_recycle_bin(path: &Path) -> Result<(), String> {
    trash::delete(path).map_err(|error| error.to_string())
}

impl RecycleBinTrash {
    pub fn new(fallback_root: impl Into<std::path::PathBuf>) -> Self {
        Self {
            fallback: LocalVaultTrash::new(fallback_root),
            mover: delete_to_recycle_bin,
        }
    }
}

impl TrashHandler for RecycleBinTrash {
    fn trash_file(&self, path: &Path) -> Result<(), SyncError> {
        if !path.exists() {
            return Ok(());
        }
        match (self.mover)(path) {
            Ok(()) => Ok(()),
            Err(_) => self.fallback.trash_file(path),
        }
    }

    fn quarantine_file(&self, path: &Path) -> Result<(), SyncError> {
        self.fallback.trash_file(path)
    }
}

pub fn hash_bytes(input: &[u8]) -> String {
    blake3::hash(input).to_hex().to_string()
}

pub fn hash_file(path: &Path) -> Result<String, SyncError> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut reader = std::io::BufReader::with_capacity(128 * 1024, file);
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize().to_hex().to_string())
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

/// Best-effort removal of a local plaintext cache folder. Each regular file is
/// overwritten with zeroes and fsynced before deletion; symlinks are unlinked
/// without following them. Returns the number of files/symlinks removed.
pub fn securely_remove_plaintext_folder(root: &Path) -> Result<usize, SyncError> {
    if !root.exists() {
        return Ok(0);
    }
    let metadata = std::fs::symlink_metadata(root)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(SyncError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cache path is not a directory",
        )));
    }
    let canonical = std::fs::canonicalize(root)?;
    if canonical.parent().is_none() || canonical.components().count() < 2 {
        return Err(SyncError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to remove a filesystem root",
        )));
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    if let Some(home) = home {
        if let Ok(home_canonical) = std::fs::canonicalize(home) {
            if canonical == home_canonical {
                return Err(SyncError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to remove the home directory",
                )));
            }
        }
    }
    let mut removed = 0usize;
    remove_plaintext_tree(&canonical, &mut removed)?;
    std::fs::remove_dir(&canonical)?;
    Ok(removed)
}

fn remove_plaintext_tree(dir: &Path, removed: &mut usize) -> Result<(), SyncError> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            std::fs::remove_file(&path)?;
            *removed += 1;
        } else if metadata.is_dir() {
            remove_plaintext_tree(&path, removed)?;
            std::fs::remove_dir(&path)?;
        } else {
            let len = metadata.len();
            if len > 0 {
                if let Ok(mut file) = std::fs::OpenOptions::new().write(true).open(&path) {
                    let chunk = vec![0u8; 64 * 1024];
                    let mut remaining = len;
                    while remaining > 0 {
                        let count = remaining.min(chunk.len() as u64) as usize;
                        if std::io::Write::write_all(&mut file, &chunk[..count]).is_err() {
                            break;
                        }
                        remaining -= count as u64;
                    }
                    let _ = file.sync_all();
                }
            }
            std::fs::remove_file(&path)?;
            *removed += 1;
        }
    }
    Ok(())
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
    use super::{
        conflict_filename, hash_bytes, hash_file, is_ignored_filename,
        securely_remove_plaintext_folder, LocalVaultTrash, RecycleBinTrash, TrashHandler,
    };

    #[test]
    fn secure_cache_removal_overwrites_and_deletes_tree() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("VaultSync");
        std::fs::create_dir_all(root.join("nested")).expect("mkdir");
        std::fs::write(root.join("a.txt"), b"plaintext-secret").expect("write a");
        std::fs::write(root.join("nested/b.txt"), b"more-secret").expect("write b");

        let removed = securely_remove_plaintext_folder(&root).expect("remove");
        assert_eq!(removed, 2);
        assert!(!root.exists());

        // Removing an already-absent folder is a no-op.
        assert_eq!(securely_remove_plaintext_folder(&root).expect("absent"), 0);
    }

    #[test]
    fn secure_cache_removal_refuses_regular_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("file.txt");
        std::fs::write(&file, b"data").expect("write");
        assert!(securely_remove_plaintext_folder(&file).is_err());
        assert!(file.exists());
    }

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
    fn recycle_bin_handler_uses_mover_and_falls_back_when_unavailable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let moved = dir.path().join("moved.txt");
        std::fs::write(&moved, b"data").expect("write");
        let handler = RecycleBinTrash {
            fallback: LocalVaultTrash::new(dir.path().join("fallback")),
            mover: |path| {
                std::fs::rename(path, path.with_extension("recycled"))
                    .map_err(|error| error.to_string())
            },
        };
        handler.trash_file(&moved).expect("recycle");
        assert!(!moved.exists());
        assert!(moved.with_extension("recycled").exists());
        assert!(!dir.path().join("fallback").exists());

        let fallback_file = dir.path().join("fallback.txt");
        std::fs::write(&fallback_file, b"data").expect("write");
        let failing = RecycleBinTrash {
            fallback: LocalVaultTrash::new(dir.path().join("fallback")),
            mover: |_path| Err("trash unavailable".to_string()),
        };
        failing.trash_file(&fallback_file).expect("fallback");
        assert!(!fallback_file.exists());
        assert!(dir.path().join("fallback").is_dir());
    }

    #[test]
    fn recycle_bin_handler_treats_missing_file_as_noop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let handler = RecycleBinTrash::new(dir.path().join("fallback"));
        handler
            .trash_file(&dir.path().join("does-not-exist.txt"))
            .expect("noop");
        assert!(!dir.path().join("fallback").exists());
    }

    #[test]
    fn recycle_bin_handler_quarantines_ciphertext_in_fallback_area() {
        let dir = tempfile::tempdir().expect("tempdir");
        let quarantined = dir.path().join("bad.vault");
        std::fs::write(&quarantined, b"ciphertext").expect("write");
        let handler = RecycleBinTrash {
            fallback: LocalVaultTrash::new(dir.path().join("fallback")),
            mover: |_path| Err("must not use recycle bin".to_string()),
        };
        handler.quarantine_file(&quarantined).expect("quarantine");
        assert!(!quarantined.exists());
        assert!(dir.path().join("fallback").is_dir());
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
