//! Sync queue, scheduler, and conflict policy module.

use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::Path;
use std::sync::mpsc::Sender;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("watcher initialization failed: {0}")]
    Watcher(#[from] notify::Error),
    #[error("io error while hashing: {0}")]
    Io(#[from] std::io::Error),
}

pub fn hash_bytes(input: &[u8]) -> String {
    blake3::hash(input).to_hex().to_string()
}

pub fn hash_file(path: &Path) -> Result<String, SyncError> {
    let bytes = std::fs::read(path)?;
    Ok(hash_bytes(&bytes))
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
    use super::{hash_bytes, hash_file};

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
}
