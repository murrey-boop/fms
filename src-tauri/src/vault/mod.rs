//! Vault layout, manifest, and restore module.

use crate::crypto::VaultKeys;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn write_vault_keys(path: &Path, keys: &VaultKeys) -> Result<(), VaultError> {
    let payload = serde_json::to_vec_pretty(keys)?;
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "vault key path has no parent",
        )
    })?;
    std::fs::create_dir_all(parent)?;

    let tmp = path.with_extension("tmp");
    let mut file = File::create(&tmp)?;
    file.write_all(&payload)?;
    file.sync_all()?;
    std::fs::rename(tmp, path)?;
    Ok(())
}

pub fn read_vault_keys(path: &Path) -> Result<VaultKeys, VaultError> {
    let bytes = std::fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}
