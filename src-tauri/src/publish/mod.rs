//! Optional upload-only media publishing (Cloudinary signed upload boundary).

use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PublishError {
    #[error("explicit user confirmation is required before publishing unencrypted media")]
    ConfirmationRequired,
    #[error("publishing is disabled (no signing endpoint configured)")]
    Disabled,
    #[error("file not found: {0}")]
    MissingFile(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct PublishResult {
    pub provider: String,
    pub public_url: String,
}

pub trait PublishProvider: Send + Sync {
    fn publish_media(
        &self,
        file_path: &Path,
        unencrypted_confirmed: bool,
    ) -> Result<PublishResult, PublishError>;
}

/// Default provider when Cloudinary signing endpoint is not configured.
#[derive(Default)]
pub struct DisabledPublishProvider;

impl PublishProvider for DisabledPublishProvider {
    fn publish_media(
        &self,
        file_path: &Path,
        unencrypted_confirmed: bool,
    ) -> Result<PublishResult, PublishError> {
        if !unencrypted_confirmed {
            return Err(PublishError::ConfirmationRequired);
        }
        if !file_path.exists() {
            return Err(PublishError::MissingFile(
                file_path.to_string_lossy().into_owned(),
            ));
        }
        Err(PublishError::Disabled)
    }
}

#[cfg(test)]
mod tests {
    use super::{DisabledPublishProvider, PublishError, PublishProvider};
    use std::path::Path;

    #[test]
    fn publish_requires_explicit_unencrypted_confirmation() {
        let provider = DisabledPublishProvider;
        let err = provider
            .publish_media(Path::new("photo.jpg"), false)
            .expect_err("must require confirmation");
        assert!(matches!(err, PublishError::ConfirmationRequired));
    }

    #[test]
    fn disabled_provider_reports_disabled_when_confirmed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let photo = dir.path().join("photo.jpg");
        std::fs::write(&photo, b"jpg").expect("write");

        let provider = DisabledPublishProvider;
        let err = provider
            .publish_media(&photo, true)
            .expect_err("disabled");
        assert!(matches!(err, PublishError::Disabled));
    }
}
