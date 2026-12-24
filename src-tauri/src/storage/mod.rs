//! Storage provider configuration, secure S3 credentials, and provider dispatch.

pub mod s3;

use crate::drive::{
    ChangesPage, DriveApi, DriveError, DriveObject, GoogleDriveClient, NewDriveFile,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use s3::S3DriveClient;

pub const STORAGE_SETTINGS_FILE: &str = "storage-settings.json";
pub const S3_KEYRING_SERVICE: &str = "com.murrey.vault-sync.s3";
const S3_CREDENTIAL_ACCOUNT: &str = "s3-credentials";
const S3_CHUNK_ACCOUNT_PREFIX: &str = "s3-credentials-chunk-";
const S3_CHUNK_MANIFEST_PREFIX: &str = "vault-sync-chunks:";
const S3_CHUNK_SIZE: usize = 1800;
const S3_CHUNK_LIMIT: usize = 16;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("storage configuration is invalid: {0}")]
    InvalidConfiguration(String),
    #[error("storage settings could not be read or written: {0}")]
    Io(#[from] std::io::Error),
    #[error("stored storage settings are invalid")]
    InvalidSettings,
    #[error("secure credential storage failed: {0}")]
    CredentialStorage(String),
    #[error("storage provider is not configured")]
    NotConfigured,
    #[error("storage provider credentials are missing")]
    CredentialsMissing,
    #[error("storage request failed: {0}")]
    Drive(#[from] DriveError),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum StorageProvider {
    #[default]
    GoogleDrive,
    CloudflareR2,
    BackblazeB2,
    AwsS3,
    Wasabi,
}

impl StorageProvider {
    pub fn is_s3(self) -> bool {
        !matches!(self, Self::GoogleDrive)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::GoogleDrive => "Google Drive",
            Self::CloudflareR2 => "Cloudflare R2",
            Self::BackblazeB2 => "Backblaze B2",
            Self::AwsS3 => "AWS S3",
            Self::Wasabi => "Wasabi",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct S3Config {
    pub provider: StorageProvider,
    pub bucket: String,
    #[serde(default)]
    pub key_prefix: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub account_id: Option<String>,
}

impl S3Config {
    pub fn normalized(self) -> Result<Self, StorageError> {
        if !self.provider.is_s3() {
            return Err(StorageError::InvalidConfiguration(
                "Choose Cloudflare R2, Backblaze B2, AWS S3, or Wasabi.".to_string(),
            ));
        }
        let bucket = self.bucket.trim().to_string();
        validate_bucket(&bucket)?;
        let key_prefix = normalize_key_prefix(&self.key_prefix)?;

        let account_id = self
            .account_id
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let (region, account_id) = match self.provider {
            StorageProvider::CloudflareR2 => {
                let account = account_id.ok_or_else(|| {
                    StorageError::InvalidConfiguration(
                        "Cloudflare R2 requires an account ID.".to_string(),
                    )
                })?;
                validate_account_id(&account)?;
                ("auto".to_string(), Some(account))
            }
            StorageProvider::BackblazeB2 | StorageProvider::AwsS3 | StorageProvider::Wasabi => {
                let region = self.region.trim().to_string();
                validate_region(&region)?;
                (region, None)
            }
            StorageProvider::GoogleDrive => {
                return Err(StorageError::InvalidConfiguration(
                    "Choose Cloudflare R2, Backblaze B2, AWS S3, or Wasabi.".to_string(),
                ))
            }
        };

        let config = Self {
            provider: self.provider,
            bucket,
            key_prefix,
            region,
            account_id,
        };
        // Validate the derived endpoint eagerly so bad configuration never
        // reaches the storage client.
        let _ = config.endpoint()?;
        Ok(config)
    }

    pub fn endpoint(&self) -> Result<String, StorageError> {
        let endpoint = match self.provider {
            StorageProvider::CloudflareR2 => {
                let account = self
                    .account_id
                    .as_deref()
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        StorageError::InvalidConfiguration(
                            "Cloudflare R2 requires an account ID.".to_string(),
                        )
                    })?;
                validate_account_id(account)?;
                format!("https://{account}.r2.cloudflarestorage.com")
            }
            StorageProvider::BackblazeB2 => {
                validate_region(&self.region)?;
                format!("https://s3.{}.backblazeb2.com", self.region)
            }
            StorageProvider::AwsS3 => {
                validate_region(&self.region)?;
                format!("https://s3.{}.amazonaws.com", self.region)
            }
            StorageProvider::Wasabi => {
                validate_region(&self.region)?;
                format!("https://s3.{}.wasabisys.com", self.region)
            }
            StorageProvider::GoogleDrive => {
                return Err(StorageError::InvalidConfiguration(
                    "Google Drive does not use an S3 endpoint.".to_string(),
                ))
            }
        };
        let url = Url::parse(&endpoint)
            .map_err(|_| StorageError::InvalidConfiguration("Invalid service endpoint.".into()))?;
        if url.scheme() != "https" || url.host_str().is_none() {
            return Err(StorageError::InvalidConfiguration(
                "The service endpoint must use HTTPS.".to_string(),
            ));
        }
        Ok(endpoint)
    }

    pub fn signing_region(&self) -> &str {
        match self.provider {
            StorageProvider::CloudflareR2 => "auto",
            _ => self.region.as_str(),
        }
    }
}

fn validate_bucket(bucket: &str) -> Result<(), StorageError> {
    let bytes = bucket.as_bytes();
    let valid_chars = bytes.iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-' || *byte == b'.'
    });
    let valid_edges = bytes
        .first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && bytes
            .last()
            .is_some_and(|byte| byte.is_ascii_alphanumeric());
    if !(3..=63).contains(&bytes.len())
        || !valid_chars
        || !valid_edges
        || bucket.contains("..")
        || bucket.contains(".-")
        || bucket.contains("-.")
    {
        return Err(StorageError::InvalidConfiguration(
            "Bucket names must be 3-63 lowercase letters, digits, hyphens, or dots and cannot start or end with a hyphen or dot.".to_string(),
        ));
    }
    Ok(())
}

fn validate_region(region: &str) -> Result<(), StorageError> {
    let valid = (1..=64).contains(&region.len())
        && region
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    if !valid {
        return Err(StorageError::InvalidConfiguration(
            "Use a lowercase region identifier such as us-east-1, eu-central-1, or us-west-004."
                .to_string(),
        ));
    }
    Ok(())
}

fn validate_account_id(account: &str) -> Result<(), StorageError> {
    let valid = (1..=128).contains(&account.len())
        && account
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    if !valid {
        return Err(StorageError::InvalidConfiguration(
            "The Cloudflare account ID contains unexpected characters.".to_string(),
        ));
    }
    Ok(())
}

fn normalize_key_prefix(prefix: &str) -> Result<String, StorageError> {
    let trimmed = prefix.trim().replace('\\', "/");
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let mut segments = Vec::new();
    for segment in trimmed.trim_matches('/').split('/') {
        if segment.is_empty() {
            continue;
        }
        if segment == "." || segment == ".." || segment.chars().any(char::is_control) {
            return Err(StorageError::InvalidConfiguration(
                "The key prefix cannot contain '.' or '..' path segments.".to_string(),
            ));
        }
        segments.push(segment);
    }
    Ok(segments.join("/"))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct StorageSettings {
    #[serde(default)]
    pub provider: StorageProvider,
    #[serde(default)]
    pub s3: Option<S3Config>,
}

impl StorageSettings {
    pub fn active_s3(&self) -> Option<&S3Config> {
        self.s3
            .as_ref()
            .filter(|config| config.provider == self.provider)
    }
}

/// True when the active provider or the provider-specific remote location
/// (bucket, prefix, region, or account) changed. Used to decide whether local
/// remote mappings must be reset before saving new settings.
pub fn location_changed(
    current: &StorageSettings,
    next_provider: StorageProvider,
    next_s3: Option<&S3Config>,
) -> bool {
    current.provider != next_provider || current.active_s3() != next_s3
}

pub fn load_settings(path: &Path) -> Result<StorageSettings, StorageError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(StorageSettings::default())
        }
        Err(error) => return Err(StorageError::Io(error)),
    };
    let mut settings: StorageSettings =
        serde_json::from_slice(&bytes).map_err(|_| StorageError::InvalidSettings)?;
    if let Some(config) = settings.s3.clone() {
        settings.s3 = Some(config.normalized()?);
    }
    Ok(settings)
}

pub fn save_settings(path: &Path, settings: &StorageSettings) -> Result<(), StorageError> {
    let mut settings = settings.clone();
    if let Some(config) = settings.s3.clone() {
        settings.s3 = Some(config.normalized()?);
    }
    let payload =
        serde_json::to_vec_pretty(&settings).map_err(|_| StorageError::InvalidSettings)?;
    let parent = path.parent().ok_or(StorageError::InvalidSettings)?;
    std::fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    use std::io::Write;
    temp.write_all(&payload)?;
    temp.as_file().sync_all()?;
    temp.persist(path)
        .map_err(|error| StorageError::Io(error.error))?;
    Ok(())
}

pub fn settings_path(app_local_data_dir: &Path) -> PathBuf {
    app_local_data_dir.join(STORAGE_SETTINGS_FILE)
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct S3Credentials {
    access_key_id: String,
    secret_access_key: String,
}

impl S3Credentials {
    pub fn new(
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> Result<Self, StorageError> {
        let access_key_id = access_key_id.into().trim().to_string();
        let secret_access_key = secret_access_key.into();
        if access_key_id.is_empty() || secret_access_key.trim().is_empty() {
            return Err(StorageError::InvalidConfiguration(
                "Enter the S3 access key ID and secret access key.".to_string(),
            ));
        }
        Ok(Self {
            access_key_id,
            secret_access_key,
        })
    }

    pub(crate) fn access_key_id(&self) -> &str {
        &self.access_key_id
    }

    pub(crate) fn secret_access_key(&self) -> &str {
        &self.secret_access_key
    }
}

pub struct S3CredentialStore;

impl S3CredentialStore {
    fn entry_for(account: &str) -> Result<keyring::Entry, StorageError> {
        keyring::Entry::new(S3_KEYRING_SERVICE, account)
            .map_err(|error| StorageError::CredentialStorage(error.to_string()))
    }

    fn delete_account(account: &str) -> Result<(), StorageError> {
        match Self::entry_for(account)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(StorageError::CredentialStorage(error.to_string())),
        }
    }

    fn delete_chunks() -> Result<(), StorageError> {
        for index in 0..S3_CHUNK_LIMIT {
            Self::delete_account(&format!("{S3_CHUNK_ACCOUNT_PREFIX}{index}"))?;
        }
        Ok(())
    }

    pub fn load() -> Result<Option<S3Credentials>, StorageError> {
        let stored = match Self::entry_for(S3_CREDENTIAL_ACCOUNT)?.get_password() {
            Ok(serialized) => Zeroizing::new(serialized),
            Err(keyring::Error::NoEntry) => return Ok(None),
            Err(error) => return Err(StorageError::CredentialStorage(error.to_string())),
        };
        let serialized = match parse_chunk_manifest(&stored) {
            None => stored,
            Some(count) => {
                let mut combined = Zeroizing::new(String::new());
                for index in 0..count {
                    let account = format!("{S3_CHUNK_ACCOUNT_PREFIX}{index}");
                    match Self::entry_for(&account)?.get_password() {
                        Ok(part) => combined.push_str(&Zeroizing::new(part)),
                        Err(keyring::Error::NoEntry) => {
                            return Err(StorageError::CredentialStorage(
                                "stored S3 credential chunks are incomplete".to_string(),
                            ))
                        }
                        Err(error) => {
                            return Err(StorageError::CredentialStorage(error.to_string()))
                        }
                    }
                }
                combined
            }
        };
        let credentials: S3Credentials = serde_json::from_str(&serialized).map_err(|_| {
            StorageError::CredentialStorage("stored S3 credentials are invalid".into())
        })?;
        if credentials.access_key_id.is_empty() || credentials.secret_access_key.is_empty() {
            return Err(StorageError::CredentialStorage(
                "stored S3 credentials are incomplete".to_string(),
            ));
        }
        Ok(Some(credentials))
    }

    pub fn save(credentials: &S3Credentials) -> Result<(), StorageError> {
        let serialized = Zeroizing::new(serde_json::to_string(credentials).map_err(|_| {
            StorageError::CredentialStorage("could not serialize S3 credentials".to_string())
        })?);
        Self::delete_chunks()?;
        if serialized.len() <= S3_CHUNK_SIZE {
            return Self::entry_for(S3_CREDENTIAL_ACCOUNT)?
                .set_password(&serialized)
                .map_err(|error| StorageError::CredentialStorage(error.to_string()));
        }
        let chunks = chunk_secret(&serialized);
        if chunks.len() > S3_CHUNK_LIMIT {
            return Err(StorageError::CredentialStorage(
                "stored S3 credentials are too large for secure storage".to_string(),
            ));
        }
        Self::entry_for(S3_CREDENTIAL_ACCOUNT)?
            .set_password(&chunk_manifest(chunks.len()))
            .map_err(|error| StorageError::CredentialStorage(error.to_string()))?;
        for (index, chunk) in chunks.iter().enumerate() {
            let account = format!("{S3_CHUNK_ACCOUNT_PREFIX}{index}");
            Self::entry_for(&account)?
                .set_password(chunk.as_str())
                .map_err(|error| StorageError::CredentialStorage(error.to_string()))?;
        }
        Ok(())
    }

    pub fn delete() -> Result<(), StorageError> {
        Self::delete_chunks()?;
        Self::delete_account(S3_CREDENTIAL_ACCOUNT)
    }
}

fn chunk_secret(secret: &str) -> Vec<Zeroizing<String>> {
    let mut chunks = Vec::new();
    let mut current = Zeroizing::new(String::new());
    for character in secret.chars() {
        if !current.is_empty() && current.len() + character.len_utf8() > S3_CHUNK_SIZE {
            chunks.push(std::mem::replace(
                &mut current,
                Zeroizing::new(String::new()),
            ));
        }
        current.push(character);
    }
    if !current.is_empty() || chunks.is_empty() {
        chunks.push(current);
    }
    chunks
}

fn chunk_manifest(count: usize) -> String {
    format!("{S3_CHUNK_MANIFEST_PREFIX}{count}")
}

fn parse_chunk_manifest(value: &str) -> Option<usize> {
    let count = value
        .strip_prefix(S3_CHUNK_MANIFEST_PREFIX)?
        .parse::<usize>()
        .ok()?;
    (1..=S3_CHUNK_LIMIT).contains(&count).then_some(count)
}

/// Provider-dispatched storage client. The sync engine, backup, restore, and
/// retention modules all talk to this enum through `DriveApi`.
pub enum StorageClient {
    Google(GoogleDriveClient),
    S3(S3DriveClient),
}

#[async_trait]
impl DriveApi for StorageClient {
    async fn find_vault_folder(&self) -> Result<Option<DriveObject>, DriveError> {
        match self {
            Self::Google(client) => client.find_vault_folder().await,
            Self::S3(client) => client.find_vault_folder().await,
        }
    }

    async fn create(&self, metadata: NewDriveFile) -> Result<DriveObject, DriveError> {
        match self {
            Self::Google(client) => client.create(metadata).await,
            Self::S3(client) => client.create(metadata).await,
        }
    }

    async fn upload_resumable(
        &self,
        metadata: NewDriveFile,
        encrypted_content: Vec<u8>,
    ) -> Result<DriveObject, DriveError> {
        match self {
            Self::Google(client) => client.upload_resumable(metadata, encrypted_content).await,
            Self::S3(client) => client.upload_resumable(metadata, encrypted_content).await,
        }
    }

    async fn download(&self, file_id: &str) -> Result<Vec<u8>, DriveError> {
        match self {
            Self::Google(client) => client.download(file_id).await,
            Self::S3(client) => client.download(file_id).await,
        }
    }

    async fn list_children(&self, parent_id: &str) -> Result<Vec<DriveObject>, DriveError> {
        match self {
            Self::Google(client) => client.list_children(parent_id).await,
            Self::S3(client) => client.list_children(parent_id).await,
        }
    }

    async fn get_start_page_token(&self) -> Result<String, DriveError> {
        match self {
            Self::Google(client) => client.get_start_page_token().await,
            Self::S3(client) => client.get_start_page_token().await,
        }
    }

    async fn list_changes(&self, page_token: &str) -> Result<ChangesPage, DriveError> {
        match self {
            Self::Google(client) => client.list_changes(page_token).await,
            Self::S3(client) => client.list_changes(page_token).await,
        }
    }

    async fn find_by_op_id(
        &self,
        parent_id: &str,
        op_id: &str,
    ) -> Result<Option<DriveObject>, DriveError> {
        match self {
            Self::Google(client) => client.find_by_op_id(parent_id, op_id).await,
            Self::S3(client) => client.find_by_op_id(parent_id, op_id).await,
        }
    }

    async fn trash(&self, file_id: &str) -> Result<(), DriveError> {
        match self {
            Self::Google(client) => client.trash(file_id).await,
            Self::S3(client) => client.trash(file_id).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        chunk_manifest, chunk_secret, load_settings, normalize_key_prefix, parse_chunk_manifest,
        save_settings, settings_path, S3Config, S3Credentials, StorageProvider, S3_CHUNK_LIMIT,
        S3_CHUNK_SIZE,
    };

    fn r2_config() -> S3Config {
        S3Config {
            provider: StorageProvider::CloudflareR2,
            bucket: "vault-sync-bucket".to_string(),
            key_prefix: "/team/vault/".to_string(),
            region: String::new(),
            account_id: Some("0123456789abcdef0123456789abcdef".to_string()),
        }
    }

    #[test]
    fn r2_endpoint_and_prefix_are_normalized() {
        let config = r2_config().normalized().expect("valid config");
        assert_eq!(config.key_prefix, "team/vault");
        assert_eq!(
            config.endpoint().expect("endpoint"),
            "https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com"
        );
        assert_eq!(config.signing_region(), "auto");
    }

    #[test]
    fn provider_endpoints_are_derived_and_https() {
        let cases = [
            (
                StorageProvider::BackblazeB2,
                "us-west-004",
                "https://s3.us-west-004.backblazeb2.com",
            ),
            (
                StorageProvider::AwsS3,
                "eu-central-1",
                "https://s3.eu-central-1.amazonaws.com",
            ),
            (
                StorageProvider::Wasabi,
                "us-east-2",
                "https://s3.us-east-2.wasabisys.com",
            ),
        ];
        for (provider, region, expected) in cases {
            let config = S3Config {
                provider,
                bucket: "vault-sync-bucket".to_string(),
                key_prefix: String::new(),
                region: region.to_string(),
                account_id: None,
            }
            .normalized()
            .expect("valid config");
            assert_eq!(config.endpoint().expect("endpoint"), expected);
        }
    }

    #[test]
    fn invalid_configuration_is_rejected() {
        let mut config = r2_config();
        config.account_id = Some("../evil".to_string());
        assert!(config.clone().normalized().is_err());

        let mut bad_region = S3Config {
            provider: StorageProvider::AwsS3,
            bucket: "vault-sync-bucket".to_string(),
            key_prefix: String::new(),
            region: "us/east/1".to_string(),
            account_id: None,
        };
        assert!(bad_region.clone().normalized().is_err());

        bad_region.region = "us-east-1".to_string();
        bad_region.provider = StorageProvider::GoogleDrive;
        assert!(bad_region.normalized().is_err());
        assert!(normalize_key_prefix("../escape").is_err());
        assert!(normalize_key_prefix("a/./b").is_err());
    }

    #[test]
    fn s3_credentials_require_both_values() {
        assert!(S3Credentials::new("", "secret").is_err());
        assert!(S3Credentials::new("access", "   ").is_err());
        assert!(S3Credentials::new("access", "secret").is_ok());
    }

    #[test]
    fn s3_credential_chunking_matches_credential_manager_limits() {
        let large = format!(
            "{{\"access_key_id\":\"{}\"}}",
            "x".repeat(S3_CHUNK_SIZE * 2)
        );
        let chunks = chunk_secret(&large);
        assert!(chunks.len() >= 3);
        assert!(chunks.iter().all(|chunk| chunk.len() <= S3_CHUNK_SIZE));
        let combined: String = chunks.iter().map(|chunk| chunk.as_str()).collect();
        assert_eq!(combined, large);
        assert_eq!(
            parse_chunk_manifest(&chunk_manifest(chunks.len())),
            Some(chunks.len())
        );
        assert_eq!(
            parse_chunk_manifest(&chunk_manifest(S3_CHUNK_LIMIT + 1)),
            None
        );
    }

    #[test]
    fn chunk_secret_respects_utf8_boundaries() {
        let secret = "é".repeat(S3_CHUNK_SIZE);
        let chunks = chunk_secret(&secret);
        assert!(chunks.len() >= 2);
        assert!(chunks.iter().all(|chunk| chunk.len() <= S3_CHUNK_SIZE));
        let combined: String = chunks.iter().map(|chunk| chunk.as_str()).collect();
        assert_eq!(combined, secret);
    }

    #[test]
    fn location_changed_detects_provider_and_bucket_changes() {
        let google = crate::storage::StorageSettings::default();
        let r2 = r2_config().normalized().expect("valid config");
        let settings = crate::storage::StorageSettings {
            provider: StorageProvider::CloudflareR2,
            s3: Some(r2.clone()),
        };
        assert!(!crate::storage::location_changed(
            &settings,
            StorageProvider::CloudflareR2,
            Some(&r2)
        ));
        assert!(crate::storage::location_changed(
            &settings,
            StorageProvider::GoogleDrive,
            None
        ));
        let mut other = r2.clone();
        other.key_prefix = "other/prefix".to_string();
        assert!(crate::storage::location_changed(
            &settings,
            StorageProvider::CloudflareR2,
            Some(&other)
        ));
        assert!(crate::storage::location_changed(
            &google,
            StorageProvider::CloudflareR2,
            Some(&r2)
        ));
    }

    #[test]
    fn settings_round_trip_never_contains_credentials() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = settings_path(dir.path());
        let settings = crate::storage::StorageSettings {
            provider: StorageProvider::CloudflareR2,
            s3: Some(r2_config().normalized().expect("valid config")),
        };
        save_settings(&path, &settings).expect("save");
        let raw = std::fs::read_to_string(&path).expect("read settings");
        assert!(!raw.contains("access_key"));
        assert!(!raw.contains("secret_access"));
        let loaded = load_settings(&path).expect("load");
        assert_eq!(loaded.provider, StorageProvider::CloudflareR2);
        assert_eq!(loaded.s3.expect("s3"), settings.s3.expect("s3"));
    }
}
