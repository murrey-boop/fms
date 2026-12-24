//! S3-compatible storage adapter for Cloudflare R2, Backblaze B2, AWS S3,
//! and Wasabi. All content passed to this module is already encrypted.

use super::{S3Config, S3Credentials};
use crate::drive::{
    ChangesPage, DriveApi, DriveChange, DriveError, DriveObject, NewDriveFile, FOLDER_MIME_TYPE,
};
use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use http::header::{HeaderName, HeaderValue};
use http::HeaderMap;
use s3::bucket::Bucket;
use s3::creds::Credentials;
use s3::error::S3Error;
use s3::region::Region;
use s3::serde_types::ListBucketResult;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;
use uuid::Uuid;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const LIST_PAGE_SIZE: usize = 1000;
const FOLDER_MARKER: &str = ".vaultsync-folder";
const OPAQUE_OP_MARKER: &str = "__op__";
const SNAPSHOT_TOKEN_PREFIX: &str = "s3snap1:";
const SNAPSHOT_TOKEN_VERSION: u8 = 1;
const VAULT_SUFFIX: &str = ".vault";
const OP_ID_METADATA_HEADER: &str = "x-amz-meta-vault-op-id";

pub struct S3DriveClient {
    bucket: Box<Bucket>,
    managed_root: String,
}

impl S3DriveClient {
    pub fn new(config: &S3Config, credentials: &S3Credentials) -> Result<Self, DriveError> {
        let endpoint = config
            .endpoint()
            .map_err(|_| DriveError::InvalidConfiguration)?;
        let region = Region::Custom {
            region: config.signing_region().to_string(),
            endpoint,
        };
        let aws_credentials = Credentials::new(
            Some(credentials.access_key_id()),
            Some(credentials.secret_access_key()),
            None,
            None,
            None,
        )
        .map_err(|_| DriveError::InvalidConfiguration)?;
        let bucket = Bucket::new(&config.bucket, region, aws_credentials).map_err(map_s3_error)?;
        let bucket = bucket.with_path_style();
        let bucket = bucket
            .with_request_timeout(REQUEST_TIMEOUT)
            .map_err(map_s3_error)?;
        let managed_root = if config.key_prefix.is_empty() {
            "VaultSync/".to_string()
        } else {
            format!("{}/VaultSync/", config.key_prefix)
        };
        Ok(Self {
            bucket,
            managed_root,
        })
    }

    /// Validates endpoint, credentials, bucket reachability, and list access
    /// without writing to the bucket.
    pub async fn test_connection(&self) -> Result<(), DriveError> {
        let (_, status) = self
            .bucket
            .list_page(self.managed_root.clone(), None, None, None, Some(1))
            .await
            .map_err(map_s3_error)?;
        if status >= 400 {
            return Err(DriveError::StorageStatus(status));
        }
        Ok(())
    }

    fn parent_prefix(&self, folder_rel: &str) -> String {
        if folder_rel.is_empty() {
            self.managed_root.clone()
        } else {
            format!("{}{folder_rel}/", self.managed_root)
        }
    }

    fn bucket_key(&self, rel_key: &str) -> String {
        format!("{}{rel_key}", self.managed_root)
    }

    fn folder_marker_key(&self, folder_rel: &str) -> String {
        if folder_rel.is_empty() {
            format!("{}{FOLDER_MARKER}", self.managed_root)
        } else {
            format!("{}{folder_rel}/{FOLDER_MARKER}", self.managed_root)
        }
    }

    fn object_target(&self, metadata: &NewDriveFile) -> Result<(String, String), DriveError> {
        if metadata.mime_type == FOLDER_MIME_TYPE {
            return Err(DriveError::InvalidConfiguration);
        }
        let parent_rel = match metadata.parents.first() {
            Some(parent_id) => parse_folder_id(parent_id)?,
            None => String::new(),
        };
        validate_metadata_name(&metadata.name)?;
        let raw_name = encode_object_name(&metadata.name, metadata.app_properties.get("op_id"));
        let rel_key = join_rel(&parent_rel, &raw_name);
        if !valid_rel_path(&rel_key) {
            return Err(DriveError::InvalidConfiguration);
        }
        let key = self.bucket_key(&rel_key);
        Ok((rel_key, key))
    }

    fn folder_target(&self, metadata: &NewDriveFile) -> Result<(String, String), DriveError> {
        validate_metadata_name(&metadata.name)?;
        let parent_rel = match metadata.parents.first() {
            Some(parent_id) => parse_folder_id(parent_id)?,
            None => {
                if metadata.name == "VaultSync" {
                    return Ok((String::new(), metadata.name.clone()));
                }
                return Err(DriveError::InvalidConfiguration);
            }
        };
        let rel = join_rel(&parent_rel, &metadata.name);
        if !valid_rel_path(&rel) {
            return Err(DriveError::InvalidConfiguration);
        }
        Ok((rel, metadata.name.clone()))
    }

    async fn list_pages(
        &self,
        prefix: String,
        delimiter: Option<String>,
    ) -> Result<Vec<ListBucketResult>, DriveError> {
        let mut pages = Vec::new();
        let mut continuation_token: Option<String> = None;
        loop {
            let (page, status) = self
                .bucket
                .list_page(
                    prefix.clone(),
                    delimiter.clone(),
                    continuation_token.clone(),
                    None,
                    Some(LIST_PAGE_SIZE),
                )
                .await
                .map_err(map_s3_error)?;
            if status >= 400 {
                return Err(DriveError::StorageStatus(status));
            }
            let is_truncated = page.is_truncated;
            let next_token = page.next_continuation_token.clone();
            pages.push(page);
            if !is_truncated {
                break;
            }
            if next_token.is_none() || next_token == continuation_token {
                return Err(DriveError::InvalidResponse);
            }
            continuation_token = next_token;
        }
        Ok(pages)
    }

    fn object_from_listing(
        &self,
        rel_key: &str,
        raw_name: &str,
        size: u64,
        e_tag: Option<&str>,
        last_modified: &str,
    ) -> Option<DriveObject> {
        if !valid_rel_path(rel_key) || !valid_segment(raw_name) || raw_name == FOLDER_MARKER {
            return None;
        }
        let parent_rel = rel_key
            .rsplit_once('/')
            .map(|(parent, _)| parent)
            .unwrap_or("");
        let decoded = decode_object_name(raw_name);
        let clean_etag = e_tag.map(clean_etag).filter(|value| !value.is_empty());
        let revision = clean_etag
            .clone()
            .unwrap_or_else(|| format!("{last_modified}:{size}"));
        let md5_checksum = clean_etag.filter(|value| is_md5_like(value));
        let mut app_properties = HashMap::new();
        if let Some(op_id) = decoded.op_id {
            app_properties.insert("op_id".to_string(), op_id);
        }
        Some(DriveObject {
            id: object_id(rel_key),
            name: decoded.name,
            mime_type: "application/octet-stream".to_string(),
            md5_checksum,
            head_revision_id: Some(revision),
            size: Some(size.to_string()),
            parents: vec![folder_id(parent_rel)],
            trashed: false,
            app_properties,
        })
    }

    async fn put_object(
        &self,
        metadata: &NewDriveFile,
        content: &[u8],
    ) -> Result<DriveObject, DriveError> {
        let (rel_key, key) = self.object_target(metadata)?;
        let content_type = if metadata.mime_type.is_empty() {
            "application/octet-stream"
        } else {
            metadata.mime_type.as_str()
        };
        let custom_headers = metadata
            .app_properties
            .get("op_id")
            .filter(|op_id| !op_id.is_empty() && op_id.chars().all(|c| !c.is_control()))
            .and_then(|op_id| HeaderValue::from_str(op_id).ok())
            .map(|value| {
                let mut headers = HeaderMap::new();
                headers.insert(HeaderName::from_static(OP_ID_METADATA_HEADER), value);
                headers
            });
        let response = self
            .bucket
            .put_object_with_content_type_and_headers(
                key.as_str(),
                content,
                content_type,
                custom_headers,
            )
            .await
            .map_err(map_s3_error)?;
        if response.status_code() >= 400 {
            return Err(DriveError::StorageStatus(response.status_code()));
        }
        let mut etag = response
            .headers()
            .into_iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("etag"))
            .map(|(_, value)| value)
            .unwrap_or_default();
        let mut clean = clean_etag(&etag);
        if clean.is_empty() {
            let (head, status) = self
                .bucket
                .head_object(key.as_str())
                .await
                .map_err(map_s3_error)?;
            if status == 404 {
                return Err(DriveError::NotFound);
            }
            if status >= 400 {
                return Err(DriveError::StorageStatus(status));
            }
            etag = head.e_tag.unwrap_or_default();
            clean = clean_etag(&etag);
        }
        let revision = if clean.is_empty() {
            let digest = Sha256::digest(content);
            format!("sha256:{}", URL_SAFE_NO_PAD.encode(digest))
        } else {
            clean.clone()
        };
        let md5_checksum = (!clean.is_empty() && is_md5_like(&clean)).then_some(clean);
        Ok(DriveObject {
            id: object_id(&rel_key),
            name: metadata.name.clone(),
            mime_type: metadata.mime_type.clone(),
            md5_checksum,
            head_revision_id: Some(revision),
            size: Some(content.len().to_string()),
            parents: metadata.parents.clone(),
            trashed: false,
            app_properties: metadata.app_properties.clone(),
        })
    }

    async fn load_snapshot(&self) -> Result<Snapshot, DriveError> {
        let pages = self.list_pages(self.managed_root.clone(), None).await?;
        let mut entries = BTreeMap::new();
        let mut objects = Vec::new();
        for page in pages {
            for object in page.contents {
                let Some(rel_key) = object.key.strip_prefix(&self.managed_root) else {
                    continue;
                };
                let Some(raw_name) = rel_key.rsplit('/').next() else {
                    continue;
                };
                let decoded = decode_object_name(raw_name);
                if !decoded.name.ends_with(VAULT_SUFFIX) {
                    continue;
                }
                let Some(drive_object) = self.object_from_listing(
                    rel_key,
                    raw_name,
                    object.size,
                    object.e_tag.as_deref(),
                    &object.last_modified,
                ) else {
                    continue;
                };
                let Some(revision) = drive_object.head_revision_id.clone() else {
                    continue;
                };
                entries.insert(rel_key.to_string(), revision.clone());
                objects.push(SnapshotEntry {
                    rel_key: rel_key.to_string(),
                    revision,
                    last_modified: object.last_modified,
                    object: drive_object,
                });
            }
        }
        let token = encode_snapshot_token(&entries)?;
        Ok(Snapshot {
            token,
            entries,
            objects,
        })
    }

    fn parse_object_rel(file_id: &str) -> Result<String, DriveError> {
        parse_object_id(file_id)
    }
}

#[async_trait]
impl DriveApi for S3DriveClient {
    async fn find_vault_folder(&self) -> Result<Option<DriveObject>, DriveError> {
        let marker_key = self.folder_marker_key("");
        match self.bucket.head_object(marker_key.as_str()).await {
            Ok((_, status)) if (200..300).contains(&status) => {
                Ok(Some(folder_object("", "VaultSync".to_string())))
            }
            Ok((_, 404)) => Ok(None),
            Ok((_, status)) => Err(DriveError::StorageStatus(status)),
            Err(error) => match map_s3_error(error) {
                DriveError::NotFound => Ok(None),
                other => Err(other),
            },
        }
    }

    async fn create(&self, metadata: NewDriveFile) -> Result<DriveObject, DriveError> {
        if metadata.mime_type == FOLDER_MIME_TYPE {
            let (rel, name) = self.folder_target(&metadata)?;
            let marker_key = self.folder_marker_key(&rel);
            let response = self
                .bucket
                .put_object_with_content_type(
                    marker_key.as_str(),
                    b"VaultSync folder\n",
                    "application/octet-stream",
                )
                .await
                .map_err(map_s3_error)?;
            if response.status_code() >= 400 {
                return Err(DriveError::StorageStatus(response.status_code()));
            }
            return Ok(folder_object(&rel, name));
        }
        self.put_object(&metadata, &[]).await
    }

    async fn upload_resumable(
        &self,
        metadata: NewDriveFile,
        encrypted_content: Vec<u8>,
    ) -> Result<DriveObject, DriveError> {
        self.put_object(&metadata, &encrypted_content).await
    }

    async fn download(&self, file_id: &str) -> Result<Vec<u8>, DriveError> {
        let rel_key = Self::parse_object_rel(file_id)?;
        let key = self.bucket_key(&rel_key);
        let response = self
            .bucket
            .get_object(key.as_str())
            .await
            .map_err(map_s3_error)?;
        if response.status_code() >= 400 {
            return Err(DriveError::StorageStatus(response.status_code()));
        }
        Ok(response.to_vec())
    }

    async fn list_children(&self, parent_id: &str) -> Result<Vec<DriveObject>, DriveError> {
        let parent_rel = parse_folder_id(parent_id)?;
        let prefix = self.parent_prefix(&parent_rel);
        let pages = self
            .list_pages(prefix.clone(), Some("/".to_string()))
            .await?;
        let mut children = Vec::new();
        for page in pages {
            for common_prefix in page.common_prefixes.unwrap_or_default() {
                let Some(rest) = common_prefix.prefix.strip_prefix(&prefix) else {
                    continue;
                };
                let name = rest.strip_suffix('/').unwrap_or(rest);
                if name.is_empty() || !valid_segment(name) {
                    continue;
                }
                let rel = join_rel(&parent_rel, name);
                children.push(folder_object(&rel, name.to_string()));
            }
            for object in page.contents {
                let Some(raw_name) = object.key.strip_prefix(&prefix) else {
                    continue;
                };
                if raw_name.is_empty() || raw_name.contains('/') || raw_name == FOLDER_MARKER {
                    continue;
                }
                if !valid_segment(raw_name) {
                    continue;
                }
                let rel_key = join_rel(&parent_rel, raw_name);
                if let Some(drive_object) = self.object_from_listing(
                    &rel_key,
                    raw_name,
                    object.size,
                    object.e_tag.as_deref(),
                    &object.last_modified,
                ) {
                    children.push(drive_object);
                }
            }
        }
        children.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(children)
    }

    async fn get_start_page_token(&self) -> Result<String, DriveError> {
        let snapshot = self.load_snapshot().await?;
        Ok(snapshot.token)
    }

    async fn list_changes(&self, page_token: &str) -> Result<ChangesPage, DriveError> {
        let previous = decode_snapshot_token(page_token)?;
        let fresh = self.load_snapshot().await?;
        let changes = diff_snapshot(&previous, &fresh);
        Ok(ChangesPage {
            changes,
            next_page_token: None,
            new_start_page_token: Some(fresh.token),
        })
    }

    async fn find_by_op_id(
        &self,
        parent_id: &str,
        op_id: &str,
    ) -> Result<Option<DriveObject>, DriveError> {
        let children = self.list_children(parent_id).await?;
        Ok(children.into_iter().find(|object| {
            object.mime_type != FOLDER_MIME_TYPE
                && object.app_properties.get("op_id").map(String::as_str) == Some(op_id)
        }))
    }

    async fn trash(&self, file_id: &str) -> Result<(), DriveError> {
        let key = if let Ok(rel_key) = Self::parse_object_rel(file_id) {
            self.bucket_key(&rel_key)
        } else {
            let folder_rel = parse_folder_id(file_id)?;
            self.folder_marker_key(&folder_rel)
        };
        match self.bucket.delete_object(key.as_str()).await {
            Ok(response) => {
                let status = response.status_code();
                if status < 400 || status == 404 {
                    Ok(())
                } else {
                    Err(DriveError::StorageStatus(status))
                }
            }
            Err(error) => match map_s3_error(error) {
                DriveError::NotFound => Ok(()),
                other => Err(other),
            },
        }
    }
}

fn map_s3_error(error: S3Error) -> DriveError {
    match error {
        S3Error::HttpFailWithBody(404, _) => DriveError::NotFound,
        S3Error::HttpFailWithBody(status, _) => DriveError::StorageStatus(status),
        _ => DriveError::StorageUnavailable,
    }
}

fn folder_id(folder_rel: &str) -> String {
    format!("dir:{folder_rel}")
}

fn parse_folder_id(id: &str) -> Result<String, DriveError> {
    let rel = id.strip_prefix("dir:").ok_or(DriveError::InvalidResponse)?;
    if !valid_rel_path(rel) {
        return Err(DriveError::InvalidResponse);
    }
    Ok(rel.to_string())
}

fn object_id(rel_key: &str) -> String {
    format!("obj:{rel_key}")
}

fn parse_object_id(id: &str) -> Result<String, DriveError> {
    let rel = id.strip_prefix("obj:").ok_or(DriveError::InvalidResponse)?;
    if rel.is_empty() || !valid_rel_path(rel) {
        return Err(DriveError::InvalidResponse);
    }
    Ok(rel.to_string())
}

fn join_rel(parent_rel: &str, name: &str) -> String {
    if parent_rel.is_empty() {
        name.to_string()
    } else {
        format!("{parent_rel}/{name}")
    }
}

fn folder_marker_parent(rel_key: &str) -> String {
    rel_key
        .rsplit_once('/')
        .map(|(parent, _)| parent)
        .unwrap_or("")
        .to_string()
}

fn folder_object(folder_rel: &str, name: String) -> DriveObject {
    let parent_rel = folder_marker_parent(folder_rel);
    DriveObject {
        id: folder_id(folder_rel),
        name,
        mime_type: FOLDER_MIME_TYPE.to_string(),
        md5_checksum: None,
        head_revision_id: None,
        size: None,
        parents: if folder_rel.is_empty() {
            Vec::new()
        } else {
            vec![folder_id(&parent_rel)]
        },
        trashed: false,
        app_properties: HashMap::new(),
    }
}

fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && !segment.contains('/')
        && !segment.contains('\\')
        && !segment.chars().any(char::is_control)
}

fn valid_rel_path(path: &str) -> bool {
    if path.is_empty() {
        return true;
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains('\\') {
        return false;
    }
    path.split('/').all(valid_segment)
}

fn validate_metadata_name(name: &str) -> Result<(), DriveError> {
    if valid_segment(name) {
        Ok(())
    } else {
        Err(DriveError::InvalidConfiguration)
    }
}

fn encode_object_name(name: &str, op_id: Option<&String>) -> String {
    let Some(op_id) = op_id.filter(|value| !value.is_empty()) else {
        return name.to_string();
    };
    let Some(uuid_part) = name.strip_suffix(VAULT_SUFFIX) else {
        return name.to_string();
    };
    let encoded_op = URL_SAFE_NO_PAD.encode(op_id.as_bytes());
    format!("{uuid_part}{OPAQUE_OP_MARKER}{encoded_op}{VAULT_SUFFIX}")
}

struct DecodedObjectName {
    name: String,
    op_id: Option<String>,
}

fn decode_object_name(raw_name: &str) -> DecodedObjectName {
    if let Some(stem) = raw_name.strip_suffix(VAULT_SUFFIX) {
        if let Some((uuid_part, encoded_op)) = stem.split_once(OPAQUE_OP_MARKER) {
            if Uuid::parse_str(uuid_part).is_ok() {
                if let Ok(bytes) = URL_SAFE_NO_PAD.decode(encoded_op) {
                    if let Ok(op_id) = String::from_utf8(bytes) {
                        return DecodedObjectName {
                            name: format!("{uuid_part}{VAULT_SUFFIX}"),
                            op_id: Some(op_id),
                        };
                    }
                }
            }
        }
    }
    DecodedObjectName {
        name: raw_name.to_string(),
        op_id: None,
    }
}

fn clean_etag(raw: &str) -> String {
    raw.trim().trim_matches('"').trim().to_ascii_lowercase()
}

fn is_md5_like(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[derive(Serialize, Deserialize)]
struct SnapshotToken {
    version: u8,
    entries: BTreeMap<String, String>,
}

struct SnapshotEntry {
    rel_key: String,
    revision: String,
    last_modified: String,
    object: DriveObject,
}

struct Snapshot {
    token: String,
    entries: BTreeMap<String, String>,
    objects: Vec<SnapshotEntry>,
}

fn encode_snapshot_token(entries: &BTreeMap<String, String>) -> Result<String, DriveError> {
    let payload = serde_json::to_vec(&SnapshotToken {
        version: SNAPSHOT_TOKEN_VERSION,
        entries: entries.clone(),
    })
    .map_err(|_| DriveError::InvalidResponse)?;
    Ok(format!(
        "{SNAPSHOT_TOKEN_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(payload)
    ))
}

fn decode_snapshot_token(token: &str) -> Result<BTreeMap<String, String>, DriveError> {
    let encoded = token
        .strip_prefix(SNAPSHOT_TOKEN_PREFIX)
        .ok_or(DriveError::InvalidResponse)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| DriveError::InvalidResponse)?;
    let parsed: SnapshotToken =
        serde_json::from_slice(&bytes).map_err(|_| DriveError::InvalidResponse)?;
    if parsed.version != SNAPSHOT_TOKEN_VERSION {
        return Err(DriveError::InvalidResponse);
    }
    if parsed.entries.keys().any(|key| !valid_rel_path(key)) {
        return Err(DriveError::InvalidResponse);
    }
    Ok(parsed.entries)
}

fn diff_snapshot(previous: &BTreeMap<String, String>, fresh: &Snapshot) -> Vec<DriveChange> {
    let mut additions: Vec<&SnapshotEntry> = fresh
        .objects
        .iter()
        .filter(|entry| previous.get(&entry.rel_key) != Some(&entry.revision))
        .collect();
    // Changes are replayed in order, and the newest upload for a duplicate
    // object UUID must win. S3 lists keys, not mutation time, so sort by the
    // object's last-modified timestamp before emitting.
    additions.sort_by(|a, b| {
        a.last_modified
            .cmp(&b.last_modified)
            .then_with(|| a.rel_key.cmp(&b.rel_key))
    });
    let mut changes: Vec<DriveChange> = additions
        .into_iter()
        .map(|entry| DriveChange {
            file_id: object_id(&entry.rel_key),
            removed: false,
            file: Some(entry.object.clone()),
        })
        .collect();
    let mut removed: Vec<&String> = previous
        .keys()
        .filter(|key| !fresh.entries.contains_key(*key))
        .collect();
    removed.sort();
    for rel_key in removed {
        changes.push(DriveChange {
            file_id: object_id(rel_key),
            removed: true,
            file: None,
        });
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::{
        clean_etag, decode_object_name, decode_snapshot_token, diff_snapshot, encode_object_name,
        encode_snapshot_token, is_md5_like, parse_folder_id, parse_object_id, valid_rel_path,
        S3DriveClient, Snapshot, SnapshotEntry,
    };
    use crate::drive::DriveObject;
    use crate::storage::{S3Config, S3Credentials, StorageProvider};
    use std::collections::{BTreeMap, HashMap};

    fn object(rel_key: &str, name: &str, revision: &str) -> DriveObject {
        DriveObject {
            id: format!("obj:{rel_key}"),
            name: name.to_string(),
            mime_type: "application/octet-stream".to_string(),
            md5_checksum: None,
            head_revision_id: Some(revision.to_string()),
            size: Some("10".to_string()),
            parents: vec!["dir:data".to_string()],
            trashed: false,
            app_properties: HashMap::new(),
        }
    }

    fn snapshot_entry(
        rel_key: &str,
        name: &str,
        revision: &str,
        last_modified: &str,
    ) -> SnapshotEntry {
        SnapshotEntry {
            rel_key: rel_key.to_string(),
            revision: revision.to_string(),
            last_modified: last_modified.to_string(),
            object: object(rel_key, name, revision),
        }
    }

    #[test]
    fn object_names_encode_op_id_and_decode_back_to_logical_name() {
        let uuid = uuid::Uuid::new_v4();
        let name = format!("{uuid}.vault");
        let encoded = encode_object_name(&name, Some(&"op-123".to_string()));
        assert!(encoded.starts_with(&format!("{uuid}__op__")));
        assert!(encoded.ends_with(".vault"));
        assert_ne!(encoded, name);

        let decoded = decode_object_name(&encoded);
        assert_eq!(decoded.name, name);
        assert_eq!(decoded.op_id.as_deref(), Some("op-123"));
    }

    #[test]
    fn unencoded_names_are_preserved() {
        let named = decode_object_name("vault.keys.json");
        assert_eq!(named.name, "vault.keys.json");
        assert!(named.op_id.is_none());

        let uuid = uuid::Uuid::new_v4();
        let plain = format!("{uuid}.vault");
        let decoded = decode_object_name("not-a-uuid__op__eA.vault");
        assert_eq!(decoded.name, "not-a-uuid__op__eA.vault");
        assert!(decoded.op_id.is_none());
        let decoded = decode_object_name(&plain);
        assert_eq!(decoded.name, plain);
    }

    #[test]
    fn ids_and_paths_reject_traversal() {
        assert_eq!(parse_folder_id("dir:").expect("root"), "");
        assert_eq!(
            parse_folder_id("dir:_meta/audit").expect("nested"),
            "_meta/audit"
        );
        assert!(parse_folder_id("obj:x").is_err());
        assert!(parse_folder_id("dir:../escape").is_err());
        assert!(parse_folder_id("dir:data//x").is_err());

        assert_eq!(
            parse_object_id("obj:data/test.vault").expect("object"),
            "data/test.vault"
        );
        assert!(parse_object_id("dir:data").is_err());
        assert!(parse_object_id("obj:").is_err());
        assert!(parse_object_id("obj:data\\test.vault").is_err());
        assert!(!valid_rel_path("/absolute"));
        assert!(!valid_rel_path("a/"));
        assert!(!valid_rel_path("a/./b"));
        assert!(!valid_rel_path("a/../b"));
        assert!(!valid_rel_path("a\\b"));
    }

    #[test]
    fn snapshot_tokens_round_trip_and_reject_invalid_values() {
        let mut entries = BTreeMap::new();
        entries.insert("data/a.vault".to_string(), "rev-a".to_string());
        entries.insert("data/b.vault".to_string(), "rev-b".to_string());
        let token = encode_snapshot_token(&entries).expect("token");
        assert_eq!(decode_snapshot_token(&token).expect("decode"), entries);
        assert!(decode_snapshot_token("wrong").is_err());
        assert!(decode_snapshot_token("s3snap1:not-base64").is_err());
    }

    #[test]
    fn snapshot_diff_emits_added_changed_and_removed_in_order() {
        let mut previous = BTreeMap::new();
        previous.insert("data/changed.vault".to_string(), "old-rev".to_string());
        previous.insert("data/unchanged.vault".to_string(), "same-rev".to_string());
        previous.insert("data/removed.vault".to_string(), "removed-rev".to_string());

        let fresh = Snapshot {
            token: "fresh".to_string(),
            entries: BTreeMap::from([
                ("data/changed.vault".to_string(), "new-rev".to_string()),
                ("data/unchanged.vault".to_string(), "same-rev".to_string()),
                ("data/newer.vault".to_string(), "newest-rev".to_string()),
            ]),
            objects: vec![
                snapshot_entry(
                    "data/newer.vault",
                    "newer.vault",
                    "newest-rev",
                    "2026-12-23T10:00:00Z",
                ),
                snapshot_entry(
                    "data/changed.vault",
                    "changed.vault",
                    "new-rev",
                    "2026-12-23T09:00:00Z",
                ),
                snapshot_entry(
                    "data/unchanged.vault",
                    "unchanged.vault",
                    "same-rev",
                    "2026-12-23T08:00:00Z",
                ),
            ],
        };

        let changes = diff_snapshot(&previous, &fresh);
        assert_eq!(changes.len(), 3);
        assert_eq!(changes[0].file_id, "obj:data/changed.vault");
        assert!(!changes[0].removed);
        assert_eq!(
            changes[0].file.as_ref().map(|o| o.name.as_str()),
            Some("changed.vault")
        );
        assert_eq!(changes[1].file_id, "obj:data/newer.vault");
        assert!(!changes[1].removed);
        assert_eq!(changes[2].file_id, "obj:data/removed.vault");
        assert!(changes[2].removed);
        assert!(changes[2].file.is_none());
    }

    #[test]
    fn etag_cleaning_and_md5_detection() {
        assert_eq!(clean_etag(" \"ABC123\" "), "abc123");
        assert!(is_md5_like("0123456789abcdef0123456789abcdef"));
        assert!(!is_md5_like("0123456789abcdef0123456789abcdef-2"));
        assert!(!is_md5_like("abc123"));
    }

    #[test]
    fn managed_prefix_scopes_client_to_vaultsync_folder() {
        let config = S3Config {
            provider: StorageProvider::CloudflareR2,
            bucket: "vault-sync-bucket".to_string(),
            key_prefix: "team/vault".to_string(),
            region: String::new(),
            account_id: Some("0123456789abcdef0123456789abcdef".to_string()),
        }
        .normalized()
        .expect("valid config");
        let credentials = S3Credentials::new("access", "secret").expect("credentials");
        let client = S3DriveClient::new(&config, &credentials).expect("client");
        assert_eq!(client.managed_root, "team/vault/VaultSync/");
        assert_eq!(
            client.folder_marker_key("_meta"),
            "team/vault/VaultSync/_meta/.vaultsync-folder"
        );
    }
}
