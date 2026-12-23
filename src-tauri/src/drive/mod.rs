//! Google Drive v3 API. File content passed here must already be encrypted.

use async_trait::async_trait;
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_RANGE, CONTENT_TYPE, LOCATION};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

const DRIVE_API: &str = "https://www.googleapis.com/drive/v3/";
const DRIVE_UPLOAD_API: &str = "https://www.googleapis.com/upload/drive/v3/";
const DRIVE_FIELDS: &str =
    "id,name,mimeType,md5Checksum,headRevisionId,size,parents,trashed,appProperties";
pub const FOLDER_MIME_TYPE: &str = "application/vnd.google-apps.folder";
const UPLOAD_CHUNK_BYTES: usize = 1024 * 1024; // Multiple of 256 KiB required by Drive resumable API.

#[derive(Debug, Error)]
pub enum DriveError {
    #[error("Drive request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Drive response was invalid")]
    InvalidResponse,
    #[error("resumable upload session did not return a location")]
    MissingUploadLocation,
    #[error("Drive API returned a non-success status: {0}")]
    Status(StatusCode),
    #[error("storage service returned HTTP {0}")]
    StorageStatus(u16),
    #[error("storage object was not found")]
    NotFound,
    #[error("storage service request failed")]
    StorageUnavailable,
    #[error("storage configuration is invalid")]
    InvalidConfiguration,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DriveObject {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub mime_type: String,
    #[serde(default)]
    pub md5_checksum: Option<String>,
    #[serde(default)]
    pub head_revision_id: Option<String>,
    #[serde(default)]
    pub size: Option<String>,
    #[serde(default)]
    pub parents: Vec<String>,
    #[serde(default)]
    pub trashed: bool,
    #[serde(default)]
    pub app_properties: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DriveChange {
    pub file_id: String,
    #[serde(default)]
    pub removed: bool,
    #[serde(default)]
    pub file: Option<DriveObject>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChangesPage {
    #[serde(default)]
    pub changes: Vec<DriveChange>,
    #[serde(default)]
    pub next_page_token: Option<String>,
    #[serde(default)]
    pub new_start_page_token: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewDriveFile {
    pub name: String,
    pub mime_type: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parents: Vec<String>,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub app_properties: HashMap<String, String>,
}

impl NewDriveFile {
    pub fn vault_folder() -> Self {
        Self {
            name: "VaultSync".to_string(),
            mime_type: FOLDER_MIME_TYPE.to_string(),
            parents: Vec::new(),
            app_properties: HashMap::new(),
        }
    }

    pub fn encrypted_object(object_uuid: uuid::Uuid, parent_id: String, op_id: String) -> Self {
        let mut app_properties = HashMap::new();
        app_properties.insert("op_id".to_string(), op_id);
        Self {
            name: format!("{object_uuid}.vault"),
            mime_type: "application/octet-stream".to_string(),
            parents: vec![parent_id],
            app_properties,
        }
    }

    pub fn folder(name: impl Into<String>, parent_id: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            mime_type: FOLDER_MIME_TYPE.to_string(),
            parents: vec![parent_id.into()],
            app_properties: HashMap::new(),
        }
    }

    pub fn named_blob(name: impl Into<String>, parent_id: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            mime_type: "application/octet-stream".to_string(),
            parents: vec![parent_id.into()],
            app_properties: HashMap::new(),
        }
    }
}

#[async_trait]
pub trait DriveApi: Send + Sync {
    async fn find_vault_folder(&self) -> Result<Option<DriveObject>, DriveError>;
    async fn create(&self, metadata: NewDriveFile) -> Result<DriveObject, DriveError>;
    async fn upload_resumable(
        &self,
        metadata: NewDriveFile,
        encrypted_content: Vec<u8>,
    ) -> Result<DriveObject, DriveError>;
    async fn download(&self, file_id: &str) -> Result<Vec<u8>, DriveError>;
    async fn list_children(&self, parent_id: &str) -> Result<Vec<DriveObject>, DriveError>;
    async fn get_start_page_token(&self) -> Result<String, DriveError>;
    async fn list_changes(&self, page_token: &str) -> Result<ChangesPage, DriveError>;
    async fn find_by_op_id(
        &self,
        parent_id: &str,
        op_id: &str,
    ) -> Result<Option<DriveObject>, DriveError>;
    async fn trash(&self, file_id: &str) -> Result<(), DriveError>;
}

pub struct GoogleDriveClient {
    http: Client,
    access_token: Zeroizing<String>,
}

pub async fn create_vault_folder<D: DriveApi>(drive: &D) -> Result<DriveObject, DriveError> {
    if let Some(folder) = drive.find_vault_folder().await? {
        return Ok(folder);
    }
    drive.create(NewDriveFile::vault_folder()).await
}

pub async fn ensure_subfolder<D: DriveApi>(
    drive: &D,
    parent_id: &str,
    name: &str,
) -> Result<DriveObject, DriveError> {
    let children = drive.list_children(parent_id).await?;
    if let Some(existing) = children
        .into_iter()
        .find(|obj| obj.name == name && obj.mime_type == FOLDER_MIME_TYPE && !obj.trashed)
    {
        return Ok(existing);
    }
    drive.create(NewDriveFile::folder(name, parent_id)).await
}

pub async fn upload_encrypted_object<D: DriveApi>(
    drive: &D,
    object_uuid: uuid::Uuid,
    parent_id: String,
    op_id: String,
    ciphertext: Vec<u8>,
) -> Result<DriveObject, DriveError> {
    drive
        .upload_resumable(
            NewDriveFile::encrypted_object(object_uuid, parent_id, op_id),
            ciphertext,
        )
        .await
}

impl GoogleDriveClient {
    pub fn new(access_token: impl Into<String>) -> Self {
        Self {
            http: Client::new(),
            access_token: Zeroizing::new(access_token.into()),
        }
    }

    fn api_url(path: &[&str]) -> Result<Url, DriveError> {
        let mut url = Url::parse(DRIVE_API).map_err(|_| DriveError::InvalidResponse)?;
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| DriveError::InvalidResponse)?;
            segments.pop_if_empty();
            segments.extend(path.iter().copied());
        }
        Ok(url)
    }

    fn upload_url(path: &[&str]) -> Result<Url, DriveError> {
        let mut url = Url::parse(DRIVE_UPLOAD_API).map_err(|_| DriveError::InvalidResponse)?;
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| DriveError::InvalidResponse)?;
            segments.pop_if_empty();
            segments.extend(path.iter().copied());
        }
        Ok(url)
    }

    fn auth_headers(&self) -> Result<HeaderMap, DriveError> {
        let mut headers = HeaderMap::new();
        let bearer = format!("Bearer {}", self.access_token.as_str());
        headers.insert(
            reqwest::header::AUTHORIZATION,
            HeaderValue::from_str(&bearer).map_err(|_| DriveError::InvalidResponse)?,
        );
        Ok(headers)
    }

    async fn parse_object(response: reqwest::Response) -> Result<DriveObject, DriveError> {
        response
            .error_for_status()?
            .json()
            .await
            .map_err(Into::into)
    }

    pub async fn initiate_resumable_upload(
        &self,
        metadata: &NewDriveFile,
        total_len: usize,
    ) -> Result<Url, DriveError> {
        let mut url = Self::upload_url(&["files"])?;
        url.query_pairs_mut()
            .append_pair("uploadType", "resumable")
            .append_pair("fields", DRIVE_FIELDS);
        let mut headers = self.auth_headers()?;
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=UTF-8"),
        );
        headers.insert(
            "x-upload-content-type",
            HeaderValue::from_static("application/octet-stream"),
        );
        let content_length = HeaderValue::from_str(&total_len.to_string())
            .map_err(|_| DriveError::InvalidResponse)?;
        headers.insert("x-upload-content-length", content_length);

        let response = self
            .http
            .post(url)
            .headers(headers)
            .json(metadata)
            .send()
            .await?
            .error_for_status()?;
        let upload_location = response
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or(DriveError::MissingUploadLocation)?;
        let upload_url = Url::parse(upload_location).map_err(|_| DriveError::InvalidResponse)?;
        if upload_url.scheme() != "https" || upload_url.host_str() != Some("www.googleapis.com") {
            return Err(DriveError::InvalidResponse);
        }
        Ok(upload_url)
    }

    pub async fn upload_resumable_chunks(
        &self,
        upload_url: Url,
        encrypted_content: &[u8],
    ) -> Result<DriveObject, DriveError> {
        let total_len = encrypted_content.len();
        if total_len == 0 {
            let mut headers = self.auth_headers()?;
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            headers.insert(CONTENT_RANGE, HeaderValue::from_static("bytes */0"));
            let response = self.http.put(upload_url).headers(headers).send().await?;
            return Self::parse_object(response).await;
        }

        let mut offset = 0usize;
        while offset < total_len {
            let end = (offset + UPLOAD_CHUNK_BYTES).min(total_len);
            let chunk = &encrypted_content[offset..end];
            let range = format!("bytes {}-{}/{}", offset, end - 1, total_len);
            let mut headers = self.auth_headers()?;
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            headers.insert(
                CONTENT_RANGE,
                HeaderValue::from_str(&range).map_err(|_| DriveError::InvalidResponse)?,
            );
            let response = self
                .http
                .put(upload_url.clone())
                .headers(headers)
                .body(chunk.to_vec())
                .send()
                .await?;
            if response.status().as_u16() == 308 {
                offset = end;
                continue;
            }
            return Self::parse_object(response).await;
        }
        Err(DriveError::InvalidResponse)
    }
}

#[async_trait]
impl DriveApi for GoogleDriveClient {
    async fn find_vault_folder(&self) -> Result<Option<DriveObject>, DriveError> {
        let mut url = Self::api_url(&["files"])?;
        url.query_pairs_mut()
            .append_pair(
                "q",
                "'root' in parents and name = 'VaultSync' and mimeType = 'application/vnd.google-apps.folder' and trashed = false",
            )
            .append_pair("spaces", "drive")
            .append_pair("orderBy", "createdTime asc")
            .append_pair("pageSize", "10")
            .append_pair("fields", &format!("files({DRIVE_FIELDS})"));
        let response = self
            .http
            .get(url)
            .headers(self.auth_headers()?)
            .send()
            .await?
            .error_for_status()?;
        let result = response.json::<FileListResponse>().await?;
        Ok(result.files.into_iter().next())
    }

    async fn create(&self, metadata: NewDriveFile) -> Result<DriveObject, DriveError> {
        let mut url = Self::api_url(&["files"])?;
        url.query_pairs_mut().append_pair("fields", DRIVE_FIELDS);
        let response = self
            .http
            .post(url)
            .headers(self.auth_headers()?)
            .json(&metadata)
            .send()
            .await?;
        Self::parse_object(response).await
    }

    async fn upload_resumable(
        &self,
        metadata: NewDriveFile,
        encrypted_content: Vec<u8>,
    ) -> Result<DriveObject, DriveError> {
        let upload_url = self
            .initiate_resumable_upload(&metadata, encrypted_content.len())
            .await?;
        self.upload_resumable_chunks(upload_url, &encrypted_content)
            .await
    }

    async fn download(&self, file_id: &str) -> Result<Vec<u8>, DriveError> {
        let mut url = Self::api_url(&["files", file_id])?;
        url.query_pairs_mut().append_pair("alt", "media");
        let response = self
            .http
            .get(url)
            .headers(self.auth_headers()?)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.bytes().await?.to_vec())
    }

    async fn list_children(&self, parent_id: &str) -> Result<Vec<DriveObject>, DriveError> {
        let mut url = Self::api_url(&["files"])?;
        let escaped = parent_id.replace('\'', "\\'");
        let query = format!("'{escaped}' in parents and trashed = false");
        url.query_pairs_mut()
            .append_pair("q", &query)
            .append_pair("spaces", "drive")
            .append_pair("pageSize", "1000")
            .append_pair("fields", &format!("files({DRIVE_FIELDS})"));
        let response = self
            .http
            .get(url)
            .headers(self.auth_headers()?)
            .send()
            .await?
            .error_for_status()?;
        let parsed: FileListResponse = response.json().await?;
        Ok(parsed.files)
    }

    async fn list_changes(&self, page_token: &str) -> Result<ChangesPage, DriveError> {
        let mut url = Self::api_url(&["changes"])?;
        url.query_pairs_mut()
            .append_pair("pageToken", page_token)
            .append_pair("spaces", "drive")
            .append_pair("includeRemoved", "true")
            .append_pair("fields", "nextPageToken,newStartPageToken,changes(fileId,removed,file(id,name,mimeType,md5Checksum,headRevisionId,size,parents,trashed,appProperties))");
        let response = self
            .http
            .get(url)
            .headers(self.auth_headers()?)
            .send()
            .await?
            .error_for_status()?;
        response.json().await.map_err(Into::into)
    }

    async fn get_start_page_token(&self) -> Result<String, DriveError> {
        let url = Self::api_url(&["changes", "startPageToken"])?;
        let response = self
            .http
            .get(url)
            .headers(self.auth_headers()?)
            .send()
            .await?
            .error_for_status()?;
        let parsed: StartPageTokenResponse = response.json().await?;
        Ok(parsed.start_page_token)
    }

    async fn find_by_op_id(
        &self,
        parent_id: &str,
        op_id: &str,
    ) -> Result<Option<DriveObject>, DriveError> {
        let mut url = Self::api_url(&["files"])?;
        let escaped_parent = parent_id.replace('\'', "\\'");
        let escaped_op = op_id.replace('\'', "\\'");
        let query = format!(
            "'{escaped_parent}' in parents and trashed = false and appProperties has {{ key='op_id' and value='{escaped_op}' }}"
        );
        url.query_pairs_mut()
            .append_pair("q", &query)
            .append_pair("spaces", "drive")
            .append_pair("pageSize", "1")
            .append_pair("fields", &format!("files({DRIVE_FIELDS})"));
        let response = self
            .http
            .get(url)
            .headers(self.auth_headers()?)
            .send()
            .await?
            .error_for_status()?;
        let result = response.json::<FileListResponse>().await?;
        Ok(result.files.into_iter().next())
    }

    async fn trash(&self, file_id: &str) -> Result<(), DriveError> {
        let mut url = Self::api_url(&["files", file_id])?;
        url.query_pairs_mut().append_pair("fields", "id,trashed");
        let response = self
            .http
            .patch(url)
            .headers(self.auth_headers()?)
            .json(&serde_json::json!({ "trashed": true }))
            .send()
            .await?;
        let response = response.error_for_status()?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(DriveError::Status(response.status()))
        }
    }
}

#[derive(Deserialize)]
struct FileListResponse {
    #[serde(default)]
    files: Vec<DriveObject>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StartPageTokenResponse {
    start_page_token: String,
}

#[cfg(test)]
mod tests {
    use super::{ChangesPage, DriveApi, DriveChange, DriveError, DriveObject, NewDriveFile};
    use async_trait::async_trait;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockDrive {
        objects: Mutex<HashMap<String, (DriveObject, Vec<u8>)>>,
        changes: Mutex<Vec<DriveChange>>,
        trashed: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl DriveApi for MockDrive {
        async fn find_vault_folder(&self) -> Result<Option<DriveObject>, DriveError> {
            Ok(self
                .objects
                .lock()
                .map_err(|_| DriveError::InvalidResponse)?
                .values()
                .map(|(object, _)| object)
                .find(|object| object.name == "VaultSync")
                .cloned())
        }

        async fn create(&self, metadata: NewDriveFile) -> Result<DriveObject, DriveError> {
            let object = DriveObject {
                id: "mock-id".to_string(),
                name: metadata.name,
                mime_type: metadata.mime_type,
                md5_checksum: None,
                head_revision_id: Some("revision-1".to_string()),
                size: None,
                parents: metadata.parents,
                trashed: false,
                app_properties: metadata.app_properties,
            };
            self.objects
                .lock()
                .map_err(|_| DriveError::InvalidResponse)?
                .insert(object.id.clone(), (object.clone(), Vec::new()));
            Ok(object)
        }

        async fn upload_resumable(
            &self,
            metadata: NewDriveFile,
            encrypted_content: Vec<u8>,
        ) -> Result<DriveObject, DriveError> {
            let mut object = self.create(metadata).await?;
            object.size = Some(encrypted_content.len().to_string());
            self.objects
                .lock()
                .map_err(|_| DriveError::InvalidResponse)?
                .insert(object.id.clone(), (object.clone(), encrypted_content));
            Ok(object)
        }

        async fn download(&self, file_id: &str) -> Result<Vec<u8>, DriveError> {
            self.objects
                .lock()
                .map_err(|_| DriveError::InvalidResponse)?
                .get(file_id)
                .map(|(_, bytes)| bytes.clone())
                .ok_or(DriveError::InvalidResponse)
        }

        async fn list_children(&self, parent_id: &str) -> Result<Vec<DriveObject>, DriveError> {
            Ok(self
                .objects
                .lock()
                .map_err(|_| DriveError::InvalidResponse)?
                .values()
                .map(|(obj, _)| obj)
                .filter(|obj| obj.parents.iter().any(|p| p == parent_id) && !obj.trashed)
                .cloned()
                .collect())
        }

        async fn list_changes(&self, _page_token: &str) -> Result<ChangesPage, DriveError> {
            Ok(ChangesPage {
                changes: self
                    .changes
                    .lock()
                    .map_err(|_| DriveError::InvalidResponse)?
                    .clone(),
                next_page_token: Some("next-token".to_string()),
                new_start_page_token: None,
            })
        }

        async fn get_start_page_token(&self) -> Result<String, DriveError> {
            Ok("start-token".to_string())
        }

        async fn find_by_op_id(
            &self,
            _parent_id: &str,
            op_id: &str,
        ) -> Result<Option<DriveObject>, DriveError> {
            Ok(self
                .objects
                .lock()
                .map_err(|_| DriveError::InvalidResponse)?
                .values()
                .map(|(obj, _)| obj)
                .find(|obj| obj.app_properties.get("op_id").map(String::as_str) == Some(op_id))
                .cloned())
        }

        async fn trash(&self, file_id: &str) -> Result<(), DriveError> {
            self.trashed
                .lock()
                .map_err(|_| DriveError::InvalidResponse)?
                .push(file_id.to_string());
            Ok(())
        }
    }

    #[tokio::test]
    async fn mock_drive_supports_create_upload_download_changes_and_trash() {
        let drive = MockDrive::default();
        let folder = super::create_vault_folder(&drive)
            .await
            .expect("create folder");
        let existing_folder = super::create_vault_folder(&drive)
            .await
            .expect("reuse existing folder");
        assert_eq!(folder.id, existing_folder.id);
        let object_uuid = uuid::Uuid::new_v4();
        let upload = super::upload_encrypted_object(
            &drive,
            object_uuid,
            folder.id.clone(),
            "op-1".to_string(),
            b"ciphertext".to_vec(),
        )
        .await
        .expect("upload ciphertext");
        assert_eq!(upload.name, format!("{object_uuid}.vault"));

        assert_eq!(
            drive.download(&upload.id).await.expect("download"),
            b"ciphertext"
        );
        assert_eq!(
            drive
                .list_changes("start-token")
                .await
                .expect("changes")
                .next_page_token
                .as_deref(),
            Some("next-token")
        );
        drive.trash(&upload.id).await.expect("trash");
        assert_eq!(
            drive.trashed.lock().expect("trash log").as_slice(),
            &[upload.id]
        );
    }
}
