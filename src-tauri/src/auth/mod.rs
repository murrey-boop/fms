//! Google OAuth 2.0 PKCE and authentication state.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use reqwest::Client;
use reqwest::Response;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const DRIVE_FILE_SCOPE: &str = "https://www.googleapis.com/auth/drive.file";
const TOKEN_SERVICE: &str = "com.murrey.vault-sync.google";
const TOKEN_ACCOUNT: &str = "oauth-tokens";
const TOKEN_CHUNK_ACCOUNT_PREFIX: &str = "oauth-tokens-chunk-";
const TOKEN_CHUNK_MANIFEST_PREFIX: &str = "vault-sync-chunks:";
/// Windows Credential Manager stores credential blobs with a practical limit of
/// roughly 2.5 KB. Keep individual secrets comfortably below that and split
/// larger values across multiple entries.
const TOKEN_CHUNK_SIZE: usize = 1800;
const TOKEN_CHUNK_LIMIT: usize = 16;
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("Google OAuth client ID is not configured")]
    MissingClientId,
    #[error("could not initialize local OAuth callback: {0}")]
    CallbackIo(#[from] std::io::Error),
    #[error("OAuth callback timed out")]
    CallbackTimeout,
    #[error("OAuth callback was invalid")]
    InvalidCallback,
    #[error("Google authorization failed")]
    AuthorizationDenied,
    #[error("OAuth token exchange failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error(
        "Google rejected the OAuth token request (HTTP {status}, error: {code}). The OAuth error code is Google's response; it does not by itself identify the cause."
    )]
    TokenRejected { status: u16, code: &'static str },
    #[error("OAuth response was invalid")]
    InvalidTokenResponse,
    #[error("stored authentication is unavailable")]
    AuthenticationRequired,
    #[error("secure token storage failed: {0}")]
    TokenStorage(String),
    #[error("authentication state lock is unavailable")]
    StateUnavailable,
    #[error("authentication state transition is invalid")]
    InvalidTransition,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthState {
    #[default]
    SignedOut,
    Authorized,
    Refreshing,
    AuthRequired,
}

#[derive(Default)]
pub struct AuthRuntime(Mutex<AuthState>);

impl AuthRuntime {
    pub fn state(&self) -> Result<AuthState, AuthError> {
        self.0
            .lock()
            .map(|state| *state)
            .map_err(|_| AuthError::StateUnavailable)
    }

    pub fn transition(&self, next: AuthState) -> Result<(), AuthError> {
        let mut state = self.0.lock().map_err(|_| AuthError::StateUnavailable)?;
        let valid = matches!(
            (*state, next),
            (AuthState::SignedOut, AuthState::Refreshing)
                | (AuthState::Authorized, AuthState::Refreshing)
                | (AuthState::Authorized, AuthState::AuthRequired)
                | (AuthState::Authorized, AuthState::SignedOut)
                | (AuthState::Refreshing, AuthState::Authorized)
                | (AuthState::Refreshing, AuthState::AuthRequired)
                | (AuthState::Refreshing, AuthState::SignedOut)
                | (AuthState::AuthRequired, AuthState::Refreshing)
                | (AuthState::AuthRequired, AuthState::SignedOut)
        );
        if !valid {
            return Err(AuthError::InvalidTransition);
        }
        *state = next;
        Ok(())
    }

    pub fn restore_from_credentials(&self, has_tokens: bool) -> Result<(), AuthError> {
        let mut state = self.0.lock().map_err(|_| AuthError::StateUnavailable)?;
        *state = if has_tokens {
            AuthState::Authorized
        } else {
            AuthState::SignedOut
        };
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OAuthTokens {
    access_token: String,
    refresh_token: Option<String>,
    expires_at: u64,
    token_type: String,
    scope: String,
}

pub trait TokenStore: Send + Sync {
    fn load(&self) -> Result<Option<OAuthTokens>, AuthError>;
    fn save(&self, tokens: &OAuthTokens) -> Result<(), AuthError>;
    fn delete(&self) -> Result<(), AuthError>;
}

pub struct CredentialManagerTokenStore;

impl CredentialManagerTokenStore {
    fn entry() -> Result<keyring::Entry, AuthError> {
        Self::entry_for(TOKEN_ACCOUNT)
    }

    fn entry_for(account: &str) -> Result<keyring::Entry, AuthError> {
        keyring::Entry::new(TOKEN_SERVICE, account)
            .map_err(|error| AuthError::TokenStorage(error.to_string()))
    }

    fn delete_account(account: &str) -> Result<(), AuthError> {
        match Self::entry_for(account)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(AuthError::TokenStorage(error.to_string())),
        }
    }

    fn delete_chunks() -> Result<(), AuthError> {
        for index in 0..TOKEN_CHUNK_LIMIT {
            Self::delete_account(&format!("{TOKEN_CHUNK_ACCOUNT_PREFIX}{index}"))?;
        }
        Ok(())
    }
}

/// Splits a serialized token blob into Credential Manager-sized chunks without
/// breaking UTF-8 character boundaries.
fn chunk_secret(secret: &str) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut current = String::new();
    for character in secret.chars() {
        if !current.is_empty() && current.len() + character.len_utf8() > TOKEN_CHUNK_SIZE {
            chunks.push(std::mem::take(&mut current));
        }
        current.push(character);
    }
    if !current.is_empty() || chunks.is_empty() {
        chunks.push(current);
    }
    chunks
}

fn chunk_manifest(count: usize) -> String {
    format!("{TOKEN_CHUNK_MANIFEST_PREFIX}{count}")
}

fn parse_chunk_manifest(value: &str) -> Option<usize> {
    let count = value
        .strip_prefix(TOKEN_CHUNK_MANIFEST_PREFIX)?
        .parse::<usize>()
        .ok()?;
    (1..=TOKEN_CHUNK_LIMIT).contains(&count).then_some(count)
}

impl TokenStore for CredentialManagerTokenStore {
    fn load(&self) -> Result<Option<OAuthTokens>, AuthError> {
        let stored = match Self::entry()?.get_password() {
            Ok(serialized) => Zeroizing::new(serialized),
            Err(keyring::Error::NoEntry) => return Ok(None),
            Err(error) => return Err(AuthError::TokenStorage(error.to_string())),
        };
        let serialized = match parse_chunk_manifest(&stored) {
            None => stored,
            Some(count) => {
                let mut combined = Zeroizing::new(String::new());
                for index in 0..count {
                    let account = format!("{TOKEN_CHUNK_ACCOUNT_PREFIX}{index}");
                    match Self::entry_for(&account)?.get_password() {
                        Ok(part) => combined.push_str(&part),
                        Err(keyring::Error::NoEntry) => {
                            return Err(AuthError::TokenStorage(
                                "stored token chunks are incomplete".to_string(),
                            ))
                        }
                        Err(error) => return Err(AuthError::TokenStorage(error.to_string())),
                    }
                }
                combined
            }
        };
        serde_json::from_str(&serialized)
            .map(Some)
            .map_err(|_| AuthError::TokenStorage("stored token data is invalid".to_string()))
    }

    fn save(&self, tokens: &OAuthTokens) -> Result<(), AuthError> {
        let serialized = Zeroizing::new(
            serde_json::to_string(tokens)
                .map_err(|_| AuthError::TokenStorage("could not serialize tokens".to_string()))?,
        );
        Self::delete_chunks()?;
        if serialized.len() <= TOKEN_CHUNK_SIZE {
            return Self::entry()?
                .set_password(&serialized)
                .map_err(|error| AuthError::TokenStorage(error.to_string()));
        }
        let chunks = chunk_secret(&serialized);
        if chunks.len() > TOKEN_CHUNK_LIMIT {
            return Err(AuthError::TokenStorage(
                "stored token data is too large for secure storage".to_string(),
            ));
        }
        Self::entry()?
            .set_password(&chunk_manifest(chunks.len()))
            .map_err(|error| AuthError::TokenStorage(error.to_string()))?;
        for (index, chunk) in chunks.iter().enumerate() {
            let account = format!("{TOKEN_CHUNK_ACCOUNT_PREFIX}{index}");
            Self::entry_for(&account)?
                .set_password(chunk)
                .map_err(|error| AuthError::TokenStorage(error.to_string()))?;
        }
        Ok(())
    }

    fn delete(&self) -> Result<(), AuthError> {
        Self::delete_chunks()?;
        Self::delete_account(TOKEN_ACCOUNT)
    }
}

pub struct GoogleOAuthClient {
    client_id: String,
    client_secret: Option<Zeroizing<String>>,
    http: Client,
    refresh_lock: tokio::sync::Mutex<()>,
}

fn resolve_oauth_config(
    runtime_client_id: Option<&str>,
    built_client_id: Option<&str>,
    runtime_client_secret: Option<&str>,
    built_client_secret: Option<&str>,
) -> Result<(String, Option<Zeroizing<String>>), AuthError> {
    let client_id = [runtime_client_id, built_client_id]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or(AuthError::MissingClientId)?;
    let client_secret = [runtime_client_secret, built_client_secret]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|value| !value.is_empty())
        .map(|value| Zeroizing::new(value.to_string()));
    Ok((client_id, client_secret))
}

impl GoogleOAuthClient {
    pub fn from_environment() -> Result<Self, AuthError> {
        let runtime_client_id = std::env::var("VAULT_SYNC_GOOGLE_CLIENT_ID").ok();
        let runtime_client_secret = std::env::var("VAULT_SYNC_GOOGLE_CLIENT_SECRET")
            .ok()
            .map(Zeroizing::new);
        // Runtime environment variables override the configuration embedded at
        // build time. CI injects the Desktop OAuth client values into release
        // installers so users can sign in without launching from a shell.
        let (client_id, client_secret) = resolve_oauth_config(
            runtime_client_id.as_deref(),
            option_env!("VAULT_SYNC_GOOGLE_CLIENT_ID"),
            runtime_client_secret.as_ref().map(|value| value.as_str()),
            option_env!("VAULT_SYNC_GOOGLE_CLIENT_SECRET"),
        )?;
        // Google requires the Desktop app client secret on the token endpoint
        // (the authorization-code exchange and refresh). Google documents this
        // value as non-confidential for installed apps; it is still never sent
        // in the authorization URL, logged, or exposed to the frontend.
        Ok(Self {
            client_id,
            client_secret,
            http: Client::new(),
            refresh_lock: tokio::sync::Mutex::new(()),
        })
    }

    pub fn new(client_id: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: None,
            http: Client::new(),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn with_client_secret(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: Some(Zeroizing::new(client_secret.into())),
            http: Client::new(),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    fn authorization_code_form<'a>(
        &'a self,
        code: &'a str,
        redirect_uri: &'a str,
        verifier: &'a str,
    ) -> Vec<(&'a str, &'a str)> {
        let mut form = vec![
            ("client_id", self.client_id.as_str()),
            ("code", code),
            ("code_verifier", verifier),
            ("grant_type", "authorization_code"),
            ("redirect_uri", redirect_uri),
        ];
        if let Some(secret) = self.client_secret.as_ref() {
            form.push(("client_secret", secret.as_str()));
        }
        form
    }

    fn refresh_form<'a>(&'a self, refresh_token: &'a str) -> Vec<(&'a str, &'a str)> {
        let mut form = vec![
            ("client_id", self.client_id.as_str()),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ];
        if let Some(secret) = self.client_secret.as_ref() {
            form.push(("client_secret", secret.as_str()));
        }
        form
    }

    pub async fn authorize(
        &self,
        store: &dyn TokenStore,
        open_browser: impl FnOnce(&str) -> Result<(), String>,
    ) -> Result<(), AuthError> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let redirect_uri = format!(
            "http://127.0.0.1:{}/oauth2callback",
            listener.local_addr()?.port()
        );
        let mut state_bytes = [0u8; 32];
        let mut verifier_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut state_bytes);
        OsRng.fill_bytes(&mut verifier_bytes);
        let state = URL_SAFE_NO_PAD.encode(state_bytes);
        let verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

        let authorization_url =
            build_authorization_url(&self.client_id, &redirect_uri, &state, &challenge)?;

        open_browser(authorization_url.as_str()).map_err(|_| AuthError::InvalidCallback)?;
        let callback = timeout(CALLBACK_TIMEOUT, accept_callback(&listener, &state))
            .await
            .map_err(|_| AuthError::CallbackTimeout)??;
        let tokens = self
            .exchange_code(&callback.code, &redirect_uri, &verifier)
            .await?;
        store.save(&tokens)?;
        Ok(())
    }

    pub async fn access_token(&self, store: &dyn TokenStore) -> Result<String, AuthError> {
        let _guard = self.refresh_lock.lock().await;
        let tokens = store.load()?.ok_or(AuthError::AuthenticationRequired)?;
        let now = unix_time();
        if tokens.expires_at > now.saturating_add(60) {
            return Ok(tokens.access_token.clone());
        }
        let refresh_token = tokens
            .refresh_token
            .as_deref()
            .ok_or(AuthError::AuthenticationRequired)?;
        let refreshed = self.refresh(refresh_token).await?;
        store.save(&refreshed)?;
        Ok(refreshed.access_token.clone())
    }

    async fn exchange_code(
        &self,
        code: &str,
        redirect_uri: &str,
        verifier: &str,
    ) -> Result<OAuthTokens, AuthError> {
        let form = self.authorization_code_form(code, redirect_uri, verifier);
        let response = self.http.post(GOOGLE_TOKEN_URL).form(&form).send().await?;
        let response = ensure_token_success(response).await?;
        parse_token_response(response.json::<TokenResponse>().await?)
    }

    async fn refresh(&self, refresh_token: &str) -> Result<OAuthTokens, AuthError> {
        let form = self.refresh_form(refresh_token);
        let response = self.http.post(GOOGLE_TOKEN_URL).form(&form).send().await?;
        let response = ensure_token_success(response).await?;
        let mut tokens = parse_token_response(response.json::<TokenResponse>().await?)?;
        if tokens.refresh_token.is_none() {
            tokens.refresh_token = Some(refresh_token.to_string());
        }
        Ok(tokens)
    }
}

#[derive(Deserialize)]
struct TokenErrorResponse {
    error: Option<String>,
}

async fn ensure_token_success(response: Response) -> Result<Response, AuthError> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }

    let code = response
        .json::<TokenErrorResponse>()
        .await
        .ok()
        .and_then(|body| body.error)
        .as_deref()
        .and_then(known_token_error_code)
        .unwrap_or("unknown");
    Err(AuthError::TokenRejected {
        status: status.as_u16(),
        code,
    })
}

fn known_token_error_code(code: &str) -> Option<&'static str> {
    match code {
        "invalid_request" => Some("invalid_request"),
        "invalid_client" => Some("invalid_client"),
        "invalid_grant" => Some("invalid_grant"),
        "unauthorized_client" => Some("unauthorized_client"),
        "unsupported_grant_type" => Some("unsupported_grant_type"),
        "invalid_scope" => Some("invalid_scope"),
        "access_denied" => Some("access_denied"),
        _ => None,
    }
}

fn build_authorization_url(
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    challenge: &str,
) -> Result<Url, AuthError> {
    let mut url = Url::parse(GOOGLE_AUTH_URL).map_err(|_| AuthError::InvalidTokenResponse)?;
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("scope", DRIVE_FILE_SCOPE)
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", state)
        .append_pair("access_type", "offline")
        .append_pair("prompt", "consent");
    Ok(url)
}

struct Callback {
    code: String,
}

async fn accept_callback(
    listener: &TcpListener,
    expected_state: &str,
) -> Result<Callback, AuthError> {
    loop {
        let (stream, _) = listener.accept().await?;
        match read_callback(stream, expected_state).await {
            CallbackOutcome::Accepted(callback) => return Ok(callback),
            CallbackOutcome::Ignore => continue,
            CallbackOutcome::Error(error) => return Err(error),
        }
    }
}

enum CallbackOutcome {
    Accepted(Callback),
    Ignore,
    Error(AuthError),
}

async fn read_callback(mut stream: TcpStream, expected_state: &str) -> CallbackOutcome {
    let mut request_buf = Vec::with_capacity(512);
    loop {
        let mut chunk = [0u8; 512];
        let bytes_read = match stream.read(&mut chunk).await {
            Ok(n) => n,
            Err(error) => return CallbackOutcome::Error(AuthError::CallbackIo(error)),
        };
        if bytes_read == 0 {
            break;
        }
        request_buf.extend_from_slice(&chunk[..bytes_read]);
        if request_buf.windows(4).any(|w| w == b"\r\n\r\n")
            || request_buf.windows(2).any(|w| w == b"\n\n")
        {
            break;
        }
        if request_buf.len() >= 16_384 {
            let _ =
                write_http_response(&mut stream, "400 Bad Request", "Invalid OAuth request.").await;
            return CallbackOutcome::Error(AuthError::InvalidCallback);
        }
    }

    let request_text = match std::str::from_utf8(&request_buf) {
        Ok(text) => text,
        Err(_) => {
            let _ =
                write_http_response(&mut stream, "400 Bad Request", "Invalid OAuth request.").await;
            return CallbackOutcome::Error(AuthError::InvalidCallback);
        }
    };
    let request_line = request_text.lines().next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    if method != "GET" {
        let _ =
            write_http_response(&mut stream, "405 Method Not Allowed", "Method not allowed.").await;
        return CallbackOutcome::Error(AuthError::InvalidCallback);
    }

    let callback_url = match Url::parse(&format!("http://localhost{target}")) {
        Ok(url) => url,
        Err(_) => {
            let _ = write_http_response(&mut stream, "400 Bad Request", "Invalid OAuth callback.")
                .await;
            return CallbackOutcome::Error(AuthError::InvalidCallback);
        }
    };
    if callback_url.path() != "/oauth2callback" {
        let _ = write_http_response(&mut stream, "404 Not Found", "Not found.").await;
        return CallbackOutcome::Ignore;
    }

    let mut returned_state = None;
    let mut code = None;
    let mut denied = false;
    for (name, value) in callback_url.query_pairs() {
        match name.as_ref() {
            "state" => returned_state = Some(value.into_owned()),
            "code" => code = Some(value.into_owned()),
            "error" => denied = true,
            _ => {}
        }
    }
    if denied {
        let _ = write_http_response(
            &mut stream,
            "403 Forbidden",
            "Google authorization was denied.",
        )
        .await;
        return CallbackOutcome::Error(AuthError::AuthorizationDenied);
    }
    if returned_state.as_deref() != Some(expected_state) {
        let _ = write_http_response(&mut stream, "400 Bad Request", "OAuth state mismatch.").await;
        return CallbackOutcome::Error(AuthError::InvalidCallback);
    }
    let Some(code) = code else {
        let _ = write_http_response(
            &mut stream,
            "400 Bad Request",
            "Missing authorization code.",
        )
        .await;
        return CallbackOutcome::Error(AuthError::InvalidCallback);
    };

    if let Err(error) = write_http_response(
        &mut stream,
        "200 OK",
        "Vault Sync sign-in response received. You can close this tab.",
    )
    .await
    {
        return CallbackOutcome::Error(AuthError::CallbackIo(error));
    }
    CallbackOutcome::Accepted(Callback { code })
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    body: &str,
) -> std::io::Result<()> {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}\n",
        body.len() + 1
    );
    stream.write_all(response.as_bytes()).await
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: u64,
    token_type: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

fn parse_token_response(response: TokenResponse) -> Result<OAuthTokens, AuthError> {
    if response.access_token.is_empty() || response.token_type.is_empty() {
        return Err(AuthError::InvalidTokenResponse);
    }
    Ok(OAuthTokens {
        access_token: response.access_token,
        refresh_token: response.refresh_token,
        expires_at: unix_time().saturating_add(response.expires_in),
        token_type: response.token_type,
        scope: response
            .scope
            .unwrap_or_else(|| DRIVE_FILE_SCOPE.to_string()),
    })
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::{
        accept_callback, build_authorization_url, chunk_manifest, chunk_secret,
        known_token_error_code, parse_chunk_manifest, resolve_oauth_config, AuthError, AuthRuntime,
        AuthState, GoogleOAuthClient, OAuthTokens, TokenStore, DRIVE_FILE_SCOPE, TOKEN_CHUNK_LIMIT,
        TOKEN_CHUNK_SIZE,
    };
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use sha2::{Digest, Sha256};
    use std::sync::Mutex;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    #[derive(Default)]
    struct MemoryTokenStore(Mutex<Option<OAuthTokens>>);

    impl TokenStore for MemoryTokenStore {
        fn load(&self) -> Result<Option<OAuthTokens>, AuthError> {
            Ok(self
                .0
                .lock()
                .map_err(|_| AuthError::StateUnavailable)?
                .clone())
        }

        fn save(&self, tokens: &OAuthTokens) -> Result<(), AuthError> {
            *self.0.lock().map_err(|_| AuthError::StateUnavailable)? = Some(tokens.clone());
            Ok(())
        }

        fn delete(&self) -> Result<(), AuthError> {
            *self.0.lock().map_err(|_| AuthError::StateUnavailable)? = None;
            Ok(())
        }
    }

    #[test]
    fn auth_state_machine_enforces_expected_transitions() {
        let runtime = AuthRuntime::default();
        assert_eq!(runtime.state().expect("state"), AuthState::SignedOut);
        runtime
            .transition(AuthState::Refreshing)
            .expect("refreshing");
        runtime
            .transition(AuthState::Authorized)
            .expect("authorized");
        runtime
            .transition(AuthState::Refreshing)
            .expect("refreshing again");
        runtime
            .transition(AuthState::AuthRequired)
            .expect("auth required");
        runtime
            .transition(AuthState::SignedOut)
            .expect("signed out");
        assert!(runtime.transition(AuthState::Authorized).is_err());
    }

    #[tokio::test]
    async fn missing_credentials_require_authentication() {
        let store = MemoryTokenStore::default();
        let oauth = GoogleOAuthClient::new("public-client-id");
        assert!(matches!(
            oauth.access_token(&store).await,
            Err(AuthError::AuthenticationRequired)
        ));
    }

    #[test]
    fn oauth_config_prefers_runtime_and_falls_back_to_build_time_values() {
        let (id, secret) = resolve_oauth_config(
            Some(" runtime-id "),
            Some("built-id"),
            Some(" runtime-secret "),
            Some("built-secret"),
        )
        .expect("runtime config");
        assert_eq!(id, "runtime-id");
        assert_eq!(
            secret.as_deref().map(String::as_str),
            Some("runtime-secret")
        );

        let (id, secret) =
            resolve_oauth_config(None, Some(" built-id "), Some("  "), Some(" built-secret "))
                .expect("built config");
        assert_eq!(id, "built-id");
        assert_eq!(secret.as_deref().map(String::as_str), Some("built-secret"));

        let (_, secret) = resolve_oauth_config(Some("id"), None, None, None).expect("id only");
        assert!(secret.is_none());
        assert!(matches!(
            resolve_oauth_config(None, Some("   "), Some("secret"), None),
            Err(AuthError::MissingClientId)
        ));
    }

    #[test]
    fn tokens_are_stored_through_the_token_store_interface() {
        let store = MemoryTokenStore::default();
        let tokens = OAuthTokens {
            access_token: "mock-access-token".to_string(),
            refresh_token: Some("mock-refresh-token".to_string()),
            expires_at: u64::MAX,
            token_type: "Bearer".to_string(),
            scope: "https://www.googleapis.com/auth/drive.file".to_string(),
        };
        store.save(&tokens).expect("save");
        assert_eq!(
            store.load().expect("load").expect("present").access_token,
            tokens.access_token
        );
    }

    #[test]
    fn token_secret_is_chunked_below_windows_credential_limit() {
        let large = format!(
            "{{\"access_token\":\"{}\"}}",
            "x".repeat(TOKEN_CHUNK_SIZE * 2)
        );
        let chunks = chunk_secret(&large);
        assert!(chunks.len() >= 3);
        assert!(chunks.iter().all(|chunk| chunk.len() <= TOKEN_CHUNK_SIZE));
        assert_eq!(chunks.concat(), large);
        assert_eq!(
            parse_chunk_manifest(&chunk_manifest(chunks.len())),
            Some(chunks.len())
        );
        assert_eq!(
            parse_chunk_manifest(&chunk_manifest(TOKEN_CHUNK_LIMIT + 1)),
            None
        );
        assert_eq!(parse_chunk_manifest("{\"access_token\":\"x\"}"), None);
    }

    #[test]
    fn typical_serialized_tokens_fit_single_credential_blob() {
        let tokens = OAuthTokens {
            access_token: "a".repeat(256),
            refresh_token: Some("r".repeat(128)),
            expires_at: u64::MAX,
            token_type: "Bearer".to_string(),
            scope: DRIVE_FILE_SCOPE.to_string(),
        };
        let serialized = serde_json::to_string(&tokens).expect("serialize");
        assert!(serialized.len() <= TOKEN_CHUNK_SIZE);
    }

    #[test]
    fn authorization_url_requests_only_drive_file_and_pkce_s256() {
        let verifier = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let url = build_authorization_url(
            "public-client-id",
            "http://127.0.0.1:49152/oauth2callback",
            "csrf-state",
            &challenge,
        )
        .expect("authorization URL");
        let query = url.query_pairs().collect::<Vec<_>>();

        assert!(query.contains(&("scope".into(), DRIVE_FILE_SCOPE.into())));
        assert!(query.contains(&("code_challenge_method".into(), "S256".into())));
        assert!(query.contains(&("code_challenge".into(), challenge.into())));
        assert!(query.iter().all(|(name, _)| name != "client_secret"));
    }

    #[test]
    fn token_forms_include_desktop_client_secret_only_when_configured() {
        let with_secret =
            GoogleOAuthClient::with_client_secret("public-client-id", "desktop-secret");
        let exchange = with_secret.authorization_code_form(
            "auth-code",
            "http://127.0.0.1:49152/oauth2callback",
            "pkce-verifier",
        );
        assert!(exchange.contains(&("client_secret", "desktop-secret")));
        assert!(with_secret
            .refresh_form("refresh-token")
            .contains(&("client_secret", "desktop-secret")));

        let without_secret = GoogleOAuthClient::new("public-client-id");
        let exchange = without_secret.authorization_code_form(
            "auth-code",
            "http://127.0.0.1:49152/oauth2callback",
            "pkce-verifier",
        );
        assert!(exchange.iter().all(|(name, _)| *name != "client_secret"));
        assert!(without_secret
            .refresh_form("refresh-token")
            .iter()
            .all(|(name, _)| *name != "client_secret"));
    }

    #[test]
    fn token_errors_expose_only_known_error_codes() {
        assert_eq!(
            known_token_error_code("invalid_grant"),
            Some("invalid_grant")
        );
        assert_eq!(
            known_token_error_code("invalid_client"),
            Some("invalid_client")
        );
        assert_eq!(known_token_error_code("sensitive-response-text"), None);
    }

    #[tokio::test]
    async fn callback_rejects_a_mismatched_state() {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind callback");
        let address = listener.local_addr().expect("callback address");
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(address).await.expect("connect callback");
            stream
                .write_all(b"GET /oauth2callback?code=auth-code&state=wrong HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .expect("send callback");
        });

        let result = accept_callback(&listener, "expected").await;
        client.await.expect("callback sender");
        assert!(matches!(result, Err(AuthError::InvalidCallback)));
    }

    #[tokio::test]
    async fn callback_ignores_favicon_and_accepts_valid_callback() {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind callback");
        let address = listener.local_addr().expect("callback address");
        let client = tokio::spawn(async move {
            let mut favicon = TcpStream::connect(address).await.expect("connect favicon");
            favicon
                .write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .expect("send favicon");
            drop(favicon);

            let mut valid = TcpStream::connect(address).await.expect("connect valid");
            valid
                .write_all(
                    b"GET /oauth2callback?code=ok-code&state=expected HTTP/1.1\r\nHost: localhost\r\n\r\n",
                )
                .await
                .expect("send valid");
        });

        let result = accept_callback(&listener, "expected")
            .await
            .expect("accepted");
        client.await.expect("callback sender");
        assert_eq!(result.code, "ok-code");
    }

    #[test]
    fn authorized_can_transition_to_auth_required() {
        let runtime = AuthRuntime::default();
        runtime
            .restore_from_credentials(true)
            .expect("restore authorized");
        runtime
            .transition(AuthState::AuthRequired)
            .expect("authorized to auth_required");
        assert_eq!(runtime.state().expect("state"), AuthState::AuthRequired);
    }
}
