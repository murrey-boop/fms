//! Google OAuth 2.0 PKCE and authentication state.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use reqwest::Client;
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
        keyring::Entry::new(TOKEN_SERVICE, TOKEN_ACCOUNT)
            .map_err(|error| AuthError::TokenStorage(error.to_string()))
    }
}

impl TokenStore for CredentialManagerTokenStore {
    fn load(&self) -> Result<Option<OAuthTokens>, AuthError> {
        match Self::entry()?.get_password() {
            Ok(serialized) => serde_json::from_str(&Zeroizing::new(serialized))
                .map(Some)
                .map_err(|_| AuthError::TokenStorage("stored token data is invalid".to_string())),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(AuthError::TokenStorage(error.to_string())),
        }
    }

    fn save(&self, tokens: &OAuthTokens) -> Result<(), AuthError> {
        let serialized = Zeroizing::new(
            serde_json::to_string(tokens)
                .map_err(|_| AuthError::TokenStorage("could not serialize tokens".to_string()))?,
        );
        Self::entry()?
            .set_password(&serialized)
            .map_err(|error| AuthError::TokenStorage(error.to_string()))
    }

    fn delete(&self) -> Result<(), AuthError> {
        match Self::entry()?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(AuthError::TokenStorage(error.to_string())),
        }
    }
}

pub struct GoogleOAuthClient {
    client_id: String,
    http: Client,
}

impl GoogleOAuthClient {
    pub fn from_environment() -> Result<Self, AuthError> {
        let client_id = std::env::var("VAULT_SYNC_GOOGLE_CLIENT_ID")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .ok_or(AuthError::MissingClientId)?;
        Ok(Self {
            client_id,
            http: Client::new(),
        })
    }

    pub fn new(client_id: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            http: Client::new(),
        }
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
        let response = self
            .http
            .post(GOOGLE_TOKEN_URL)
            .form(&[
                ("client_id", self.client_id.as_str()),
                ("code", code),
                ("code_verifier", verifier),
                ("grant_type", "authorization_code"),
                ("redirect_uri", redirect_uri),
            ])
            .send()
            .await?
            .error_for_status()?;
        parse_token_response(response.json::<TokenResponse>().await?)
    }

    async fn refresh(&self, refresh_token: &str) -> Result<OAuthTokens, AuthError> {
        let response = self
            .http
            .post(GOOGLE_TOKEN_URL)
            .form(&[
                ("client_id", self.client_id.as_str()),
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
            ])
            .send()
            .await?
            .error_for_status()?;
        let mut tokens = parse_token_response(response.json::<TokenResponse>().await?)?;
        if tokens.refresh_token.is_none() {
            tokens.refresh_token = Some(refresh_token.to_string());
        }
        Ok(tokens)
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
    let (stream, _) = listener.accept().await?;
    read_callback(stream, expected_state).await
}

async fn read_callback(mut stream: TcpStream, expected_state: &str) -> Result<Callback, AuthError> {
    let mut request_line = Vec::with_capacity(256);
    loop {
        let mut byte = [0u8; 1];
        let bytes_read = stream.read(&mut byte).await?;
        if bytes_read == 0 {
            break;
        }
        request_line.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
        if request_line.len() >= 8192 {
            return Err(AuthError::InvalidCallback);
        }
    }
    stream
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nVault Sync sign-in response received. You can close this tab.\n",
        )
        .await?;

    let request_line =
        std::str::from_utf8(&request_line).map_err(|_| AuthError::InvalidCallback)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(AuthError::InvalidCallback)?;
    let target = parts.next().ok_or(AuthError::InvalidCallback)?;
    if method != "GET" {
        return Err(AuthError::InvalidCallback);
    }
    let callback_url =
        Url::parse(&format!("http://localhost{target}")).map_err(|_| AuthError::InvalidCallback)?;
    if callback_url.path() != "/oauth2callback" {
        return Err(AuthError::InvalidCallback);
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
        return Err(AuthError::AuthorizationDenied);
    }
    if returned_state.as_deref() != Some(expected_state) {
        return Err(AuthError::InvalidCallback);
    }
    Ok(Callback {
        code: code.ok_or(AuthError::InvalidCallback)?,
    })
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
        accept_callback, build_authorization_url, AuthError, AuthRuntime, AuthState,
        GoogleOAuthClient, OAuthTokens, TokenStore, DRIVE_FILE_SCOPE,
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
}
