//! Cryptography primitives and key hierarchy module.

use argon2::{Algorithm, Argon2, Params, Version};
use base32::Alphabet;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::aead::generic_array::GenericArray;
use chacha20poly1305::aead::stream::{DecryptorBE32, EncryptorBE32};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

const MASTER_KEY_LEN: usize = 32;
const ARGON2_MEM_KIB: u32 = 64 * 1024;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;
const CHUNK_SIZE: usize = 1024 * 1024;
const MAGIC: &[u8; 4] = b"VSF1";
const VERSION: u8 = 1;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid key material")]
    InvalidKeyMaterial,
    #[error("invalid recovery key format")]
    InvalidRecoveryKey,
    #[error("argon2 key derivation failed")]
    Argon2,
    #[error("aead encryption/decryption failed")]
    Aead,
    #[error("serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("header is invalid or truncated")]
    InvalidHeader,
    #[error("chunk stream is invalid")]
    InvalidChunkStream,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultKeys {
    pub version: u8,
    pub passphrase: PassphraseEnvelope,
    pub recovery: RecoveryEnvelope,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PassphraseEnvelope {
    pub salt_b64: String,
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryEnvelope {
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileMetadata {
    pub rel_path: String,
    pub original_name: String,
    pub size: u64,
    pub plaintext_mtime: i64,
    pub plaintext_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedVaultFile {
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedVaultFile {
    pub metadata: FileMetadata,
    pub plaintext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultCreation {
    pub keys: VaultKeys,
    pub recovery_key_display: String,
}

pub fn create_vault(passphrase: &str) -> Result<VaultCreation, CryptoError> {
    let mk = Zeroizing::new(random_key());
    let recovery_key = Zeroizing::new(random_key());

    let passphrase_envelope = wrap_master_with_passphrase(&mk, passphrase)?;
    let recovery_envelope = wrap_master_with_recovery_key(&mk, &recovery_key)?;
    let recovery_key_display = format_recovery_key(&recovery_key);

    Ok(VaultCreation {
        keys: VaultKeys {
            version: 1,
            passphrase: passphrase_envelope,
            recovery: recovery_envelope,
        },
        recovery_key_display,
    })
}

pub fn unwrap_master_key_with_passphrase(
    keys: &VaultKeys,
    passphrase: &str,
) -> Result<[u8; MASTER_KEY_LEN], CryptoError> {
    let salt = decode_fixed::<16>(&keys.passphrase.salt_b64)?;
    let nonce = decode_fixed::<24>(&keys.passphrase.nonce_b64)?;
    let ciphertext = B64
        .decode(keys.passphrase.ciphertext_b64.as_bytes())
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    let kek = derive_passphrase_kek(
        passphrase,
        &salt,
        keys.passphrase.mem_kib,
        keys.passphrase.iterations,
        keys.passphrase.parallelism,
    )?;
    let mk = decrypt_key_material(&kek, &nonce, &ciphertext)?;
    to_fixed_32(&mk)
}

pub fn unwrap_master_key_with_recovery_key(
    keys: &VaultKeys,
    recovery_key_display: &str,
) -> Result<[u8; MASTER_KEY_LEN], CryptoError> {
    let recovery_key = parse_recovery_key(recovery_key_display)?;
    let nonce = decode_fixed::<24>(&keys.recovery.nonce_b64)?;
    let ciphertext = B64
        .decode(keys.recovery.ciphertext_b64.as_bytes())
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    let mk = decrypt_key_material(&recovery_key, &nonce, &ciphertext)?;
    to_fixed_32(&mk)
}

pub fn rewrap_master_key_with_new_passphrase(
    keys: &VaultKeys,
    current_passphrase: &str,
    new_passphrase: &str,
) -> Result<VaultKeys, CryptoError> {
    let mk = unwrap_master_key_with_passphrase(keys, current_passphrase)?;
    let new_passphrase_envelope = wrap_master_with_passphrase(&mk, new_passphrase)?;

    Ok(VaultKeys {
        version: keys.version,
        passphrase: new_passphrase_envelope,
        recovery: keys.recovery.clone(),
    })
}

pub fn derive_subkey(
    master_key: &[u8; MASTER_KEY_LEN],
    info: &[u8],
) -> Result<[u8; 32], CryptoError> {
    let hk = Hkdf::<Sha256>::new(None, master_key);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out)
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    Ok(out)
}

pub fn encrypt_file(
    file_wrap_key: &[u8; 32],
    metadata: &FileMetadata,
    plaintext: &[u8],
) -> Result<EncryptedVaultFile, CryptoError> {
    let dek = random_key();
    let wrapped_dek_nonce = random_nonce_24();
    let wrapped_dek = encrypt_key_material(file_wrap_key, &wrapped_dek_nonce, &dek)?;

    let mut header_aad = Vec::new();
    header_aad.extend_from_slice(MAGIC);
    header_aad.push(VERSION);
    header_aad.extend_from_slice(&wrapped_dek_nonce);
    header_aad.extend_from_slice(&(wrapped_dek.len() as u32).to_le_bytes());
    header_aad.extend_from_slice(&wrapped_dek);

    let stream_nonce = random_stream_nonce();
    header_aad.push(stream_nonce.len() as u8);
    header_aad.extend_from_slice(&stream_nonce);

    let metadata_nonce = random_nonce_24();
    let metadata_ciphertext = encrypt_metadata(&dek, &metadata_nonce, &header_aad, metadata)?;

    let mut file_bytes = Vec::new();
    file_bytes.extend_from_slice(&header_aad);
    file_bytes.extend_from_slice(&metadata_nonce);
    file_bytes.extend_from_slice(&(metadata_ciphertext.len() as u32).to_le_bytes());
    file_bytes.extend_from_slice(&metadata_ciphertext);

    let stream_cipher = XChaCha20Poly1305::new(Key::from_slice(&dek));
    let mut encryptor =
        EncryptorBE32::from_aead(stream_cipher, GenericArray::from_slice(&stream_nonce));
    if plaintext.is_empty() {
        let empty = encryptor
            .encrypt_last(&[][..])
            .map_err(|_| CryptoError::Aead)?;
        file_bytes.extend_from_slice(&(empty.len() as u32).to_le_bytes());
        file_bytes.extend_from_slice(&empty);
    } else {
        let chunks = plaintext.chunks(CHUNK_SIZE).collect::<Vec<_>>();
        for chunk in chunks.iter().take(chunks.len().saturating_sub(1)) {
            let ciphertext = encryptor
                .encrypt_next(*chunk)
                .map_err(|_| CryptoError::Aead)?;
            file_bytes.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
            file_bytes.extend_from_slice(&ciphertext);
        }
        let last_chunk = chunks
            .last()
            .copied()
            .ok_or(CryptoError::InvalidChunkStream)?;
        let final_ciphertext = encryptor
            .encrypt_last(last_chunk)
            .map_err(|_| CryptoError::Aead)?;
        file_bytes.extend_from_slice(&(final_ciphertext.len() as u32).to_le_bytes());
        file_bytes.extend_from_slice(&final_ciphertext);
    }

    Ok(EncryptedVaultFile { bytes: file_bytes })
}

pub fn decrypt_file(
    file_wrap_key: &[u8; 32],
    encrypted: &EncryptedVaultFile,
) -> Result<DecryptedVaultFile, CryptoError> {
    let mut cursor = 0usize;
    let magic = read_exact(&encrypted.bytes, &mut cursor, 4)?;
    if magic != MAGIC {
        return Err(CryptoError::InvalidHeader);
    }

    let version = read_u8(&encrypted.bytes, &mut cursor)?;
    if version != VERSION {
        return Err(CryptoError::InvalidHeader);
    }

    let wrapped_dek_nonce = to_fixed_24(read_exact(&encrypted.bytes, &mut cursor, 24)?)?;
    let wrapped_dek_len = read_u32(&encrypted.bytes, &mut cursor)? as usize;
    let wrapped_dek = read_exact(&encrypted.bytes, &mut cursor, wrapped_dek_len)?;
    let stream_nonce_len = read_u8(&encrypted.bytes, &mut cursor)? as usize;
    let stream_nonce = read_exact(&encrypted.bytes, &mut cursor, stream_nonce_len)?;

    let mut header_aad = Vec::new();
    header_aad.extend_from_slice(MAGIC);
    header_aad.push(version);
    header_aad.extend_from_slice(&wrapped_dek_nonce);
    header_aad.extend_from_slice(&(wrapped_dek_len as u32).to_le_bytes());
    header_aad.extend_from_slice(wrapped_dek);
    header_aad.push(stream_nonce_len as u8);
    header_aad.extend_from_slice(stream_nonce);

    let metadata_nonce = to_fixed_24(read_exact(&encrypted.bytes, &mut cursor, 24)?)?;
    let metadata_len = read_u32(&encrypted.bytes, &mut cursor)? as usize;
    let metadata_ciphertext = read_exact(&encrypted.bytes, &mut cursor, metadata_len)?;

    let dek = decrypt_key_material(file_wrap_key, &wrapped_dek_nonce, wrapped_dek)?;
    let dek_array = to_fixed_32(&dek)?;
    let metadata = decrypt_metadata(
        &dek_array,
        &metadata_nonce,
        &header_aad,
        metadata_ciphertext,
    )?;

    let mut decryptor = DecryptorBE32::from_aead(
        XChaCha20Poly1305::new(Key::from_slice(&dek_array)),
        GenericArray::from_slice(stream_nonce),
    );
    let mut ciphertext_chunks = Vec::new();
    while cursor < encrypted.bytes.len() {
        let clen = read_u32(&encrypted.bytes, &mut cursor)? as usize;
        if clen == 0 {
            return Err(CryptoError::InvalidChunkStream);
        }
        let chunk = read_exact(&encrypted.bytes, &mut cursor, clen)?;
        ciphertext_chunks.push(chunk.to_vec());
    }

    if ciphertext_chunks.is_empty() {
        return Err(CryptoError::InvalidChunkStream);
    }

    let mut plaintext = Vec::new();
    for chunk in ciphertext_chunks
        .iter()
        .take(ciphertext_chunks.len().saturating_sub(1))
    {
        let dec = decryptor
            .decrypt_next(chunk.as_slice())
            .map_err(|_| CryptoError::Aead)?;
        plaintext.extend_from_slice(&dec);
    }

    let final_chunk = ciphertext_chunks
        .last()
        .ok_or(CryptoError::InvalidChunkStream)?;
    let final_plaintext = decryptor
        .decrypt_last(final_chunk.as_slice())
        .map_err(|_| CryptoError::Aead)?;
    plaintext.extend_from_slice(&final_plaintext);

    Ok(DecryptedVaultFile {
        metadata,
        plaintext,
    })
}

fn wrap_master_with_passphrase(
    master_key: &[u8; MASTER_KEY_LEN],
    passphrase: &str,
) -> Result<PassphraseEnvelope, CryptoError> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let kek = derive_passphrase_kek(
        passphrase,
        &salt,
        ARGON2_MEM_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )?;
    let nonce = random_nonce_24();
    let ciphertext = encrypt_key_material(&kek, &nonce, master_key)?;

    Ok(PassphraseEnvelope {
        salt_b64: B64.encode(salt),
        mem_kib: ARGON2_MEM_KIB,
        iterations: ARGON2_T_COST,
        parallelism: ARGON2_P_COST,
        nonce_b64: B64.encode(nonce),
        ciphertext_b64: B64.encode(ciphertext),
    })
}

fn wrap_master_with_recovery_key(
    master_key: &[u8; MASTER_KEY_LEN],
    recovery_key: &[u8; MASTER_KEY_LEN],
) -> Result<RecoveryEnvelope, CryptoError> {
    let nonce = random_nonce_24();
    let ciphertext = encrypt_key_material(recovery_key, &nonce, master_key)?;
    Ok(RecoveryEnvelope {
        nonce_b64: B64.encode(nonce),
        ciphertext_b64: B64.encode(ciphertext),
    })
}

fn derive_passphrase_kek(
    passphrase: &str,
    salt: &[u8; 16],
    mem_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let params = Params::new(mem_kib, iterations, parallelism, Some(32))
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|_| CryptoError::Argon2)?;
    Ok(out)
}

fn encrypt_key_material(
    key: &[u8; 32],
    nonce: &[u8; 24],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt(XNonce::from_slice(nonce), plaintext)
        .map_err(|_| CryptoError::Aead)
}

fn decrypt_key_material(
    key: &[u8; 32],
    nonce: &[u8; 24],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(XNonce::from_slice(nonce), ciphertext)
        .map_err(|_| CryptoError::Aead)
}

fn encrypt_metadata(
    dek: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    metadata: &FileMetadata,
) -> Result<Vec<u8>, CryptoError> {
    let bytes = serde_json::to_vec(metadata)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(dek));
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            chacha20poly1305::aead::Payload { msg: &bytes, aad },
        )
        .map_err(|_| CryptoError::Aead)
}

fn decrypt_metadata(
    dek: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<FileMetadata, CryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(dek));
    let plain = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            chacha20poly1305::aead::Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Aead)?;
    Ok(serde_json::from_slice(&plain)?)
}

fn random_key() -> [u8; 32] {
    let mut out = [0u8; 32];
    OsRng.fill_bytes(&mut out);
    out
}

fn random_nonce_24() -> [u8; 24] {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

fn random_stream_nonce() -> [u8; 19] {
    let mut nonce = [0u8; 19];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

fn format_recovery_key(raw: &[u8; 32]) -> String {
    let encoded = base32::encode(Alphabet::Rfc4648 { padding: false }, raw);
    let mut grouped = String::new();
    for (idx, ch) in encoded.chars().enumerate() {
        if idx > 0 && idx % 4 == 0 {
            grouped.push('-');
        }
        grouped.push(ch);
    }
    grouped
}

fn parse_recovery_key(display: &str) -> Result<[u8; 32], CryptoError> {
    let normalized = display
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_uppercase();
    let decoded = base32::decode(Alphabet::Rfc4648 { padding: false }, &normalized)
        .ok_or(CryptoError::InvalidRecoveryKey)?;
    to_fixed_32(&decoded)
}

fn decode_fixed<const N: usize>(value: &str) -> Result<[u8; N], CryptoError> {
    let decoded = B64
        .decode(value.as_bytes())
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    decoded
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyMaterial)
}

fn to_fixed_32(input: &[u8]) -> Result<[u8; 32], CryptoError> {
    input
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyMaterial)
}

fn to_fixed_24(input: &[u8]) -> Result<[u8; 24], CryptoError> {
    input.try_into().map_err(|_| CryptoError::InvalidHeader)
}

fn read_u8(bytes: &[u8], cursor: &mut usize) -> Result<u8, CryptoError> {
    let out = *bytes.get(*cursor).ok_or(CryptoError::InvalidHeader)?;
    *cursor += 1;
    Ok(out)
}

fn read_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32, CryptoError> {
    let raw = read_exact(bytes, cursor, 4)?;
    Ok(u32::from_le_bytes(
        raw.try_into().map_err(|_| CryptoError::InvalidHeader)?,
    ))
}

fn read_exact<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    len: usize,
) -> Result<&'a [u8], CryptoError> {
    let end = cursor.saturating_add(len);
    if end > bytes.len() {
        return Err(CryptoError::InvalidHeader);
    }
    let out = &bytes[*cursor..end];
    *cursor = end;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{
        create_vault, decrypt_file, derive_subkey, encrypt_file,
        rewrap_master_key_with_new_passphrase, unwrap_master_key_with_passphrase, FileMetadata,
    };

    #[test]
    fn file_round_trip_succeeds() {
        let vault = create_vault("correct horse battery staple").expect("vault");
        let mk = unwrap_master_key_with_passphrase(&vault.keys, "correct horse battery staple")
            .expect("unwrap mk");
        let file_wrap_key = derive_subkey(&mk, b"file-wrap").expect("subkey");

        let metadata = FileMetadata {
            rel_path: "matters/acme/contract.pdf".to_string(),
            original_name: "contract.pdf".to_string(),
            size: 12,
            plaintext_mtime: 1_734_765_126,
            plaintext_hash: "hash".to_string(),
        };
        let plaintext = b"top secret!!".to_vec();
        let encrypted = encrypt_file(&file_wrap_key, &metadata, &plaintext).expect("encrypt");
        let decrypted = decrypt_file(&file_wrap_key, &encrypted).expect("decrypt");

        assert_eq!(decrypted.metadata, metadata);
        assert_eq!(decrypted.plaintext, plaintext);
    }

    #[test]
    fn wrong_passphrase_fails() {
        let vault = create_vault("phase2-passphrase").expect("vault");
        let result = unwrap_master_key_with_passphrase(&vault.keys, "bad-passphrase");
        assert!(result.is_err());
    }

    #[test]
    fn tampered_chunk_is_detected() {
        let vault = create_vault("phase2-passphrase").expect("vault");
        let mk =
            unwrap_master_key_with_passphrase(&vault.keys, "phase2-passphrase").expect("unwrap mk");
        let file_wrap_key = derive_subkey(&mk, b"file-wrap").expect("subkey");
        let metadata = FileMetadata {
            rel_path: "clients/acme.txt".to_string(),
            original_name: "acme.txt".to_string(),
            size: 20,
            plaintext_mtime: 10,
            plaintext_hash: "abc".to_string(),
        };
        let encrypted =
            encrypt_file(&file_wrap_key, &metadata, b"sample plaintext content").expect("encrypt");
        let mut tampered = encrypted.clone();
        let idx = tampered
            .bytes
            .len()
            .checked_sub(1)
            .expect("non-empty ciphertext");
        tampered.bytes[idx] ^= 0x55;

        let result = decrypt_file(&file_wrap_key, &tampered);
        assert!(result.is_err());
    }

    #[test]
    fn passphrase_change_rewraps_master_key_only() {
        let vault = create_vault("old-pass").expect("vault");
        let mk_before = unwrap_master_key_with_passphrase(&vault.keys, "old-pass").expect("unwrap");
        let rewrapped = rewrap_master_key_with_new_passphrase(&vault.keys, "old-pass", "new-pass")
            .expect("rewrap");

        let mk_after = unwrap_master_key_with_passphrase(&rewrapped, "new-pass").expect("unwrap");
        assert_eq!(mk_before, mk_after);
        assert_eq!(vault.keys.recovery, rewrapped.recovery);
        assert_ne!(vault.keys.passphrase, rewrapped.passphrase);
    }
}
