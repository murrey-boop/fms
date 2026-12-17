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
use std::io::{Read, Write};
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
    #[error("passphrase is too weak: {0}")]
    WeakPassphrase(String),
}

pub const MIN_PASSPHRASE_LENGTH: usize = 12;
pub const MIN_PASSPHRASE_SCORE: zxcvbn::Score = zxcvbn::Score::Three;

/// Enforces the vault passphrase policy: at least 12 characters and a zxcvbn
/// score of 3 or better. The encrypted key file is stored in Drive, so a weak
/// passphrase can be attacked offline.
pub fn validate_passphrase_strength(passphrase: &str) -> Result<(), CryptoError> {
    if passphrase.chars().count() < MIN_PASSPHRASE_LENGTH {
        return Err(CryptoError::WeakPassphrase(format!(
            "use at least {MIN_PASSPHRASE_LENGTH} characters"
        )));
    }
    let entropy = zxcvbn::zxcvbn(passphrase, &[]);
    if entropy.score() < MIN_PASSPHRASE_SCORE {
        return Err(CryptoError::WeakPassphrase(
            "choose a less predictable passphrase".to_string(),
        ));
    }
    Ok(())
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
    validate_passphrase_strength(passphrase)?;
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
) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>, CryptoError> {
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
    to_fixed_32_zeroizing(&mk)
}

pub fn unwrap_master_key_with_recovery_key(
    keys: &VaultKeys,
    recovery_key_display: &str,
) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>, CryptoError> {
    let recovery_key = Zeroizing::new(parse_recovery_key(recovery_key_display)?);
    let nonce = decode_fixed::<24>(&keys.recovery.nonce_b64)?;
    let ciphertext = B64
        .decode(keys.recovery.ciphertext_b64.as_bytes())
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    let mk = decrypt_key_material(&recovery_key, &nonce, &ciphertext)?;
    to_fixed_32_zeroizing(&mk)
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
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let hk = Hkdf::<Sha256>::new(None, master_key);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut())
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    Ok(out)
}

pub fn encrypt_file(
    file_wrap_key: &[u8; 32],
    metadata: &FileMetadata,
    plaintext: &[u8],
) -> Result<EncryptedVaultFile, CryptoError> {
    let mut bytes = Vec::with_capacity(plaintext.len() + 256);
    encrypt_stream(
        file_wrap_key,
        metadata,
        std::io::Cursor::new(plaintext),
        &mut bytes,
    )?;
    Ok(EncryptedVaultFile { bytes })
}

pub fn encrypt_stream<R: Read, W: Write>(
    file_wrap_key: &[u8; 32],
    metadata: &FileMetadata,
    mut reader: R,
    mut writer: W,
) -> Result<(), CryptoError> {
    let dek = Zeroizing::new(random_key());
    let wrapped_dek_nonce = random_nonce_24();
    let wrapped_dek = encrypt_key_material(file_wrap_key, &wrapped_dek_nonce, dek.as_ref())?;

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

    write_all_crypto(&mut writer, &header_aad)?;
    write_all_crypto(&mut writer, &metadata_nonce)?;
    write_all_crypto(
        &mut writer,
        &(metadata_ciphertext.len() as u32).to_le_bytes(),
    )?;
    write_all_crypto(&mut writer, &metadata_ciphertext)?;

    let stream_cipher = XChaCha20Poly1305::new(Key::from_slice(dek.as_ref()));
    let mut encryptor =
        EncryptorBE32::from_aead(stream_cipher, GenericArray::from_slice(&stream_nonce));

    let mut current = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    let mut current_len = read_chunk_fill(&mut reader, &mut current)?;
    if current_len == 0 {
        let empty = encryptor
            .encrypt_last(&[][..])
            .map_err(|_| CryptoError::Aead)?;
        write_all_crypto(&mut writer, &(empty.len() as u32).to_le_bytes())?;
        write_all_crypto(&mut writer, &empty)?;
        return Ok(());
    }

    let mut next = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    loop {
        let next_len = read_chunk_fill(&mut reader, &mut next)?;
        if next_len == 0 {
            let final_ciphertext = encryptor
                .encrypt_last(&current[..current_len])
                .map_err(|_| CryptoError::Aead)?;
            write_all_crypto(&mut writer, &(final_ciphertext.len() as u32).to_le_bytes())?;
            write_all_crypto(&mut writer, &final_ciphertext)?;
            break;
        }
        let ciphertext = encryptor
            .encrypt_next(&current[..current_len])
            .map_err(|_| CryptoError::Aead)?;
        write_all_crypto(&mut writer, &(ciphertext.len() as u32).to_le_bytes())?;
        write_all_crypto(&mut writer, &ciphertext)?;
        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
    }

    Ok(())
}

pub fn decrypt_file(
    file_wrap_key: &[u8; 32],
    encrypted: &EncryptedVaultFile,
) -> Result<DecryptedVaultFile, CryptoError> {
    let mut plaintext = Vec::new();
    let metadata = decrypt_stream(
        file_wrap_key,
        std::io::Cursor::new(&encrypted.bytes),
        &mut plaintext,
    )?;
    Ok(DecryptedVaultFile {
        metadata,
        plaintext,
    })
}

pub fn decrypt_stream<R: Read, W: Write>(
    file_wrap_key: &[u8; 32],
    mut reader: R,
    mut writer: W,
) -> Result<FileMetadata, CryptoError> {
    let magic = read_exact_from(&mut reader, 4)?;
    if magic.as_slice() != MAGIC {
        return Err(CryptoError::InvalidHeader);
    }

    let version = read_u8_from(&mut reader)?;
    if version != VERSION {
        return Err(CryptoError::InvalidHeader);
    }

    let wrapped_dek_nonce = to_fixed_24(&read_exact_from(&mut reader, 24)?)?;
    let wrapped_dek_len = read_u32_from(&mut reader)? as usize;
    if wrapped_dek_len > 1024 {
        return Err(CryptoError::InvalidHeader);
    }
    let wrapped_dek = read_exact_from(&mut reader, wrapped_dek_len)?;
    let stream_nonce_len = read_u8_from(&mut reader)? as usize;
    if stream_nonce_len != 19 {
        return Err(CryptoError::InvalidHeader);
    }
    let stream_nonce = read_exact_from(&mut reader, stream_nonce_len)?;

    let mut header_aad = Vec::new();
    header_aad.extend_from_slice(MAGIC);
    header_aad.push(version);
    header_aad.extend_from_slice(&wrapped_dek_nonce);
    header_aad.extend_from_slice(&(wrapped_dek_len as u32).to_le_bytes());
    header_aad.extend_from_slice(&wrapped_dek);
    header_aad.push(stream_nonce_len as u8);
    header_aad.extend_from_slice(&stream_nonce);

    let metadata_nonce = to_fixed_24(&read_exact_from(&mut reader, 24)?)?;
    let metadata_len = read_u32_from(&mut reader)? as usize;
    if metadata_len > 1024 * 1024 {
        return Err(CryptoError::InvalidHeader);
    }
    let metadata_ciphertext = read_exact_from(&mut reader, metadata_len)?;

    let dek = decrypt_key_material(file_wrap_key, &wrapped_dek_nonce, &wrapped_dek)?;
    let dek_array = to_fixed_32_zeroizing(&dek)?;
    let metadata = decrypt_metadata(
        &dek_array,
        &metadata_nonce,
        &header_aad,
        &metadata_ciphertext,
    )?;

    let mut decryptor = DecryptorBE32::from_aead(
        XChaCha20Poly1305::new(Key::from_slice(dek_array.as_ref())),
        GenericArray::from_slice(&stream_nonce),
    );

    let mut current = read_next_chunk(&mut reader)?.ok_or(CryptoError::InvalidChunkStream)?;
    loop {
        match read_next_chunk(&mut reader)? {
            Some(next) => {
                let dec = Zeroizing::new(
                    decryptor
                        .decrypt_next(current.as_slice())
                        .map_err(|_| CryptoError::Aead)?,
                );
                write_all_crypto(&mut writer, &dec)?;
                current = next;
            }
            None => {
                let final_plaintext = Zeroizing::new(
                    decryptor
                        .decrypt_last(current.as_slice())
                        .map_err(|_| CryptoError::Aead)?,
                );
                write_all_crypto(&mut writer, &final_plaintext)?;
                break;
            }
        }
    }

    Ok(metadata)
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
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(XNonce::from_slice(nonce), ciphertext)
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Aead)
}

fn encrypt_metadata(
    dek: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    metadata: &FileMetadata,
) -> Result<Vec<u8>, CryptoError> {
    let bytes = Zeroizing::new(serde_json::to_vec(metadata)?);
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
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                chacha20poly1305::aead::Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::Aead)?,
    );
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

fn to_fixed_32_zeroizing(input: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let arr: [u8; 32] = input
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyMaterial)?;
    Ok(Zeroizing::new(arr))
}

fn to_fixed_24(input: &[u8]) -> Result<[u8; 24], CryptoError> {
    input.try_into().map_err(|_| CryptoError::InvalidHeader)
}

fn write_all_crypto<W: Write>(writer: &mut W, bytes: &[u8]) -> Result<(), CryptoError> {
    writer
        .write_all(bytes)
        .map_err(|_| CryptoError::InvalidHeader)
}

fn read_chunk_fill<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, CryptoError> {
    let mut total = 0usize;
    while total < buf.len() {
        let read = reader
            .read(&mut buf[total..])
            .map_err(|_| CryptoError::InvalidChunkStream)?;
        if read == 0 {
            break;
        }
        total += read;
    }
    Ok(total)
}

fn read_u8_from<R: Read>(reader: &mut R) -> Result<u8, CryptoError> {
    let mut buf = [0u8; 1];
    reader
        .read_exact(&mut buf)
        .map_err(|_| CryptoError::InvalidHeader)?;
    Ok(buf[0])
}

fn read_u32_from<R: Read>(reader: &mut R) -> Result<u32, CryptoError> {
    let mut buf = [0u8; 4];
    reader
        .read_exact(&mut buf)
        .map_err(|_| CryptoError::InvalidHeader)?;
    Ok(u32::from_le_bytes(buf))
}

fn read_exact_from<R: Read>(reader: &mut R, len: usize) -> Result<Vec<u8>, CryptoError> {
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|_| CryptoError::InvalidHeader)?;
    Ok(buf)
}

fn read_next_chunk<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, CryptoError> {
    let mut len_buf = [0u8; 4];
    let mut read = 0usize;
    while read < 4 {
        let n = reader
            .read(&mut len_buf[read..])
            .map_err(|_| CryptoError::InvalidChunkStream)?;
        if n == 0 {
            return if read == 0 {
                Ok(None)
            } else {
                Err(CryptoError::InvalidChunkStream)
            };
        }
        read += n;
    }
    let clen = u32::from_le_bytes(len_buf) as usize;
    if clen == 0 || clen > CHUNK_SIZE + 1024 {
        return Err(CryptoError::InvalidChunkStream);
    }
    let mut chunk = vec![0u8; clen];
    reader
        .read_exact(&mut chunk)
        .map_err(|_| CryptoError::InvalidChunkStream)?;
    Ok(Some(chunk))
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
        let vault = create_vault("old-correct horse battery").expect("vault");
        let mk_before = unwrap_master_key_with_passphrase(&vault.keys, "old-correct horse battery")
            .expect("unwrap");
        let rewrapped = rewrap_master_key_with_new_passphrase(
            &vault.keys,
            "old-correct horse battery",
            "new-correct horse battery",
        )
        .expect("rewrap");

        let mk_after = unwrap_master_key_with_passphrase(&rewrapped, "new-correct horse battery")
            .expect("unwrap");
        assert_eq!(mk_before, mk_after);
        assert_eq!(vault.keys.recovery, rewrapped.recovery);
        assert_ne!(vault.keys.passphrase, rewrapped.passphrase);
    }

    #[test]
    fn streaming_encryption_handles_multichunk_interoperability() {
        let vault = create_vault("stream-correct horse battery").expect("vault");
        let mk = unwrap_master_key_with_passphrase(&vault.keys, "stream-correct horse battery")
            .expect("mk");
        let file_wrap_key = derive_subkey(&mk, b"file-wrap").expect("subkey");
        let plaintext = vec![0x42u8; super::CHUNK_SIZE + 512];
        let metadata = FileMetadata {
            rel_path: "large/bundle.bin".to_string(),
            original_name: "bundle.bin".to_string(),
            size: plaintext.len() as u64,
            plaintext_mtime: 100,
            plaintext_hash: "abc".to_string(),
        };

        let mut encrypted_bytes = Vec::new();
        super::encrypt_stream(
            &file_wrap_key,
            &metadata,
            std::io::Cursor::new(&plaintext),
            &mut encrypted_bytes,
        )
        .expect("stream encrypt");

        let decrypted = super::decrypt_file(
            &file_wrap_key,
            &super::EncryptedVaultFile {
                bytes: encrypted_bytes,
            },
        )
        .expect("file decrypt");
        assert_eq!(decrypted.metadata, metadata);
        assert_eq!(decrypted.plaintext, plaintext);
    }

    #[test]
    fn passphrase_strength_requires_length_and_score() {
        assert!(super::validate_passphrase_strength("Short1!").is_err());
        assert!(super::validate_passphrase_strength("password1234").is_err());
        assert!(super::validate_passphrase_strength("correct horse battery staple 2026").is_ok());
    }
}
