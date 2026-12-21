use aead::{array::Array, Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use zeroize::{Zeroize, Zeroizing};

use crate::VaultError;

/// 8-byte file magic prefix for `vault.aegis`.
pub const VAULT_MAGIC: &[u8; 8] = b"CAEGIS01";
/// Binary container format version (`1u32` little-endian).
pub const VAULT_VERSION: u32 = 1;
/// Reserved header flags (`0u32` little-endian).
pub const VAULT_FLAGS: u32 = 0;
/// Exact byte length of the authenticated cleartext header (`8 + 4 + 4 + 8`).
pub const VAULT_HEADER_LEN: usize = 24;
/// Exact byte length of the per-save CSPRNG AES-256-GCM nonce (96 bits).
pub const VAULT_NONCE_LEN: usize = 12;
/// Exact byte length of the AES-256-GCM authentication tag (128 bits).
pub const VAULT_TAG_LEN: usize = 16;

const MIN_VAULT_BLOB_LEN: usize = VAULT_HEADER_LEN + VAULT_NONCE_LEN + VAULT_TAG_LEN;

/// Builds the 24-byte `vault.aegis` header bound as AEAD Associated Authenticated Data.
pub(crate) fn build_header(saved_at_ms: i64) -> [u8; VAULT_HEADER_LEN] {
    let mut header = [0u8; VAULT_HEADER_LEN];
    header[0..8].copy_from_slice(VAULT_MAGIC);
    header[8..12].copy_from_slice(&VAULT_VERSION.to_le_bytes());
    header[12..16].copy_from_slice(&VAULT_FLAGS.to_le_bytes());
    header[16..24].copy_from_slice(&saved_at_ms.to_le_bytes());
    header
}

/// Encrypts `plaintext` with AES-256-GCM using a fresh 96-bit CSPRNG nonce and binds
/// the 24-byte `CAEGIS01` header as AEAD Associated Authenticated Data (AAD).
pub(crate) fn seal_vault_payload(
    master_key: &[u8; 32],
    plaintext: &[u8],
    saved_at_ms: i64,
) -> Result<Vec<u8>, VaultError> {
    let header = build_header(saved_at_ms);

    let mut nonce_bytes = [0u8; VAULT_NONCE_LEN];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| VaultError::Crypto(format!("CSPRNG nonce generation failed: {e}")))?;
    let nonce = Array(nonce_bytes);

    let mut key_arr = Array(*master_key);
    let cipher = Aes256Gcm::new(&key_arr);
    key_arr.0.zeroize();

    let ciphertext_and_tag = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| VaultError::Crypto("AES-256-GCM encryption failed".to_string()))?;

    let mut out = Vec::with_capacity(VAULT_HEADER_LEN + VAULT_NONCE_LEN + ciphertext_and_tag.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext_and_tag);
    Ok(out)
}

/// Authenticates and decrypts a `vault.aegis` binary container.
///
/// Verifies the AES-256-GCM authentication tag over `(nonce, ciphertext, aad = header[0..24])`
/// BEFORE trusting any header field so flipping ANY single bit in header, nonce, ciphertext,
/// or tag fails with [`VaultError::IntegrityTampered`].
pub(crate) fn open_vault_payload(
    master_key: &[u8; 32],
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if blob.len() < MIN_VAULT_BLOB_LEN {
        return Err(VaultError::IntegrityTampered(format!(
            "vault.aegis truncated ({} bytes < minimum {} bytes)",
            blob.len(),
            MIN_VAULT_BLOB_LEN
        )));
    }

    let header = &blob[0..VAULT_HEADER_LEN];
    let mut nonce_bytes = [0u8; VAULT_NONCE_LEN];
    nonce_bytes.copy_from_slice(&blob[VAULT_HEADER_LEN..(VAULT_HEADER_LEN + VAULT_NONCE_LEN)]);
    let nonce = Array(nonce_bytes);
    let ciphertext_and_tag = &blob[(VAULT_HEADER_LEN + VAULT_NONCE_LEN)..];

    let mut key_arr = Array(*master_key);
    let cipher = Aes256Gcm::new(&key_arr);
    key_arr.0.zeroize();

    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext_and_tag,
                aad: header,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| {
            VaultError::IntegrityTampered(
                "AES-256-GCM authentication failed: vault container tampered".to_string(),
            )
        })?;

    if &header[0..8] != VAULT_MAGIC {
        return Err(VaultError::IntegrityTampered(
            "invalid vault.aegis header magic".to_string(),
        ));
    }

    let mut ver_bytes = [0u8; 4];
    ver_bytes.copy_from_slice(&header[8..12]);
    let version = u32::from_le_bytes(ver_bytes);
    if version != VAULT_VERSION {
        return Err(VaultError::IntegrityTampered(format!(
            "unsupported vault.aegis format version {version}"
        )));
    }

    let mut flag_bytes = [0u8; 4];
    flag_bytes.copy_from_slice(&header[12..16]);
    let flags = u32::from_le_bytes(flag_bytes);
    if flags != VAULT_FLAGS {
        return Err(VaultError::IntegrityTampered(format!(
            "unexpected vault.aegis header flags {flags:#x}"
        )));
    }

    Ok(plaintext)
}
