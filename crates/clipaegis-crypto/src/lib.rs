//! `clipaegis-crypto`: Zero-cloud encrypted-at-rest clipboard vault for ClipAegis.
//!
//! Combines Windows DPAPI (`CryptProtectData` / `CryptUnprotectData` with
//! `CRYPTPROTECT_UI_FORBIDDEN`) key wrapping, AES-256-GCM authenticated encryption
//! with header AAD binding, crash-safe atomic `FlushFileBuffers` + `MoveFileExW`
//! durability, zero `%APPDATA%` footprint, and `<10 ms` cryptographic Panic Wipe.

mod aead_format;
mod dpapi;
mod fs_atomic;

use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub use aead_format::{
    VAULT_FLAGS, VAULT_HEADER_LEN, VAULT_MAGIC, VAULT_NONCE_LEN, VAULT_TAG_LEN, VAULT_VERSION,
};

const VAULT_FILENAME: &str = "vault.aegis";
const MASTER_KEY_FILENAME: &str = "master.key.dpapi";
const CONFIG_FILENAME: &str = "config.json";

/// Maximum `vault.aegis` file size accepted before allocation (128 MiB).
pub const MAX_VAULT_FILE_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum serialized JSON plaintext vault ceiling enforced BEFORE encryption (96 MiB),
/// guaranteeing `vault.aegis` can never exceed `MAX_VAULT_FILE_BYTES` and self-brick.
pub const MAX_VAULT_PLAINTEXT_BYTES: usize = 96 * 1024 * 1024;
/// Maximum `master.key.dpapi` blob size accepted before allocation (64 KiB).
pub const MAX_DPAPI_KEY_BYTES: u64 = 64 * 1024;
/// Maximum `config.json` file size accepted before allocation (1 MiB).
pub const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

const POISON_NONE: u8 = 0;
const POISON_INCOMPLETE_WIPE: u8 = 1;
const POISON_EXTERNAL_KEY_ROTATION: u8 = 2;

/// Content classification for an encrypted clipboard vault entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClipKind {
    Text,
    Code,
    Link,
    ImageOcr,
}

impl ClipKind {
    /// Parses a kind hint string (`"code"`, `"link"`, `"image"` / `"image_ocr"`, fallback `Text`).
    pub fn from_hint(hint: &str) -> Self {
        match hint.trim().to_ascii_lowercase().as_str() {
            "code" => Self::Code,
            "link" => Self::Link,
            "image" | "image_ocr" => Self::ImageOcr,
            _ => Self::Text,
        }
    }

    /// Returns the canonical lowercase string identifier for this kind.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Code => "code",
            Self::Link => "link",
            Self::ImageOcr => "image_ocr",
        }
    }
}

impl fmt::Display for ClipKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Single clipboard entry persisted inside the AES-256-GCM encrypted vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipEntry {
    pub id: String,
    pub sha256_hex: String,
    pub kind: ClipKind,
    pub text: String,
    pub ocr_text: Option<String>,
    pub image_png_b64: Option<String>,
    pub image_dims: Option<(u32, u32)>,
    pub source_app: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub pinned: bool,
    pub tags: Vec<String>,
    pub char_count: usize,
    pub sanitized: bool,
}

impl ClipEntry {
    fn zeroize_contents(&mut self) {
        self.id.zeroize();
        self.sha256_hex.zeroize();
        self.text.zeroize();
        if let Some(ocr) = self.ocr_text.as_mut() {
            ocr.zeroize();
        }
        self.ocr_text = None;
        if let Some(img) = self.image_png_b64.as_mut() {
            img.zeroize();
        }
        self.image_png_b64 = None;
        self.image_dims = None;
        self.source_app.zeroize();
        self.created_at_ms.zeroize();
        self.updated_at_ms.zeroize();
        self.pinned.zeroize();
        for tag in &mut self.tags {
            tag.zeroize();
        }
        self.tags.clear();
        self.char_count.zeroize();
        self.sanitized.zeroize();
    }
}

impl Drop for ClipEntry {
    fn drop(&mut self) {
        self.zeroize_contents();
    }
}

/// Non-secret vault operational settings stored in `<data_dir>/config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultConfig {
    pub max_unpinned_items: usize,
    pub auto_clear_secrets_secs: u64,
    pub incognito_paused: bool,
    pub language_ar: bool,
    pub dark_mode: bool,
    pub blocked_secrets_count: u64,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            max_unpinned_items: 500,
            auto_clear_secrets_secs: 30,
            incognito_paused: false,
            language_ar: false,
            dark_mode: false,
            blocked_secrets_count: 0,
        }
    }
}

/// Errors returned by [`Vault`] cryptographic, DPAPI, and storage operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    Io(String),
    Dpapi(String),
    Crypto(String),
    IntegrityTampered(String),
    Serialization(String),
    CapacityExceeded(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "vault I/O error: {msg}"),
            Self::Dpapi(msg) => write!(f, "Windows DPAPI error: {msg}"),
            Self::Crypto(msg) => write!(f, "cryptographic error: {msg}"),
            Self::IntegrityTampered(msg) => write!(f, "vault integrity tampered: {msg}"),
            Self::Serialization(msg) => write!(f, "vault serialization error: {msg}"),
            Self::CapacityExceeded(msg) => write!(f, "vault capacity exceeded: {msg}"),
        }
    }
}

impl std::error::Error for VaultError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyMode {
    Dpapi,
    RawKey,
}

/// Encrypted-at-rest clipboard vault backed by Windows DPAPI + AES-256-GCM.
pub struct Vault {
    data_dir: PathBuf,
    key_mode: KeyMode,
    read_only: bool,
    master_key: Zeroizing<[u8; 32]>,
    dpapi_key_sha256: Option<[u8; 32]>,
    poison_state: AtomicU8,
    entries: Vec<ClipEntry>,
    config: VaultConfig,
    last_ts_ms: i64,
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.master_key.zeroize();
        for entry in &mut self.entries {
            entry.zeroize_contents();
        }
        self.entries.clear();
    }
}

impl Vault {
    /// Resolves the portable data directory without ever reading or writing
    /// `%APPDATA%`, `%LOCALAPPDATA%`, or the Windows Registry.
    ///
    /// Checks `CLIPAEGIS_DATA_DIR` first; otherwise defaults to `<current_exe_dir>/data`.
    pub fn portable_data_dir() -> PathBuf {
        let env_override = env::var_os("CLIPAEGIS_DATA_DIR");
        let exe_path = env::current_exe().ok();
        resolve_portable_data_dir_with(env_override.as_deref(), exe_path.as_deref())
    }

    /// Opens (or initializes) a DPAPI-backed encrypted vault inside `data_dir`.
    ///
    /// If `master.key.dpapi` is empty or DPAPI-unreadable and `vault.aegis` does NOT exist
    /// (e.g. after a power loss mid-wipe), a fresh DPAPI-wrapped master key is regenerated.
    /// When `vault.aegis` exists, any missing or unreadable key file returns a hard error.
    pub fn open(data_dir: &Path) -> Result<Self, VaultError> {
        fs::create_dir_all(data_dir)
            .map_err(|e| VaultError::Io(format!("failed creating vault data directory: {e}")))?;

        let key_path = data_dir.join(MASTER_KEY_FILENAME);
        let vault_path = data_dir.join(VAULT_FILENAME);
        // Strictly probe vault existence without swallowing PermissionDenied/sharing errors.
        let vault_exists = probe_file_exists_strict(&vault_path, "vault.aegis")?;

        let (master_key, key_sha256) = match read_bounded_file_opt(
            &key_path,
            MAX_DPAPI_KEY_BYTES,
            "master.key.dpapi",
            VaultError::Dpapi,
        )? {
            Some(wrapped) => {
                if wrapped.is_empty() {
                    if vault_exists {
                        return Err(VaultError::Dpapi(
                            "master.key.dpapi is empty for an existing vault.aegis container"
                                .to_string(),
                        ));
                    }
                    generate_and_persist_dpapi_key(&key_path)?
                } else {
                    match dpapi::dpapi_unprotect(&wrapped) {
                        Ok(unwrapped) => (unwrapped, sha256_array(&wrapped)),
                        Err(err) => {
                            if vault_exists {
                                return Err(err);
                            }
                            generate_and_persist_dpapi_key(&key_path)?
                        }
                    }
                }
            }
            None => {
                if vault_exists {
                    return Err(VaultError::Dpapi(
                        "master.key.dpapi is missing for an existing vault.aegis container"
                            .to_string(),
                    ));
                }
                generate_and_persist_dpapi_key(&key_path)?
            }
        };

        Self::load_initialized(
            data_dir,
            KeyMode::Dpapi,
            false,
            master_key,
            Some(key_sha256),
        )
    }

    /// Opens an existing DPAPI-backed vault in strictly read-only mode with **zero disk writes**.
    ///
    /// - When `vault.aegis` does not exist (e.g. fresh directory or post-Panic-Wipe), returns an
    ///   empty read-only vault without creating `data_dir` or `master.key.dpapi`.
    /// - When `vault.aegis` exists, unwraps `master.key.dpapi`, authenticates and decrypts
    ///   `vault.aegis`, and immediately zeroizes the master key from RAM before returning.
    /// - All mutating methods (`save`, `insert_*`, `panic_wipe`, `set_incognito`, etc.) refuse
    ///   execution on a read-only handle.
    pub fn open_readonly(data_dir: &Path) -> Result<Self, VaultError> {
        let config_path = data_dir.join(CONFIG_FILENAME);
        let config = match read_bounded_file_opt(
            &config_path,
            MAX_CONFIG_FILE_BYTES,
            "config.json",
            VaultError::Serialization,
        )? {
            Some(raw_cfg) => serde_json::from_slice::<VaultConfig>(&raw_cfg)
                .map_err(|e| VaultError::Serialization(format!("invalid config.json: {e}")))?,
            None => VaultConfig::default(),
        };

        let vault_path = data_dir.join(VAULT_FILENAME);
        let Some(blob) = read_bounded_file_opt(
            &vault_path,
            MAX_VAULT_FILE_BYTES,
            "vault.aegis",
            VaultError::IntegrityTampered,
        )?
        else {
            return Ok(Self {
                data_dir: data_dir.to_path_buf(),
                key_mode: KeyMode::Dpapi,
                read_only: true,
                master_key: Zeroizing::new([0u8; 32]),
                dpapi_key_sha256: None,
                poison_state: AtomicU8::new(POISON_NONE),
                entries: Vec::new(),
                config,
                last_ts_ms: 0,
            });
        };

        let key_path = data_dir.join(MASTER_KEY_FILENAME);
        let Some(wrapped) = read_bounded_file_opt(
            &key_path,
            MAX_DPAPI_KEY_BYTES,
            "master.key.dpapi",
            VaultError::Dpapi,
        )?
        else {
            return Err(VaultError::Dpapi(
                "master.key.dpapi is missing for an existing vault.aegis container".to_string(),
            ));
        };
        let key_sha256 = sha256_array(&wrapped);
        let unwrapped_key = dpapi::dpapi_unprotect(&wrapped)?;
        if unwrapped_key.iter().all(|&b| b == 0) {
            return Err(VaultError::Crypto(
                "master key must never be all zeros".to_string(),
            ));
        }

        let plaintext = aead_format::open_vault_payload(&unwrapped_key, &blob)?;
        // Drop and zeroize the unwrapped master key immediately after decrypting.
        drop(unwrapped_key);

        let entries = serde_json::from_slice::<Vec<ClipEntry>>(&plaintext).map_err(|e| {
            VaultError::Serialization(format!("failed deserializing vault entries: {e}"))
        })?;
        let last_ts_ms = entries
            .iter()
            .map(|e| e.updated_at_ms.max(e.created_at_ms))
            .max()
            .unwrap_or(0);

        let mut vault = Self {
            data_dir: data_dir.to_path_buf(),
            key_mode: KeyMode::Dpapi,
            read_only: true,
            master_key: Zeroizing::new([0u8; 32]),
            dpapi_key_sha256: Some(key_sha256),
            poison_state: AtomicU8::new(POISON_NONE),
            entries,
            config,
            last_ts_ms,
        };
        vault.sort_entries();
        Ok(vault)
    }

    /// Opens (or initializes) an encrypted vault inside `data_dir` using an explicit 256-bit key.
    pub fn open_with_raw_key(data_dir: &Path, mut key: [u8; 32]) -> Result<Self, VaultError> {
        if key.iter().all(|&b| b == 0) {
            return Err(VaultError::Crypto(
                "raw 256-bit master key must not be all zeros".to_string(),
            ));
        }
        let master_key = Zeroizing::new(key);
        key.zeroize();

        fs::create_dir_all(data_dir)
            .map_err(|e| VaultError::Io(format!("failed creating vault data directory: {e}")))?;

        Self::load_initialized(data_dir, KeyMode::RawKey, false, master_key, None)
    }

    /// Zero-overwrites and deletes `master.key.dpapi`, `vault.aegis`, and `*.tmp` inside
    /// `data_dir` without requiring DPAPI unwrap, while preserving `config.json`.
    pub fn force_reset(data_dir: &Path) -> Result<(), VaultError> {
        if !data_dir.exists() {
            fs::create_dir_all(data_dir).map_err(|e| {
                VaultError::Io(format!("failed creating vault data directory: {e}"))
            })?;
            return Ok(());
        }

        let key_path = data_dir.join(MASTER_KEY_FILENAME);
        let vault_path = data_dir.join(VAULT_FILENAME);

        fs_atomic::secure_zero_overwrite_and_delete_durable(&key_path)?;
        fs_atomic::secure_zero_overwrite_and_delete_durable(&vault_path)?;
        fs_atomic::cleanup_tmp_files(data_dir);
        Ok(())
    }

    /// Executes an in-memory Windows DPAPI wrap/unwrap + tamper verification self-test.
    pub fn dpapi_self_test() -> Result<(), VaultError> {
        let key = generate_csprng_key()?;
        let mut wrapped = dpapi::dpapi_protect(&key)?;
        if wrapped.len() <= 32 || wrapped.as_slice() == key.as_slice() {
            return Err(VaultError::Dpapi(
                "DPAPI self-test produced invalid wrapped blob".to_string(),
            ));
        }

        let unwrapped = dpapi::dpapi_unprotect(&wrapped)?;
        if *unwrapped != *key {
            return Err(VaultError::Dpapi(
                "DPAPI self-test round-trip key mismatch".to_string(),
            ));
        }

        let last_idx = wrapped.len() - 1;
        wrapped[last_idx] ^= 0x01;
        if dpapi::dpapi_unprotect(&wrapped).is_ok() {
            return Err(VaultError::Dpapi(
                "DPAPI self-test failed to reject tampered blob".to_string(),
            ));
        }

        Ok(())
    }

    /// Executes an in-memory AES-256-GCM + 24-byte AAD header tamper self-test.
    pub fn aead_self_test() -> Result<(), VaultError> {
        let key = generate_csprng_key()?;
        let probe = b"{\"clipaegis_aead_self_test\":true}";
        let now_ms = Utc::now().timestamp_millis();

        let sealed = aead_format::seal_vault_payload(&key, probe, now_ms)?;
        let opened = aead_format::open_vault_payload(&key, &sealed)?;
        if opened.as_slice() != probe {
            return Err(VaultError::Crypto(
                "AEAD self-test round-trip plaintext mismatch".to_string(),
            ));
        }

        // Verify 1-bit tamper in header AAD is rejected as IntegrityTampered.
        let mut header_tampered = sealed.clone();
        header_tampered[0] ^= 0x01;
        match aead_format::open_vault_payload(&key, &header_tampered) {
            Err(VaultError::IntegrityTampered(_)) => {}
            other => {
                return Err(VaultError::Crypto(format!(
                    "AEAD self-test expected IntegrityTampered on header flip, got {other:?}"
                )));
            }
        }

        // Verify 1-bit tamper in authentication tag is rejected as IntegrityTampered.
        let mut tag_tampered = sealed;
        let last = tag_tampered.len() - 1;
        tag_tampered[last] ^= 0x80;
        match aead_format::open_vault_payload(&key, &tag_tampered) {
            Err(VaultError::IntegrityTampered(_)) => Ok(()),
            other => Err(VaultError::Crypto(format!(
                "AEAD self-test expected IntegrityTampered on tag flip, got {other:?}"
            ))),
        }
    }

    /// Inserts or deduplicates a text clip entry, enforcing incognito pause, SHA-256 dedup,
    /// pinned-safe `max_unpinned_items` retention, and atomic encrypted persistence.
    pub fn insert_text(
        &mut self,
        text: String,
        kind: ClipKind,
        source_app: String,
        tags: Vec<String>,
        sanitized: bool,
    ) -> Result<Option<ClipEntry>, VaultError> {
        if self.config.incognito_paused || text.trim().is_empty() {
            return Ok(None);
        }
        self.ensure_writable_or_zeroize_entries()?;

        let sha256_hex = sha256_hex_bytes(text.as_bytes());
        let now_ms = self.peek_next_monotonic_ms();
        let clean_tags = normalize_tags(tags);

        let mut staged = self.entries.clone();
        let target_id = if let Some(existing) = staged
            .iter_mut()
            .find(|e| e.sha256_hex == sha256_hex && e.kind != ClipKind::ImageOcr)
        {
            existing.updated_at_ms = now_ms;
            existing.kind = kind;
            if !source_app.is_empty() {
                existing.source_app = source_app;
            }
            existing.sanitized |= sanitized;
            merge_tags(&mut existing.tags, clean_tags);
            existing.id.clone()
        } else {
            let id = self.generate_unique_entry_id()?;
            let char_count = text.chars().count();
            staged.push(ClipEntry {
                id: id.clone(),
                sha256_hex,
                kind,
                text,
                ocr_text: None,
                image_png_b64: None,
                image_dims: None,
                source_app,
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
                pinned: false,
                tags: clean_tags,
                char_count,
                sanitized,
            });
            id
        };

        sort_entries_slice(&mut staged);
        enforce_retention_vec(&mut staged, self.config.max_unpinned_items);
        self.commit_staged_entries(staged, Some(now_ms), Some(&target_id))?;
        Ok(self.get_by_id(&target_id).cloned())
    }

    /// Inserts or deduplicates an image + offline OCR entry into the encrypted vault.
    pub fn insert_image_ocr(
        &mut self,
        png_bytes: &[u8],
        dims: (u32, u32),
        ocr_text: String,
        source_app: String,
        tags: Vec<String>,
    ) -> Result<Option<ClipEntry>, VaultError> {
        if self.config.incognito_paused || png_bytes.is_empty() {
            return Ok(None);
        }
        self.ensure_writable_or_zeroize_entries()?;

        let sha256_hex = sha256_hex_bytes(png_bytes);
        let now_ms = self.peek_next_monotonic_ms();
        let clean_tags = normalize_tags(tags);

        let mut staged = self.entries.clone();
        let target_id = if let Some(existing) = staged
            .iter_mut()
            .find(|e| e.sha256_hex == sha256_hex && e.kind == ClipKind::ImageOcr)
        {
            existing.updated_at_ms = now_ms;
            if !source_app.is_empty() {
                existing.source_app = source_app;
            }
            if !ocr_text.is_empty() && existing.text.is_empty() {
                existing.char_count = ocr_text.chars().count();
                existing.text = ocr_text.clone();
                existing.ocr_text = Some(ocr_text);
            }
            merge_tags(&mut existing.tags, clean_tags);
            existing.id.clone()
        } else {
            let id = self.generate_unique_entry_id()?;
            let image_png_b64 = Some(BASE64_STANDARD.encode(png_bytes));
            let char_count = ocr_text.chars().count();
            staged.push(ClipEntry {
                id: id.clone(),
                sha256_hex,
                kind: ClipKind::ImageOcr,
                text: ocr_text.clone(),
                ocr_text: Some(ocr_text),
                image_png_b64,
                image_dims: Some(dims),
                source_app,
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
                pinned: false,
                tags: clean_tags,
                char_count,
                sanitized: false,
            });
            id
        };

        sort_entries_slice(&mut staged);
        enforce_retention_vec(&mut staged, self.config.max_unpinned_items);
        self.commit_staged_entries(staged, Some(now_ms), Some(&target_id))?;
        Ok(self.get_by_id(&target_id).cloned())
    }

    /// Returns all entries ordered `pinned`-first, then `updated_at_ms` descending.
    pub fn entries(&self) -> &[ClipEntry] {
        if self.poison_state.load(Ordering::Acquire) != POISON_NONE {
            return &[];
        }
        &self.entries
    }

    /// Looks up an entry by its unique ID.
    pub fn get_by_id(&self, id: &str) -> Option<&ClipEntry> {
        if self.poison_state.load(Ordering::Acquire) != POISON_NONE {
            return None;
        }
        self.entries.iter().find(|e| e.id == id)
    }

    /// Explicitly sets `pinned` on entry `id`, returning `Ok(true)` if the entry existed.
    pub fn set_pinned(&mut self, id: &str, pinned: bool) -> Result<bool, VaultError> {
        self.ensure_writable_or_zeroize_entries()?;
        if !self.entries.iter().any(|e| e.id == id) {
            return Ok(false);
        }
        let mut staged = self.entries.clone();
        if let Some(entry) = staged.iter_mut().find(|e| e.id == id) {
            entry.pinned = pinned;
        }
        sort_entries_slice(&mut staged);
        enforce_retention_vec(&mut staged, self.config.max_unpinned_items);
        self.commit_staged_entries(staged, None, Some(id))?;
        Ok(true)
    }

    /// Toggles `pinned` on entry `id`, returning the new `pinned` state (`Ok(false)` if not found).
    pub fn toggle_pin(&mut self, id: &str) -> Result<bool, VaultError> {
        self.ensure_writable_or_zeroize_entries()?;
        let Some(pos) = self.entries.iter().position(|e| e.id == id) else {
            return Ok(false);
        };
        let mut staged = self.entries.clone();
        let new_state = !staged[pos].pinned;
        staged[pos].pinned = new_state;
        sort_entries_slice(&mut staged);
        enforce_retention_vec(&mut staged, self.config.max_unpinned_items);
        self.commit_staged_entries(staged, None, Some(id))?;
        Ok(new_state)
    }

    /// Replaces the tag list on entry `id`, returning `Ok(true)` if the entry existed.
    pub fn set_tags(&mut self, id: &str, tags: Vec<String>) -> Result<bool, VaultError> {
        self.ensure_writable_or_zeroize_entries()?;
        let Some(pos) = self.entries.iter().position(|e| e.id == id) else {
            return Ok(false);
        };
        let mut staged = self.entries.clone();
        for old_tag in &mut staged[pos].tags {
            old_tag.zeroize();
        }
        staged[pos].tags = normalize_tags(tags);
        self.commit_staged_entries(staged, None, Some(id))?;
        Ok(true)
    }

    /// Zeroizes and removes entry `id` from the vault, returning `Ok(true)` if deleted.
    pub fn delete_entry(&mut self, id: &str) -> Result<bool, VaultError> {
        self.ensure_writable_or_zeroize_entries()?;
        let Some(pos) = self.entries.iter().position(|e| e.id == id) else {
            return Ok(false);
        };
        let mut staged = self.entries.clone();
        let mut removed = staged.remove(pos);
        removed.zeroize_contents();
        self.commit_staged_entries(staged, None, None)?;
        Ok(true)
    }

    /// Returns `true` when this vault handle uses Windows DPAPI master-key wrapping.
    pub fn is_dpapi_backed(&self) -> bool {
        self.key_mode == KeyMode::Dpapi
    }

    /// Returns `true` when this vault handle was opened in read-only mode.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Zeroizes and clears all in-memory clip entries without touching disk.
    pub fn clear_entries_in_memory(&mut self) {
        self.zeroize_entries_in_place();
        self.last_ts_ms = 0;
        self.dpapi_key_sha256 = None;
    }

    /// Enables or disables Incognito Pause mode and persists `config.json` atomically.
    pub fn set_incognito(&mut self, paused: bool) -> Result<(), VaultError> {
        self.ensure_not_read_only()?;
        let mut next_cfg = self.config.clone();
        next_cfg.incognito_paused = paused;
        self.save_config_value(&next_cfg)?;
        self.config = next_cfg;
        Ok(())
    }

    /// Returns whether Incognito Pause mode is currently active.
    pub fn is_incognito(&self) -> bool {
        self.config.incognito_paused
    }

    /// Increments `blocked_secrets_count` strictly in RAM with `0` disk writes
    /// (neither `vault.aegis` nor `config.json` is written on secret interception).
    pub fn record_blocked_secret(&mut self) -> Result<u64, VaultError> {
        self.ensure_not_read_only()?;
        self.config.blocked_secrets_count = self.config.blocked_secrets_count.saturating_add(1);
        Ok(self.config.blocked_secrets_count)
    }

    /// Returns the active [`VaultConfig`].
    pub fn config(&self) -> &VaultConfig {
        &self.config
    }

    /// Replaces [`VaultConfig`], enforces any lowered `max_unpinned_items`, and saves atomically.
    pub fn update_config(&mut self, cfg: VaultConfig) -> Result<(), VaultError> {
        self.ensure_not_read_only()?;
        self.save_config_value(&cfg)?;
        let new_max = cfg.max_unpinned_items;
        self.config = cfg;
        let mut staged = self.entries.clone();
        if enforce_retention_vec(&mut staged, new_max) {
            self.commit_staged_entries(staged, None, None)?;
        }
        Ok(())
    }

    /// Encrypts all entries with a fresh 96-bit CSPRNG nonce and 24-byte AAD header,
    /// persisting `<data_dir>/vault.aegis` atomically via `sync_all` + `MoveFileExW`.
    ///
    /// Refuses to write if the vault is poisoned, if `master_key` is all-zero, if serialized
    /// plaintext exceeds `MAX_VAULT_PLAINTEXT_BYTES`, or if `master.key.dpapi` on disk was
    /// rotated or deleted by another process (immediately zeroizing stale in-memory entries).
    pub fn save(&mut self) -> Result<(), VaultError> {
        let res = self.save_entries_slice(&self.entries);
        if self.poison_state.load(Ordering::Acquire) != POISON_NONE {
            self.zeroize_entries_in_place();
        }
        res
    }

    fn save_entries_slice(&self, entries: &[ClipEntry]) -> Result<(), VaultError> {
        self.verify_save_preconditions()?;
        let json_bytes = serialize_entries_zeroizing(entries, MAX_VAULT_PLAINTEXT_BYTES)?;
        self.seal_and_write_plaintext(&json_bytes)
    }

    fn seal_and_write_plaintext(&self, json_bytes: &[u8]) -> Result<(), VaultError> {
        let projected_blob_len = (VAULT_HEADER_LEN + VAULT_NONCE_LEN + VAULT_TAG_LEN)
            .saturating_add(json_bytes.len()) as u64;
        if json_bytes.len() > MAX_VAULT_PLAINTEXT_BYTES || projected_blob_len > MAX_VAULT_FILE_BYTES
        {
            return Err(VaultError::CapacityExceeded(format!(
                "serialized vault plaintext ({} bytes) exceeds safe ceiling ({MAX_VAULT_PLAINTEXT_BYTES} bytes)",
                json_bytes.len()
            )));
        }

        let saved_at_ms = Utc::now().timestamp_millis();
        let encrypted = aead_format::seal_vault_payload(&self.master_key, json_bytes, saved_at_ms)?;
        fs_atomic::atomic_write_bytes(&self.vault_path(), &encrypted)
    }

    /// `<10 ms` cryptographic Panic Wipe:
    /// 1. Generates and DPAPI-wraps the brand-new 256-bit CSPRNG key BEFORE destroying state
    /// 2. Marks vault poisoned across destructive steps, zeroizes old key & immediately installs
    ///    the fresh non-zero key, and zeroizes every [`ClipEntry`] buffer in RAM
    /// 3. Overwrites `master.key.dpapi` with zeros + flushes + deletes `master.key.dpapi`,
    ///    `vault.aegis`, and any `.tmp` staging files, then writes the new wrapped key and
    ///    clears the poison state, returning elapsed [`Duration`].
    pub fn panic_wipe(&mut self) -> Result<Duration, VaultError> {
        self.ensure_not_read_only()?;
        let started = Instant::now();

        let fresh_key = generate_csprng_key()?;
        let wrapped_and_sha = if self.key_mode == KeyMode::Dpapi {
            let wrapped = dpapi::dpapi_protect(&fresh_key)?;
            let sha = sha256_array(&wrapped);
            Some((wrapped, sha))
        } else {
            None
        };

        // Mark poisoned before any destructive action; only cleared once rotation finishes.
        self.poison_state
            .store(POISON_INCOMPLETE_WIPE, Ordering::SeqCst);
        self.master_key.zeroize();
        self.master_key = fresh_key;

        for entry in &mut self.entries {
            entry.zeroize_contents();
        }
        self.entries.clear();
        self.entries.shrink_to_fit();
        self.last_ts_ms = 0;
        self.dpapi_key_sha256 = None;

        let key_path = self.key_path();
        let vault_path = self.vault_path();

        fs_atomic::secure_zero_overwrite_and_delete(&key_path)?;
        fs_atomic::remove_if_exists(&vault_path)?;
        fs_atomic::cleanup_tmp_files(&self.data_dir);

        if let Some((wrapped, new_sha)) = wrapped_and_sha {
            fs_atomic::atomic_write_bytes_fast(&key_path, &wrapped)?;
            self.dpapi_key_sha256 = Some(new_sha);
        }

        self.poison_state.store(POISON_NONE, Ordering::SeqCst);
        Ok(started.elapsed())
    }

    fn load_initialized(
        data_dir: &Path,
        key_mode: KeyMode,
        read_only: bool,
        master_key: Zeroizing<[u8; 32]>,
        dpapi_key_sha256: Option<[u8; 32]>,
    ) -> Result<Self, VaultError> {
        if master_key.iter().all(|&b| b == 0) {
            return Err(VaultError::Crypto(
                "master key must never be all zeros".to_string(),
            ));
        }

        let config_path = data_dir.join(CONFIG_FILENAME);
        let config = match read_bounded_file_opt(
            &config_path,
            MAX_CONFIG_FILE_BYTES,
            "config.json",
            VaultError::Serialization,
        )? {
            Some(raw_cfg) => serde_json::from_slice::<VaultConfig>(&raw_cfg)
                .map_err(|e| VaultError::Serialization(format!("invalid config.json: {e}")))?,
            None => VaultConfig::default(),
        };

        let vault_path = data_dir.join(VAULT_FILENAME);
        let entries = match read_bounded_file_opt(
            &vault_path,
            MAX_VAULT_FILE_BYTES,
            "vault.aegis",
            VaultError::IntegrityTampered,
        )? {
            Some(blob) => {
                let plaintext = aead_format::open_vault_payload(&master_key, &blob)?;
                serde_json::from_slice::<Vec<ClipEntry>>(&plaintext).map_err(|e| {
                    VaultError::Serialization(format!("failed deserializing vault entries: {e}"))
                })?
            }
            None => Vec::new(),
        };

        let last_ts_ms = entries
            .iter()
            .map(|e| e.updated_at_ms.max(e.created_at_ms))
            .max()
            .unwrap_or(0);

        let mut vault = Self {
            data_dir: data_dir.to_path_buf(),
            key_mode,
            read_only,
            master_key,
            dpapi_key_sha256,
            poison_state: AtomicU8::new(POISON_NONE),
            entries,
            config,
            last_ts_ms,
        };
        vault.sort_entries();
        Ok(vault)
    }

    fn ensure_not_read_only(&self) -> Result<(), VaultError> {
        if self.read_only {
            return Err(VaultError::Io(
                "vault was opened in read-only mode; writes are disabled".to_string(),
            ));
        }
        Ok(())
    }

    fn verify_save_preconditions(&self) -> Result<(), VaultError> {
        self.ensure_not_read_only()?;
        match self.poison_state.load(Ordering::Acquire) {
            POISON_INCOMPLETE_WIPE => {
                return Err(VaultError::Crypto(
                    "vault is poisoned after an incomplete panic wipe; refusing to save"
                        .to_string(),
                ));
            }
            POISON_EXTERNAL_KEY_ROTATION => {
                return Err(VaultError::IntegrityTampered(
                    "master.key.dpapi rotated by another ClipAegis process; refusing stale save"
                        .to_string(),
                ));
            }
            _ => {}
        }

        if self.master_key.iter().all(|&b| b == 0) {
            return Err(VaultError::Crypto(
                "refusing to encrypt vault with an all-zero master key".to_string(),
            ));
        }

        if self.key_mode == KeyMode::Dpapi {
            let Some(expected_sha) = self.dpapi_key_sha256 else {
                self.poison_state
                    .store(POISON_EXTERNAL_KEY_ROTATION, Ordering::SeqCst);
                return Err(VaultError::IntegrityTampered(
                    "master.key.dpapi SHA-256 anchor missing; refusing stale save".to_string(),
                ));
            };
            let disk_wrapped = match File::open(self.key_path()) {
                Ok(file) => {
                    if let Ok(meta) = file.metadata() {
                        if meta.len() > MAX_DPAPI_KEY_BYTES {
                            self.poison_state
                                .store(POISON_EXTERNAL_KEY_ROTATION, Ordering::SeqCst);
                            return Err(VaultError::IntegrityTampered(
                                "master.key.dpapi replaced with oversized file; refusing stale save"
                                    .to_string(),
                            ));
                        }
                    }
                    let mut buf = Vec::new();
                    file.take(MAX_DPAPI_KEY_BYTES.saturating_add(1))
                        .read_to_end(&mut buf)
                        .map_err(|e| {
                            VaultError::Io(format!(
                                "failed reading master.key.dpapi before save: {e}"
                            ))
                        })?;
                    if (buf.len() as u64) > MAX_DPAPI_KEY_BYTES {
                        self.poison_state
                            .store(POISON_EXTERNAL_KEY_ROTATION, Ordering::SeqCst);
                        return Err(VaultError::IntegrityTampered(
                            "master.key.dpapi replaced with oversized file; refusing stale save"
                                .to_string(),
                        ));
                    }
                    buf
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    self.poison_state
                        .store(POISON_EXTERNAL_KEY_ROTATION, Ordering::SeqCst);
                    return Err(VaultError::IntegrityTampered(
                        "master.key.dpapi deleted by another process; refusing stale save"
                            .to_string(),
                    ));
                }
                Err(e) => {
                    return Err(VaultError::Io(format!(
                        "failed reading master.key.dpapi before save: {e}"
                    )));
                }
            };
            if sha256_array(&disk_wrapped) != expected_sha {
                self.poison_state
                    .store(POISON_EXTERNAL_KEY_ROTATION, Ordering::SeqCst);
                return Err(VaultError::IntegrityTampered(
                    "master.key.dpapi rotated by another ClipAegis process; refusing stale save"
                        .to_string(),
                ));
            }
        }

        Ok(())
    }

    fn zeroize_entries_in_place(&mut self) {
        for entry in &mut self.entries {
            entry.zeroize_contents();
        }
        self.entries.clear();
        self.entries.shrink_to_fit();
    }

    fn ensure_writable_or_zeroize_entries(&mut self) -> Result<(), VaultError> {
        if let Err(err) = self.verify_save_preconditions() {
            if self.poison_state.load(Ordering::Acquire) != POISON_NONE {
                self.zeroize_entries_in_place();
            }
            return Err(err);
        }
        Ok(())
    }

    fn commit_staged_entries(
        &mut self,
        mut staged: Vec<ClipEntry>,
        next_ts: Option<i64>,
        protected_id: Option<&str>,
    ) -> Result<(), VaultError> {
        self.ensure_writable_or_zeroize_entries()?;
        let json_bytes = enforce_byte_budget_and_serialize(
            &mut staged,
            MAX_VAULT_PLAINTEXT_BYTES,
            protected_id,
        )?;
        let res = self.seal_and_write_plaintext(&json_bytes);
        if self.poison_state.load(Ordering::Acquire) != POISON_NONE {
            self.zeroize_entries_in_place();
        }
        res?;
        self.entries = staged;
        if let Some(ts) = next_ts {
            self.last_ts_ms = ts;
        }
        Ok(())
    }

    fn vault_path(&self) -> PathBuf {
        self.data_dir.join(VAULT_FILENAME)
    }

    fn key_path(&self) -> PathBuf {
        self.data_dir.join(MASTER_KEY_FILENAME)
    }

    fn config_path(&self) -> PathBuf {
        self.data_dir.join(CONFIG_FILENAME)
    }

    fn save_config_value(&self, cfg: &VaultConfig) -> Result<(), VaultError> {
        let bytes = serde_json::to_vec_pretty(cfg)
            .map_err(|e| VaultError::Serialization(format!("failed serializing config: {e}")))?;
        fs_atomic::atomic_write_bytes(&self.config_path(), &bytes)
    }

    fn peek_next_monotonic_ms(&self) -> i64 {
        let raw = Utc::now().timestamp_millis();
        let max_existing = self
            .entries
            .iter()
            .map(|e| e.updated_at_ms.max(e.created_at_ms))
            .max()
            .unwrap_or(0)
            .max(self.last_ts_ms);
        if raw > max_existing {
            raw
        } else {
            max_existing.saturating_add(1)
        }
    }

    fn sort_entries(&mut self) {
        sort_entries_slice(&mut self.entries);
    }

    fn generate_unique_entry_id(&self) -> Result<String, VaultError> {
        for _ in 0..8 {
            let mut rnd = [0u8; 8];
            getrandom::fill(&mut rnd)
                .map_err(|e| VaultError::Crypto(format!("CSPRNG ID generation failed: {e}")))?;
            let candidate = hex::encode(rnd);
            if !self.entries.iter().any(|e| e.id == candidate) {
                return Ok(candidate);
            }
        }
        Err(VaultError::Crypto(
            "failed generating unique entry ID".to_string(),
        ))
    }
}

fn resolve_portable_data_dir_with(
    env_override: Option<&OsStr>,
    exe_path: Option<&Path>,
) -> PathBuf {
    if let Some(raw) = env_override.filter(|v| !v.to_string_lossy().trim().is_empty()) {
        return PathBuf::from(raw);
    }
    if let Some(parent) = exe_path.and_then(Path::parent) {
        return parent.join("data");
    }
    env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("data")
}

fn generate_csprng_key() -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::fill(key.as_mut_slice())
        .map_err(|e| VaultError::Crypto(format!("CSPRNG master key generation failed: {e}")))?;
    if key.iter().all(|&b| b == 0) {
        return Err(VaultError::Crypto(
            "CSPRNG returned degenerate all-zero key".to_string(),
        ));
    }
    Ok(key)
}

fn generate_and_persist_dpapi_key(
    key_path: &Path,
) -> Result<(Zeroizing<[u8; 32]>, [u8; 32]), VaultError> {
    let fresh_key = generate_csprng_key()?;
    let wrapped = dpapi::dpapi_protect(&fresh_key)?;
    let sha = sha256_array(&wrapped);
    fs_atomic::atomic_write_bytes(key_path, &wrapped)?;
    Ok((fresh_key, sha))
}

fn sort_entries_slice(entries: &mut [ClipEntry]) {
    entries.sort_by(|a, b| {
        b.pinned
            .cmp(&a.pinned)
            .then_with(|| b.updated_at_ms.cmp(&a.updated_at_ms))
            .then_with(|| b.created_at_ms.cmp(&a.created_at_ms))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// Evicts oldest unpinned entries exceeding `max_unpinned_items`.
/// Never evicts `pinned` entries. Assumes `entries` is already sorted.
fn enforce_retention_vec(entries: &mut Vec<ClipEntry>, max_unpinned_items: usize) -> bool {
    let pinned_count = entries.iter().take_while(|e| e.pinned).count();
    let allowed_total = pinned_count.saturating_add(max_unpinned_items);
    if entries.len() > allowed_total {
        for evicted in &mut entries[allowed_total..] {
            evicted.zeroize_contents();
        }
        entries.truncate(allowed_total);
        return true;
    }
    false
}

/// Computes the exact JSON-escaped byte length (including quotes) of a UTF-8 string so
/// `Zeroizing<Vec<u8>>` can be pre-sized accurately without unzeroized heap reallocations.
fn json_escaped_str_len(s: &str) -> usize {
    let mut extra = 2usize; // opening + closing quotes
    for &b in s.as_bytes() {
        match b {
            b'"' | b'\\' | b'\x08' | b'\x0C' | b'\n' | b'\r' | b'\t' => extra += 1,
            0x00..=0x1F => extra += 5, // \u00XX
            _ => {}
        }
    }
    s.len().saturating_add(extra)
}

/// Tight upper-bound serialized JSON byte size for a single [`ClipEntry`].
fn estimate_entry_json_bytes(entry: &ClipEntry) -> usize {
    // Fixed JSON keys + punctuation + numeric/boolean fields (~320 bytes ceiling).
    let mut total = 320usize;
    total = total.saturating_add(json_escaped_str_len(&entry.id));
    total = total.saturating_add(json_escaped_str_len(&entry.sha256_hex));
    total = total.saturating_add(json_escaped_str_len(&entry.text));
    if let Some(ocr) = entry.ocr_text.as_deref() {
        total = total.saturating_add(json_escaped_str_len(ocr));
    }
    if let Some(img) = entry.image_png_b64.as_deref() {
        total = total.saturating_add(json_escaped_str_len(img));
    }
    total = total.saturating_add(json_escaped_str_len(&entry.source_app));
    for tag in &entry.tags {
        total = total
            .saturating_add(json_escaped_str_len(tag))
            .saturating_add(1);
    }
    total
}

fn estimate_entries_json_bytes(entries: &[ClipEntry]) -> usize {
    entries.iter().fold(2usize, |acc, entry| {
        acc.saturating_add(estimate_entry_json_bytes(entry))
            .saturating_add(1)
    })
}

/// Bounded `io::Write` adapter backed by a pre-allocated `Zeroizing<Vec<u8>>`.
/// Aborts writes immediately before `buf.len()` could ever exceed `max_bytes`, guaranteeing
/// zero unzeroized `Vec` heap reallocations and zero oversized allocations on rejection.
struct BoundedZeroizingWriter<'a> {
    buf: &'a mut Vec<u8>,
    max_bytes: usize,
    exceeded: bool,
}

impl io::Write for BoundedZeroizingWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max_bytes {
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "vault serialized plaintext ceiling exceeded",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serializes `entries` directly into a pre-sized `Zeroizing<Vec<u8>>` via
/// [`BoundedZeroizingWriter`] (eliminating unzeroized intermediate heap reallocations on both
/// normal saves and `CapacityExceeded` rejections) and strictly enforces `max_bytes`.
fn serialize_entries_zeroizing(
    entries: &[ClipEntry],
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let estimated = estimate_entries_json_bytes(entries);
    // Pre-size strictly up to `max_bytes`; `BoundedZeroizingWriter` refuses any write past
    // `max_bytes`, so `buf` can mathematically never reallocate when `estimated > max_bytes`.
    let cap = estimated.min(max_bytes);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    let mut writer = BoundedZeroizingWriter {
        buf: &mut buf,
        max_bytes,
        exceeded: false,
    };
    match serde_json::to_writer(&mut writer, entries) {
        Ok(()) => Ok(buf),
        Err(_) if writer.exceeded => Err(VaultError::CapacityExceeded(format!(
            "serialized vault plaintext exceeds safe ceiling ({max_bytes} bytes)"
        ))),
        Err(e) => Err(VaultError::Serialization(format!(
            "failed serializing entries: {e}"
        ))),
    }
}

/// Enforces `max_bytes` serialized plaintext ceiling on `entries` (assumed sorted `pinned`-first,
/// `updated_at_ms` descending) by evicting oldest unpinned entries (never evicting `pinned`
/// entries or `protected_id`). Returns `VaultError::CapacityExceeded` cleanly if pinned entries
/// and/or `protected_id` alone exceed `max_bytes`.
fn enforce_byte_budget_and_serialize(
    entries: &mut Vec<ClipEntry>,
    max_bytes: usize,
    protected_id: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let pop_oldest_evictable = |vec: &mut Vec<ClipEntry>| -> bool {
        let Some(pos) = vec
            .iter()
            .rposition(|e| !e.pinned && protected_id != Some(e.id.as_str()))
        else {
            return false;
        };
        let mut evicted = vec.remove(pos);
        evicted.zeroize_contents();
        true
    };

    // Fast pre-eviction pass before allocating the serialization buffer when clearly over budget.
    while estimate_entries_json_bytes(entries) > max_bytes.saturating_add(4096) {
        if !pop_oldest_evictable(entries) {
            break;
        }
    }

    loop {
        match serialize_entries_zeroizing(entries, max_bytes) {
            Ok(bytes) => return Ok(bytes),
            Err(VaultError::CapacityExceeded(msg)) => {
                if !pop_oldest_evictable(entries) {
                    return Err(VaultError::CapacityExceeded(msg));
                }
            }
            Err(other) => return Err(other),
        }
    }
}

fn probe_file_exists_strict(path: &Path, label: &str) -> Result<bool, VaultError> {
    match File::open(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(VaultError::Io(format!("failed probing {label}: {e}"))),
    }
}

fn read_bounded_file_opt(
    path: &Path,
    max_bytes: u64,
    label: &str,
    oversize_err: fn(String) -> VaultError,
) -> Result<Option<Vec<u8>>, VaultError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(VaultError::Io(format!("failed opening {label}: {e}"))),
    };
    if let Ok(meta) = file.metadata() {
        if meta.len() > max_bytes {
            return Err(oversize_err(format!(
                "{label} exceeds maximum safe size ({} bytes > {max_bytes} bytes)",
                meta.len()
            )));
        }
    }

    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| VaultError::Io(format!("failed reading {label}: {e}")))?;
    if (buf.len() as u64) > max_bytes {
        return Err(oversize_err(format!(
            "{label} exceeds maximum safe size ({max_bytes} bytes)"
        )));
    }
    Ok(Some(buf))
}

fn sha256_array(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn sha256_hex_bytes(data: &[u8]) -> String {
    hex::encode(sha256_array(data))
}

fn normalize_tags(tags: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(tags.len());
    for tag in tags {
        let trimmed = tag.trim();
        if !trimmed.is_empty() {
            let owned = trimmed.to_string();
            if !out.contains(&owned) {
                out.push(owned);
            }
        }
    }
    out
}

fn merge_tags(existing: &mut Vec<String>, incoming: Vec<String>) {
    for tag in incoming {
        if !existing.contains(&tag) {
            existing.push(tag);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    #[cfg(windows)]
    use std::ffi::OsStr;
    use std::fs;
    #[cfg(windows)]
    use std::fs::OpenOptions;
    #[cfg(windows)]
    use std::os::windows::fs::OpenOptionsExt;
    #[cfg(windows)]
    use std::path::Path;
    #[cfg(windows)]
    use std::time::Duration;

    use tempfile::tempdir;

    #[cfg(windows)]
    use super::resolve_portable_data_dir_with;
    use super::{
        ClipKind, Vault, VaultConfig, VaultError, VAULT_HEADER_LEN, VAULT_NONCE_LEN, VAULT_TAG_LEN,
    };

    #[test]
    fn test_clip_kind_hints_and_display() {
        assert_eq!(ClipKind::from_hint("code"), ClipKind::Code);
        assert_eq!(ClipKind::from_hint("CODE"), ClipKind::Code);
        assert_eq!(ClipKind::from_hint("link"), ClipKind::Link);
        assert_eq!(ClipKind::from_hint("image"), ClipKind::ImageOcr);
        assert_eq!(ClipKind::from_hint("image_ocr"), ClipKind::ImageOcr);
        assert_eq!(ClipKind::from_hint("unknown"), ClipKind::Text);
        assert_eq!(ClipKind::Text.as_str(), "text");
        assert_eq!(ClipKind::Code.as_str(), "code");
        assert_eq!(ClipKind::Link.as_str(), "link");
        assert_eq!(ClipKind::ImageOcr.as_str(), "image_ocr");
    }

    #[test]
    fn test_dpapi_and_aead_self_tests() {
        #[cfg(windows)]
        Vault::dpapi_self_test().expect("DPAPI self-test should succeed");
        Vault::aead_self_test().expect("AEAD self-test should succeed");
    }

    #[test]
    fn test_vault_config_dark_mode_defaults_light_and_persists_cleanly() {
        // Legacy config.json without `dark_mode` must deserialize cleanly to light mode (`false`).
        let legacy: VaultConfig =
            serde_json::from_str(r#"{"max_unpinned_items":250,"language_ar":true}"#)
                .expect("deserialize legacy VaultConfig");
        assert!(!legacy.dark_mode);
        assert!(legacy.language_ar);
        assert_eq!(legacy.max_unpinned_items, 250);

        let dir = tempdir().expect("tempdir");
        let key = [0x4Du8; 32];
        {
            let mut vault = Vault::open_with_raw_key(dir.path(), key).expect("open vault");
            assert!(!vault.config().dark_mode);
            let mut cfg = vault.config().clone();
            cfg.dark_mode = true;
            vault.update_config(cfg).expect("persist dark_mode");
        }
        let reopened = Vault::open_with_raw_key(dir.path(), key).expect("reopen vault");
        assert!(reopened.config().dark_mode);
    }

    #[cfg(windows)]
    #[test]
    fn test_dpapi_roundtrip_persistence_and_image_ocr() {
        let dir = tempdir().expect("tempdir");
        let png_sample = b"\x89PNG\r\n\x1a\nsynthetic-test-png-payload";

        let text_id;
        let img_id;
        {
            let mut vault = Vault::open(dir.path()).expect("open DPAPI vault");
            let entry = vault
                .insert_text(
                    "fn main() { println!(\"hello\"); }".to_string(),
                    ClipKind::Code,
                    "Code.exe".to_string(),
                    vec!["rust".to_string(), "snippet".to_string()],
                    false,
                )
                .expect("insert text")
                .expect("entry created");
            text_id = entry.id.clone();

            let img = vault
                .insert_image_ocr(
                    png_sample,
                    (640, 360),
                    "Extracted OCR: إعدادات الأمان".to_string(),
                    "SnippingTool.exe".to_string(),
                    vec!["ocr".to_string()],
                )
                .expect("insert image ocr")
                .expect("image entry created");
            img_id = img.id.clone();
            assert_eq!(img.kind, ClipKind::ImageOcr);
            assert_eq!(img.image_dims, Some((640, 360)));
            assert!(img.image_png_b64.is_some());
        }

        // Verify vault ciphertext on disk never contains raw plaintext.
        let raw_vault = fs::read(dir.path().join("vault.aegis")).expect("read vault.aegis");
        assert_eq!(&raw_vault[0..8], b"CAEGIS01");
        let has_plaintext = raw_vault
            .windows(b"println!".len())
            .any(|w| w == b"println!");
        assert!(!has_plaintext);

        // Reopen via DPAPI unwrap and verify entries round-trip intact.
        let reopened = Vault::open(dir.path()).expect("reopen DPAPI vault");
        assert_eq!(reopened.entries().len(), 2);
        let loaded_text = reopened.get_by_id(&text_id).expect("find text entry");
        assert_eq!(loaded_text.kind, ClipKind::Code);
        assert_eq!(loaded_text.source_app, "Code.exe");

        let loaded_img = reopened.get_by_id(&img_id).expect("find image entry");
        assert_eq!(
            loaded_img.ocr_text.as_deref(),
            Some("Extracted OCR: إعدادات الأمان")
        );
    }

    #[test]
    fn test_1bit_tamper_across_header_nonce_ciphertext_and_tag() {
        let dir = tempdir().expect("tempdir");
        let raw_key = [0x42u8; 32];
        {
            let mut vault = Vault::open_with_raw_key(dir.path(), raw_key).expect("open raw vault");
            vault
                .insert_text(
                    "Confidential architecture note".to_string(),
                    ClipKind::Text,
                    "notepad.exe".to_string(),
                    vec!["security".to_string()],
                    true,
                )
                .expect("insert");
        }

        let vault_file = dir.path().join("vault.aegis");
        let original = fs::read(&vault_file).expect("read sealed vault");
        let total_len = original.len();
        assert!(total_len > VAULT_HEADER_LEN + VAULT_NONCE_LEN + VAULT_TAG_LEN);

        let nonce_start = VAULT_HEADER_LEN;
        let ciphertext_start = VAULT_HEADER_LEN + VAULT_NONCE_LEN;
        let tag_start = total_len - VAULT_TAG_LEN;

        // Flip 1 bit in EVERY single byte across the entire file:
        // - Bytes 0..24: magic, version, flags, saved_at_ms (bound via AEAD AAD)
        // - Bytes 24..36: 96-bit nonce
        // - Bytes 36..tag_start: AES-256-GCM ciphertext
        // - Bytes tag_start..total_len: 128-bit authentication tag
        for byte_idx in 0..total_len {
            for bit in [0u8, 3u8, 7u8] {
                let mut mutated = original.clone();
                mutated[byte_idx] ^= 1u8 << bit;
                fs::write(&vault_file, &mutated).expect("write mutated");

                let region = if byte_idx < nonce_start {
                    "header(AAD)"
                } else if byte_idx < ciphertext_start {
                    "nonce"
                } else if byte_idx < tag_start {
                    "ciphertext"
                } else {
                    "tag"
                };

                let res = Vault::open_with_raw_key(dir.path(), raw_key);
                assert!(
                    matches!(res, Err(VaultError::IntegrityTampered(_))),
                    "1-bit flip at byte {byte_idx} bit {bit} ({region}) not rejected"
                );
            }
        }

        // Truncated container must also fail with IntegrityTampered.
        fs::write(&vault_file, &original[0..20]).expect("write truncated");
        assert!(matches!(
            Vault::open_with_raw_key(dir.path(), raw_key),
            Err(VaultError::IntegrityTampered(_))
        ));

        // Restoring original bytes succeeds cleanly.
        fs::write(&vault_file, &original).expect("restore valid");
        let valid = Vault::open_with_raw_key(dir.path(), raw_key).expect("open valid");
        assert_eq!(valid.entries().len(), 1);
    }

    #[test]
    fn test_100_saves_nonce_uniqueness() {
        let dir = tempdir().expect("tempdir");
        let mut vault =
            Vault::open_with_raw_key(dir.path(), [0x7Au8; 32]).expect("open raw-key vault");
        vault
            .insert_text(
                "nonce uniqueness payload".to_string(),
                ClipKind::Text,
                "WindowsTerminal.exe".to_string(),
                Vec::new(),
                false,
            )
            .expect("initial insert");

        let vault_file = dir.path().join("vault.aegis");
        let mut seen_nonces: HashSet<[u8; VAULT_NONCE_LEN]> = HashSet::with_capacity(100);

        for _ in 0..100 {
            vault.save().expect("vault save");
            let bytes = fs::read(&vault_file).expect("read vault.aegis");
            let mut nonce = [0u8; VAULT_NONCE_LEN];
            nonce.copy_from_slice(&bytes[VAULT_HEADER_LEN..(VAULT_HEADER_LEN + VAULT_NONCE_LEN)]);
            assert!(
                seen_nonces.insert(nonce),
                "duplicate 96-bit nonce observed across 100 saves"
            );
        }

        assert_eq!(seen_nonces.len(), 100);
    }

    #[test]
    fn test_dedup_tag_merge_and_retention_with_pinned_protection() {
        let dir = tempdir().expect("tempdir");
        let mut vault = Vault::open_with_raw_key(dir.path(), [0x33u8; 32]).expect("open");

        let cfg = VaultConfig {
            max_unpinned_items: 3,
            ..VaultConfig::default()
        };
        vault.update_config(cfg).expect("update config");

        // Insert 4 items and pin all 4 of them.
        let mut pinned_ids = Vec::new();
        for idx in 0..4 {
            let entry = vault
                .insert_text(
                    format!("Pinned item #{idx}"),
                    ClipKind::Text,
                    "Code.exe".to_string(),
                    vec!["important".to_string()],
                    false,
                )
                .expect("insert pinned candidate")
                .expect("some entry");
            assert!(vault.toggle_pin(&entry.id).expect("pin toggle"));
            pinned_ids.push(entry.id.clone());
        }

        // Insert 5 unpinned items; max_unpinned_items = 3 so only newest 3 unpinned survive,
        // while ALL 4 pinned items must remain protected.
        for idx in 0..5 {
            vault
                .insert_text(
                    format!("Unpinned item #{idx}"),
                    ClipKind::Text,
                    "WindowsTerminal.exe".to_string(),
                    vec![format!("u{idx}")],
                    false,
                )
                .expect("insert unpinned")
                .expect("some entry");
        }

        assert_eq!(vault.entries().len(), 7);
        for pid in &pinned_ids {
            let entry = vault.get_by_id(pid).expect("pinned entry must never evict");
            assert!(entry.pinned);
        }
        assert!(vault.entries()[0..4].iter().all(|e| e.pinned));
        assert_eq!(vault.entries()[4].text, "Unpinned item #4");
        assert_eq!(vault.entries()[5].text, "Unpinned item #3");
        assert_eq!(vault.entries()[6].text, "Unpinned item #2");

        // Re-insert "Pinned item #0" with an extra tag: must deduplicate, merge tags,
        // preserve `pinned == true`, and move to the top of pinned items!
        let deduped = vault
            .insert_text(
                "Pinned item #0".to_string(),
                ClipKind::Text,
                "Code.exe".to_string(),
                vec!["merged_tag".to_string()],
                true,
            )
            .expect("reinsert duplicate")
            .expect("deduped entry");
        assert!(deduped.pinned);
        assert!(deduped.tags.contains(&"important".to_string()));
        assert!(deduped.tags.contains(&"merged_tag".to_string()));
        assert_eq!(vault.entries()[0].id, deduped.id);

        assert!(vault
            .set_tags(&deduped.id, vec!["replaced".to_string()])
            .expect("set_tags"));
        assert_eq!(
            vault.get_by_id(&deduped.id).expect("exists").tags,
            vec!["replaced".to_string()]
        );
        assert!(vault.set_pinned(&deduped.id, false).expect("set_pinned"));
        assert!(vault.delete_entry(&deduped.id).expect("delete_entry"));
        assert!(vault.get_by_id(&deduped.id).is_none());
    }

    #[test]
    fn test_incognito_pause_and_blocked_secret_counter() {
        let dir = tempdir().expect("tempdir");
        let mut vault = Vault::open_with_raw_key(dir.path(), [0x55u8; 32]).expect("open");

        assert!(!vault.is_incognito());
        assert_eq!(
            vault
                .insert_text(
                    "   \t\n  ".to_string(),
                    ClipKind::Text,
                    "app.exe".to_string(),
                    Vec::new(),
                    false,
                )
                .expect("whitespace ignore"),
            None
        );

        vault.set_incognito(true).expect("enable incognito");
        assert!(vault.is_incognito());

        let res = vault
            .insert_text(
                "should not record during incognito".to_string(),
                ClipKind::Text,
                "browser.exe".to_string(),
                Vec::new(),
                false,
            )
            .expect("incognito insert");
        assert_eq!(res, None);
        assert!(vault.entries().is_empty());
        assert!(!dir.path().join("vault.aegis").exists());

        let cfg_before = fs::read(dir.path().join("config.json")).expect("config after incognito");
        let c1 = vault.record_blocked_secret().expect("record secret 1");
        let c2 = vault.record_blocked_secret().expect("record secret 2");
        assert_eq!(c1, 1);
        assert_eq!(c2, 2);
        assert!(!dir.path().join("vault.aegis").exists());
        assert_eq!(
            fs::read(dir.path().join("config.json")).expect("config after blocked secrets"),
            cfg_before,
            "record_blocked_secret must perform 0 disk writes to config.json"
        );
    }

    #[cfg(windows)]
    #[test]
    fn test_panic_wipe_under_10ms_and_cryptographic_erasure() {
        let dir = tempdir().expect("tempdir");
        let mut vault = Vault::open(dir.path()).expect("open DPAPI vault");
        vault
            .insert_text(
                "sensitive clip prior to panic wipe".to_string(),
                ClipKind::Text,
                "WindowsTerminal.exe".to_string(),
                vec!["ephemeral".to_string()],
                false,
            )
            .expect("insert");

        // Create dummy staging `.tmp` files to verify cleanup during panic wipe.
        let stray_tmp = dir.path().join("vault.aegis.tmp");
        let orphan_tmp = dir.path().join("orphan.tmp");
        fs::write(&stray_tmp, b"partial").expect("write stray tmp");
        fs::write(&orphan_tmp, b"orphan").expect("write orphan tmp");

        let pre_wipe_key_blob = fs::read(dir.path().join("master.key.dpapi")).expect("read key");
        let pre_wipe_vault_blob = fs::read(dir.path().join("vault.aegis")).expect("read vault");

        // Warm disk/DPAPI caches already initialized above; measure Panic Wipe latency
        // (<10 ms strict SLA in release; allow debug/AV-scanned CI headroom).
        let max_wipe_budget = if cfg!(debug_assertions) {
            Duration::from_millis(150)
        } else {
            Duration::from_millis(10)
        };
        let elapsed = vault.panic_wipe().expect("panic wipe");
        assert!(
            elapsed < max_wipe_budget,
            "panic_wipe took {elapsed:?}, exceeding {max_wipe_budget:?} SLA"
        );
        assert!(vault.entries().is_empty());
        assert!(!dir.path().join("vault.aegis").exists());
        assert!(!stray_tmp.exists());
        assert!(!orphan_tmp.exists());

        let post_wipe_key_blob =
            fs::read(dir.path().join("master.key.dpapi")).expect("new DPAPI key exists");
        assert_ne!(pre_wipe_key_blob, post_wipe_key_blob);

        // Reopening post-wipe vault succeeds and has 0 entries.
        let reopened = Vault::open(dir.path()).expect("reopen wiped vault");
        assert!(reopened.entries().is_empty());

        // Restoring the captured pre-wipe `vault.aegis` ciphertext MUST fail decryption
        // because the previous 256-bit master key was cryptographically destroyed!
        fs::write(dir.path().join("vault.aegis"), &pre_wipe_vault_blob)
            .expect("write old ciphertext");
        assert!(matches!(
            Vault::open(dir.path()),
            Err(VaultError::IntegrityTampered(_))
        ));
    }

    #[cfg(windows)]
    #[test]
    fn test_portable_data_dir_resolution() {
        let custom = resolve_portable_data_dir_with(
            Some(OsStr::new("D:\\PortableApps\\ClipAegisData")),
            Some(Path::new("C:\\Apps\\clipaegis.exe")),
        );
        assert_eq!(custom, Path::new("D:\\PortableApps\\ClipAegisData"));

        let adjacent = resolve_portable_data_dir_with(
            None,
            Some(Path::new("D:\\Tools\\ClipAegis\\clipaegis.exe")),
        );
        assert_eq!(adjacent, Path::new("D:\\Tools\\ClipAegis\\data"));
    }

    #[test]
    fn test_p1_3_zero_key_and_poisoned_vault_refuse_save() {
        let dir = tempdir().expect("tempdir");
        assert!(matches!(
            Vault::open_with_raw_key(dir.path(), [0u8; 32]),
            Err(VaultError::Crypto(_))
        ));

        let mut vault = Vault::open_with_raw_key(dir.path(), [0x91u8; 32]).expect("open");
        vault.poison_state.store(
            super::POISON_INCOMPLETE_WIPE,
            std::sync::atomic::Ordering::SeqCst,
        );

        assert!(vault.entries().is_empty());
        assert!(matches!(vault.save(), Err(VaultError::Crypto(_))));
        assert!(matches!(
            vault.insert_text(
                "must not write while poisoned".to_string(),
                ClipKind::Text,
                "app.exe".to_string(),
                Vec::new(),
                false,
            ),
            Err(VaultError::Crypto(_))
        ));
        assert!(!dir.path().join("vault.aegis").exists());
    }

    #[cfg(windows)]
    #[test]
    fn test_p1_4a_stale_key_save_refused_after_concurrent_wipe() {
        let dir = tempdir().expect("tempdir");
        let mut stale_gui_vault = Vault::open(dir.path()).expect("open instance A");
        stale_gui_vault
            .insert_text(
                "pre-wipe clip held in stale process RAM".to_string(),
                ClipKind::Text,
                "Code.exe".to_string(),
                Vec::new(),
                false,
            )
            .expect("insert in A");

        // Second process rotates `master.key.dpapi` and wipes `vault.aegis`.
        let mut cli_wipe_vault = Vault::open(dir.path()).expect("open instance B");
        cli_wipe_vault.panic_wipe().expect("concurrent panic wipe");
        assert!(!dir.path().join("vault.aegis").exists());

        // Stale process MUST refuse `save()` and `insert_text()`, zeroizing entries without writing!
        assert!(matches!(
            stale_gui_vault.save(),
            Err(VaultError::IntegrityTampered(_))
        ));
        assert!(stale_gui_vault.entries().is_empty());
        assert!(!dir.path().join("vault.aegis").exists());

        assert!(matches!(
            stale_gui_vault.insert_text(
                "post-wipe stale capture".to_string(),
                ClipKind::Text,
                "Code.exe".to_string(),
                Vec::new(),
                false,
            ),
            Err(VaultError::IntegrityTampered(_))
        ));
        assert!(!dir.path().join("vault.aegis").exists());
    }

    #[cfg(windows)]
    #[test]
    fn test_p2_4_open_regenerates_corrupt_key_only_when_vault_absent() {
        // Case 1: Empty `master.key.dpapi` and NO `vault.aegis` -> self-heals with fresh key.
        let dir_empty = tempdir().expect("tempdir");
        fs::write(dir_empty.path().join("master.key.dpapi"), b"").expect("write 0-byte key");
        let mut recovered1 = Vault::open(dir_empty.path()).expect("regenerate from 0-byte key");
        recovered1
            .insert_text(
                "recovered 1".to_string(),
                ClipKind::Text,
                "app.exe".to_string(),
                Vec::new(),
                false,
            )
            .expect("insert after regenerate");

        // Case 2: Garbage `master.key.dpapi` and NO `vault.aegis` -> self-heals with fresh key.
        let dir_corrupt = tempdir().expect("tempdir");
        fs::write(
            dir_corrupt.path().join("master.key.dpapi"),
            b"corrupt-interrupted-dpapi-bytes",
        )
        .expect("write corrupt key");
        let recovered2 = Vault::open(dir_corrupt.path()).expect("regenerate from corrupt key");
        assert!(recovered2.entries().is_empty());

        // Case 3: Corrupt/empty `master.key.dpapi` WHEN `vault.aegis` EXISTS -> hard error!
        fs::write(dir_empty.path().join("master.key.dpapi"), b"corrupted").expect("corrupt key");
        assert!(matches!(
            Vault::open(dir_empty.path()),
            Err(VaultError::Dpapi(_))
        ));
    }

    #[cfg(windows)]
    #[test]
    fn test_p2_5_force_reset_recovers_unopenable_vault_keeping_config() {
        let dir = tempdir().expect("tempdir");
        {
            let mut vault = Vault::open(dir.path()).expect("open");
            let cfg = VaultConfig {
                language_ar: true,
                blocked_secrets_count: 9,
                ..VaultConfig::default()
            };
            vault.update_config(cfg).expect("save config");
            vault
                .insert_text(
                    "old account clip".to_string(),
                    ClipKind::Text,
                    "Code.exe".to_string(),
                    Vec::new(),
                    false,
                )
                .expect("insert");
        }

        // Simulate unopenable DPAPI key (e.g. migrated to a different Windows account/PC).
        fs::write(
            dir.path().join("master.key.dpapi"),
            b"unreadable-foreign-dpapi-blob",
        )
        .expect("corrupt dpapi blob");
        fs::write(dir.path().join("stray.tmp"), b"temp").expect("write stray tmp");
        assert!(Vault::open(dir.path()).is_err());

        Vault::force_reset(dir.path()).expect("force_reset");
        assert!(!dir.path().join("master.key.dpapi").exists());
        assert!(!dir.path().join("vault.aegis").exists());
        assert!(!dir.path().join("stray.tmp").exists());
        assert!(dir.path().join("config.json").exists());

        let reopened = Vault::open(dir.path()).expect("open after force_reset");
        assert!(reopened.entries().is_empty());
        assert!(reopened.config().language_ar);
        assert_eq!(reopened.config().blocked_secrets_count, 9);
    }

    #[cfg(windows)]
    #[test]
    fn test_r2_4_transient_key_read_io_error_does_not_poison_or_zeroize() {
        let dir = tempdir().expect("tempdir");
        let mut vault = Vault::open(dir.path()).expect("open DPAPI vault");
        vault
            .insert_text(
                "important clip preserved across transient AV lock".to_string(),
                ClipKind::Text,
                "Code.exe".to_string(),
                Vec::new(),
                false,
            )
            .expect("initial insert");
        assert_eq!(vault.entries().len(), 1);

        // Hold an exclusive (`share_mode(0)`) handle on `master.key.dpapi` to simulate a
        // transient antivirus / indexer sharing violation (`ERROR_SHARING_VIOLATION`, not NotFound).
        let key_file = dir.path().join("master.key.dpapi");
        let exclusive_lock = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&key_file)
            .expect("open exclusive lock on key file");

        assert!(matches!(vault.save(), Err(VaultError::Io(_))));
        assert!(matches!(
            vault.insert_text(
                "blocked only transiently".to_string(),
                ClipKind::Text,
                "Code.exe".to_string(),
                Vec::new(),
                false,
            ),
            Err(VaultError::Io(_))
        ));
        // Vault MUST NOT be poisoned or zeroized on transient I/O errors!
        assert_eq!(vault.entries().len(), 1);

        drop(exclusive_lock);

        // Subsequent save and insert recover cleanly once the transient lock releases.
        vault.save().expect("save succeeds after lock release");
        vault
            .insert_text(
                "second clip after transient lock cleared".to_string(),
                ClipKind::Text,
                "Code.exe".to_string(),
                Vec::new(),
                false,
            )
            .expect("insert succeeds after lock release");
        assert_eq!(vault.entries().len(), 2);
    }

    #[cfg(windows)]
    #[test]
    fn test_open_readonly_performs_zero_disk_writes_and_blocks_mutations() {
        let dir = tempdir().expect("tempdir");
        let missing_subdir = dir.path().join("never_created");

        // Opening a non-existent or empty directory read-only must NOT create any dir or files.
        let mut ro_empty = Vault::open_readonly(&missing_subdir).expect("open_readonly empty");
        assert!(ro_empty.is_read_only());
        assert!(ro_empty.is_dpapi_backed());
        assert!(ro_empty.entries().is_empty());
        assert!(!missing_subdir.exists());
        assert!(ro_empty.save().is_err());
        assert!(ro_empty.set_incognito(true).is_err());
        assert!(ro_empty.record_blocked_secret().is_err());
        assert!(ro_empty.panic_wipe().is_err());

        // Populate a real DPAPI vault, then read it via open_readonly.
        {
            let mut rw = Vault::open(dir.path()).expect("open rw");
            assert!(!rw.is_read_only());
            assert!(rw.is_dpapi_backed());
            rw.insert_text(
                "read-only decrypted note".to_string(),
                ClipKind::Text,
                "Code.exe".to_string(),
                vec!["ro".to_string()],
                false,
            )
            .expect("insert");
        }

        let mut ro = Vault::open_readonly(dir.path()).expect("open_readonly populated");
        assert!(ro.is_read_only());
        assert_eq!(ro.entries().len(), 1);
        assert_eq!(ro.entries()[0].text, "read-only decrypted note");
        assert!(ro.save().is_err());
        ro.clear_entries_in_memory();
        assert!(ro.entries().is_empty());

        // Raw-key vault reports is_dpapi_backed() == false.
        let raw_dir = tempdir().expect("raw tempdir");
        let raw = Vault::open_with_raw_key(raw_dir.path(), [0x44u8; 32]).expect("open raw");
        assert!(!raw.is_dpapi_backed());
    }

    #[test]
    fn test_oversized_dpapi_and_config_files_rejected_before_unbounded_read() {
        let dir = tempdir().expect("tempdir");
        fs::write(
            dir.path().join("master.key.dpapi"),
            vec![0xAAu8; (super::MAX_DPAPI_KEY_BYTES as usize) + 16],
        )
        .expect("write oversized dpapi");
        fs::write(dir.path().join("vault.aegis"), b"CAEGIS01dummy").expect("write vault");
        assert!(matches!(
            Vault::open_readonly(dir.path()),
            Err(VaultError::Dpapi(_))
        ));

        let cfg_dir = tempdir().expect("cfg tempdir");
        fs::write(
            cfg_dir.path().join("config.json"),
            vec![b' '; (super::MAX_CONFIG_FILE_BYTES as usize) + 16],
        )
        .expect("write oversized config");
        assert!(matches!(
            Vault::open_readonly(cfg_dir.path()),
            Err(VaultError::Serialization(_))
        ));
    }

    #[test]
    fn test_chunked_zero_overwrite_wipes_multi_chunk_files_cleanly() {
        let dir = tempdir().expect("tempdir");
        let target = dir.path().join("large_blob.dat");
        // Write > 3 * 64 KiB (200 KiB) so multi-chunk zeroing loop executes multiple iterations.
        fs::write(&target, vec![0x5Au8; 200 * 1024 + 137]).expect("write test blob");
        super::fs_atomic::secure_zero_overwrite_and_delete_durable(&target)
            .expect("chunked zero overwrite");
        assert!(!target.exists());
    }

    #[cfg(windows)]
    #[test]
    fn test_save_rejects_oversized_replaced_dpapi_key_without_unbounded_read() {
        let dir = tempdir().expect("tempdir");
        let mut vault = Vault::open(dir.path()).expect("open DPAPI vault");
        vault
            .insert_text(
                "clip before key replacement".to_string(),
                ClipKind::Text,
                "Code.exe".to_string(),
                Vec::new(),
                false,
            )
            .expect("insert");

        fs::write(
            dir.path().join("master.key.dpapi"),
            vec![0xBBu8; (super::MAX_DPAPI_KEY_BYTES as usize) + 64],
        )
        .expect("replace with oversized key");

        assert!(matches!(
            vault.save(),
            Err(VaultError::IntegrityTampered(_))
        ));
        assert!(vault.entries().is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn stage3_redteam_failed_save_does_not_corrupt_in_memory_entries_or_evict() {
        let dir = tempdir().expect("tempdir");
        let mut vault = Vault::open_with_raw_key(dir.path(), [0x61u8; 32]).expect("open");
        let cfg = VaultConfig {
            max_unpinned_items: 1,
            ..VaultConfig::default()
        };
        vault.update_config(cfg).expect("update config");
        let first = vault
            .insert_text(
                "precious original clip".to_string(),
                ClipKind::Text,
                "Code.exe".to_string(),
                Vec::new(),
                false,
            )
            .expect("insert first")
            .expect("entry");
        assert_eq!(vault.entries().len(), 1);

        // Lock `vault.aegis` exclusively (simulating AV lock during MoveFileExW replace) so save fails!
        let vault_path = dir.path().join("vault.aegis");
        let _lock = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&vault_path)
            .expect("lock vault.aegis");

        let res = vault.insert_text(
            "second clip whose save fails".to_string(),
            ClipKind::Text,
            "Code.exe".to_string(),
            Vec::new(),
            false,
        );
        assert!(res.is_err(), "insert must fail while vault.aegis is locked");
        // RAM state MUST remain consistent with disk: original clip must NOT have been evicted/lost!
        assert_eq!(vault.entries().len(), 1);
        assert_eq!(vault.entries()[0].id, first.id);
        assert_eq!(vault.entries()[0].text, "precious original clip");

        let del_res = vault.delete_entry(&first.id);
        assert!(
            del_res.is_err(),
            "delete must fail while vault.aegis is locked"
        );
        assert_eq!(vault.entries().len(), 1);
        assert_eq!(vault.entries()[0].text, "precious original clip");
    }

    #[cfg(windows)]
    #[test]
    fn stage3_redteam_open_readonly_fails_closed_on_locked_vault_file() {
        let dir = tempdir().expect("tempdir");
        {
            let mut vault = Vault::open(dir.path()).expect("open");
            vault
                .insert_text(
                    "locked clip".to_string(),
                    ClipKind::Text,
                    "Code.exe".to_string(),
                    Vec::new(),
                    false,
                )
                .expect("insert");
        }

        // Exclusive lock on vault.aegis must NOT cause open_readonly or open to silently treat vault as absent!
        let vault_path = dir.path().join("vault.aegis");
        let _lock = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&vault_path)
            .expect("exclusive lock on vault.aegis");

        assert!(
            Vault::open_readonly(dir.path()).is_err(),
            "open_readonly must fail closed when vault.aegis is unreadable"
        );
        assert!(
            Vault::open(dir.path()).is_err(),
            "open must fail closed when vault.aegis is unreadable"
        );
    }

    #[cfg(windows)]
    #[test]
    fn stage3_redteam_atomic_write_cleans_tmp_and_uses_non_clobbering_temp_files() {
        let dir = tempdir().expect("tempdir");
        let target = dir.path().join("vault.aegis");
        // Hold exclusive lock on target so MoveFileExW fails; no .tmp files may remain!
        fs::write(&target, b"existing").expect("write target");
        let _lock = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&target)
            .expect("lock target");

        let err = super::fs_atomic::atomic_write_bytes(&target, b"new_data");
        assert!(err.is_err());

        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "stray .tmp files leaked: {leftovers:?}"
        );
    }

    #[test]
    fn stage3_redteam_zero_overwrite_never_follows_symlink_or_overwrites_target() {
        let dir = tempdir().expect("tempdir");
        let outside = tempdir().expect("outside tempdir");
        let victim = outside.path().join("victim.txt");
        fs::write(&victim, b"DO_NOT_ZERO_ME").expect("write victim");

        let link_path = dir.path().join("master.key.dpapi");
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&victim, &link_path).is_ok();
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&victim, &link_path).is_ok();
        #[cfg(not(any(windows, unix)))]
        let linked = false;

        if linked {
            super::fs_atomic::secure_zero_overwrite_and_delete_durable(&link_path)
                .expect("delete symlink safely");
            assert!(!link_path.exists(), "symlink itself must be removed");
            assert_eq!(
                fs::read(&victim).expect("read victim"),
                b"DO_NOT_ZERO_ME",
                "symlink target must NEVER be overwritten with zeros!"
            );
        }

        // Verify tmp_path_for produces randomized non-colliding filenames.
        let t1 = super::fs_atomic::tmp_path_for(&dir.path().join("vault.aegis"));
        let t2 = super::fs_atomic::tmp_path_for(&dir.path().join("vault.aegis"));
        assert_ne!(t1, t2);
        assert!(t1.to_string_lossy().ends_with(".tmp"));
    }

    #[test]
    fn audit_c1_c3_byte_budget_eviction_and_zero_reallocation_serialization() {
        let make_entry = |id: &str, text: String, pinned: bool, ts: i64| super::ClipEntry {
            id: id.to_string(),
            sha256_hex: super::sha256_hex_bytes(text.as_bytes()),
            kind: ClipKind::Text,
            char_count: text.chars().count(),
            text,
            ocr_text: None,
            image_png_b64: None,
            image_dims: None,
            source_app: "Code.exe".to_string(),
            created_at_ms: ts,
            updated_at_ms: ts,
            pinned,
            tags: vec!["tag".to_string()],
            sanitized: false,
        };

        // Sorted pinned-first, updated_at_ms descending:
        // [pinned_1, new_unpinned, old_unpinned]
        let mut entries = vec![
            make_entry("pin1", "P".repeat(1200), true, 100),
            make_entry("new1", "N".repeat(1200), false, 300),
            make_entry("old1", "O".repeat(1200), false, 200),
        ];

        // Budget fits 2 entries (~3200 bytes) but NOT 3 entries (~4800 bytes):
        // must evict `old1` while keeping `pin1` and protected `new1`.
        let serialized = super::enforce_byte_budget_and_serialize(&mut entries, 3600, Some("new1"))
            .expect("eviction should fit within 3600 byte budget");
        assert!(serialized.len() <= 3600);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].id, "pin1");
        assert_eq!(entries[1].id, "new1");

        // Tighter budget that cannot fit pinned + protected entry must return CapacityExceeded
        // without silently dropping the pinned or protected entry!
        let err = super::enforce_byte_budget_and_serialize(&mut entries, 1500, Some("new1"))
            .expect_err("pinned + protected exceeding budget must fail with CapacityExceeded");
        assert!(matches!(err, VaultError::CapacityExceeded(_)));
        assert_eq!(entries.len(), 2);

        // Verify pre-sized Zeroizing serializer does not exceed estimated capacity (zero reallocs).
        let est = super::estimate_entries_json_bytes(&entries);
        let buf = super::serialize_entries_zeroizing(&entries, super::MAX_VAULT_PLAINTEXT_BYTES)
            .expect("serialize within ceiling");
        assert!(
            buf.len() <= est,
            "exact JSON length {} exceeded upper-bound estimate {est}",
            buf.len()
        );
        assert_eq!(
            buf.capacity(),
            est,
            "serializer reallocated beyond pre-sized capacity"
        );

        // Verify BoundedZeroizingWriter aborts oversized writes immediately without reallocating.
        let tiny_cap = 256usize;
        let oversized_err = super::serialize_entries_zeroizing(&entries, tiny_cap)
            .expect_err("oversized payload must abort with CapacityExceeded");
        assert!(matches!(oversized_err, VaultError::CapacityExceeded(_)));

        let mut raw_buf = Vec::with_capacity(16);
        let mut bounded = super::BoundedZeroizingWriter {
            buf: &mut raw_buf,
            max_bytes: 16,
            exceeded: false,
        };
        assert!(std::io::Write::write(&mut bounded, b"0123456789").is_ok());
        assert!(std::io::Write::write(&mut bounded, b"overflow_bytes").is_err());
        assert!(bounded.exceeded);
        assert_eq!(bounded.buf.capacity(), 16);
        assert_eq!(bounded.buf.len(), 10);
    }
}
