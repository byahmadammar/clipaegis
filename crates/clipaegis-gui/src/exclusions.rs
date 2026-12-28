use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clipaegis_guard::EXCLUDED_PROCESS_NAMES;
use serde::{Deserialize, Serialize};

/// Portable filename stored inside `<data_dir>` (zero `%APPDATA%` writes).
pub const EXCLUSIONS_FILENAME: &str = "excluded_processes.json";

const EXCLUSIONS_FILE_VERSION: u8 = 1;
const MAX_PROCESS_NAME_LEN: usize = 120;
const MAX_EXCLUSIONS_FILE_BYTES: u64 = 256 * 1024;
const ERROR_ACCESS_DENIED_RAW: i32 = 5;
const ERROR_SHARING_VIOLATION_RAW: i32 = 32;
static EXCLUSIONS_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Validation error returned when adding or normalizing an excluded process name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExclusionError {
    Empty,
    NotAscii,
    InvalidChars,
    InvalidFilename,
    TooLong,
    Duplicate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ExcludedProcessesFile {
    version: u8,
    excluded_processes: Vec<String>,
}

/// Returns the built-in default password-manager executable names derived from
/// `clipaegis_guard::EXCLUDED_PROCESS_NAMES` (normalized lowercase with `.exe`).
pub fn default_excluded_processes() -> Vec<String> {
    EXCLUDED_PROCESS_NAMES
        .iter()
        .filter_map(|stem| normalize_excluded_process_name(stem).ok())
        .collect()
}

/// Returns `true` if `normalized` corresponds to one of the built-in password-manager defaults.
pub fn is_builtin_excluded_process(normalized: &str) -> bool {
    let lower = normalized.trim().to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    let compact: String = stem
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '_'))
        .collect();
    EXCLUDED_PROCESS_NAMES.contains(&stem) || EXCLUDED_PROCESS_NAMES.contains(&compact.as_str())
}

/// Validates and normalizes an excluded executable filename:
/// - trims surrounding whitespace
/// - enforces non-empty pure ASCII executable filename (no path separators, wildcards, or `..`)
/// - lowercases ASCII
/// - appends `.exe` if omitted
pub fn normalize_excluded_process_name(raw: &str) -> Result<String, ExclusionError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ExclusionError::Empty);
    }
    if !trimmed.is_ascii() {
        return Err(ExclusionError::NotAscii);
    }
    if trimmed.len() > MAX_PROCESS_NAME_LEN {
        return Err(ExclusionError::TooLong);
    }
    if trimmed.contains("..")
        || trimmed.chars().any(|c| {
            c.is_ascii_control()
                || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
    {
        return Err(ExclusionError::InvalidChars);
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' '))
    {
        return Err(ExclusionError::InvalidChars);
    }
    if trimmed.starts_with('.') || trimmed.ends_with('.') {
        return Err(ExclusionError::InvalidFilename);
    }

    let lower = trimmed.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower).trim();
    if stem.is_empty()
        || stem.starts_with('.')
        || stem.ends_with('.')
        || !stem.chars().any(|c| c.is_ascii_alphanumeric())
    {
        return Err(ExclusionError::InvalidFilename);
    }

    Ok(format!("{stem}.exe"))
}

fn compact_process_stem(name_or_path: &str) -> Option<(String, String)> {
    let trimmed = name_or_path.trim().trim_matches('"');
    let base = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed).trim();
    if base.is_empty() {
        return None;
    }
    let lower = base.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower).trim();
    if stem.is_empty() {
        return None;
    }
    let exact = format!("{stem}.exe");
    let compact: String = stem
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '_'))
        .collect();
    Some((exact, compact))
}

/// User-configurable list of excluded process filenames persisted inside `<data_dir>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExclusionList {
    processes: Vec<String>,
}

impl ExclusionList {
    /// Initializes an exclusion list seeded with all built-in password managers.
    pub fn default_list() -> Self {
        Self {
            processes: default_excluded_processes(),
        }
    }

    /// Loads `<data_dir>/excluded_processes.json` if present; otherwise returns built-in defaults.
    pub fn load_from_dir(data_dir: &Path) -> Self {
        let path = Self::file_path(data_dir);
        let Ok(file) = File::open(&path) else {
            return Self::default_list();
        };
        if file
            .metadata()
            .is_ok_and(|m| m.len() > MAX_EXCLUSIONS_FILE_BYTES)
        {
            return Self::default_list();
        }
        let mut raw = Vec::new();
        if file
            .take(MAX_EXCLUSIONS_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut raw)
            .is_err()
            || (raw.len() as u64) > MAX_EXCLUSIONS_FILE_BYTES
        {
            return Self::default_list();
        }
        let Ok(parsed) = serde_json::from_slice::<ExcludedProcessesFile>(&raw) else {
            return Self::default_list();
        };
        let mut deduped = Vec::with_capacity(parsed.excluded_processes.len());
        for entry in parsed.excluded_processes {
            if let Ok(norm) = normalize_excluded_process_name(&entry) {
                if !deduped.contains(&norm) {
                    deduped.push(norm);
                }
            }
        }
        Self { processes: deduped }
    }

    /// Atomically persists the list to `<data_dir>/excluded_processes.json` with
    /// retryable Windows sharing-violation handling.
    pub fn save_to_dir(&self, data_dir: &Path) -> Result<(), String> {
        fs::create_dir_all(data_dir)
            .map_err(|e| format!("Failed to create exclusions directory: {e}"))?;

        let payload = ExcludedProcessesFile {
            version: EXCLUSIONS_FILE_VERSION,
            excluded_processes: self.processes.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|e| format!("Failed to serialize excluded processes: {e}"))?;

        let target = Self::file_path(data_dir);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let mut tmp = PathBuf::new();
        let mut staged_file = None;
        for _ in 0..8u32 {
            let seq = EXCLUSIONS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = data_dir.join(format!(
                "{EXCLUSIONS_FILENAME}.{}.{seq}.{nonce:08x}.tmp",
                std::process::id()
            ));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(f) => {
                    tmp = candidate;
                    staged_file = Some(f);
                    break;
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("Failed to stage excluded processes file: {e}")),
            }
        }
        let mut file = staged_file.ok_or_else(|| {
            "Failed to stage excluded processes file: temporary name collision".to_owned()
        })?;

        let write_res = file.write_all(&bytes).and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(format!("Failed to write excluded processes file: {e}"));
        }

        let mut last_err = None;
        for attempt in 0..6u32 {
            match fs::rename(&tmp, &target) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let retryable = e.kind() == ErrorKind::PermissionDenied
                        || matches!(
                            e.raw_os_error(),
                            Some(ERROR_ACCESS_DENIED_RAW | ERROR_SHARING_VIOLATION_RAW)
                        );
                    last_err = Some(e);
                    if retryable && attempt < 5 {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    break;
                }
            }
        }

        let _ = fs::remove_file(&tmp);
        Err(format!(
            "Failed to replace excluded processes file: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_owned())
        ))
    }

    /// Path to `<data_dir>/excluded_processes.json`.
    pub fn file_path(data_dir: &Path) -> PathBuf {
        data_dir.join(EXCLUSIONS_FILENAME)
    }

    /// Returns all currently excluded executable names.
    pub fn processes(&self) -> &[String] {
        &self.processes
    }

    /// Returns the number of configured excluded processes.
    pub fn len(&self) -> usize {
        self.processes.len()
    }

    /// Returns `true` when no processes are listed.
    pub fn is_empty(&self) -> bool {
        self.processes.is_empty()
    }

    /// Validates, normalizes, deduplicates, and adds a process name.
    pub fn add(&mut self, raw: &str) -> Result<String, ExclusionError> {
        let normalized = normalize_excluded_process_name(raw)?;
        if self.processes.contains(&normalized) {
            return Err(ExclusionError::Duplicate);
        }
        self.processes.push(normalized.clone());
        Ok(normalized)
    }

    /// Removes a process name (case-insensitive, with or without `.exe`), returning `true` if found.
    pub fn remove(&mut self, name: &str) -> bool {
        let Ok(target) = normalize_excluded_process_name(name) else {
            return false;
        };
        let before = self.processes.len();
        self.processes.retain(|item| item != &target);
        self.processes.len() != before
    }

    /// Restores all built-in password managers cleanly.
    pub fn reset_defaults(&mut self) {
        self.processes = default_excluded_processes();
    }

    /// Ensures every permanently-enforced built-in password manager is present in the list
    /// while preserving any custom user-added entries.
    pub fn ensure_builtins(&mut self) {
        let defaults = default_excluded_processes();
        let mut merged = Vec::with_capacity(defaults.len().max(self.processes.len()));
        for d in defaults {
            if !merged.contains(&d) {
                merged.push(d);
            }
        }
        for existing in self.processes.drain(..) {
            if !merged.contains(&existing) {
                merged.push(existing);
            }
        }
        self.processes = merged;
    }

    /// Returns `true` when `source_app` (executable name or full path) matches any configured
    /// exclusion entry (exact `.exe` match or compact stem match).
    pub fn matches_process(&self, source_app: &str) -> bool {
        let Some((src_exact, src_compact)) = compact_process_stem(source_app) else {
            return false;
        };
        self.processes.iter().any(|entry| {
            if entry == &src_exact {
                return true;
            }
            compact_process_stem(entry).is_some_and(|(_, entry_compact)| {
                !entry_compact.is_empty() && entry_compact == src_compact
            })
        })
    }
}
