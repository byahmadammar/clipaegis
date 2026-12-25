use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clipaegis_guard::EXCLUDED_PROCESS_NAMES;
use serde::{Deserialize, Serialize};

/// Portable filename stored inside `<data_dir>` (zero `%APPDATA%` writes).
pub const EXCLUSIONS_FILENAME: &str = "excluded_processes.json";

const EXCLUSIONS_FILE_VERSION: u8 = 1;
const MAX_PROCESS_NAME_LEN: usize = 120;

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
        let Ok(raw) = fs::read(&path) else {
            return Self::default_list();
        };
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

    /// Atomically persists the list to `<data_dir>/excluded_processes.json`.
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
        let tmp = data_dir.join(format!("{EXCLUSIONS_FILENAME}.tmp"));

        {
            let mut file = fs::File::create(&tmp)
                .map_err(|e| format!("Failed to stage excluded processes file: {e}"))?;
            file.write_all(&bytes)
                .map_err(|e| format!("Failed to write excluded processes file: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("Failed to flush excluded processes file: {e}"))?;
        }

        fs::rename(&tmp, &target).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("Failed to replace excluded processes file: {e}")
        })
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
