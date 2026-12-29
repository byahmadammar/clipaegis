use std::fs::{self, OpenOptions};
use std::io::{self, Write};
#[cfg(windows)]
use std::mem::zeroed;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

#[cfg(windows)]
use windows_sys::Win32::Foundation::{GetLastError, HANDLE};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    GetFileInformationByHandle, MoveFileExW, BY_HANDLE_FILE_INFORMATION,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH,
};

use crate::VaultError;

const ERROR_ACCESS_DENIED_CODE: u32 = 5;
const ERROR_SHARING_VIOLATION_CODE: u32 = 32;
static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Returns `<target>.<pid>.<seq>.<rand>.tmp` without stripping existing extensions
/// (e.g. `vault.aegis.1234.1.9f8e7d6c5b4a3f2e.tmp`), preventing predictable-name collisions.
pub(crate) fn tmp_path_for(target: &Path) -> PathBuf {
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut rand_bytes = [0u8; 8];
    let _ = getrandom::fill(&mut rand_bytes);
    let rand_hex = hex::encode(rand_bytes);
    let mut os = target.as_os_str().to_os_string();
    os.push(format!(".{}.{seq}.{rand_hex}.tmp", std::process::id()));
    PathBuf::from(os)
}

/// RAII guard that removes a staging `.tmp` file if any write, sync, or rename step fails.
struct TempCleanupGuard<'a> {
    path: &'a Path,
    armed: bool,
}

impl<'a> TempCleanupGuard<'a> {
    fn new(path: &'a Path) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempCleanupGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(self.path);
        }
    }
}

#[cfg(windows)]
fn encode_wide_nul(path: &Path) -> Result<Vec<u16>, VaultError> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(VaultError::Io(
            "path contains interior NUL character".to_string(),
        ));
    }
    wide.push(0);
    Ok(wide)
}

/// Crash-safe atomic durability helper:
/// 1. Writes `bytes` to `<target>.tmp`
/// 2. Flushes OS file buffers to disk via `file.sync_all()` (`FlushFileBuffers`)
/// 3. Closes the temporary file handle
/// 4. Atomically replaces `target` via Win32 `MoveFileExW` with
///    `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`.
pub(crate) fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    atomic_write_impl(target, bytes, true)
}

/// Low-latency atomic file replacement (`<target>.tmp` + direct OS write +
/// `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`) used during `<10 ms` Panic Wipe key rotation
/// to avoid multi-barrier Hyper-V VHDX `FlushFileBuffers` stalls.
pub(crate) fn atomic_write_bytes_fast(target: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    atomic_write_impl(target, bytes, false)
}

fn atomic_write_impl(target: &Path, bytes: &[u8], durable_sync: bool) -> Result<(), VaultError> {
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| {
            VaultError::Io(format!("failed creating parent directory for write: {e}"))
        })?;
    }

    let tmp_path = tmp_path_for(target);
    let mut cleanup = TempCleanupGuard::new(&tmp_path);
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| VaultError::Io(format!("failed opening temporary file: {e}")))?;

        file.write_all(bytes)
            .map_err(|e| VaultError::Io(format!("failed writing temporary file: {e}")))?;

        if durable_sync {
            file.sync_all()
                .map_err(|e| VaultError::Io(format!("failed syncing temporary file: {e}")))?;
        }
    }

    #[cfg(windows)]
    {
        let src_wide = encode_wide_nul(&tmp_path)?;
        let dst_wide = encode_wide_nul(target)?;
        let move_flags = if durable_sync {
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
        } else {
            MOVEFILE_REPLACE_EXISTING
        };

        let mut last_err = 0u32;
        for attempt in 0..6u32 {
            // SAFETY: Both `src_wide` and `dst_wide` are valid NUL-terminated UTF-16 buffers.
            let ok = unsafe { MoveFileExW(src_wide.as_ptr(), dst_wide.as_ptr(), move_flags) };
            if ok != 0 {
                cleanup.disarm();
                return Ok(());
            }
            // SAFETY: `GetLastError` reads thread-local Win32 error code.
            last_err = unsafe { GetLastError() };
            if (last_err == ERROR_ACCESS_DENIED_CODE || last_err == ERROR_SHARING_VIOLATION_CODE)
                && attempt < 5
            {
                thread::sleep(Duration::from_millis(2));
                continue;
            }
            break;
        }

        Err(VaultError::Io(format!(
            "MoveFileExW atomic rename failed with Win32 error {last_err}"
        )))
    }

    #[cfg(not(windows))]
    {
        fs::rename(&tmp_path, target)
            .map_err(|e| VaultError::Io(format!("atomic rename failed: {e}")))?;
        cleanup.disarm();
        Ok(())
    }
}

/// Overwrites an existing file on disk with zero bytes, durably `sync_data()`s small key files
/// (<= 64 KiB, e.g. MFT-resident `master.key.dpapi`) to storage, and unlinks it.
pub(crate) fn secure_zero_overwrite_and_delete(path: &Path) -> Result<(), VaultError> {
    zero_overwrite_and_delete_impl(path, false)
}

/// Overwrites an existing file on disk with zero bytes, durably `sync_all()`s to storage,
/// and unlinks it (used by administrative `Vault::force_reset`).
pub(crate) fn secure_zero_overwrite_and_delete_durable(path: &Path) -> Result<(), VaultError> {
    zero_overwrite_and_delete_impl(path, true)
}

const ZERO_OVERWRITE_CHUNK_BYTES: usize = 64 * 1024;

fn is_retryable_win_io_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied
        || matches!(
            err.raw_os_error(),
            Some(x) if x == ERROR_ACCESS_DENIED_CODE as i32 || x == ERROR_SHARING_VIOLATION_CODE as i32
        )
}

#[cfg(windows)]
fn is_handle_reparse_point(file: &fs::File) -> bool {
    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a POD C struct; `file.as_raw_handle()` is valid.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) };
    ok != 0 && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

fn zero_overwrite_and_delete_impl(path: &Path, durable_sync: bool) -> Result<(), VaultError> {
    #[cfg(not(windows))]
    {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => return remove_if_exists(path),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(VaultError::Io(format!(
                    "failed inspecting file for zero-overwrite: {e}"
                )));
            }
            Ok(_) => {}
        }
    }

    let mut opened = None;
    let mut last_err = None;
    for attempt in 0..6u32 {
        // Open with `FILE_FLAG_OPEN_REPARSE_POINT` so if `path` is a symlink/reparse point
        // (even via TOCTOU race), Windows opens the reparse point itself instead of following it.
        let mut opts = OpenOptions::new();
        opts.write(true);
        #[cfg(windows)]
        {
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        match opts.open(path) {
            Ok(file) => {
                opened = Some(file);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) if is_retryable_win_io_error(&e) && attempt < 5 => {
                last_err = Some(e);
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => {
                // Dangling/unwritable symlink fallback: unlink link itself without following it.
                if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
                    return remove_if_exists(path);
                }
                last_err = Some(e);
                break;
            }
        }
    }

    let mut file = match opened {
        Some(f) => f,
        None => {
            let err_msg = last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string());
            return Err(VaultError::Io(format!(
                "failed opening file for zero-overwrite: {err_msg}"
            )));
        }
    };

    #[cfg(windows)]
    {
        // Zero-TOCTOU check on the opened handle: refuse to zero-overwrite any reparse point!
        if is_handle_reparse_point(&file) {
            drop(file);
            return remove_if_exists(path);
        }
    }

    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut remaining = file_len.max(64);
    let chunk_len = usize::try_from(remaining)
        .unwrap_or(ZERO_OVERWRITE_CHUNK_BYTES)
        .min(ZERO_OVERWRITE_CHUNK_BYTES);
    let zeros = vec![0u8; chunk_len];
    while remaining > 0 {
        let to_write = usize::try_from(remaining)
            .unwrap_or(chunk_len)
            .min(chunk_len);
        file.write_all(&zeros[..to_write])
            .map_err(|e| VaultError::Io(format!("failed overwriting file with zeros: {e}")))?;
        remaining -= to_write as u64;
    }
    if durable_sync {
        file.sync_all()
            .map_err(|e| VaultError::Io(format!("failed syncing zeroed file: {e}")))?;
    } else if file_len <= ZERO_OVERWRITE_CHUNK_BYTES as u64 {
        // Durably flush small MFT-resident key files (e.g. master.key.dpapi) so zero-overwritten
        // key material hits storage before unlink even under fast panic wipe.
        file.sync_data()
            .map_err(|e| VaultError::Io(format!("failed syncing zeroed key file: {e}")))?;
    }
    drop(file);
    remove_if_exists(path)
}

/// Deletes `path` if present, treating `NotFound` as success and retrying transient Windows locks.
pub(crate) fn remove_if_exists(path: &Path) -> Result<(), VaultError> {
    let mut last_err = None;
    for attempt in 0..6u32 {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) if is_retryable_win_io_error(&e) && attempt < 5 => {
                last_err = Some(e);
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => {
                last_err = Some(e);
                break;
            }
        }
    }
    Err(VaultError::Io(format!(
        "failed deleting file: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_string())
    )))
}

/// Removes any residual `*.tmp` staging files inside `data_dir` (zero-overwriting stray key temps).
pub(crate) fn cleanup_tmp_files(data_dir: &Path) {
    if let Ok(entries) = fs::read_dir(data_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name.ends_with(".tmp") {
                    if name.starts_with("master.key.dpapi") {
                        let _ = secure_zero_overwrite_and_delete(&path);
                    } else {
                        let _ = remove_if_exists(&path);
                    }
                }
            }
        }
    }
}
