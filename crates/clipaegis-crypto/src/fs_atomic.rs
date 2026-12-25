use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Storage::FileSystem::{
    MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};

use crate::VaultError;

const ERROR_ACCESS_DENIED_CODE: u32 = 5;
const ERROR_SHARING_VIOLATION_CODE: u32 = 32;

/// Returns `<target>.<pid>.tmp` without stripping existing extensions
/// (e.g. `vault.aegis.1234.tmp`), avoiding cross-process temporary file collisions.
pub(crate) fn tmp_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(format!(".{}.tmp", std::process::id()));
    PathBuf::from(os)
}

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

/// Low-latency atomic file replacement (`<target>.tmp` + kernel `flush()` +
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
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| VaultError::Io(format!("failed opening temporary file: {e}")))?;

        file.write_all(bytes)
            .map_err(|e| VaultError::Io(format!("failed writing temporary file: {e}")))?;

        if durable_sync {
            file.sync_all()
                .map_err(|e| VaultError::Io(format!("failed syncing temporary file: {e}")))?;
        } else {
            file.flush()
                .map_err(|e| VaultError::Io(format!("failed flushing temporary file: {e}")))?;
        }
    }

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

    let _ = fs::remove_file(&tmp_path);
    Err(VaultError::Io(format!(
        "MoveFileExW atomic rename failed with Win32 error {last_err}"
    )))
}

/// Overwrites an existing file on disk with zero bytes, flushes to the OS, and unlinks it.
pub(crate) fn secure_zero_overwrite_and_delete(path: &Path) -> Result<(), VaultError> {
    zero_overwrite_and_delete_impl(path, false)
}

/// Overwrites an existing file on disk with zero bytes, durably `sync_all()`s to storage,
/// and unlinks it (used by administrative `Vault::force_reset`).
pub(crate) fn secure_zero_overwrite_and_delete_durable(path: &Path) -> Result<(), VaultError> {
    zero_overwrite_and_delete_impl(path, true)
}

const ZERO_OVERWRITE_CHUNK_BYTES: usize = 64 * 1024;

fn zero_overwrite_and_delete_impl(path: &Path, durable_sync: bool) -> Result<(), VaultError> {
    match OpenOptions::new().write(true).open(path) {
        Ok(mut file) => {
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
                file.write_all(&zeros[..to_write]).map_err(|e| {
                    VaultError::Io(format!("failed overwriting file with zeros: {e}"))
                })?;
                remaining -= to_write as u64;
            }
            if durable_sync {
                file.sync_all()
                    .map_err(|e| VaultError::Io(format!("failed syncing zeroed file: {e}")))?;
            } else {
                file.flush()
                    .map_err(|e| VaultError::Io(format!("failed flushing zeroed file: {e}")))?;
            }
            drop(file);
            remove_if_exists(path)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(VaultError::Io(format!(
            "failed opening file for zero-overwrite: {e}"
        ))),
    }
}

/// Deletes `path` if present, treating `NotFound` as success.
pub(crate) fn remove_if_exists(path: &Path) -> Result<(), VaultError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(VaultError::Io(format!("failed deleting file: {e}"))),
    }
}

/// Removes any residual `*.tmp` staging files inside `data_dir`.
pub(crate) fn cleanup_tmp_files(data_dir: &Path) {
    let _ = fs::remove_file(data_dir.join("vault.aegis.tmp"));
    let _ = fs::remove_file(data_dir.join("master.key.dpapi.tmp"));
    let _ = fs::remove_file(data_dir.join("config.json.tmp"));

    if let Ok(entries) = fs::read_dir(data_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let is_tmp = matches!(
                path.file_name().and_then(|n| n.to_str()),
                Some(name) if name.ends_with(".tmp")
            );
            if is_tmp {
                let _ = fs::remove_file(path);
            }
        }
    }
}
