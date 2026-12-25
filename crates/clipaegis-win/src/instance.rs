use std::path::{Component, Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, MB_ICONERROR, MB_OK, MB_SETFOREGROUND,
};

use crate::clipboard::to_wide_null;
use crate::WinError;

/// Process-wide named-mutex lock preventing concurrent writers on the same vault `data_dir`.
///
/// Automatically releases and closes the Win32 mutex handle on [`Drop`].
pub struct InstanceLock {
    handle: HANDLE,
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` is a valid mutex handle owned by this thread.
            unsafe {
                ReleaseMutex(self.handle);
                CloseHandle(self.handle);
            }
            self.handle = ptr::null_mut();
        }
    }
}

pub(crate) fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn lexical_normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub(crate) fn instance_mutex_name(data_dir: &Path) -> String {
    let abs = if data_dir.is_absolute() {
        data_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(data_dir))
            .unwrap_or_else(|_| data_dir.to_path_buf())
    };
    let lex = lexical_normalize_path(&abs);

    // Canonicalize the deepest existing ancestor so non-existent leaf directories, `..`,
    // 8.3 short paths, and symlinked parents produce the exact same mutex name before
    // AND after `Vault::open` creates `data_dir`.
    let resolved = if let Ok(canon) = std::fs::canonicalize(&lex) {
        canon
    } else {
        let mut cursor = lex.as_path();
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        let mut found_canon = None;
        while let Some(parent) = cursor.parent() {
            if let Some(name) = cursor.file_name() {
                tail.push(name.to_os_string());
            }
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                found_canon = Some(canon_parent);
                break;
            }
            cursor = parent;
        }
        match found_canon {
            Some(mut base) => {
                for seg in tail.into_iter().rev() {
                    base.push(seg);
                }
                base
            }
            None => lex,
        }
    };

    let raw = resolved.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let normalized = stripped
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    let hash = fnv1a_64(normalized.as_bytes());
    format!("Local\\ClipAegis-Vault-{hash:016x}")
}

/// Attempts to acquire an exclusive per-vault Win32 named mutex (`Local\ClipAegis-Vault-<hash>`).
///
/// Returns `Ok(Some(InstanceLock))` when acquired, `Ok(None)` when another process/thread
/// currently holds the lock, or `Err(WinError)` if Win32 mutex creation/wait fails.
pub fn try_acquire_instance_lock(data_dir: &Path) -> Result<Option<InstanceLock>, WinError> {
    let name = instance_mutex_name(data_dir);
    let wide = to_wide_null(&name);

    // SAFETY: `wide` is a valid NUL-terminated UTF-16 mutex name; `bInitialOwner` is FALSE.
    let handle = unsafe { CreateMutexW(ptr::null(), 0, wide.as_ptr()) };
    if handle.is_null() {
        let code = unsafe { GetLastError() };
        return Err(WinError(format!(
            "CreateMutexW failed for vault instance lock (win32 error {code})"
        )));
    }

    // SAFETY: `handle` is a valid non-null mutex handle just created/opened above.
    let wait_res = unsafe { WaitForSingleObject(handle, 0) };
    match wait_res {
        WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Some(InstanceLock { handle })),
        WAIT_TIMEOUT => {
            // SAFETY: We did not acquire ownership; close our duplicate handle immediately.
            unsafe {
                CloseHandle(handle);
            }
            Ok(None)
        }
        other => {
            let code = unsafe { GetLastError() };
            // SAFETY: Close handle on unexpected wait failure.
            unsafe {
                CloseHandle(handle);
            }
            Err(WinError(format!(
                "WaitForSingleObject failed for vault instance lock (result {other}, error {code})"
            )))
        }
    }
}

/// Displays a native Windows error dialog (`MessageBoxW`) with
/// `MB_OK | MB_ICONERROR | MB_SETFOREGROUND`.
pub fn show_error_dialog(title: &str, message: &str) {
    let clean_title = title.replace('\0', " ");
    let clean_msg = message.replace('\0', " ");
    let title_wide = to_wide_null(&clean_title);
    let msg_wide = to_wide_null(&clean_msg);

    // SAFETY: Both pointers reference valid NUL-terminated UTF-16 buffers for the call duration.
    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            msg_wide.as_ptr(),
            title_wide.as_ptr(),
            MB_OK | MB_ICONERROR | MB_SETFOREGROUND,
        );
    }
}
