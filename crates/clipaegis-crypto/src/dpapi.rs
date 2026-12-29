#[cfg(windows)]
mod imp {
    use std::ptr;
    use std::slice;

    use windows_sys::Win32::Foundation::{GetLastError, LocalFree, HLOCAL};
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use zeroize::{Zeroize, Zeroizing};

    use crate::VaultError;

    /// Domain-separation optional entropy bound into Windows DPAPI key wrapping.
    pub(crate) const DPAPI_ENTROPY: &[u8; 26] = b"ClipAegis-v1-DPAPI-Entropy";

    /// Static NUL-terminated UTF-16 description passed to `CryptProtectData`.
    const DPAPI_DESCR_UTF16: &[u16] = &[
        b'C' as u16,
        b'l' as u16,
        b'i' as u16,
        b'p' as u16,
        b'A' as u16,
        b'e' as u16,
        b'g' as u16,
        b'i' as u16,
        b's' as u16,
        0,
    ];

    /// RAII guard for Win32 `CRYPT_INTEGER_BLOB` buffers allocated via `LocalAlloc`.
    ///
    /// Securely zeroizes the buffer contents and calls `LocalFree` on drop so no
    /// plaintext key residue or heap allocation can leak on any return path.
    struct DpapiBlobGuard {
        blob: CRYPT_INTEGER_BLOB,
    }

    impl DpapiBlobGuard {
        fn new() -> Self {
            Self {
                blob: CRYPT_INTEGER_BLOB {
                    cbData: 0,
                    pbData: ptr::null_mut(),
                },
            }
        }
    }

    impl Drop for DpapiBlobGuard {
        fn drop(&mut self) {
            if !self.blob.pbData.is_null() {
                if self.blob.cbData > 0 {
                    // SAFETY: `pbData` was allocated by Windows DPAPI with `cbData` initialized bytes.
                    let buf = unsafe {
                        slice::from_raw_parts_mut(self.blob.pbData, self.blob.cbData as usize)
                    };
                    buf.zeroize();
                }
                // SAFETY: `pbData` is a valid `HLOCAL` allocation returned by `CryptProtectData`
                // or `CryptUnprotectData` and is nulled immediately below to prevent double-free.
                unsafe {
                    let _ = LocalFree(self.blob.pbData as HLOCAL);
                }
                self.blob.pbData = ptr::null_mut();
                self.blob.cbData = 0;
            }
        }
    }

    /// Wraps a 256-bit master key using current-user Windows DPAPI (`CryptProtectData`)
    /// with `CRYPTPROTECT_UI_FORBIDDEN` and `DPAPI_ENTROPY`.
    pub(crate) fn dpapi_protect(raw_key: &[u8; 32]) -> Result<Vec<u8>, VaultError> {
        let mut in_buf = Zeroizing::new(*raw_key);
        let mut entropy_buf = *DPAPI_ENTROPY;

        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: 32,
            pbData: in_buf.as_mut_ptr(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy_buf.len() as u32,
            pbData: entropy_buf.as_mut_ptr(),
        };
        let mut out_guard = DpapiBlobGuard::new();

        // SAFETY: All input pointers reference valid initialized stack buffers that outlive
        // the FFI call; `out_guard.blob` receives the DPAPI `LocalAlloc` output buffer.
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                DPAPI_DESCR_UTF16.as_ptr(),
                &entropy_blob,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_guard.blob,
            )
        };
        entropy_buf.zeroize();

        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state without side effects.
            let code = unsafe { GetLastError() };
            return Err(VaultError::Dpapi(format!(
                "CryptProtectData failed with Win32 error {code}"
            )));
        }

        if out_guard.blob.pbData.is_null() || out_guard.blob.cbData == 0 {
            return Err(VaultError::Dpapi(
                "CryptProtectData returned an empty output blob".to_string(),
            ));
        }

        // SAFETY: `CryptProtectData` succeeded and confirmed `pbData` is non-null with `cbData` bytes.
        let wrapped = unsafe {
            slice::from_raw_parts(out_guard.blob.pbData, out_guard.blob.cbData as usize).to_vec()
        };
        Ok(wrapped)
    }

    /// Unwraps a DPAPI-protected master key blob via `CryptUnprotectData`
    /// (`CRYPTPROTECT_UI_FORBIDDEN` + `DPAPI_ENTROPY`) into `Zeroizing<[u8; 32]>`.
    pub(crate) fn dpapi_unprotect(wrapped: &[u8]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        if wrapped.is_empty() {
            return Err(VaultError::Dpapi(
                "DPAPI master key blob is empty".to_string(),
            ));
        }
        let cb_in = u32::try_from(wrapped.len()).map_err(|_| {
            VaultError::Dpapi("DPAPI master key blob exceeds u32 maximum size".to_string())
        })?;

        let mut in_buf = wrapped.to_vec();
        let mut entropy_buf = *DPAPI_ENTROPY;

        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: cb_in,
            pbData: in_buf.as_mut_ptr(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy_buf.len() as u32,
            pbData: entropy_buf.as_mut_ptr(),
        };
        let mut out_guard = DpapiBlobGuard::new();

        // SAFETY: `in_blob` and `entropy_blob` point to valid mutable buffers living across the call;
        // `ppszDataDescr` is null so no description buffer is allocated; `out_guard` frees `pbData`.
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                &entropy_blob,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_guard.blob,
            )
        };
        entropy_buf.zeroize();

        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(VaultError::Dpapi(format!(
                "CryptUnprotectData failed with Win32 error {code}"
            )));
        }

        if out_guard.blob.pbData.is_null() || out_guard.blob.cbData != 32 {
            return Err(VaultError::Dpapi(format!(
                "CryptUnprotectData returned {} bytes (expected 32-byte AES-256 key)",
                out_guard.blob.cbData
            )));
        }

        let mut raw_key = Zeroizing::new([0u8; 32]);
        // SAFETY: `CryptUnprotectData` succeeded, `pbData` is non-null, and `cbData == 32`.
        let key_slice = unsafe { slice::from_raw_parts(out_guard.blob.pbData, 32) };
        raw_key.copy_from_slice(key_slice);
        Ok(raw_key)
    }
}

#[cfg(not(windows))]
mod imp {
    use zeroize::Zeroizing;

    use crate::VaultError;

    pub(crate) fn dpapi_protect(_raw_key: &[u8; 32]) -> Result<Vec<u8>, VaultError> {
        Err(VaultError::Dpapi(
            "Windows DPAPI is only available on Windows".to_string(),
        ))
    }

    pub(crate) fn dpapi_unprotect(_wrapped: &[u8]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        Err(VaultError::Dpapi(
            "Windows DPAPI is only available on Windows".to_string(),
        ))
    }
}

pub(crate) use imp::{dpapi_protect, dpapi_unprotect};
