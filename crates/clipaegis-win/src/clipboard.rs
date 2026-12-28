use std::io::Cursor;
use std::marker::PhantomData;
use std::ptr;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, GlobalFree, ERROR_ACCESS_DENIED, HANDLE, HGLOBAL, HWND,
};
use windows_sys::Win32::Graphics::Gdi::{BI_BITFIELDS, BI_RGB};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardOwner,
    GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{
    GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
};
use windows_sys::Win32::System::Ole::{CF_DIB, CF_UNICODETEXT};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};
use zeroize::{Zeroize, Zeroizing};

use crate::{ClipboardSnapshot, WinError};

/// Metadata captured synchronously inside `WM_CLIPBOARDUPDATE` before any UI/worker latency
/// so transient password-manager windows cannot close before process attribution completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardUpdateContext {
    pub owner_hwnd: Option<isize>,
    pub fg_hwnd: Option<isize>,
    pub seq_no: u32,
    pub source_app: Option<String>,
    pub access_denied_reason: Option<String>,
}

/// Maximum UTF-16 byte payload read from `CF_UNICODETEXT` (8 MiB).
pub(crate) const MAX_CLIPBOARD_TEXT_BYTES: usize = 8 * 1024 * 1024;

/// Maximum raw image payload read from `"PNG"` or `CF_DIB` (32 MiB).
pub(crate) const MAX_CLIPBOARD_IMAGE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum decoded image width or height accepted from clipboard payloads.
pub(crate) const MAX_IMAGE_DIM: u32 = 8192;

/// Maximum total pixel count accepted from clipboard payloads (16 MP).
pub(crate) const MAX_IMAGE_PIXELS: usize = 16_777_216;

const OPEN_CLIPBOARD_RETRIES: usize = 8;
const OPEN_CLIPBOARD_RETRY_DELAY_MS: u64 = 10;

#[derive(Debug, Clone, Copy)]
struct ClipboardFormats {
    self_write_marker: u32,
    exclude_monitor: u32,
    can_include_history: u32,
    can_upload_cloud: u32,
    clipboard_viewer_ignore: u32,
    png: u32,
}

static FORMATS: OnceLock<ClipboardFormats> = OnceLock::new();

pub(crate) fn to_wide_null(s: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    wide
}

fn register_format(name: &str) -> u32 {
    let wide = to_wide_null(name);
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 buffer for the duration of the call.
    unsafe { RegisterClipboardFormatW(wide.as_ptr()) }
}

fn formats() -> &'static ClipboardFormats {
    FORMATS.get_or_init(|| ClipboardFormats {
        self_write_marker: register_format("ClipAegisSelfWriteMarker"),
        exclude_monitor: register_format("ExcludeClipboardContentFromMonitorProcessing"),
        can_include_history: register_format("CanIncludeInClipboardHistory"),
        can_upload_cloud: register_format("CanUploadToCloudClipboard"),
        clipboard_viewer_ignore: register_format("Clipboard Viewer Ignore"),
        png: register_format("PNG"),
    })
}

/// RAII guard for Win32 `OpenClipboard` / `CloseClipboard`.
///
/// `!Send` via `PhantomData<*mut ()>` so `CloseClipboard` always runs on the opening thread.
struct ClipboardGuard {
    _not_send: PhantomData<*mut ()>,
}

impl ClipboardGuard {
    fn open() -> Result<Self, WinError> {
        for attempt in 0..OPEN_CLIPBOARD_RETRIES {
            // SAFETY: Passing NULL associates the open clipboard with the current task.
            if unsafe { OpenClipboard(ptr::null_mut()) } != 0 {
                return Ok(Self {
                    _not_send: PhantomData,
                });
            }
            if attempt + 1 < OPEN_CLIPBOARD_RETRIES {
                thread::sleep(Duration::from_millis(OPEN_CLIPBOARD_RETRY_DELAY_MS));
            }
        }
        // SAFETY: `GetLastError` reads thread-local Win32 error state.
        let code = unsafe { GetLastError() };
        Err(WinError(format!(
            "OpenClipboard failed after {OPEN_CLIPBOARD_RETRIES} attempts (win32 error {code})"
        )))
    }
}

impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        // SAFETY: Clipboard was successfully opened by `ClipboardGuard::open` on this thread.
        unsafe {
            CloseClipboard();
        }
    }
}

/// RAII guard for Win32 `GlobalLock` / `GlobalUnlock`.
struct GlobalLockGuard {
    hmem: HGLOBAL,
    ptr: *const u8,
    size: usize,
}

impl GlobalLockGuard {
    /// Locks a non-null `HGLOBAL` handle and captures its byte length via `GlobalSize`.
    ///
    /// # Safety
    /// `hmem` must be a valid global memory handle owned by the open clipboard.
    unsafe fn lock(hmem: HGLOBAL) -> Option<Self> {
        if hmem.is_null() {
            return None;
        }
        let size = GlobalSize(hmem);
        if size == 0 {
            return None;
        }
        let locked = GlobalLock(hmem);
        if locked.is_null() {
            return None;
        }
        Some(Self {
            hmem,
            ptr: locked.cast::<u8>(),
            size,
        })
    }

    fn as_bounded_slice(&self, max_bytes: usize) -> &[u8] {
        let len = self.size.min(max_bytes);
        // SAFETY: `self.ptr` is locked for at least `self.size` bytes until `Drop`.
        unsafe { std::slice::from_raw_parts(self.ptr, len) }
    }
}

impl Drop for GlobalLockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.hmem` was locked successfully in `GlobalLockGuard::lock`.
        unsafe {
            GlobalUnlock(self.hmem);
        }
    }
}

/// RAII guard for Win32 kernel `HANDLE`s.
struct HandleGuard(HANDLE);

impl HandleGuard {
    fn new(handle: HANDLE) -> Option<Self> {
        if handle.is_null() {
            None
        } else {
            Some(Self(handle))
        }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid non-null handle returned by `OpenProcess`.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn is_format_available(fmt: u32) -> bool {
    // SAFETY: `IsClipboardFormatAvailable` accepts any registered format ID.
    fmt != 0 && unsafe { IsClipboardFormatAvailable(fmt) } != 0
}

fn read_clipboard_dword(fmt: u32) -> Option<u32> {
    if !is_format_available(fmt) {
        return None;
    }
    // SAFETY: Clipboard is open; `GetClipboardData` returns a clipboard-owned handle.
    let hmem = unsafe { GetClipboardData(fmt) };
    // SAFETY: `hmem` is a valid clipboard global memory handle (or null, handled by `lock`).
    let guard = unsafe { GlobalLockGuard::lock(hmem) }?;
    let bytes = guard.as_bounded_slice(4);
    if bytes.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

pub(crate) fn extract_basename(full_path: &str) -> Option<String> {
    let trimmed = full_path.trim().trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        return None;
    }
    let name = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed).trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

enum ProcessLookup {
    Name(String),
    AccessDenied { pid: u32 },
    Unavailable,
}

fn lookup_process_for_hwnd(hwnd: HWND) -> ProcessLookup {
    if hwnd.is_null() {
        return ProcessLookup::Unavailable;
    }
    let mut pid: u32 = 0;
    // SAFETY: `hwnd` is non-null; `pid` is a valid mutable pointer.
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    if pid == 0 {
        return ProcessLookup::Unavailable;
    }
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is read-only.
    let raw_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let Some(handle) = HandleGuard::new(raw_handle) else {
        // SAFETY: `GetLastError` reads thread-local Win32 error state.
        let code = unsafe { GetLastError() };
        if code == ERROR_ACCESS_DENIED {
            return ProcessLookup::AccessDenied { pid };
        }
        return ProcessLookup::Unavailable;
    };

    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` has capacity `len` UTF-16 code units; `handle` is valid.
    let ok = unsafe {
        QueryFullProcessImageNameW(handle.raw(), PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
    };
    if ok == 0 || len == 0 {
        return ProcessLookup::Unavailable;
    }
    let actual_len = (len as usize).min(buf.len());
    let full = String::from_utf16_lossy(&buf[..actual_len]);
    match extract_basename(&full) {
        Some(name) => ProcessLookup::Name(name),
        None => ProcessLookup::Unavailable,
    }
}

/// Resolves the clipboard source process with fail-closed elevation handling:
/// when `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` fails with `ERROR_ACCESS_DENIED`
/// on an elevated/protected clipboard owner (e.g. elevated KeePass/1Password or UAC broker),
/// returns `Err(reason)` so clipboard capture skips the item with 0 disk writes.
fn resolve_source_process_strict(
    owner_hwnd: HWND,
    fg_hwnd: HWND,
) -> Result<Option<String>, String> {
    match lookup_process_for_hwnd(owner_hwnd) {
        ProcessLookup::Name(name) => return Ok(Some(name)),
        ProcessLookup::AccessDenied { pid } => {
            return Err(format!(
                "Protected or elevated clipboard owner (PID {pid}, access denied)"
            ));
        }
        ProcessLookup::Unavailable => {}
    }
    match lookup_process_for_hwnd(fg_hwnd) {
        ProcessLookup::Name(name) => Ok(Some(name)),
        ProcessLookup::AccessDenied { pid } => Err(format!(
            "Protected or elevated foreground process (PID {pid}, access denied)"
        )),
        ProcessLookup::Unavailable => Ok(None),
    }
}

/// Captures `(owner_hwnd, fg_hwnd, seq_no)` and resolves process attribution immediately
/// inside `WM_CLIPBOARDUPDATE` before any UI/worker scheduling delay.
pub(crate) fn capture_clipboard_update_context() -> ClipboardUpdateContext {
    // SAFETY: Lock-free read-only Win32 queries.
    let owner = unsafe { GetClipboardOwner() };
    let fg = unsafe { GetForegroundWindow() };
    let seq_no = unsafe { GetClipboardSequenceNumber() };

    let (source_app, access_denied_reason) = match resolve_source_process_strict(owner, fg) {
        Ok(app) => (app, None),
        Err(reason) => (None, Some(reason)),
    };

    ClipboardUpdateContext {
        owner_hwnd: (!owner.is_null()).then_some(owner as isize),
        fg_hwnd: (!fg.is_null()).then_some(fg as isize),
        seq_no,
        source_app,
        access_denied_reason,
    }
}

/// Returns the executable basename (e.g. `"Code.exe"`) of the current clipboard owner,
/// falling back to the active foreground window when no clipboard owner is set.
pub fn foreground_process_name() -> Option<String> {
    // SAFETY: `GetClipboardOwner` takes no parameters and returns NULL if unowned.
    let owner = unsafe { GetClipboardOwner() };
    if let ProcessLookup::Name(name) = lookup_process_for_hwnd(owner) {
        return Some(name);
    }
    // SAFETY: `GetForegroundWindow` takes no parameters and may return NULL.
    let fg = unsafe { GetForegroundWindow() };
    match lookup_process_for_hwnd(fg) {
        ProcessLookup::Name(name) => Some(name),
        _ => None,
    }
}

pub(crate) fn decode_utf16le_nul_terminated(bytes: &[u8]) -> String {
    let chunks = bytes.as_chunks::<2>().0;
    let mut units = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let code_unit = u16::from_le_bytes(*chunk);
        if code_unit == 0 {
            break;
        }
        units.push(code_unit);
    }
    let decoded = String::from_utf16_lossy(&units);
    units.zeroize();
    decoded
}

fn read_clipboard_unicode_text() -> Option<String> {
    let fmt = u32::from(CF_UNICODETEXT);
    if !is_format_available(fmt) {
        return None;
    }
    // SAFETY: Clipboard is open; handle is owned by the system.
    let hmem = unsafe { GetClipboardData(fmt) };
    // SAFETY: `hmem` comes from `GetClipboardData` while clipboard is open.
    let guard = unsafe { GlobalLockGuard::lock(hmem) }?;
    let raw = guard.as_bounded_slice(MAX_CLIPBOARD_TEXT_BYTES);
    Some(decode_utf16le_nul_terminated(raw))
}

fn read_clipboard_bytes(fmt: u32, max_bytes: usize) -> Option<Vec<u8>> {
    if !is_format_available(fmt) {
        return None;
    }
    // SAFETY: Clipboard is open; handle is owned by the system.
    let hmem = unsafe { GetClipboardData(fmt) };
    // SAFETY: `hmem` comes from `GetClipboardData` while clipboard is open.
    let guard = unsafe { GlobalLockGuard::lock(hmem) }?;
    Some(guard.as_bounded_slice(max_bytes).to_vec())
}

fn read_u16_le(buf: &[u8], offset: usize) -> Option<u16> {
    let slice = buf.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let slice = buf.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i32_le(buf: &[u8], offset: usize) -> Option<i32> {
    let slice = buf.get(offset..offset.checked_add(4)?)?;
    Some(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn extract_masked_channel(pixel: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let max_val = mask >> shift;
    if max_val == 0 {
        return 0;
    }
    let raw = (pixel & mask) >> shift;
    if max_val == 255 {
        raw as u8
    } else {
        ((u64::from(raw) * 255 + u64::from(max_val) / 2) / u64::from(max_val)) as u8
    }
}

/// Converts a Win32 `CF_DIB` payload (`BITMAPINFOHEADER` 24-bit or 32-bit `BI_RGB`/`BI_BITFIELDS`)
/// into top-down 8-bit RGBA pixels with strict bounds and overflow checks.
pub(crate) fn decode_dib_to_rgba(dib: &[u8]) -> Result<(u32, u32, Vec<u8>), WinError> {
    if dib.len() < 40 {
        return Err(WinError(
            "CF_DIB payload smaller than BITMAPINFOHEADER".into(),
        ));
    }
    let bi_size =
        read_u32_le(dib, 0).ok_or_else(|| WinError("Invalid DIB header".into()))? as usize;
    if bi_size < 40 || bi_size > dib.len() {
        return Err(WinError(format!("Invalid DIB biSize: {bi_size}")));
    }

    let bi_width = read_i32_le(dib, 4).ok_or_else(|| WinError("Invalid DIB width".into()))?;
    let bi_height = read_i32_le(dib, 8).ok_or_else(|| WinError("Invalid DIB height".into()))?;
    let bi_planes = read_u16_le(dib, 12).ok_or_else(|| WinError("Invalid DIB planes".into()))?;
    let bi_bit_count =
        read_u16_le(dib, 14).ok_or_else(|| WinError("Invalid DIB bit count".into()))?;
    let bi_compression =
        read_u32_le(dib, 16).ok_or_else(|| WinError("Invalid DIB compression".into()))?;
    let bi_clr_used =
        read_u32_le(dib, 32).ok_or_else(|| WinError("Invalid DIB biClrUsed".into()))? as usize;

    if bi_planes != 1 {
        return Err(WinError(format!("Unsupported DIB planes: {bi_planes}")));
    }
    if bi_width <= 0 || bi_height == 0 {
        return Err(WinError(format!(
            "Invalid DIB dimensions: {bi_width}x{bi_height}"
        )));
    }
    let width = bi_width as u32;
    let height = bi_height.unsigned_abs();
    let top_down = bi_height < 0;

    if width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
        return Err(WinError(format!(
            "DIB dimensions {width}x{height} exceed safety limit {MAX_IMAGE_DIM}"
        )));
    }
    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or_else(|| WinError("DIB pixel count overflow".into()))?;
    if pixel_count > MAX_IMAGE_PIXELS {
        return Err(WinError(format!(
            "DIB pixel count {pixel_count} exceeds safety limit {MAX_IMAGE_PIXELS}"
        )));
    }

    if bi_bit_count != 24 && bi_bit_count != 32 {
        return Err(WinError(format!(
            "Unsupported DIB bit depth: {bi_bit_count} bpp"
        )));
    }
    if bi_compression != BI_RGB && !(bi_compression == BI_BITFIELDS && bi_bit_count == 32) {
        return Err(WinError(format!(
            "Unsupported DIB compression: {bi_compression}"
        )));
    }

    let palette_bytes = bi_clr_used
        .checked_mul(4)
        .ok_or_else(|| WinError("DIB color table size overflow".into()))?;

    let (pixel_offset, bitfield_masks) = if bi_compression == BI_BITFIELDS {
        if bi_size == 40 {
            let r_mask = read_u32_le(dib, 40)
                .ok_or_else(|| WinError("Truncated DIB BI_BITFIELDS red mask".into()))?;
            let g_mask = read_u32_le(dib, 44)
                .ok_or_else(|| WinError("Truncated DIB BI_BITFIELDS green mask".into()))?;
            let b_mask = read_u32_le(dib, 48)
                .ok_or_else(|| WinError("Truncated DIB BI_BITFIELDS blue mask".into()))?;
            let offset = bi_size
                .checked_add(12)
                .and_then(|v| v.checked_add(palette_bytes))
                .ok_or_else(|| WinError("DIB pixel offset overflow".into()))?;
            (offset, Some((r_mask, g_mask, b_mask, 0u32)))
        } else if bi_size >= 52 {
            let r_mask = read_u32_le(dib, 40).unwrap_or(0x00FF_0000);
            let g_mask = read_u32_le(dib, 44).unwrap_or(0x0000_FF00);
            let b_mask = read_u32_le(dib, 48).unwrap_or(0x0000_00FF);
            let a_mask = if bi_size >= 56 {
                read_u32_le(dib, 52).unwrap_or(0)
            } else {
                0
            };
            let offset = bi_size
                .checked_add(palette_bytes)
                .ok_or_else(|| WinError("DIB pixel offset overflow".into()))?;
            (offset, Some((r_mask, g_mask, b_mask, a_mask)))
        } else {
            return Err(WinError(format!(
                "Invalid BI_BITFIELDS DIB header size: {bi_size}"
            )));
        }
    } else {
        let offset = bi_size
            .checked_add(palette_bytes)
            .ok_or_else(|| WinError("DIB pixel offset overflow".into()))?;
        (offset, None)
    };

    let bits_per_row = (width as usize)
        .checked_mul(usize::from(bi_bit_count))
        .ok_or_else(|| WinError("DIB row bits overflow".into()))?;
    let row_stride = bits_per_row
        .div_ceil(32)
        .checked_mul(4)
        .ok_or_else(|| WinError("DIB row stride overflow".into()))?;
    let required_bytes = row_stride
        .checked_mul(height as usize)
        .ok_or_else(|| WinError("DIB total byte size overflow".into()))?;
    let pixel_end = pixel_offset
        .checked_add(required_bytes)
        .ok_or_else(|| WinError("DIB end offset overflow".into()))?;
    if pixel_end > dib.len() {
        return Err(WinError(format!(
            "Truncated DIB pixel data: need {pixel_end} bytes, have {}",
            dib.len()
        )));
    }

    let pixel_data = &dib[pixel_offset..pixel_end];
    let rgba_len = pixel_count
        .checked_mul(4)
        .ok_or_else(|| WinError("RGBA output size overflow".into()))?;
    let mut rgba = vec![0u8; rgba_len];
    let mut any_nonzero_alpha = false;

    for dst_y in 0..(height as usize) {
        let src_y = if top_down {
            dst_y
        } else {
            (height as usize) - 1 - dst_y
        };
        let src_row = &pixel_data[src_y * row_stride..(src_y + 1) * row_stride];
        let dst_row = &mut rgba[dst_y * (width as usize) * 4..(dst_y + 1) * (width as usize) * 4];

        if bi_bit_count == 24 {
            for x in 0..(width as usize) {
                let s = x * 3;
                let d = x * 4;
                dst_row[d] = src_row[s + 2];
                dst_row[d + 1] = src_row[s + 1];
                dst_row[d + 2] = src_row[s];
                dst_row[d + 3] = 255;
            }
            any_nonzero_alpha = true;
        } else if let Some((rm, gm, bm, am)) = bitfield_masks {
            for x in 0..(width as usize) {
                let s = x * 4;
                let d = x * 4;
                let px = u32::from_le_bytes([
                    src_row[s],
                    src_row[s + 1],
                    src_row[s + 2],
                    src_row[s + 3],
                ]);
                let a = if am != 0 {
                    extract_masked_channel(px, am)
                } else {
                    255
                };
                if a != 0 {
                    any_nonzero_alpha = true;
                }
                dst_row[d] = extract_masked_channel(px, rm);
                dst_row[d + 1] = extract_masked_channel(px, gm);
                dst_row[d + 2] = extract_masked_channel(px, bm);
                dst_row[d + 3] = a;
            }
        } else {
            for x in 0..(width as usize) {
                let s = x * 4;
                let d = x * 4;
                let a = src_row[s + 3];
                if a != 0 {
                    any_nonzero_alpha = true;
                }
                dst_row[d] = src_row[s + 2];
                dst_row[d + 1] = src_row[s + 1];
                dst_row[d + 2] = src_row[s];
                dst_row[d + 3] = a;
            }
        }
    }

    // Many Windows applications write 32-bit BI_RGB DIBs with alpha=0 (opaque BGRX).
    if !any_nonzero_alpha {
        for px in rgba.as_chunks_mut::<4>().0 {
            px[3] = 255;
        }
    }

    Ok((width, height, rgba))
}

/// Encodes an 8-bit top-down RGBA buffer to PNG bytes using the `png` crate.
pub(crate) fn encode_rgba_to_png(
    width: u32,
    height: u32,
    rgba: &[u8],
) -> Result<Vec<u8>, WinError> {
    if width == 0 || height == 0 {
        return Err(WinError(
            "Cannot encode empty image dimensions to PNG".into(),
        ));
    }
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|p| p.checked_mul(4))
        .ok_or_else(|| WinError("PNG buffer size overflow".into()))?;
    if rgba.len() != expected {
        return Err(WinError(format!(
            "RGBA length mismatch: expected {expected}, got {}",
            rgba.len()
        )));
    }

    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder
            .write_header()
            .map_err(|e| WinError(format!("PNG write_header failed: {e}")))?;
        writer
            .write_image_data(rgba)
            .map_err(|e| WinError(format!("PNG write_image_data failed: {e}")))?;
    }
    Ok(out)
}

fn strict_png_limits() -> image::Limits {
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIM);
    limits.max_image_height = Some(MAX_IMAGE_DIM);
    limits.max_alloc = Some(256 * 1024 * 1024);
    limits
}

pub(crate) fn decode_png_clipboard(
    png_bytes: Vec<u8>,
) -> Result<(u32, u32, Vec<u8>, Vec<u8>), WinError> {
    // Ensure raw clipboard PNG bytes are zeroized on any validation/decode error return.
    let mut png_bytes = zeroize::Zeroizing::new(png_bytes);
    let mut dim_reader =
        image::ImageReader::with_format(Cursor::new(png_bytes.as_slice()), image::ImageFormat::Png);
    dim_reader.limits(strict_png_limits());
    let (width, height) = dim_reader
        .into_dimensions()
        .map_err(|e| WinError(format!("PNG header/dimension check failed: {e}")))?;

    if width == 0 || height == 0 || width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
        return Err(WinError(format!(
            "PNG dimensions {width}x{height} out of safe bounds"
        )));
    }
    let pixels = (width as usize)
        .checked_mul(height as usize)
        .ok_or_else(|| WinError("PNG pixel count overflow".into()))?;
    if pixels > MAX_IMAGE_PIXELS {
        return Err(WinError(format!(
            "PNG pixel count {pixels} exceeds safety limit {MAX_IMAGE_PIXELS}"
        )));
    }

    let mut reader =
        image::ImageReader::with_format(Cursor::new(png_bytes.as_slice()), image::ImageFormat::Png);
    reader.limits(strict_png_limits());
    let img = reader
        .decode()
        .map_err(|e| WinError(format!("PNG decode failed: {e}")))?;
    let rgba_img = img.to_rgba8();
    let (dec_w, dec_h) = rgba_img.dimensions();
    if dec_w != width || dec_h != height {
        return Err(WinError("PNG decoded dimensions mismatch IHDR".into()));
    }
    Ok((
        width,
        height,
        rgba_img.into_raw(),
        std::mem::take(&mut *png_bytes),
    ))
}

/// Reads the current Windows clipboard snapshot with self-write loop prevention,
/// OS password-manager exclusion format checks, and source process attribution.
pub fn read_current_clipboard() -> Result<ClipboardSnapshot, WinError> {
    read_current_clipboard_with_context_and_exclusions(None, |_| false)
}

/// Reads the current Windows clipboard snapshot while honoring both built-in password-manager
/// exclusions and a caller-provided custom process exclusion predicate (`extra_excluded`)
/// strictly BEFORE reading any clipboard payload bytes.
pub fn read_current_clipboard_with_exclusions<F>(
    extra_excluded: F,
) -> Result<ClipboardSnapshot, WinError>
where
    F: Fn(&str) -> bool,
{
    read_current_clipboard_with_context_and_exclusions(None, extra_excluded)
}

/// Reads the current Windows clipboard snapshot using synchronously captured
/// [`ClipboardUpdateContext`] metadata (when its sequence number matches the live clipboard)
/// so transient password-manager windows cannot close before attribution completes, failing
/// closed on `ERROR_ACCESS_DENIED` for elevated/protected owners.
pub fn read_current_clipboard_with_context_and_exclusions<F>(
    captured_ctx: Option<&ClipboardUpdateContext>,
    extra_excluded: F,
) -> Result<ClipboardSnapshot, WinError>
where
    F: Fn(&str) -> bool,
{
    let fmts = formats();
    let _guard = ClipboardGuard::open()?;

    // 1. Self-write feedback-loop immunity: ignore our own writes immediately.
    if is_format_available(fmts.self_write_marker) {
        return Ok(ClipboardSnapshot::IgnoredSelfWrite);
    }

    // 2. Probe OS clipboard exclusion flags BEFORE reading any payload bytes.
    let exclude_monitor = is_format_available(fmts.exclude_monitor)
        || is_format_available(fmts.clipboard_viewer_ignore);
    let can_include_history = read_clipboard_dword(fmts.can_include_history).map(|v| v != 0);
    let can_upload_cloud = read_clipboard_dword(fmts.can_upload_cloud).map(|v| v != 0);

    if clipaegis_guard::should_ignore_os_flags(
        exclude_monitor,
        can_include_history,
        can_upload_cloud,
    ) {
        let reason = if exclude_monitor {
            "OS clipboard flag ExcludeClipboardContentFromMonitorProcessing set".to_string()
        } else if can_include_history == Some(false) {
            "OS clipboard flag CanIncludeInClipboardHistory=0".to_string()
        } else {
            "OS clipboard flag CanUploadToCloudClipboard=0".to_string()
        };
        return Ok(ClipboardSnapshot::ExcludedByFormat { reason });
    }

    // SAFETY: `GetClipboardSequenceNumber` is lock-free and always safe to call.
    let seq_no = unsafe { GetClipboardSequenceNumber() };

    // 3. Attribute source process (preferring synchronous `WM_CLIPBOARDUPDATE` snapshot when
    //    `seq_no` matches), failing closed on `ERROR_ACCESS_DENIED` BEFORE reading payload bytes.
    let source_app = if let Some(ctx) = captured_ctx.filter(|c| c.seq_no == seq_no) {
        if let Some(reason) = &ctx.access_denied_reason {
            return Ok(ClipboardSnapshot::ExcludedByFormat {
                reason: reason.clone(),
            });
        }
        if let Some(app) = &ctx.source_app {
            Some(app.clone())
        } else {
            // SAFETY: Live read-only Win32 fallback if WM_CLIPBOARDUPDATE saw no owner yet.
            let owner = unsafe { GetClipboardOwner() };
            let fg = unsafe { GetForegroundWindow() };
            match resolve_source_process_strict(owner, fg) {
                Ok(app) => app,
                Err(reason) => return Ok(ClipboardSnapshot::ExcludedByFormat { reason }),
            }
        }
    } else {
        // SAFETY: Lock-free read-only Win32 queries.
        let owner = unsafe { GetClipboardOwner() };
        let fg = unsafe { GetForegroundWindow() };
        match resolve_source_process_strict(owner, fg) {
            Ok(app) => app,
            Err(reason) => return Ok(ClipboardSnapshot::ExcludedByFormat { reason }),
        }
    };

    if let Some(app) = source_app
        .as_deref()
        .filter(|name| clipaegis_guard::is_excluded_process(name) || extra_excluded(name))
    {
        return Ok(ClipboardSnapshot::ExcludedByFormat {
            reason: format!("Excluded application process: {app}"),
        });
    }

    // 4. Read CF_UNICODETEXT if available.
    if let Some(text) = read_clipboard_unicode_text() {
        return Ok(ClipboardSnapshot::Text {
            text,
            source_app,
            seq_no,
            exclude_monitor,
            can_include_history,
            can_upload_cloud,
        });
    }

    // 5. Read PNG clipboard format if available.
    if let Some(raw_png) = read_clipboard_bytes(fmts.png, MAX_CLIPBOARD_IMAGE_BYTES) {
        if let Ok((width, height, rgba, png_bytes)) = decode_png_clipboard(raw_png) {
            return Ok(ClipboardSnapshot::ImageRgba {
                width,
                height,
                rgba,
                png_bytes,
                source_app,
                seq_no,
            });
        }
    }

    // 6. Fallback to CF_DIB and encode to PNG (zeroizing decoded RGBA on encode failure).
    if let Some(mut raw_dib) = read_clipboard_bytes(u32::from(CF_DIB), MAX_CLIPBOARD_IMAGE_BYTES) {
        let decoded = decode_dib_to_rgba(&raw_dib);
        raw_dib.zeroize();
        if let Ok((width, height, rgba)) = decoded {
            let mut rgba = Zeroizing::new(rgba);
            if let Ok(png_bytes) = encode_rgba_to_png(width, height, &rgba) {
                return Ok(ClipboardSnapshot::ImageRgba {
                    width,
                    height,
                    rgba: std::mem::take(&mut *rgba),
                    png_bytes,
                    source_app,
                    seq_no,
                });
            }
        }
    }

    Ok(ClipboardSnapshot::EmptyOrUnsupported)
}

/// Reads current clipboard UTF-16 text for on-demand Paste-Redacted (`Ctrl+Shift+R`).
///
/// Honours OS exclusion flags and the excluded password-manager process list (returning `Ok(None)`
/// without reading payload bytes), while intentionally ignoring `ClipAegisSelfWriteMarker`.
pub fn read_clipboard_text_for_paste() -> Result<Option<String>, WinError> {
    read_clipboard_text_for_paste_with_exclusions(|_| false)
}

/// Reads current clipboard UTF-16 text for on-demand Paste-Redacted (`Ctrl+Shift+R`) while
/// honoring OS exclusion flags, built-in password-manager exclusions, fail-closed elevated-owner
/// checks, and a caller-provided custom exclusion predicate (`extra_excluded`) strictly BEFORE
/// reading payload bytes.
pub fn read_clipboard_text_for_paste_with_exclusions<F>(
    extra_excluded: F,
) -> Result<Option<String>, WinError>
where
    F: Fn(&str) -> bool,
{
    let fmts = formats();
    let _guard = ClipboardGuard::open()?;

    let exclude_monitor = is_format_available(fmts.exclude_monitor)
        || is_format_available(fmts.clipboard_viewer_ignore);
    let can_include_history = read_clipboard_dword(fmts.can_include_history).map(|v| v != 0);
    let can_upload_cloud = read_clipboard_dword(fmts.can_upload_cloud).map(|v| v != 0);

    if clipaegis_guard::should_ignore_os_flags(
        exclude_monitor,
        can_include_history,
        can_upload_cloud,
    ) {
        return Ok(None);
    }

    // SAFETY: Read-only Win32 queries; fail closed if owner/foreground is elevated (`ERROR_ACCESS_DENIED`).
    let owner = unsafe { GetClipboardOwner() };
    let fg = unsafe { GetForegroundWindow() };
    let Ok(source_app) = resolve_source_process_strict(owner, fg) else {
        return Ok(None);
    };
    if source_app
        .as_deref()
        .is_some_and(|name| clipaegis_guard::is_excluded_process(name) || extra_excluded(name))
    {
        return Ok(None);
    }

    Ok(read_clipboard_unicode_text().filter(|s| !s.is_empty()))
}

fn set_clipboard_bytes(format: u32, data: &[u8]) -> Result<(), WinError> {
    if format == 0 {
        return Err(WinError(
            "Cannot write invalid clipboard format ID 0".into(),
        ));
    }
    if data.is_empty() {
        return Err(WinError("Cannot write empty clipboard payload".into()));
    }
    // SAFETY: `GlobalAlloc(GMEM_MOVEABLE, ...)` allocates moveable memory for `SetClipboardData`.
    let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE, data.len()) };
    if hmem.is_null() {
        let code = unsafe { GetLastError() };
        return Err(WinError(format!("GlobalAlloc failed (win32 error {code})")));
    }

    // SAFETY: `hmem` is a valid non-null handle just allocated by `GlobalAlloc`.
    let dst = unsafe { GlobalLock(hmem) };
    if dst.is_null() {
        let code = unsafe { GetLastError() };
        // SAFETY: `hmem` has not been transferred to the clipboard; we must free it.
        unsafe {
            GlobalFree(hmem);
        }
        return Err(WinError(format!("GlobalLock failed (win32 error {code})")));
    }

    // SAFETY: `dst` points to `data.len()` writable bytes and does not overlap `data`.
    unsafe {
        ptr::copy_nonoverlapping(data.as_ptr(), dst.cast::<u8>(), data.len());
        GlobalUnlock(hmem);
    }

    // SAFETY: Clipboard is open; on success, Windows takes ownership of `hmem`.
    let res = unsafe { SetClipboardData(format, hmem) };
    if res.is_null() {
        let code = unsafe { GetLastError() };
        // SAFETY: `SetClipboardData` failed, so we retain ownership of `hmem` and must free it.
        unsafe {
            GlobalFree(hmem);
        }
        return Err(WinError(format!(
            "SetClipboardData(format={format}) failed (win32 error {code})"
        )));
    }
    Ok(())
}

/// Writes UTF-16 text to the Windows clipboard, optionally stamping the ClipAegis self-write
/// marker and Windows history/cloud exclusion flags, and returning the new sequence number.
pub fn write_clipboard_text(
    text: &str,
    mark_self_write: bool,
    exclude_history: bool,
) -> Result<u32, WinError> {
    let fmts = formats();
    let _guard = ClipboardGuard::open()?;

    // SAFETY: Clipboard is held open by `_guard`.
    if unsafe { EmptyClipboard() } == 0 {
        let code = unsafe { GetLastError() };
        return Err(WinError(format!(
            "EmptyClipboard failed (win32 error {code})"
        )));
    }

    let mut wide = to_wide_null(text);
    let mut utf16_bytes = Vec::with_capacity(wide.len() * 2);
    for &unit in &wide {
        utf16_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    wide.zeroize();
    let write_res = set_clipboard_bytes(u32::from(CF_UNICODETEXT), &utf16_bytes);
    utf16_bytes.zeroize();
    write_res?;

    if mark_self_write && fmts.self_write_marker != 0 {
        set_clipboard_bytes(fmts.self_write_marker, &1u32.to_le_bytes())?;
    }

    if exclude_history {
        if fmts.exclude_monitor != 0 {
            set_clipboard_bytes(fmts.exclude_monitor, &1u32.to_le_bytes())?;
        }
        if fmts.can_include_history != 0 {
            set_clipboard_bytes(fmts.can_include_history, &0u32.to_le_bytes())?;
        }
        if fmts.can_upload_cloud != 0 {
            set_clipboard_bytes(fmts.can_upload_cloud, &0u32.to_le_bytes())?;
        }
    }

    // SAFETY: Captures sequence number atomically while holding the clipboard open.
    let seq = unsafe { GetClipboardSequenceNumber() };
    Ok(seq)
}

/// Empties the Windows clipboard immediately AND clears Windows Clipboard History (`Win+V`)
/// via WinRT `Windows.ApplicationModel.DataTransfer.Clipboard::ClearHistory()` (best-effort
/// when the history service is disabled in headless/sandbox VMs).
pub fn clear_clipboard_now() -> Result<(), WinError> {
    {
        let _guard = ClipboardGuard::open()?;
        // SAFETY: Clipboard is held open by `_guard`.
        if unsafe { EmptyClipboard() } == 0 {
            let code = unsafe { GetLastError() };
            return Err(WinError(format!(
                "EmptyClipboard failed (win32 error {code})"
            )));
        }
    }
    // Close Win32 clipboard handle first so WinRT ClearHistory does not contend on OpenClipboard.
    let _ = windows::ApplicationModel::DataTransfer::Clipboard::ClearHistory();
    Ok(())
}

/// Empties the Windows clipboard ONLY if its current sequence number still equals `expected_seq`,
/// ensuring newer innocent copies made by the user are never clobbered.
pub fn clear_clipboard_if_seq_matches(expected_seq: u32) -> Result<bool, WinError> {
    let _guard = ClipboardGuard::open()?;
    // SAFETY: Clipboard is held open by `_guard`; sequence number cannot race with another writer.
    let current_seq = unsafe { GetClipboardSequenceNumber() };
    if current_seq != expected_seq {
        return Ok(false);
    }
    // SAFETY: Clipboard is held open by `_guard`.
    if unsafe { EmptyClipboard() } == 0 {
        let code = unsafe { GetLastError() };
        return Err(WinError(format!(
            "EmptyClipboard failed (win32 error {code})"
        )));
    }
    Ok(true)
}

struct AutoClearScheduler {
    pending: Mutex<Option<(u32, Instant)>>,
    cvar: Condvar,
}

fn auto_clear_scheduler() -> &'static Arc<AutoClearScheduler> {
    static SCHEDULER: OnceLock<Arc<AutoClearScheduler>> = OnceLock::new();
    SCHEDULER.get_or_init(|| {
        let sched = Arc::new(AutoClearScheduler {
            pending: Mutex::new(None),
            cvar: Condvar::new(),
        });
        let worker_sched = Arc::clone(&sched);
        let _ = thread::Builder::new()
            .name("clipaegis-secret-autoclear".to_string())
            .spawn(move || loop {
                let mut guard = match worker_sched.pending.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                let Some((expected_seq, deadline)) = *guard else {
                    let _guard_after_wait = match worker_sched.cvar.wait(guard) {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    continue;
                };
                let now = Instant::now();
                if now < deadline {
                    let wait_for = deadline.saturating_duration_since(now);
                    let _guard_after_wait = match worker_sched.cvar.wait_timeout(guard, wait_for) {
                        Ok((g, _)) => g,
                        Err(poisoned) => poisoned.into_inner().0,
                    };
                    continue;
                }
                *guard = None;
                drop(guard);
                let _ = clear_clipboard_if_seq_matches(expected_seq);
            });
        sched
    })
}

const MAX_AUTO_CLEAR_DELAY_SECS: u64 = 86_400;

/// Arms a single coalesced background auto-clear timer that clears the clipboard after
/// `delay_secs` only if its sequence number still equals `expected_seq`.
///
/// Using a single persistent worker thread prevents thread exhaustion under rapid clipboard
/// bursts because any newer copy invalidates previous sequence numbers anyway.
pub fn schedule_secret_auto_clear(expected_seq: u32, delay_secs: u64) {
    let sched = auto_clear_scheduler();
    let clamped_secs = delay_secs.min(MAX_AUTO_CLEAR_DELAY_SECS);
    let now = Instant::now();
    let deadline = now
        .checked_add(Duration::from_secs(clamped_secs))
        .unwrap_or(now);
    let mut guard = match sched.pending.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    *guard = Some((expected_seq, deadline));
    sched.cvar.notify_one();
}
