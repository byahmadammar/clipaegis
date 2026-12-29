//! Fail-closed non-Windows stubs for `clipaegis-win` so workspace unit tests,
//! MCP tests, and headless GUI tests can compile and execute on Linux/macOS CI
//! hosts without altering any Windows Win32/WinRT runtime code.

use std::path::Path;
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::Duration;

use crate::{OcrOutcome, WinError, WinEvent};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardUpdateContext {
    pub owner_hwnd: Option<isize>,
    pub fg_hwnd: Option<isize>,
    pub seq_no: u32,
    pub source_app: Option<String>,
    pub access_denied_reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoPasteOutcome {
    pub elapsed: Duration,
    pub pasted_to_target: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotkeyRegistrationStatus {
    pub toggle_popup: bool,
    pub paste_redacted: bool,
    pub panic_wipe: bool,
}

impl HotkeyRegistrationStatus {
    pub fn all_registered(&self) -> bool {
        self.toggle_popup && self.paste_redacted && self.panic_wipe
    }

    pub fn failed_hotkey_names(&self) -> Vec<&'static str> {
        let mut failed = Vec::new();
        if !self.toggle_popup {
            failed.push("Alt+V");
        }
        if !self.paste_redacted {
            failed.push("Ctrl+Shift+R");
        }
        if !self.panic_wipe {
            failed.push("Ctrl+Alt+Backspace");
        }
        failed
    }
}

pub struct InstanceLock;

pub struct ListenerHandle {
    hotkey_status: HotkeyRegistrationStatus,
}

impl ListenerHandle {
    pub fn hotkey_status(&self) -> HotkeyRegistrationStatus {
        self.hotkey_status
    }

    pub fn stop(self) {}
}

fn unsupported_win32(op: &str) -> WinError {
    WinError(format!("{op} is only available on Windows"))
}

pub fn clear_clipboard_if_seq_matches(_expected_seq: u32) -> Result<bool, WinError> {
    Err(unsupported_win32("clear_clipboard_if_seq_matches"))
}

pub fn clear_clipboard_now() -> Result<(), WinError> {
    Err(unsupported_win32("clear_clipboard_now"))
}

pub fn foreground_process_name() -> Option<String> {
    None
}

pub fn read_clipboard_text_for_paste() -> Result<Option<String>, WinError> {
    Err(unsupported_win32("read_clipboard_text_for_paste"))
}

pub fn read_clipboard_text_for_paste_with_exclusions<F>(
    _extra_excluded: F,
) -> Result<Option<String>, WinError>
where
    F: Fn(&str) -> bool,
{
    Err(unsupported_win32(
        "read_clipboard_text_for_paste_with_exclusions",
    ))
}

pub fn read_current_clipboard() -> Result<crate::ClipboardSnapshot, WinError> {
    Err(unsupported_win32("read_current_clipboard"))
}

pub fn read_current_clipboard_with_context_and_exclusions<F>(
    _captured_ctx: Option<&ClipboardUpdateContext>,
    _extra_excluded: F,
) -> Result<crate::ClipboardSnapshot, WinError>
where
    F: Fn(&str) -> bool,
{
    Err(unsupported_win32(
        "read_current_clipboard_with_context_and_exclusions",
    ))
}

pub fn read_current_clipboard_with_exclusions<F>(
    _extra_excluded: F,
) -> Result<crate::ClipboardSnapshot, WinError>
where
    F: Fn(&str) -> bool,
{
    Err(unsupported_win32("read_current_clipboard_with_exclusions"))
}

pub fn schedule_secret_auto_clear(_expected_seq: u32, _delay_secs: u64) {}

pub fn write_clipboard_text(
    _text: &str,
    _mark_self_write: bool,
    _exclude_history: bool,
) -> Result<u32, WinError> {
    Err(unsupported_win32("write_clipboard_text"))
}

pub fn current_external_foreground_hwnd() -> Option<isize> {
    None
}

pub fn restore_focus_and_autopaste(
    _target_hwnd: Option<isize>,
    _text_to_paste: &str,
) -> Result<AutoPasteOutcome, WinError> {
    Err(unsupported_win32("restore_focus_and_autopaste"))
}

pub fn show_error_dialog(_title: &str, _message: &str) {}

pub fn try_acquire_instance_lock(_data_dir: &Path) -> Result<Option<InstanceLock>, WinError> {
    Ok(Some(InstanceLock))
}

pub fn start_listener_thread() -> Result<(Receiver<WinEvent>, ListenerHandle), WinError> {
    Err(unsupported_win32("start_listener_thread"))
}

pub fn start_listener_thread_with_wake(
    _on_event: Option<Arc<dyn Fn() + Send + Sync>>,
) -> Result<(Receiver<WinEvent>, ListenerHandle), WinError> {
    Err(unsupported_win32("start_listener_thread_with_wake"))
}

pub fn probe_ocr_capabilities() -> Vec<String> {
    Vec::new()
}

pub fn run_offline_ocr_rgba(
    _width: u32,
    _height: u32,
    _rgba: &[u8],
    _prefer_arabic: bool,
) -> OcrOutcome {
    OcrOutcome {
        text: String::new(),
        language_used: "unavailable".to_string(),
        engine_available: false,
        fallback_note: Some("Windows.Media.Ocr is only available on Windows".to_string()),
    }
}

pub fn run_offline_ocr_rgba_on_current_thread(
    _width: u32,
    _height: u32,
    _rgba: Vec<u8>,
    _prefer_arabic: bool,
) -> OcrOutcome {
    OcrOutcome {
        text: String::new(),
        language_used: "unavailable".to_string(),
        engine_available: false,
        fallback_note: Some("Windows.Media.Ocr is only available on Windows".to_string()),
    }
}
