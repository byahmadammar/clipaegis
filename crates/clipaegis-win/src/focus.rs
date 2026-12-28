use std::mem::size_of;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{GetLastError, HWND};
use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP,
    VIRTUAL_KEY, VK_CONTROL, VK_LCONTROL, VK_LMENU, VK_LSHIFT, VK_LWIN, VK_MENU, VK_R, VK_RCONTROL,
    VK_RMENU, VK_RSHIFT, VK_RWIN, VK_SHIFT, VK_V,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetWindowThreadProcessId, IsIconic, IsWindow, SetForegroundWindow,
    ShowWindow, SW_RESTORE,
};

use crate::{write_clipboard_text, WinError};

const FOCUS_SETTLE_DELAY_MS: u64 = 18;

/// Outcome returned by [`restore_focus_and_autopaste`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoPasteOutcome {
    /// Total elapsed wall-clock time.
    pub elapsed: Duration,
    /// `true` when focus was restored to a valid external target window and `Ctrl+V` was injected;
    /// `false` when no valid external target window existed (text was safely copied to clipboard only).
    pub pasted_to_target: bool,
}

/// RAII guard that ensures any `AttachThreadInput` attachment is detached immediately on drop.
struct ThreadInputAttachGuard {
    from_tid: u32,
    to_tid: u32,
    attached: bool,
}

impl ThreadInputAttachGuard {
    fn attach(from_tid: u32, to_tid: u32) -> Self {
        let attached = if from_tid != 0 && to_tid != 0 && from_tid != to_tid {
            // SAFETY: Attaching two valid Win32 thread IDs for temporary foreground focus transfer.
            unsafe { AttachThreadInput(from_tid, to_tid, 1) != 0 }
        } else {
            false
        };
        Self {
            from_tid,
            to_tid,
            attached,
        }
    }
}

impl Drop for ThreadInputAttachGuard {
    fn drop(&mut self) {
        if self.attached {
            // SAFETY: Detaches the exact pair attached in `ThreadInputAttachGuard::attach`.
            unsafe {
                AttachThreadInput(self.from_tid, self.to_tid, 0);
            }
        }
    }
}

fn keyboard_input(vk: VIRTUAL_KEY, key_up: bool) -> INPUT {
    let ki = KEYBDINPUT {
        wVk: vk,
        wScan: 0,
        dwFlags: if key_up { KEYEVENTF_KEYUP } else { 0 },
        time: 0,
        dwExtraInfo: 0,
    };
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 { ki },
    }
}

fn is_vk_pressed(vk: VIRTUAL_KEY) -> bool {
    // SAFETY: `GetAsyncKeyState` accepts any virtual key code; high bit indicates key down.
    let state = unsafe { GetAsyncKeyState(i32::from(vk)) } as u16;
    (state & 0x8000) != 0
}

pub(crate) fn build_paste_inputs(depressed_modifiers: &[VIRTUAL_KEY]) -> Vec<INPUT> {
    let mut inputs = Vec::with_capacity(depressed_modifiers.len() + 4);
    for &vk in depressed_modifiers {
        inputs.push(keyboard_input(vk, true));
    }
    inputs.push(keyboard_input(VK_CONTROL, false));
    inputs.push(keyboard_input(VK_V, false));
    inputs.push(keyboard_input(VK_V, true));
    inputs.push(keyboard_input(VK_CONTROL, true));
    inputs
}

/// Returns the foreground window handle as `isize` if non-null and owned by an external process
/// (i.e. its PID differs from `std::process::id()`).
pub fn current_external_foreground_hwnd() -> Option<isize> {
    // SAFETY: `GetForegroundWindow` returns NULL if no window is active.
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.is_null() {
        return None;
    }
    let mut pid: u32 = 0;
    // SAFETY: `hwnd` is non-null; `pid` is a valid mutable pointer.
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    if pid == 0 || pid == std::process::id() {
        return None;
    }
    Some(hwnd as isize)
}

fn resolve_valid_external_hwnd(target_hwnd: Option<isize>) -> Option<HWND> {
    let raw = target_hwnd.filter(|&h| h != 0)?;
    let hwnd = raw as HWND;
    // SAFETY: `IsWindow` validates `hwnd` before querying its owning process.
    if unsafe { IsWindow(hwnd) } == 0 {
        return None;
    }
    let mut pid: u32 = 0;
    // SAFETY: `hwnd` is validated; `pid` is a valid mutable pointer.
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    if pid == 0 || pid == std::process::id() {
        return None;
    }
    Some(hwnd)
}

/// Writes `text_to_paste` to the clipboard (marked as self-write & excluded from Windows
/// Clipboard History / Cloud Sync), restores foreground focus to `target_hwnd` when it refers
/// to a valid external window, releases lingering modifier/trigger keys (`Alt`/`Shift`/`Win`/`R`/`Ctrl`),
/// and synthesizes `Ctrl+V` via `SendInput`.
///
/// If `target_hwnd` is `None`, destroyed, or owned by ClipAegis itself, skips `SendInput` cleanly
/// (returning `pasted_to_target: false`) so text is copied to the clipboard without self-pasting.
pub fn restore_focus_and_autopaste(
    target_hwnd: Option<isize>,
    text_to_paste: &str,
) -> Result<AutoPasteOutcome, WinError> {
    let started = Instant::now();

    // Stamp OS clipboard history / cloud-sync exclusion formats so decrypted vault clips
    // are never archived into Windows Clipboard History (`Win+V`) or Microsoft Cloud Clipboard.
    write_clipboard_text(text_to_paste, true, true)?;

    let Some(hwnd) = resolve_valid_external_hwnd(target_hwnd) else {
        return Ok(AutoPasteOutcome {
            elapsed: started.elapsed(),
            pasted_to_target: false,
        });
    };

    // SAFETY: `hwnd` was validated as an active external window by `resolve_valid_external_hwnd`.
    if unsafe { IsIconic(hwnd) } != 0 {
        unsafe {
            ShowWindow(hwnd, SW_RESTORE);
        }
    }
    // SAFETY: Retrieving thread IDs for temporary `AttachThreadInput` focus assist.
    let cur_tid = unsafe { GetCurrentThreadId() };
    let fg_hwnd = unsafe { GetForegroundWindow() };
    let fg_tid = if !fg_hwnd.is_null() {
        unsafe { GetWindowThreadProcessId(fg_hwnd, ptr::null_mut()) }
    } else {
        0
    };
    let target_tid = unsafe { GetWindowThreadProcessId(hwnd, ptr::null_mut()) };

    {
        let _attach_fg = ThreadInputAttachGuard::attach(cur_tid, fg_tid);
        let _attach_target = if target_tid != fg_tid {
            Some(ThreadInputAttachGuard::attach(cur_tid, target_tid))
        } else {
            None
        };
        // SAFETY: `hwnd` was validated by `IsWindow`.
        unsafe {
            SetForegroundWindow(hwnd);
        }
    }

    thread::sleep(Duration::from_millis(FOCUS_SETTLE_DELAY_MS));

    // Clear lingering Alt/Shift/Win/R/Ctrl keys (e.g. from `Ctrl+Shift+R` or `Alt+V`) so the
    // external target receives a clean, unambiguous `Ctrl+V` keypress.
    let modifier_candidates = [
        VK_R,
        VK_MENU,
        VK_LMENU,
        VK_RMENU,
        VK_SHIFT,
        VK_LSHIFT,
        VK_RSHIFT,
        VK_LWIN,
        VK_RWIN,
        VK_LCONTROL,
        VK_RCONTROL,
        VK_CONTROL,
    ];
    let depressed: Vec<VIRTUAL_KEY> = modifier_candidates
        .into_iter()
        .filter(|&vk| is_vk_pressed(vk))
        .collect();

    let inputs = build_paste_inputs(&depressed);
    // SAFETY: `inputs` is a contiguous slice of `INPUT` structs with exact `size_of::<INPUT>()`.
    let sent = unsafe {
        SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            size_of::<INPUT>() as i32,
        )
    };
    if sent == 0 {
        let code = unsafe { GetLastError() };
        return Err(WinError(format!(
            "SendInput(Ctrl+V) inserted 0 events (win32 error {code})"
        )));
    }

    Ok(AutoPasteOutcome {
        elapsed: started.elapsed(),
        pasted_to_target: true,
    })
}
