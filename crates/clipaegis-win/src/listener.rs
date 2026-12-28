use std::mem::{size_of, zeroed};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use windows_sys::Win32::Foundation::{GetLastError, HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::DataExchange::{
    AddClipboardFormatListener, RemoveClipboardFormatListener,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, VK_BACK, VK_R,
    VK_V,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
    GetWindowLongPtrW, PostMessageW, PostQuitMessage, PostThreadMessageW, RegisterClassExW,
    SetWindowLongPtrW, TranslateMessage, UnregisterClassW, GWLP_USERDATA, HWND_MESSAGE, MSG,
    WM_CLIPBOARDUPDATE, WM_CLOSE, WM_DESTROY, WM_HOTKEY, WM_QUIT, WNDCLASSEXW,
};

use crate::clipboard::{capture_clipboard_update_context, to_wide_null};
use crate::{HotkeyAction, WinError, WinEvent};

const HOTKEY_ID_TOGGLE_POPUP: i32 = 1;
const HOTKEY_ID_PASTE_REDACTED: i32 = 2;
const HOTKEY_ID_PANIC_WIPE: i32 = 3;

static CLASS_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Registration result for each global hotkey attempted on the background `HWND_MESSAGE` thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotkeyRegistrationStatus {
    /// `Alt + V` quick-paste HUD toggle.
    pub toggle_popup: bool,
    /// `Ctrl + Shift + R` live clipboard redact & auto-paste.
    pub paste_redacted: bool,
    /// `Ctrl + Alt + Backspace` double-press Panic Wipe.
    pub panic_wipe: bool,
}

impl HotkeyRegistrationStatus {
    /// Returns `true` only when all three global hotkeys registered successfully.
    pub fn all_registered(&self) -> bool {
        self.toggle_popup && self.paste_redacted && self.panic_wipe
    }

    /// Returns human-readable labels for any global hotkeys that failed to register.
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

struct ListenerState {
    tx: Sender<WinEvent>,
    on_event: Option<Arc<dyn Fn() + Send + Sync>>,
    registered_hotkeys: [bool; 3],
    destroyed: AtomicBool,
}

/// Handle to the background Win32 message-only clipboard & global hotkey listener thread.
///
/// Stops and joins the background thread cleanly on [`ListenerHandle::stop`] or [`Drop`].
pub struct ListenerHandle {
    hwnd: AtomicIsize,
    thread_id: u32,
    hotkey_status: HotkeyRegistrationStatus,
    join_handle: Option<JoinHandle<()>>,
}

impl ListenerHandle {
    fn shutdown(&mut self) {
        let raw_hwnd = self.hwnd.swap(0, Ordering::SeqCst);
        if raw_hwnd != 0 {
            // SAFETY: Posting `WM_CLOSE` triggers listener cleanup and `PostQuitMessage`.
            let posted = unsafe { PostMessageW(raw_hwnd as HWND, WM_CLOSE, 0, 0) };
            if posted == 0 && self.thread_id != 0 {
                // SAFETY: Fallback thread quit if the window handle already closed.
                unsafe {
                    PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0);
                }
            }
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }

    /// Reports which global hotkeys successfully registered on startup.
    pub fn hotkey_status(&self) -> HotkeyRegistrationStatus {
        self.hotkey_status
    }

    /// Posts `WM_CLOSE` to the message-only listener window and joins the listener thread cleanly.
    pub fn stop(mut self) {
        self.shutdown();
    }
}

impl Drop for ListenerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

unsafe extern "system" fn listener_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // Guard against unwinding across the Win32 `extern "system"` FFI boundary.
    catch_unwind(AssertUnwindSafe(|| match msg {
        WM_CLIPBOARDUPDATE => {
            let raw = GetWindowLongPtrW(hwnd, GWLP_USERDATA);
            if raw != 0 {
                let state = &*(raw as *const ListenerState);
                let update_ctx = capture_clipboard_update_context();
                let _ = state.tx.send(WinEvent::ClipboardUpdated(update_ctx));
                if let Some(wake) = &state.on_event {
                    wake();
                }
            }
            0
        }
        WM_HOTKEY => {
            let raw = GetWindowLongPtrW(hwnd, GWLP_USERDATA);
            if raw != 0 {
                let state = &*(raw as *const ListenerState);
                let action = match wparam as i32 {
                    HOTKEY_ID_TOGGLE_POPUP => Some(HotkeyAction::TogglePopup),
                    HOTKEY_ID_PASTE_REDACTED => Some(HotkeyAction::PasteRedacted),
                    HOTKEY_ID_PANIC_WIPE => Some(HotkeyAction::PanicWipe),
                    _ => None,
                };
                if let Some(act) = action {
                    let _ = state.tx.send(WinEvent::Hotkey(act));
                    if let Some(wake) = &state.on_event {
                        wake();
                    }
                }
            }
            0
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            let raw = GetWindowLongPtrW(hwnd, GWLP_USERDATA);
            if raw != 0 {
                let state = &*(raw as *const ListenerState);
                if state.registered_hotkeys[0] {
                    UnregisterHotKey(hwnd, HOTKEY_ID_TOGGLE_POPUP);
                }
                if state.registered_hotkeys[1] {
                    UnregisterHotKey(hwnd, HOTKEY_ID_PASTE_REDACTED);
                }
                if state.registered_hotkeys[2] {
                    UnregisterHotKey(hwnd, HOTKEY_ID_PANIC_WIPE);
                }
                state.destroyed.store(true, Ordering::Relaxed);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            }
            RemoveClipboardFormatListener(hwnd);
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }))
    .unwrap_or(0)
}

/// Starts a dedicated background Win32 `HWND_MESSAGE` thread listening for `WM_CLIPBOARDUPDATE`
/// and global hotkeys (`Alt+V`, `Ctrl+Shift+R`, `Ctrl+Alt+Backspace`).
pub fn start_listener_thread() -> Result<(Receiver<WinEvent>, ListenerHandle), WinError> {
    start_listener_thread_with_wake(None)
}

/// Starts the Win32 `HWND_MESSAGE` listener thread with an optional immediate wake callback
/// (e.g. `egui::Context::request_repaint`) invoked right after enqueueing each event.
pub fn start_listener_thread_with_wake(
    on_event: Option<Arc<dyn Fn() + Send + Sync>>,
) -> Result<(Receiver<WinEvent>, ListenerHandle), WinError> {
    let (event_tx, event_rx) = mpsc::channel::<WinEvent>();
    let (ready_tx, ready_rx) =
        mpsc::sync_channel::<Result<(isize, u32, HotkeyRegistrationStatus), WinError>>(1);

    let join_handle = thread::Builder::new()
        .name("clipaegis-win32-listener".to_string())
        .spawn(move || {
            run_listener_loop(event_tx, on_event, ready_tx);
        })
        .map_err(|e| WinError(format!("Failed to spawn Win32 listener thread: {e}")))?;

    match ready_rx.recv() {
        Ok(Ok((hwnd_raw, thread_id, hotkey_status))) => Ok((
            event_rx,
            ListenerHandle {
                hwnd: AtomicIsize::new(hwnd_raw),
                thread_id,
                hotkey_status,
                join_handle: Some(join_handle),
            },
        )),
        Ok(Err(err)) => {
            let _ = join_handle.join();
            Err(err)
        }
        Err(_) => {
            let _ = join_handle.join();
            Err(WinError(
                "Win32 listener thread exited before signaling readiness".into(),
            ))
        }
    }
}

fn run_listener_loop(
    event_tx: Sender<WinEvent>,
    on_event: Option<Arc<dyn Fn() + Send + Sync>>,
    ready_tx: mpsc::SyncSender<Result<(isize, u32, HotkeyRegistrationStatus), WinError>>,
) {
    let seq = CLASS_COUNTER.fetch_add(1, Ordering::Relaxed);
    let class_name = format!("ClipAegisMsgWindow_{}_{}", std::process::id(), seq);
    let class_wide = to_wide_null(&class_name);
    let title_wide = to_wide_null("ClipAegisListener");

    // SAFETY: `GetModuleHandleW(NULL)` returns the current executable's HINSTANCE.
    let hinstance = unsafe { GetModuleHandleW(ptr::null()) };

    // SAFETY: `WNDCLASSEXW` is a POD C struct zero-initialized with valid fields.
    let mut wc: WNDCLASSEXW = unsafe { zeroed() };
    wc.cbSize = size_of::<WNDCLASSEXW>() as u32;
    wc.lpfnWndProc = Some(listener_wnd_proc);
    wc.hInstance = hinstance;
    wc.lpszClassName = class_wide.as_ptr();

    // SAFETY: `wc` is properly initialized and `class_wide` remains alive until `UnregisterClassW`.
    if unsafe { RegisterClassExW(&wc) } == 0 {
        let code = unsafe { GetLastError() };
        let _ = ready_tx.send(Err(WinError(format!(
            "RegisterClassExW failed (win32 error {code})"
        ))));
        return;
    }

    // SAFETY: Creating a message-only window (`HWND_MESSAGE`) with our registered class.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_wide.as_ptr(),
            title_wide.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            ptr::null_mut(),
            hinstance,
            ptr::null(),
        )
    };
    if hwnd.is_null() {
        let code = unsafe { GetLastError() };
        // SAFETY: Unregister class on creation failure.
        unsafe {
            UnregisterClassW(class_wide.as_ptr(), hinstance);
        }
        let _ = ready_tx.send(Err(WinError(format!(
            "CreateWindowExW(HWND_MESSAGE) failed (win32 error {code})"
        ))));
        return;
    }

    // SAFETY: `hwnd` is a valid message-only window owned by this thread.
    if unsafe { AddClipboardFormatListener(hwnd) } == 0 {
        let code = unsafe { GetLastError() };
        // SAFETY: Clean up created window and class on listener registration failure.
        unsafe {
            DestroyWindow(hwnd);
            UnregisterClassW(class_wide.as_ptr(), hinstance);
        }
        let _ = ready_tx.send(Err(WinError(format!(
            "AddClipboardFormatListener failed (win32 error {code})"
        ))));
        return;
    }

    // Register global hotkeys gracefully; collisions with other processes are surfaced via HotkeyRegistrationStatus.
    let hk_toggle = unsafe {
        RegisterHotKey(
            hwnd,
            HOTKEY_ID_TOGGLE_POPUP,
            MOD_ALT | MOD_NOREPEAT,
            u32::from(VK_V),
        ) != 0
    };
    let hk_redacted = unsafe {
        RegisterHotKey(
            hwnd,
            HOTKEY_ID_PASTE_REDACTED,
            MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT,
            u32::from(VK_R),
        ) != 0
    };
    let hk_panic = unsafe {
        RegisterHotKey(
            hwnd,
            HOTKEY_ID_PANIC_WIPE,
            MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
            u32::from(VK_BACK),
        ) != 0
    };

    let hotkey_status = HotkeyRegistrationStatus {
        toggle_popup: hk_toggle,
        paste_redacted: hk_redacted,
        panic_wipe: hk_panic,
    };

    let state_ptr = Box::into_raw(Box::new(ListenerState {
        tx: event_tx,
        on_event,
        registered_hotkeys: [hk_toggle, hk_redacted, hk_panic],
        destroyed: AtomicBool::new(false),
    }));

    // SAFETY: `state_ptr` lives until after the message loop exits and `hwnd` is destroyed.
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
    }

    // SAFETY: Returns the OS thread ID of this message loop thread.
    let thread_id = unsafe { GetCurrentThreadId() };
    let _ = ready_tx.send(Ok((hwnd as isize, thread_id, hotkey_status)));

    // SAFETY: `MSG` is a POD C struct; `GetMessageW` runs until `WM_QUIT` (0) or error (-1).
    unsafe {
        let mut msg: MSG = zeroed();
        loop {
            let ret = GetMessageW(&mut msg, ptr::null_mut(), 0, 0);
            if ret <= 0 {
                break;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        // If the loop exited via WM_QUIT before WM_CLOSE destroyed the window, destroy cleanly.
        let state = Box::from_raw(state_ptr);
        if !state.destroyed.load(Ordering::Relaxed) {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            if state.registered_hotkeys[0] {
                UnregisterHotKey(hwnd, HOTKEY_ID_TOGGLE_POPUP);
            }
            if state.registered_hotkeys[1] {
                UnregisterHotKey(hwnd, HOTKEY_ID_PASTE_REDACTED);
            }
            if state.registered_hotkeys[2] {
                UnregisterHotKey(hwnd, HOTKEY_ID_PANIC_WIPE);
            }
            RemoveClipboardFormatListener(hwnd);
            DestroyWindow(hwnd);
        }
        drop(state);
        UnregisterClassW(class_wide.as_ptr(), hinstance);
    }
}
