//! Native Windows clipboard listener, global hotkeys, offline WinRT OCR,
//! and `<150 ms` focus-restore auto-paste primitives for ClipAegis.

#[cfg(windows)]
mod clipboard;
#[cfg(windows)]
mod focus;
#[cfg(windows)]
mod instance;
#[cfg(windows)]
mod listener;
#[cfg(not(windows))]
mod non_windows;
#[cfg(windows)]
mod ocr;

use std::fmt;

use serde::{Deserialize, Serialize};

#[cfg(windows)]
pub use clipboard::{
    clear_clipboard_if_seq_matches, clear_clipboard_now, foreground_process_name,
    read_clipboard_text_for_paste, read_clipboard_text_for_paste_with_exclusions,
    read_current_clipboard, read_current_clipboard_with_context_and_exclusions,
    read_current_clipboard_with_exclusions, schedule_secret_auto_clear, write_clipboard_text,
    ClipboardUpdateContext,
};
#[cfg(windows)]
pub use focus::{current_external_foreground_hwnd, restore_focus_and_autopaste, AutoPasteOutcome};
#[cfg(windows)]
pub use instance::{show_error_dialog, try_acquire_instance_lock, InstanceLock};
#[cfg(windows)]
pub use listener::{
    start_listener_thread, start_listener_thread_with_wake, HotkeyRegistrationStatus,
    ListenerHandle,
};
#[cfg(not(windows))]
pub use non_windows::{
    clear_clipboard_if_seq_matches, clear_clipboard_now, current_external_foreground_hwnd,
    foreground_process_name, probe_ocr_capabilities, read_clipboard_text_for_paste,
    read_clipboard_text_for_paste_with_exclusions, read_current_clipboard,
    read_current_clipboard_with_context_and_exclusions, read_current_clipboard_with_exclusions,
    restore_focus_and_autopaste, run_offline_ocr_rgba, run_offline_ocr_rgba_on_current_thread,
    schedule_secret_auto_clear, show_error_dialog, start_listener_thread,
    start_listener_thread_with_wake, try_acquire_instance_lock, write_clipboard_text,
    AutoPasteOutcome, ClipboardUpdateContext, HotkeyRegistrationStatus, InstanceLock,
    ListenerHandle,
};
#[cfg(windows)]
pub use ocr::{
    probe_ocr_capabilities, run_offline_ocr_rgba, run_offline_ocr_rgba_on_current_thread,
};

/// Error returned by Win32/WinRT operations in `clipaegis-win`.
#[derive(Debug, Clone)]
pub struct WinError(pub String);

impl fmt::Display for WinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for WinError {}

/// Global hotkey actions registered on the background Win32 message-only window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HotkeyAction {
    /// `Alt + V` — toggle ClipAegis quick-paste popup.
    TogglePopup,
    /// `Ctrl + Shift + R` — sanitize and auto-paste redacted clipboard text.
    PasteRedacted,
    /// `Ctrl + Alt + Backspace` — trigger `<10 ms` cryptographic Panic Wipe.
    PanicWipe,
}

/// Events emitted asynchronously by the Win32 `HWND_MESSAGE` listener thread.
#[derive(Debug, Clone)]
pub enum WinEvent {
    /// Windows reported a clipboard change via `WM_CLIPBOARDUPDATE`, carrying synchronously
    /// captured owner/foreground/sequence metadata.
    ClipboardUpdated(ClipboardUpdateContext),
    /// User pressed one of ClipAegis's registered global hotkeys (`WM_HOTKEY`).
    Hotkey(HotkeyAction),
}

/// Structured snapshot returned by [`read_current_clipboard`].
#[derive(Debug, Clone)]
pub enum ClipboardSnapshot {
    /// Clipboard contains `ClipAegisSelfWriteMarker`; ignored to prevent feedback loops.
    IgnoredSelfWrite,
    /// Clipboard was excluded by OS password-manager formats or excluded process rules.
    ExcludedByFormat {
        /// Human-readable reason explaining why capture was skipped.
        reason: String,
    },
    /// Clipboard contains UTF-16 text (`CF_UNICODETEXT`).
    Text {
        /// Decoded UTF-8 clipboard text.
        text: String,
        /// Source executable basename if available (e.g. `"Code.exe"`).
        source_app: Option<String>,
        /// Win32 clipboard sequence number at read time.
        seq_no: u32,
        /// Whether `ExcludeClipboardContentFromMonitorProcessing` was present.
        exclude_monitor: bool,
        /// Parsed DWORD value of `CanIncludeInClipboardHistory`, if present.
        can_include_history: Option<bool>,
        /// Parsed DWORD value of `CanUploadToCloudClipboard`, if present.
        can_upload_cloud: Option<bool>,
    },
    /// Clipboard contains an image decoded from `"PNG"` or `CF_DIB`.
    ImageRgba {
        /// Image width in pixels.
        width: u32,
        /// Image height in pixels.
        height: u32,
        /// Top-down 8-bit RGBA pixels (`width * height * 4` bytes).
        rgba: Vec<u8>,
        /// Encoded PNG bytes ready for encrypted vault persistence.
        png_bytes: Vec<u8>,
        /// Source executable basename if available.
        source_app: Option<String>,
        /// Win32 clipboard sequence number at read time.
        seq_no: u32,
    },
    /// Clipboard is empty or holds only unsupported formats.
    EmptyOrUnsupported,
}

/// Outcome returned by local offline WinRT [`run_offline_ocr_rgba`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcrOutcome {
    /// Recognized text (empty when no text was detected or OCR engine is unavailable).
    pub text: String,
    /// BCP-47 language tag used by `OcrEngine` (or `"unavailable"` in fallback mode).
    pub language_used: String,
    /// `true` when `Windows.Media.Ocr` executed successfully on this system.
    pub engine_available: bool,
    /// Optional informational note explaining graceful fallback behavior.
    pub fallback_note: Option<String>,
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use windows_sys::Win32::Graphics::Gdi::{BI_BITFIELDS, BI_RGB};
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        INPUT_KEYBOARD, KEYEVENTF_KEYUP, VK_CONTROL, VK_MENU, VK_SHIFT, VK_V,
    };

    fn build_dib_header(
        width: i32,
        height: i32,
        bit_count: u16,
        compression: u32,
        image_size: u32,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(40);
        buf.extend_from_slice(&40u32.to_le_bytes()); // biSize
        buf.extend_from_slice(&width.to_le_bytes()); // biWidth
        buf.extend_from_slice(&height.to_le_bytes()); // biHeight
        buf.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
        buf.extend_from_slice(&bit_count.to_le_bytes()); // biBitCount
        buf.extend_from_slice(&compression.to_le_bytes()); // biCompression
        buf.extend_from_slice(&image_size.to_le_bytes()); // biSizeImage
        buf.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
        buf.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
        buf.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
        buf.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant
        buf
    }

    #[test]
    fn dib_24bit_bottom_up_converts_to_top_down_rgba_and_png() {
        // 3x2 image -> 24bpp row is 9 bytes, padded to 12 bytes (4-byte alignment).
        let mut dib = build_dib_header(3, 2, 24, BI_RGB, 24);
        // Bottom row (dst y=1): Blue, Green, White (BGR order) + 3 padding bytes
        dib.extend_from_slice(&[255, 0, 0, 0, 255, 0, 255, 255, 255, 0, 0, 0]);
        // Top row (dst y=0): Red, Yellow, Cyan (BGR order) + 3 padding bytes
        dib.extend_from_slice(&[0, 0, 255, 0, 255, 255, 255, 255, 0, 0, 0, 0]);

        let (w, h, rgba) = clipboard::decode_dib_to_rgba(&dib).expect("24-bit DIB decode");
        assert_eq!((w, h), (3, 2));
        // Top-left pixel (y=0, x=0) should be Red (255, 0, 0, 255)
        assert_eq!(&rgba[0..4], &[255, 0, 0, 255]);
        // Top-middle pixel (y=0, x=1) should be Yellow (255, 255, 0, 255)
        assert_eq!(&rgba[4..8], &[255, 255, 0, 255]);
        // Bottom-left pixel (y=1, x=0) should be Blue (0, 0, 255, 255)
        assert_eq!(&rgba[12..16], &[0, 0, 255, 255]);

        let png_bytes = clipboard::encode_rgba_to_png(w, h, &rgba).expect("PNG encode");
        assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

        let decoded = image::load_from_memory_with_format(&png_bytes, image::ImageFormat::Png)
            .expect("round-trip PNG decode")
            .to_rgba8();
        assert_eq!(decoded.dimensions(), (3, 2));
        assert_eq!(decoded.into_raw(), rgba);
    }

    #[test]
    fn dib_32bit_zero_alpha_is_promoted_to_opaque_and_top_down_preserved() {
        // Top-down (biHeight = -1) 2x1 32-bit BGRX with alpha=0
        let mut dib = build_dib_header(2, -1, 32, BI_RGB, 8);
        dib.extend_from_slice(&[10, 20, 30, 0, 40, 50, 60, 0]);

        let (w, h, rgba) = clipboard::decode_dib_to_rgba(&dib).expect("32-bit DIB decode");
        assert_eq!((w, h), (2, 1));
        assert_eq!(rgba, vec![30, 20, 10, 255, 60, 50, 40, 255]);
    }

    #[test]
    fn dib_32bit_bitfields_decodes_cleanly() {
        let mut dib = build_dib_header(1, -1, 32, BI_BITFIELDS, 4);
        // Standard BGRA masks (R, G, B)
        dib.extend_from_slice(&0x00FF_0000u32.to_le_bytes());
        dib.extend_from_slice(&0x0000_FF00u32.to_le_bytes());
        dib.extend_from_slice(&0x0000_00FFu32.to_le_bytes());
        // Pixel: R=0x12, G=0x34, B=0x56
        dib.extend_from_slice(&0x0012_3456u32.to_le_bytes());

        let (w, h, rgba) = clipboard::decode_dib_to_rgba(&dib).expect("BI_BITFIELDS DIB decode");
        assert_eq!((w, h), (1, 1));
        assert_eq!(rgba, vec![0x12, 0x34, 0x56, 255]);
    }

    #[test]
    fn dib_rejects_malformed_truncated_or_overflow_headers() {
        // Too short
        assert!(clipboard::decode_dib_to_rgba(&[0u8; 10]).is_err());

        // Extreme height (i32::MIN) must not panic or overflow
        let huge = build_dib_header(16, i32::MIN, 32, BI_RGB, 0);
        assert!(clipboard::decode_dib_to_rgba(&huge).is_err());

        // Truncated pixel buffer
        let trunc = build_dib_header(100, 100, 32, BI_RGB, 40_000);
        assert!(clipboard::decode_dib_to_rgba(&trunc).is_err());
    }

    #[test]
    fn utf16_decoder_stops_at_nul_and_handles_odd_length() {
        let mut bytes = Vec::new();
        for u in "Hi\u{0639}".encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        bytes.extend_from_slice(&0u16.to_le_bytes());
        // Trailing garbage + odd byte must be ignored
        bytes.extend_from_slice(&[b'X', 0, b'Y']);

        assert_eq!(
            clipboard::decode_utf16le_nul_terminated(&bytes),
            "Hi\u{0639}"
        );
    }

    #[test]
    fn basename_extractor_handles_win32_paths_and_edge_cases() {
        assert_eq!(
            clipboard::extract_basename(r"C:\Program Files\App\Code.exe"),
            Some("Code.exe".to_string())
        );
        assert_eq!(
            clipboard::extract_basename("WindowsTerminal.exe"),
            Some("WindowsTerminal.exe".to_string())
        );
        assert_eq!(clipboard::extract_basename("   "), None);
    }

    #[test]
    fn send_input_builder_releases_lingering_modifiers_before_ctrl_v() {
        let inputs = focus::build_paste_inputs(&[VK_MENU, VK_SHIFT]);
        assert_eq!(inputs.len(), 6);
        assert_eq!(inputs[0].r#type, INPUT_KEYBOARD);
        // SAFETY: All entries are `INPUT_KEYBOARD` union variants.
        unsafe {
            assert_eq!(inputs[0].Anonymous.ki.wVk, VK_MENU);
            assert_eq!(inputs[0].Anonymous.ki.dwFlags, KEYEVENTF_KEYUP);
            assert_eq!(inputs[1].Anonymous.ki.wVk, VK_SHIFT);
            assert_eq!(inputs[1].Anonymous.ki.dwFlags, KEYEVENTF_KEYUP);
            assert_eq!(inputs[2].Anonymous.ki.wVk, VK_CONTROL);
            assert_eq!(inputs[2].Anonymous.ki.dwFlags, 0);
            assert_eq!(inputs[3].Anonymous.ki.wVk, VK_V);
            assert_eq!(inputs[3].Anonymous.ki.dwFlags, 0);
            assert_eq!(inputs[4].Anonymous.ki.wVk, VK_V);
            assert_eq!(inputs[4].Anonymous.ki.dwFlags, KEYEVENTF_KEYUP);
            assert_eq!(inputs[5].Anonymous.ki.wVk, VK_CONTROL);
            assert_eq!(inputs[5].Anonymous.ki.dwFlags, KEYEVENTF_KEYUP);
        }
    }

    #[test]
    fn ocr_handles_synthetic_rgba_and_invalid_inputs_gracefully() {
        // Invalid dimensions never panic
        let empty = run_offline_ocr_rgba(0, 0, &[], false);
        assert!(!empty.engine_available);
        assert!(empty.fallback_note.is_some());

        // Mismatched buffer never panics
        let bad_len = run_offline_ocr_rgba(4, 4, &[255u8; 8], false);
        assert!(!bad_len.engine_available);

        // Premultiplied BGRA conversion invariant
        let bgra = ocr::rgba_to_premultiplied_bgra(&[100, 150, 200, 255, 200, 100, 50, 0]);
        assert_eq!(bgra, vec![200, 150, 100, 255, 0, 0, 0, 0]);

        // Synthetic 64x32 dark slate RGBA image: succeeds with WinRT OCR or clean VM fallback
        let mut synthetic = Vec::with_capacity(64 * 32 * 4);
        for _ in 0..(64 * 32) {
            synthetic.extend_from_slice(&[15, 23, 42, 255]);
        }
        let outcome = run_offline_ocr_rgba(64, 32, &synthetic, false);
        if outcome.engine_available {
            assert!(!outcome.language_used.is_empty());
            assert!(outcome.fallback_note.is_none());
        } else {
            assert_eq!(outcome.language_used, "unavailable");
            assert!(outcome.fallback_note.is_some());
        }

        // Probe capabilities never panics
        let _langs = probe_ocr_capabilities();

        // Serde round-trip invariants
        let json = serde_json::to_string(&outcome).expect("serialize OcrOutcome");
        let parsed: OcrOutcome = serde_json::from_str(&json).expect("deserialize OcrOutcome");
        assert_eq!(parsed.engine_available, outcome.engine_available);

        let hk_json = serde_json::to_string(&HotkeyAction::PanicWipe).expect("serialize hotkey");
        let hk: HotkeyAction = serde_json::from_str(&hk_json).expect("deserialize hotkey");
        assert_eq!(hk, HotkeyAction::PanicWipe);
    }

    #[test]
    fn listener_thread_starts_and_stops_cleanly() {
        let (_rx, handle) = start_listener_thread().expect("start HWND_MESSAGE listener");
        handle.stop();
    }

    #[test]
    fn win_error_implements_display_and_std_error() {
        let err = WinError("clipboard locked".to_string());
        assert_eq!(err.to_string(), "clipboard locked");
        let as_dyn: &dyn std::error::Error = &err;
        assert_eq!(as_dyn.to_string(), "clipboard locked");
    }

    fn append_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], payload: &[u8]) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        let crc_start = out.len();
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(payload);
        let crc = crc32_ieee(&out[crc_start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }

    fn build_png_header_bomb(width: u32, height: u32) -> Vec<u8> {
        let mut bomb = Vec::new();
        bomb.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
        append_png_chunk(&mut bomb, b"IHDR", &ihdr);
        append_png_chunk(&mut bomb, b"IDAT", &[]);
        append_png_chunk(&mut bomb, b"IEND", &[]);
        bomb
    }

    #[test]
    fn png_decompression_bomb_header_is_rejected_before_allocation() {
        // Claiming 10000x10000 RGBA exceeds both the 8192 dim limit and 16 MP pixel cap.
        let bomb = build_png_header_bomb(10_000, 10_000);
        let err = clipboard::decode_png_clipboard(bomb).expect_err("must reject 10000x10000 PNG");
        assert!(
            !err.0.is_empty(),
            "decompression bomb rejection must include error message"
        );
    }

    #[test]
    fn png_pixel_count_bomb_within_max_dim_is_rejected_before_allocation() {
        // 8000x8000 = 64 MP: within 8192 dim limit, but exceeds 16 MP MAX_IMAGE_PIXELS cap.
        let bomb = build_png_header_bomb(8_000, 8_000);
        let err = clipboard::decode_png_clipboard(bomb).expect_err("must reject 8000x8000 PNG");
        assert!(err.0.contains("safety limit"));
    }

    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                if crc & 1 != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    #[test]
    fn instance_lock_blocks_concurrent_thread_and_releases_on_drop() {
        let dir =
            std::env::temp_dir().join(format!("clipaegis-win-lock-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);

        let lock = try_acquire_instance_lock(&dir)
            .expect("acquire primary instance lock")
            .expect("primary instance lock should be available");

        let dir_clone = dir.clone();
        let second_acquired = std::thread::spawn(move || {
            try_acquire_instance_lock(&dir_clone).map(|opt| opt.is_some())
        })
        .join()
        .expect("join contender thread")
        .expect("contender wait should succeed cleanly");
        assert!(
            !second_acquired,
            "second thread must not acquire lock while held"
        );

        drop(lock);

        let dir_clone2 = dir.clone();
        let after_drop_acquired = std::thread::spawn(move || {
            try_acquire_instance_lock(&dir_clone2).map(|opt| opt.is_some())
        })
        .join()
        .expect("join post-drop thread")
        .expect("post-drop acquire should succeed");
        assert!(
            after_drop_acquired,
            "lock must be acquirable after previous holder drops"
        );

        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn instance_mutex_name_normalizes_case_and_separators() {
        let a = instance::instance_mutex_name(std::path::Path::new(r"C:\ClipAegis\Data\"));
        let b = instance::instance_mutex_name(std::path::Path::new("c:/clipaegis/data"));
        assert_eq!(a, b);
        assert!(a.starts_with("Local\\ClipAegis-Vault-"));
        assert_eq!(a.len(), "Local\\ClipAegis-Vault-".len() + 16);
    }

    #[test]
    fn stage3_redteam_instance_mutex_name_invariant_before_and_after_dir_creation() {
        let base =
            std::env::temp_dir().join(format!("clipaegis-mutex-invariant-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create base");

        // Non-existent path containing `..` segment BEFORE creation vs canonical path AFTER creation!
        let pre_create = base.join("sub").join("..").join("vault_data");
        let name_before = instance::instance_mutex_name(&pre_create);

        let canonical_target = base.join("vault_data");
        std::fs::create_dir_all(&canonical_target).expect("create target");
        let name_after = instance::instance_mutex_name(&canonical_target);
        let name_after_dotdot = instance::instance_mutex_name(&pre_create);

        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(
            name_before, name_after,
            "instance mutex name changed after data_dir creation (single-writer lock bypass!)"
        );
        assert_eq!(name_before, name_after_dotdot);
    }

    #[test]
    fn coalesced_auto_clear_scheduler_handles_rapid_burst_without_panic() {
        // Arm 200 rapid sequence updates; coalesced single-worker scheduler must not spawn 200 threads.
        for seq in 10_000u32..10_200u32 {
            schedule_secret_auto_clear(seq, 3600);
        }
        // Extreme delay_secs (e.g. crafted config.json u64::MAX) must clamp safely without Instant overflow panic.
        schedule_secret_auto_clear(99_999, u64::MAX);
    }

    #[test]
    fn dib_rejects_malformed_intermediate_bitfields_header_size() {
        let mut dib = vec![0u8; 64];
        dib[0..4].copy_from_slice(&44u32.to_le_bytes()); // invalid biSize between 40 and 52
        dib[4..8].copy_from_slice(&1i32.to_le_bytes());
        dib[8..12].copy_from_slice(&(-1i32).to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        dib[16..20].copy_from_slice(&BI_BITFIELDS.to_le_bytes());
        assert!(clipboard::decode_dib_to_rgba(&dib).is_err());
    }

    #[test]
    fn deterministic_fuzz_dib_and_png_decoders_reject_malformed_inputs_without_panicking() {
        let mut seed: u64 = 0xD1B0_F00D_9876_5432;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        for _ in 0..250 {
            let len = (next_u64() as usize) % 256;
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                *b = (next_u64() & 0xFF) as u8;
            }
            let _ = clipboard::decode_dib_to_rgba(&buf);
            let _ = clipboard::decode_png_clipboard(buf.clone());
            let _ = clipboard::decode_utf16le_nul_terminated(&buf);
        }
    }

    #[test]
    fn audit_win_hotkey_status_and_focus_safety() {
        let all_ok = HotkeyRegistrationStatus {
            toggle_popup: true,
            paste_redacted: true,
            panic_wipe: true,
        };
        assert!(all_ok.all_registered());
        assert!(all_ok.failed_hotkey_names().is_empty());

        let partial = HotkeyRegistrationStatus {
            toggle_popup: true,
            paste_redacted: false,
            panic_wipe: false,
        };
        assert!(!partial.all_registered());
        assert_eq!(
            partial.failed_hotkey_names(),
            vec!["Ctrl+Shift+R", "Ctrl+Alt+Backspace"]
        );

        // Listener starts with wake callback and reports hotkey status cleanly.
        let (_rx, handle) =
            start_listener_thread_with_wake(Some(std::sync::Arc::new(|| {}))).expect("listener");
        let _status = handle.hotkey_status();
        handle.stop();
    }
}
