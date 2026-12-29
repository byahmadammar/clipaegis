#![cfg_attr(not(windows), allow(dead_code))]

mod app;
mod demo;
mod exclusions;
mod i18n;
mod icons;
mod theme;

use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::sync::{Arc, Mutex};

#[cfg(any(windows, test))]
use clipaegis_crypto::Vault;

#[cfg(all(test, not(windows)))]
use crate::app::ClipAegisApp;
#[cfg(windows)]
use crate::app::{CaptureResultSlot, ClipAegisApp};
#[cfg(windows)]
use crate::demo::{populate_demo_vault, DemoCaptureController, DEMO_SCENES};

/// Launches the live ClipAegis desktop vault GUI (or compact `Alt+V` HUD when `popup_mode = true`).
#[cfg(windows)]
pub fn run_gui(data_dir: PathBuf, popup_mode: bool) -> Result<(), String> {
    let _instance_lock = match clipaegis_win::try_acquire_instance_lock(&data_dir) {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            let msg = "ClipAegis is already running for this vault directory.\n\nUse Alt+V to focus the active window.";
            clipaegis_win::show_error_dialog("ClipAegis Already Running", msg);
            return Err("ClipAegis is already running for this vault directory.".to_owned());
        }
        Err(e) => {
            let safe_err = clipaegis_guard::sanitize_and_redact(&format!(
                "Failed to acquire ClipAegis vault lock: {e}"
            ));
            clipaegis_win::show_error_dialog("ClipAegis Startup Error", &safe_err);
            return Err(safe_err);
        }
    };

    let vault = match Vault::open(&data_dir) {
        Ok(v) => v,
        Err(e) => {
            let safe_err =
                clipaegis_guard::sanitize_and_redact(&format!("Failed to open vault: {e}"));
            let dialog_msg = format!(
                "{safe_err}\n\nIf this vault was created under another Windows account or PC, run `clipaegis wipe --confirm` to reset it."
            );
            clipaegis_win::show_error_dialog("ClipAegis Vault Error", &dialog_msg);
            return Err(safe_err);
        }
    };

    let version = env!("CARGO_PKG_VERSION");
    let (width, height, title) = if popup_mode {
        (
            920.0,
            680.0,
            format!("ClipAegis v{version} — Quick-Paste Vault HUD"),
        )
    } else {
        (
            1360.0,
            840.0,
            format!("ClipAegis v{version} — Zero-Cloud DPAPI Vault"),
        )
    };
    let options = theme::make_native_options(&title, width, height, popup_mode);

    eframe::run_native(
        "ClipAegis",
        options,
        Box::new(move |cc| {
            Ok(Box::new(ClipAegisApp::new_live(
                cc, vault, data_dir, popup_mode,
            )))
        }),
    )
    .map_err(|e| {
        let safe_err = clipaegis_guard::sanitize_and_redact(&format!("GUI runtime error: {e}"));
        clipaegis_win::show_error_dialog("ClipAegis Startup Error", &safe_err);
        safe_err
    })
}

/// Non-Windows stub for `run_gui` (ClipAegis desktop DX12 GUI targets Windows 11).
#[cfg(not(windows))]
pub fn run_gui(_data_dir: PathBuf, _popup_mode: bool) -> Result<(), String> {
    Err("ClipAegis desktop DX12 GUI is only available on Windows".to_owned())
}

/// Captures 5 deterministic showcase screenshots (`01-vault-overview-en.png` .. `05-quick-popup-incognito.png`)
/// inside an isolated temporary vault without registering global hotkeys or OS clipboard listeners.
#[cfg(windows)]
pub fn capture_demo_screenshots(out_dir: &Path) -> Result<Vec<PathBuf>, String> {
    std::fs::create_dir_all(out_dir).map_err(|e| {
        format!(
            "Failed to create output directory {}: {e}",
            out_dir.display()
        )
    })?;

    let temp_dir = tempfile::tempdir()
        .map_err(|e| format!("Failed to create isolated temp demo vault dir: {e}"))?;
    let demo_key = [0x42u8; 32];
    let mut vault = Vault::open_with_raw_key(temp_dir.path(), demo_key)
        .map_err(|e| format!("Failed to initialize isolated demo vault: {e}"))?;

    let ids = populate_demo_vault(&mut vault)?;
    let controller = DemoCaptureController::new(out_dir.to_path_buf(), ids);
    let result_slot = Arc::new(Mutex::new(CaptureResultSlot::default()));
    let slot_for_app = Arc::clone(&result_slot);

    let title = format!(
        "ClipAegis v{} — Zero-Cloud DPAPI Vault",
        env!("CARGO_PKG_VERSION")
    );
    let options = theme::make_native_options(&title, 1360.0, 840.0, false);

    eframe::run_native(
        "ClipAegis Demo Capture",
        options,
        Box::new(move |cc| {
            Ok(Box::new(ClipAegisApp::new_demo_capture(
                cc,
                vault,
                controller,
                slot_for_app,
            )))
        }),
    )
    .map_err(|e| format!("Screenshot capture window failed: {e}"))?;

    let guard = result_slot
        .lock()
        .map_err(|_| "Failed to lock screenshot capture result".to_owned())?;
    if let Some(err) = &guard.error {
        return Err(err.clone());
    }
    if guard.paths.len() != DEMO_SCENES.len() {
        return Err(format!(
            "Expected {} screenshots, captured {}",
            DEMO_SCENES.len(),
            guard.paths.len()
        ));
    }

    Ok(guard.paths.clone())
}

/// Non-Windows stub for `capture_demo_screenshots`.
#[cfg(not(windows))]
pub fn capture_demo_screenshots(_out_dir: &Path) -> Result<Vec<PathBuf>, String> {
    Err("ClipAegis DX12 demo screenshot capture is only available on Windows".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clipaegis_crypto::ClipKind;
    use clipaegis_guard::{clean_tracking_urls, sanitize_and_redact, search_score};

    #[test]
    fn procedural_ocr_png_decodes_cleanly() {
        let png_bytes = demo::generate_demo_ocr_png().expect("procedural PNG generation");
        let img = image::load_from_memory_with_format(&png_bytes, image::ImageFormat::Png)
            .expect("decode procedural PNG");
        assert_eq!(img.width(), 640);
        assert_eq!(img.height(), 360);
    }

    #[test]
    fn app_icon_dimensions_and_rgba_len() {
        let icon = theme::build_app_icon();
        assert_eq!(icon.width, 64);
        assert_eq!(icon.height, 64);
        assert_eq!(icon.rgba.len(), 64 * 64 * 4);
    }

    #[test]
    fn theme_visuals_support_both_light_and_dark_modes() {
        let ctx = egui::Context::default();
        theme::configure_visuals(&ctx, false);

        let dark_style = ctx.style_of(egui::Theme::Dark);
        let light_style = ctx.style_of(egui::Theme::Light);

        assert!(dark_style.visuals.dark_mode);
        assert!(!light_style.visuals.dark_mode);
        assert_eq!(
            dark_style.visuals.panel_fill,
            theme::ThemePalette::DARK.canvas
        );
        assert_eq!(
            light_style.visuals.panel_fill,
            theme::ThemePalette::LIGHT.canvas
        );
        assert_eq!(
            dark_style.visuals.window_fill,
            theme::ThemePalette::DARK.panel
        );
        assert_eq!(
            light_style.visuals.window_fill,
            theme::ThemePalette::LIGHT.panel
        );

        assert_eq!(ctx.theme(), egui::Theme::Light);
        theme::set_theme_mode(&ctx, true);
        assert_eq!(ctx.theme(), egui::Theme::Dark);
        theme::set_theme_mode(&ctx, false);
        assert_eq!(ctx.theme(), egui::Theme::Light);

        // Verify WCAG 2.1 contrast ratios across both Light and Dark palettes
        let rel_lum = |c: egui::Color32| -> f64 {
            let lin = |v: u8| {
                let s = f64::from(v) / 255.0;
                if s <= 0.03928 {
                    s / 12.92
                } else {
                    ((s + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * lin(c.r()) + 0.7152 * lin(c.g()) + 0.0722 * lin(c.b())
        };
        let contrast = |a: egui::Color32, b: egui::Color32| -> f64 {
            let (l1, l2) = (rel_lum(a), rel_lum(b));
            (l1.max(l2) + 0.05) / (l1.min(l2) + 0.05)
        };

        for p in [theme::ThemePalette::LIGHT, theme::ThemePalette::DARK] {
            for bg in [p.canvas, p.panel] {
                assert!(contrast(p.ink_primary, bg) >= 12.0, "ink_primary AAA");
                assert!(contrast(p.ink_secondary, bg) >= 6.0, "ink_secondary AA+");
                assert!(contrast(p.ink_muted, bg) >= 4.5, "ink_muted AA");
                assert!(contrast(p.accent, bg) >= 4.5, "accent AA");
                assert!(contrast(p.safe, bg) >= 4.5, "safe AA");
                assert!(contrast(p.danger, bg) >= 4.5, "danger AA");
            }
        }
    }

    #[test]
    fn bidi_layout_job_isolates_arabic_and_ascii_runs() {
        let sample = "إعدادات الأمان AES-256-GCM و 14 حجب";
        // RTL mode reverses visual run order per line while keeping Latin/digit runs LTR
        // and isolating inter-run whitespace cleanly so harfrust shapes each script accurately.
        let rtl_job = i18n::bidi_layout_job(
            sample,
            egui::FontId::proportional(14.0),
            theme::ThemePalette::LIGHT.ink_primary,
            400.0,
            true,
        );
        assert_eq!(rtl_job.text, "حجب 14 و AES-256-GCM إعدادات الأمان");
        assert!(
            rtl_job.sections.len() >= 5,
            "mixed Arabic/ASCII RTL text must split into isolated unmerged visual sections"
        );
        // Contiguous byte ranges required by epaint::LayoutJob::debug_sanity_check()
        rtl_job.debug_sanity_check();

        // LTR mode preserves logical order with isolated Arabic/ASCII sections.
        let ltr_job = i18n::bidi_layout_job(
            sample,
            egui::FontId::proportional(14.0),
            theme::ThemePalette::LIGHT.ink_primary,
            400.0,
            false,
        );
        assert_eq!(ltr_job.text, sample);
        assert!(ltr_job.sections.len() >= 3);
        ltr_job.debug_sanity_check();

        // Extended Arabic Unicode blocks U+0870..=U+089F and U+FE70..=U+FEFC are recognized.
        assert!(i18n::is_arabic_char('\u{0870}'));
        assert!(i18n::is_arabic_char('\u{FE8D}'));
        assert!(!i18n::is_arabic_char('A'));

        // Windows fonts directory resolver never returns an empty path.
        let fonts_dir = theme::windows_fonts_dir();
        assert!(fonts_dir.to_string_lossy().ends_with("Fonts"));

        // ExclusionList::ensure_builtins restores all built-ins while preserving custom apps.
        let mut list = exclusions::ExclusionList::default_list();
        let _ = list.add("customapp.exe");
        let _ = list.remove("bitwarden.exe");
        list.ensure_builtins();
        assert!(list.matches_process("Bitwarden.exe"));
        assert!(list.matches_process("customapp.exe"));
    }

    #[test]
    fn arabic_paragraph_prewraps_logically_without_splitting_punctuation() {
        let sentence = "إعدادات الأمان: مراجعة مفاتيح التشفير المحلية قبل النشر، وتفعيل المسح التلقائي للحافظة بعد اكتشاف الأسرار الحساسة لحماية بيئة العمل.";
        let job = i18n::bidi_layout_job(
            sentence,
            egui::FontId::proportional(13.0),
            theme::ThemePalette::LIGHT.ink_primary,
            420.0,
            true,
        );
        let lines: Vec<&str> = job.text.split('\n').collect();
        assert!(
            lines.len() >= 2,
            "long Arabic paragraph must pre-wrap into logical lines"
        );
        assert!(
            lines[0].starts_with("إعدادات الأمان:"),
            "first logical line must begin with the sentence start and intact colon"
        );
        assert!(
            lines.last().is_some_and(|l| l.ends_with("العمل.")),
            "last logical line must end with the sentence end and intact period"
        );
        // Each logical line is one pure-Arabic section, plus one newline section between lines.
        assert_eq!(job.sections.len(), lines.len() * 2 - 1);
    }

    #[test]
    fn arabic_and_english_relative_time_char_count_and_labels() {
        // Relative time EN + AR
        assert_eq!(i18n::format_relative_time(0, false), "just now");
        assert_eq!(i18n::format_relative_time(42, false), "just now");
        assert_eq!(i18n::format_relative_time(180, false), "3m ago");
        assert_eq!(i18n::format_relative_time(7_200, false), "2h ago");
        assert_eq!(i18n::format_relative_time(259_200, false), "3d ago");

        assert_eq!(i18n::format_relative_time(-5, true), "الآن");
        assert_eq!(i18n::format_relative_time(30, true), "الآن");
        assert_eq!(i18n::format_relative_time(300, true), "منذ 5 د");
        assert_eq!(i18n::format_relative_time(10_800, true), "منذ 3 س");
        assert_eq!(i18n::format_relative_time(172_800, true), "منذ 2 ي");

        assert_eq!(
            i18n::relative_time_tokens(300, true),
            vec!["منذ".to_owned(), "5".to_owned(), "د".to_owned()]
        );

        // Char count EN + AR
        assert_eq!(i18n::format_char_count(132, false), "132 chars");
        assert_eq!(i18n::format_char_count(132, true), "132 حرف");
        assert_eq!(
            i18n::char_count_tokens(132, true),
            vec!["132".to_owned(), "حرف".to_owned()]
        );

        // Footer & UI chrome labels EN + AR
        assert_eq!(i18n::EN.btn_clear, "Clear");
        assert_eq!(i18n::AR.btn_clear, "مسح");
        assert_eq!(i18n::EN.zero_disk_label, "0 Disk Writes");
        assert_eq!(i18n::AR.zero_disk_label, "0 كتابة على القرص");
        assert_eq!(i18n::EN.secret_blocked_title, "Secret Blocked!");
        assert_eq!(i18n::AR.secret_blocked_title, "تم حجب سر!");
        assert_eq!(i18n::EN.pinned_strip_title, "Pinned");
        assert_eq!(i18n::AR.pinned_strip_title, "المثبّتة");
        assert_eq!(i18n::format_excluded_pill(11, false), "11 Excluded");
        assert_eq!(i18n::format_excluded_pill(11, true), "11 مستبعدة");
        assert_eq!(i18n::format_rules_pill(65, false), "65+ Rules");
        assert_eq!(i18n::format_rules_pill(65, true), "65 قاعدة");
        assert_eq!(i18n::format_mcp_pill(false), "MCP Redacted");
        assert_eq!(i18n::format_mcp_pill(true), "MCP منقّح");
    }

    #[test]
    fn normalize_excluded_process_name_validates_and_normalizes() {
        use exclusions::{normalize_excluded_process_name, ExclusionError};

        assert_eq!(
            normalize_excluded_process_name("  ProtonPass  "),
            Ok("protonpass.exe".to_owned())
        );
        assert_eq!(
            normalize_excluded_process_name("Bitwarden.EXE"),
            Ok("bitwarden.exe".to_owned())
        );
        assert_eq!(
            normalize_excluded_process_name("1Password.exe"),
            Ok("1password.exe".to_owned())
        );
        assert_eq!(
            normalize_excluded_process_name("my-vault_2"),
            Ok("my-vault_2.exe".to_owned())
        );

        assert_eq!(
            normalize_excluded_process_name("   "),
            Err(ExclusionError::Empty)
        );
        assert_eq!(
            normalize_excluded_process_name("مفكرة.exe"),
            Err(ExclusionError::NotAscii)
        );
        assert_eq!(
            normalize_excluded_process_name(r"C:\Apps\keepassxc.exe"),
            Err(ExclusionError::InvalidChars)
        );
        assert_eq!(
            normalize_excluded_process_name("../evil.exe"),
            Err(ExclusionError::InvalidChars)
        );
        assert_eq!(
            normalize_excluded_process_name(".exe"),
            Err(ExclusionError::InvalidFilename)
        );
        assert_eq!(
            normalize_excluded_process_name("---"),
            Err(ExclusionError::InvalidFilename)
        );
    }

    #[test]
    fn exclusion_list_add_remove_reset_matches_and_persists() {
        use exclusions::{ExclusionError, ExclusionList};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut list = ExclusionList::load_from_dir(dir.path());
        let default_len = list.len();
        assert!(default_len >= 11);
        assert!(list.matches_process(r"C:\Program Files\Bitwarden\Bitwarden.exe"));

        // Add custom app without .exe and reject duplicate
        assert_eq!(list.add("  Signal  "), Ok("signal.exe".to_owned()));
        assert_eq!(list.add("SIGNAL.EXE"), Err(ExclusionError::Duplicate));
        assert!(list.matches_process("Signal.exe"));
        assert_eq!(list.len(), default_len + 1);

        // Persist and reload from portable data_dir
        list.save_to_dir(dir.path()).expect("save exclusions");
        let mut reloaded = ExclusionList::load_from_dir(dir.path());
        assert_eq!(reloaded.len(), default_len + 1);
        assert!(reloaded.matches_process("signal.exe"));

        // Remove entry and verify reset_defaults restores built-ins cleanly
        assert!(reloaded.remove("bitwarden"));
        assert!(!reloaded.matches_process("Bitwarden.exe"));
        assert!(!reloaded.remove("nonexistent.exe"));

        reloaded.reset_defaults();
        assert_eq!(reloaded.len(), default_len);
        assert!(reloaded.matches_process("Bitwarden.exe"));
        assert!(!reloaded.matches_process("signal.exe"));

        // Oversized (>256 KiB) excluded_processes.json must safely fall back to built-in defaults.
        let oversized_dir = tempfile::tempdir().expect("oversized tempdir");
        std::fs::write(
            ExclusionList::file_path(oversized_dir.path()),
            vec![b' '; 300 * 1024],
        )
        .expect("write oversized exclusions");
        let fallback = ExclusionList::load_from_dir(oversized_dir.path());
        assert_eq!(fallback.len(), default_len);
        assert!(fallback.matches_process("Bitwarden.exe"));
    }

    #[test]
    fn keyboard_escape_navigation_and_quick_paste_resolution() {
        use app::{
            resolve_escape_action, resolve_navigation_index, resolve_quick_paste_slot, EscapeAction,
        };
        use egui::Key;

        // Layered Esc priority
        assert_eq!(
            resolve_escape_action(true, true, true, true),
            EscapeAction::CloseModal
        );
        assert_eq!(
            resolve_escape_action(false, true, true, true),
            EscapeAction::ClearSearch
        );
        assert_eq!(
            resolve_escape_action(false, false, true, true),
            EscapeAction::HideHud
        );
        assert_eq!(
            resolve_escape_action(false, false, true, false),
            EscapeAction::BlurSearch
        );
        assert_eq!(
            resolve_escape_action(false, false, false, false),
            EscapeAction::NoOp
        );

        // Bounded Up / Down navigation
        assert_eq!(resolve_navigation_index(0, 0, 1), None);
        assert_eq!(resolve_navigation_index(0, 4, -1), Some(0));
        assert_eq!(resolve_navigation_index(0, 4, 1), Some(1));
        assert_eq!(resolve_navigation_index(3, 4, 1), Some(3));
        assert_eq!(resolve_navigation_index(3, 4, -1), Some(2));

        // 1..9 quick-paste respects text_editing, modal_open, and filtered_len
        assert_eq!(
            resolve_quick_paste_slot(Key::Num1, false, false, 5),
            Some(0)
        );
        assert_eq!(
            resolve_quick_paste_slot(Key::Num5, false, false, 5),
            Some(4)
        );
        assert_eq!(resolve_quick_paste_slot(Key::Num6, false, false, 5), None);
        assert_eq!(resolve_quick_paste_slot(Key::Num1, true, false, 5), None);
        assert_eq!(resolve_quick_paste_slot(Key::Num1, false, true, 5), None);
        assert_eq!(resolve_quick_paste_slot(Key::P, false, false, 5), None);
    }

    #[test]
    fn pinned_strip_entries_and_chip_labels_respect_order_and_limit() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let mut vault = Vault::open_with_raw_key(temp_dir.path(), [0x33u8; 32]).expect("vault");

        let unpinned = vault
            .insert_text(
                "regular unpinned clip".to_owned(),
                ClipKind::Text,
                "Notepad.exe".to_owned(),
                Vec::new(),
                false,
            )
            .expect("insert")
            .expect("entry");
        let p1 = vault
            .insert_text(
                "\n   pub fn seal_frame() -> Result<()> {\n    Ok(())\n}".to_owned(),
                ClipKind::Code,
                "Code.exe".to_owned(),
                Vec::new(),
                false,
            )
            .expect("insert")
            .expect("entry");
        let p2 = vault
            .insert_text(
                "إعدادات الأمان المحلية للخزنة المشفرة".to_owned(),
                ClipKind::Text,
                "Notepad.exe".to_owned(),
                Vec::new(),
                false,
            )
            .expect("insert")
            .expect("entry");
        let _ = vault.set_pinned(&p1.id, true);
        let _ = vault.set_pinned(&p2.id, true);
        assert!(!unpinned.pinned);

        let strip = app::pinned_strip_entries(vault.entries(), 6);
        assert_eq!(strip.len(), 2);
        assert!(strip.iter().all(|e| e.pinned));

        let capped = app::pinned_strip_entries(vault.entries(), 1);
        assert_eq!(capped.len(), 1);

        let code_entry = vault.get_by_id(&p1.id).expect("code entry");
        let label = app::pinned_chip_label(code_entry, 20);
        assert!(label.starts_with("pub fn seal_frame()"));
        assert!(label.ends_with("..."));
    }

    #[test]
    fn demo_vault_supports_normalized_arabic_search_and_redaction() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let mut vault = Vault::open_with_raw_key(temp_dir.path(), [0x11u8; 32]).expect("vault");
        let ids = demo::populate_demo_vault(&mut vault).expect("populate demo vault");

        // Normalized Arabic query without hamza matches Arabic note and OCR entry
        let arabic_entry = vault.get_by_id(&ids.arabic_id).expect("arabic entry");
        assert!(search_score("اعدادات الامان", &arabic_entry.text).is_some());

        let ocr_entry = vault.get_by_id(&ids.ocr_id).expect("ocr entry");
        assert!(search_score("اعدادات الامان", &ocr_entry.text).is_some());

        // Prompt clip demonstrates live URL cleaning + user path anonymization (0 live secrets)
        let prompt = vault.get_by_id(&ids.prompt_id).expect("prompt entry");
        let cleaned = clean_tracking_urls(&prompt.text);
        assert!(!cleaned.contains("utm_source="));
        assert!(!cleaned.contains("fbclid="));

        let redacted = sanitize_and_redact(&prompt.text);
        assert!(redacted.contains("C:\\Users\\[USER]\\projects\\api-gateway\\config.toml"));
        assert!(!redacted.contains("C:\\Users\\alex\\"));
        assert!(!redacted.contains("utm_source="));
        assert!(!redacted.contains("fbclid="));
    }

    #[test]
    fn demo_vault_entries_contain_zero_secret_firewall_hits() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let mut vault = Vault::open_with_raw_key(temp_dir.path(), [0x22u8; 32]).expect("vault");
        demo::populate_demo_vault(&mut vault).expect("populate demo vault");
        assert!(!vault.entries().is_empty());

        for entry in vault.entries() {
            let text_hits = clipaegis_guard::scan_secrets(&entry.text);
            assert!(
                text_hits.is_empty(),
                "demo entry {} must not contain live secret hits: {text_hits:?}",
                entry.id
            );
            if let Some(ocr) = &entry.ocr_text {
                let ocr_hits = clipaegis_guard::scan_secrets(ocr);
                assert!(
                    ocr_hits.is_empty(),
                    "demo OCR entry {} must not contain live secret hits: {ocr_hits:?}",
                    entry.id
                );
            }
        }
    }

    #[test]
    fn panic_hotkey_requires_double_press_within_two_seconds() {
        use std::time::{Duration, Instant};

        let mut armed_until: Option<Instant> = None;
        let t0 = Instant::now();

        // First press arms for 2 seconds and must NOT trigger wipe
        assert!(!app::advance_panic_hotkey_arm(&mut armed_until, t0));
        assert!(armed_until.is_some());

        // Second press after 2-second expiry re-arms instead of wiping
        let t_late = t0 + Duration::from_secs(3);
        assert!(!app::advance_panic_hotkey_arm(&mut armed_until, t_late));
        assert!(armed_until.is_some());

        // Second press within 2 seconds confirms wipe and clears armed state
        let t_confirm = t_late + Duration::from_millis(500);
        assert!(app::advance_panic_hotkey_arm(&mut armed_until, t_confirm));
        assert!(armed_until.is_none());
    }

    #[test]
    fn panic_chord_ignores_key_auto_repeat_events() {
        let ctrl_alt = egui::Modifiers {
            ctrl: true,
            alt: true,
            ..Default::default()
        };
        let repeat_event = egui::Event::Key {
            key: egui::Key::Backspace,
            physical_key: None,
            pressed: true,
            repeat: true,
            modifiers: ctrl_alt,
        };
        assert!(!app::is_non_repeat_panic_chord(&[repeat_event]));

        let fresh_event = egui::Event::Key {
            key: egui::Key::Backspace,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: ctrl_alt,
        };
        assert!(app::is_non_repeat_panic_chord(&[fresh_event]));
    }

    #[test]
    fn stage3_redteam_extreme_config_auto_clear_and_timestamps_never_overflow() {
        let now = std::time::Instant::now();
        let (clamped, auto_clear_at, expires_at) =
            app::compute_secret_alert_deadlines(now, u64::MAX, true);
        assert_eq!(clamped, 86_400);
        assert!(auto_clear_at.is_some());
        assert!(expires_at >= now);

        let (zero_clamped, no_auto, exp_zero) = app::compute_secret_alert_deadlines(now, 0, false);
        assert_eq!(zero_clamped, 0);
        assert!(no_auto.is_none());
        assert!(exp_zero > now);

        // Extreme i64::MIN / i64::MAX timestamps must never panic on subtraction overflow
        assert_eq!(app::safe_elapsed_secs(i64::MAX, i64::MIN), i64::MAX / 1000);
        assert_eq!(app::safe_elapsed_secs(i64::MIN, i64::MAX), i64::MIN / 1000);
    }

    #[test]
    fn headless_ui_controls_themes_filters_exclusions_posture_and_rtl_render_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut vault = Vault::open_with_raw_key(dir.path(), [0x5Au8; 32]).expect("open vault");
        let ids = demo::populate_demo_vault(&mut vault).expect("populate demo vault");
        let total = vault.entries().len();
        assert!(total >= 5);

        let ctx = egui::Context::default();
        let mut gui =
            ClipAegisApp::new_for_headless_test(&ctx, vault, Some(dir.path().to_path_buf()), false);

        let run_one_frame = |app: &mut ClipAegisApp, raw_input: egui::RawInput| {
            let mut input = raw_input;
            input.screen_rect = Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1360.0, 840.0),
            ));
            let mut out = ctx.run_ui(input, |ui| {
                app.render_frame(ui);
            });
            out.textures_delta.clear();
        };

        // 1. Default Light theme + English Full Vault frame
        assert!(!gui.is_dark_mode());
        assert!(!gui.is_arabic());
        assert_eq!(gui.test_filtered_len(), total);
        run_one_frame(&mut gui, egui::RawInput::default());

        // 2. Toggle Dark theme -> persists in VaultConfig & switches egui::Theme live
        gui.set_dark_mode(&ctx, true);
        assert!(gui.is_dark_mode());
        assert_eq!(ctx.theme(), egui::Theme::Dark);
        run_one_frame(&mut gui, egui::RawInput::default());

        // 3. Toggle Arabic RTL + search normalization
        gui.set_arabic(true);
        assert!(gui.is_arabic());
        gui.test_set_search("اعدادات الامان");
        run_one_frame(&mut gui, egui::RawInput::default());
        assert!(gui.test_filtered_len() >= 2);

        // Esc clears non-empty search first
        let esc_input = egui::RawInput {
            events: vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
            ..Default::default()
        };
        run_one_frame(&mut gui, esc_input);
        assert!(gui.test_search_query().is_empty());
        assert_eq!(gui.test_filtered_len(), total);

        // 4. Verify all 5 filter tabs (`All`, `Pinned`, `Code`, `Links`, `ImagesOcr`)
        for (filter, min_expected) in [
            (demo::ClipFilter::All, 5usize),
            (demo::ClipFilter::Pinned, 2),
            (demo::ClipFilter::Code, 2),
            (demo::ClipFilter::Links, 1),
            (demo::ClipFilter::ImagesOcr, 1),
        ] {
            gui.test_set_filter(filter);
            assert!(
                gui.test_filtered_len() >= min_expected,
                "filter {filter:?} returned fewer than {min_expected} items"
            );
            run_one_frame(&mut gui, egui::RawInput::default());
        }
        gui.test_set_filter(demo::ClipFilter::All);

        // 5. Security Posture Drawer opens, renders cleanly, and closes on Esc
        gui.test_set_posture_drawer(true);
        assert!(gui.test_posture_drawer_open());
        run_one_frame(&mut gui, egui::RawInput::default());
        let esc_drawer = egui::RawInput {
            events: vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
            ..Default::default()
        };
        run_one_frame(&mut gui, esc_drawer);
        assert!(!gui.test_posture_drawer_open());

        // 6. Exclusions Manager modal: add custom app, protect built-ins, remove custom, reset
        let base_exclusions = gui.test_exclusions().len();
        gui.test_set_exclusions_modal(true);
        run_one_frame(&mut gui, egui::RawInput::default());
        gui.test_set_exclusion_input("  SignalDesktop  ");
        gui.test_try_add_exclusion();
        assert_eq!(gui.test_exclusions().len(), base_exclusions + 1);
        assert!(gui.test_exclusions().matches_process("signaldesktop.exe"));
        // Built-in password manager cannot be removed via GUI handler
        gui.test_remove_exclusion("bitwarden.exe");
        assert!(gui.test_exclusions().matches_process("bitwarden.exe"));
        // Custom app removes cleanly
        gui.test_remove_exclusion("signaldesktop.exe");
        assert_eq!(gui.test_exclusions().len(), base_exclusions);
        gui.test_reset_exclusions();
        assert_eq!(gui.test_exclusions().len(), base_exclusions);
        gui.test_set_exclusions_modal(false);

        // 7. Incognito toggle via Ctrl+I shortcut
        assert!(!gui.test_vault().is_incognito());
        let ctrl_i = egui::RawInput {
            events: vec![egui::Event::Key {
                key: egui::Key::I,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::CTRL,
            }],
            ..Default::default()
        };
        run_one_frame(&mut gui, ctrl_i);
        assert!(gui.test_vault().is_incognito());

        // 8. Pin toggle and Delete actions mutate vault cleanly
        let prompt_entry = gui
            .test_vault()
            .get_by_id(&ids.prompt_id)
            .expect("prompt entry")
            .clone();
        assert!(!prompt_entry.pinned);
        gui.execute_clip_action(&prompt_entry, app::ClipAction::TogglePin);
        assert!(
            gui.test_vault()
                .get_by_id(&ids.prompt_id)
                .expect("prompt pinned")
                .pinned
        );
        gui.execute_clip_action(&prompt_entry, app::ClipAction::Delete);
        assert!(gui.test_vault().get_by_id(&ids.prompt_id).is_none());

        // 9. Panic wipe clears all entries AND zeroizes UI buffers (search, exclusion input, alert)
        gui.test_set_search("sensitive-search-term");
        gui.test_set_exclusion_input("draft-app.exe");
        gui.raise_secret_alert(
            "OPENAI_PROJECT_KEY".to_owned(),
            "sk-proj-***".to_owned(),
            "WindowsTerminal.exe".to_owned(),
            77,
            false,
        );
        assert!(gui.test_secret_alert_banner().is_some());
        gui.execute_panic_wipe();
        assert!(gui.test_vault().entries().is_empty());
        assert!(gui.test_search_query().is_empty());
        assert!(gui.test_exclusion_input().is_empty());
        assert!(gui.test_selected_id().is_none());
        assert!(gui.test_secret_alert_banner().is_none());
        assert!(!gui.test_exclusions_modal_open());
        assert!(!gui.test_posture_drawer_open());
    }

    #[test]
    fn headless_popup_hud_renders_cleanly_in_light_and_dark_with_secret_banner() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut vault = Vault::open_with_raw_key(dir.path(), [0x7Bu8; 32]).expect("open vault");
        demo::populate_demo_vault(&mut vault).expect("populate demo vault");

        let ctx = egui::Context::default();
        let mut hud = ClipAegisApp::new_for_headless_test(&ctx, vault, None, true);
        hud.set_incognito_mode(true);
        hud.raise_secret_alert(
            "OpenAI Key".to_owned(),
            "sk-proj-***".to_owned(),
            "WindowsTerminal.exe".to_owned(),
            1,
            false,
        );

        for dark in [false, true] {
            hud.set_dark_mode(&ctx, dark);
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(920.0, 680.0),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                hud.render_frame(ui);
            });
            out.textures_delta.clear();
        }
    }

    #[test]
    fn security_bidi_control_sanitization_secret_masking_and_giant_input_bounds() {
        // 1. BiDi Trojan-Source overrides, NUL, C0/C1 controls, and ANSI CSI/OSC stripped from UI
        let attack = "hello\u{202E}gpj.exe\u{202C}\u{2066}spoof\u{2069}\0\u{0007}\u{009B}31m\x1b[31mred\x1b[0m 👨‍👩‍👧‍👦";
        let preview = app::safe_feed_preview(attack, 120);
        assert!(!preview.contains('\u{202E}'));
        assert!(!preview.contains('\u{202C}'));
        assert!(!preview.contains('\u{2066}'));
        assert!(!preview.contains('\u{2069}'));
        assert!(!preview.contains('\0'));
        assert!(!preview.contains('\u{0007}'));
        assert!(!preview.contains('\u{009B}'));
        assert!(!preview.contains('\x1b'));
        assert!(preview.contains("👨‍👩‍👧‍👦"));

        // bidi_layout_job strips Trojan-Source controls and passes debug_sanity_check()
        let job = i18n::bidi_layout_job(
            attack,
            egui::FontId::proportional(13.0),
            theme::ThemePalette::LIGHT.ink_primary,
            320.0,
            true,
        );
        assert!(!job.text.contains('\u{202E}'));
        assert!(!job.text.contains('\0'));
        assert!(!job.text.contains('\u{009B}'));
        job.debug_sanity_check();

        // 2. Poisoned secret in feed preview (even straddling max_chars) or unmasked alert banner is forcefully masked!
        let fake_oai = ["sk", "-proj-", "A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"].concat();
        let masked_preview = app::safe_feed_preview(&format!("token={fake_oai}"), 120);
        assert!(!masked_preview.contains("A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"));
        assert!(clipaegis_guard::scan_secrets(&masked_preview).is_empty());

        let straddling = format!("{} {fake_oai}", "a".repeat(20));
        let masked_straddle = app::safe_feed_preview(&straddling, 34);
        assert!(!masked_straddle.contains("A9xK2mP"));

        let dir = tempfile::tempdir().expect("tempdir");
        let vault = Vault::open_with_raw_key(dir.path(), [0x8Cu8; 32]).expect("open vault");
        let ctx = egui::Context::default();
        let mut gui = ClipAegisApp::new_for_headless_test(&ctx, vault, None, false);
        gui.raise_secret_alert(
            "OPENAI_PROJECT_KEY".to_owned(),
            fake_oai.clone(),
            "App\u{202E}exe\0".to_owned(),
            9,
            false,
        );
        let banner = gui.test_secret_alert_banner().expect("banner");
        assert_eq!(banner.masked_preview, "[REDACTED]");
        assert!(!banner.source_app.contains('\u{202E}'));
        assert!(!banner.source_app.contains('\0'));
        let dbg_str = format!("{banner:?}");
        assert!(!dbg_str.contains("A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"));

        // 3. Giant 2 MiB clip preview completes fast and stays strictly bounded
        let giant = "A".repeat(2 * 1024 * 1024);
        let bounded = app::safe_feed_preview(&giant, 160);
        assert_eq!(bounded.len(), 163); // 160 'A's + "..."

        // 4. Pinned JSON chip starting with `{` compacts cleanly instead of showing a lone `{`
        let mut vault2 = Vault::open_with_raw_key(dir.path(), [0x8Cu8; 32]).expect("vault2");
        let json_entry = vault2
            .insert_text(
                "{\n  \"mcpServers\": {\n    \"clipaegis\": {}\n  }\n}".to_owned(),
                ClipKind::Code,
                "WindowsTerminal.exe".to_owned(),
                Vec::new(),
                false,
            )
            .expect("insert")
            .expect("entry");
        let json_chip = app::pinned_chip_label(&json_entry, 24);
        assert!(
            json_chip.contains("mcpServers"),
            "pinned JSON chip should compact leading lines instead of lone '{{': got {json_chip:?}"
        );
    }

    #[test]
    #[ignore = "visual proof renderer; run with CLIPAEGIS_VISUAL_PROOF_DIR=<dir> cargo test -p clipaegis-gui render_visual_proof_screenshots -- --ignored --nocapture"]
    fn render_visual_proof_screenshots() {
        use std::collections::HashMap;

        struct SoftTex {
            w: usize,
            h: usize,
            pixels: Vec<[u8; 4]>,
        }

        impl SoftTex {
            fn sample(&self, u: f32, v: f32) -> [f32; 4] {
                if self.w == 0 || self.h == 0 {
                    return [1.0, 1.0, 1.0, 1.0];
                }
                let fx =
                    (u.clamp(0.0, 1.0) * (self.w as f32) - 0.5).clamp(0.0, (self.w - 1) as f32);
                let fy =
                    (v.clamp(0.0, 1.0) * (self.h as f32) - 0.5).clamp(0.0, (self.h - 1) as f32);
                let x0 = fx.floor() as usize;
                let y0 = fy.floor() as usize;
                let x1 = (x0 + 1).min(self.w - 1);
                let y1 = (y0 + 1).min(self.h - 1);
                let tx = fx - x0 as f32;
                let ty = fy - y0 as f32;

                let p00 = self.pixels[y0 * self.w + x0];
                let p10 = self.pixels[y0 * self.w + x1];
                let p01 = self.pixels[y1 * self.w + x0];
                let p11 = self.pixels[y1 * self.w + x1];

                let mut out = [0.0f32; 4];
                for c in 0..4 {
                    let top = f32::from(p00[c]) * (1.0 - tx) + f32::from(p10[c]) * tx;
                    let bot = f32::from(p01[c]) * (1.0 - tx) + f32::from(p11[c]) * tx;
                    out[c] = (top * (1.0 - ty) + bot * ty) / 255.0;
                }
                out
            }
        }

        fn apply_textures(
            store: &mut HashMap<egui::TextureId, SoftTex>,
            delta: &mut egui::TexturesDelta,
        ) {
            for (id, deltas) in &delta.set {
                for img_delta in deltas {
                    let egui::ImageData::Color(ci) = &img_delta.image;
                    let [w, h] = ci.resolution();
                    let src: Vec<[u8; 4]> = ci.pixels().iter().map(|c| c.to_array()).collect();
                    if let Some([ox, oy]) = img_delta.pos {
                        if let Some(existing) = store.get_mut(id) {
                            for row in 0..h {
                                let dy = oy + row;
                                if dy >= existing.h {
                                    break;
                                }
                                for col in 0..w {
                                    let dx = ox + col;
                                    if dx >= existing.w {
                                        break;
                                    }
                                    existing.pixels[dy * existing.w + dx] = src[row * w + col];
                                }
                            }
                        }
                    } else {
                        store.insert(*id, SoftTex { w, h, pixels: src });
                    }
                }
            }
            for id in &delta.free {
                store.remove(id);
            }
            delta.clear();
        }

        fn edge(ax: f32, ay: f32, bx: f32, by: f32, px: f32, py: f32) -> f32 {
            (px - ax) * (by - ay) - (py - ay) * (bx - ax)
        }

        #[allow(clippy::too_many_arguments)]
        fn rasterize_scene(
            out_path: &Path,
            width: u32,
            height: u32,
            dark_mode: bool,
            arabic: bool,
            popup_mode: bool,
            incognito: bool,
            search: &str,
            with_secret_banner: bool,
            open_posture: bool,
            open_exclusions: bool,
        ) {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut vault =
                Vault::open_with_raw_key(dir.path(), [0x42u8; 32]).expect("open demo vault");
            let _ids = demo::populate_demo_vault(&mut vault).expect("populate demo vault");

            let ctx = egui::Context::default();
            theme::configure_fonts(&ctx);
            let mut app = ClipAegisApp::new_for_headless_test(&ctx, vault, None, popup_mode);
            app.set_dark_mode(&ctx, dark_mode);
            app.set_arabic(arabic);
            app.set_incognito_mode(incognito);
            app.test_set_search(search);
            app.test_set_posture_drawer(open_posture);
            app.test_set_exclusions_modal(open_exclusions);
            if with_secret_banner {
                app.raise_secret_alert(
                    "OpenAI Key".to_owned(),
                    "sk-proj-***".to_owned(),
                    "WindowsTerminal.exe".to_owned(),
                    1,
                    false,
                );
            }

            let mut textures: HashMap<egui::TextureId, SoftTex> = HashMap::new();
            let mut final_shapes = Vec::new();
            for frame_idx in 0..5 {
                let input = egui::RawInput {
                    time: Some(frame_idx as f64 * 0.25),
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width as f32, height as f32),
                    )),
                    ..Default::default()
                };
                let mut full_out = ctx.run_ui(input, |ui| {
                    app.render_frame(ui);
                });
                apply_textures(&mut textures, &mut full_out.textures_delta);
                if frame_idx == 4 {
                    final_shapes = full_out.shapes;
                }
            }

            let primitives = ctx.tessellate(final_shapes, 1.0);
            let bg = theme::palette(dark_mode).canvas.to_array();
            let mut fb = vec![
                [
                    f32::from(bg[0]) / 255.0,
                    f32::from(bg[1]) / 255.0,
                    f32::from(bg[2]) / 255.0,
                ];
                (width * height) as usize
            ];

            for clipped in primitives {
                let egui::epaint::Primitive::Mesh(mesh) = clipped.primitive else {
                    continue;
                };
                let Some(tex) = textures.get(&mesh.texture_id) else {
                    continue;
                };
                let clip = clipped.clip_rect;
                let cx0 = clip.min.x.floor().max(0.0) as i32;
                let cy0 = clip.min.y.floor().max(0.0) as i32;
                let cx1 = clip.max.x.ceil().min(width as f32) as i32;
                let cy1 = clip.max.y.ceil().min(height as f32) as i32;
                if cx0 >= cx1 || cy0 >= cy1 {
                    continue;
                }

                for tri in mesh.indices.as_chunks::<3>().0 {
                    let v0 = mesh.vertices[tri[0] as usize];
                    let v1 = mesh.vertices[tri[1] as usize];
                    let v2 = mesh.vertices[tri[2] as usize];

                    let min_x = v0.pos.x.min(v1.pos.x).min(v2.pos.x).floor() as i32;
                    let max_x = v0.pos.x.max(v1.pos.x).max(v2.pos.x).ceil() as i32;
                    let min_y = v0.pos.y.min(v1.pos.y).min(v2.pos.y).floor() as i32;
                    let max_y = v0.pos.y.max(v1.pos.y).max(v2.pos.y).ceil() as i32;

                    let x0 = min_x.max(cx0);
                    let x1 = max_x.min(cx1 - 1);
                    let y0 = min_y.max(cy0);
                    let y1 = max_y.min(cy1 - 1);
                    if x0 > x1 || y0 > y1 {
                        continue;
                    }

                    let area = edge(v0.pos.x, v0.pos.y, v1.pos.x, v1.pos.y, v2.pos.x, v2.pos.y);
                    if area.abs() < 1e-5 {
                        continue;
                    }
                    let inv_area = 1.0 / area;

                    let c0 = v0.color.to_array();
                    let c1 = v1.color.to_array();
                    let c2 = v2.color.to_array();
                    let vc0 = [
                        f32::from(c0[0]) / 255.0,
                        f32::from(c0[1]) / 255.0,
                        f32::from(c0[2]) / 255.0,
                        f32::from(c0[3]) / 255.0,
                    ];
                    let vc1 = [
                        f32::from(c1[0]) / 255.0,
                        f32::from(c1[1]) / 255.0,
                        f32::from(c1[2]) / 255.0,
                        f32::from(c1[3]) / 255.0,
                    ];
                    let vc2 = [
                        f32::from(c2[0]) / 255.0,
                        f32::from(c2[1]) / 255.0,
                        f32::from(c2[2]) / 255.0,
                        f32::from(c2[3]) / 255.0,
                    ];

                    for py in y0..=y1 {
                        let sy = py as f32 + 0.5;
                        for px in x0..=x1 {
                            let sx = px as f32 + 0.5;
                            let w0 =
                                edge(v1.pos.x, v1.pos.y, v2.pos.x, v2.pos.y, sx, sy) * inv_area;
                            let w1 =
                                edge(v2.pos.x, v2.pos.y, v0.pos.x, v0.pos.y, sx, sy) * inv_area;
                            let w2 = 1.0 - w0 - w1;
                            if w0 < -1e-4 || w1 < -1e-4 || w2 < -1e-4 {
                                continue;
                            }

                            let u = w0 * v0.uv.x + w1 * v1.uv.x + w2 * v2.uv.x;
                            let v = w0 * v0.uv.y + w1 * v1.uv.y + w2 * v2.uv.y;
                            let t = tex.sample(u, v);

                            let vr = w0 * vc0[0] + w1 * vc1[0] + w2 * vc2[0];
                            let vg = w0 * vc0[1] + w1 * vc1[1] + w2 * vc2[1];
                            let vb = w0 * vc0[2] + w1 * vc1[2] + w2 * vc2[2];
                            let va = w0 * vc0[3] + w1 * vc1[3] + w2 * vc2[3];

                            let sr = vr * t[0];
                            let sg = vg * t[1];
                            let sb = vb * t[2];
                            let sa = (va * t[3]).clamp(0.0, 1.0);

                            let dst = &mut fb[(py as u32 * width + px as u32) as usize];
                            let inv_a = 1.0 - sa;
                            dst[0] = (sr + dst[0] * inv_a).clamp(0.0, 1.0);
                            dst[1] = (sg + dst[1] * inv_a).clamp(0.0, 1.0);
                            dst[2] = (sb + dst[2] * inv_a).clamp(0.0, 1.0);
                        }
                    }
                }
            }

            let mut rgba = Vec::with_capacity((width * height * 4) as usize);
            for px in fb {
                rgba.push((px[0] * 255.0).round() as u8);
                rgba.push((px[1] * 255.0).round() as u8);
                rgba.push((px[2] * 255.0).round() as u8);
                rgba.push(255);
            }
            let img = image::RgbaImage::from_raw(width, height, rgba).expect("rgba image");
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent).expect("create screenshot dir");
            }
            img.save(out_path).expect("save visual proof png");
        }

        let out_dir = PathBuf::from(
            std::env::var("CLIPAEGIS_VISUAL_PROOF_DIR")
                .unwrap_or_else(|_| "/tmp/clipaegis-proof".to_owned()),
        );
        // 1. Direct before/after comparison: Quick-Paste HUD (Light default, incognito + secret alert)
        rasterize_scene(
            &out_dir.join("after.png"),
            1360,
            840,
            false,
            false,
            true,
            true,
            "",
            true,
            false,
            false,
        );
        // 2. Dark mode proof: Quick-Paste HUD (Neutral Graphite Dark)
        rasterize_scene(
            &out_dir.join("after-dark.png"),
            1360,
            840,
            true,
            false,
            true,
            true,
            "",
            true,
            false,
            false,
        );
        // 3. Arabic RTL Full Vault proof (Light theme + normalized Arabic search)
        rasterize_scene(
            &out_dir.join("after-rtl.png"),
            1360,
            840,
            false,
            true,
            false,
            false,
            "اعدادات الامان",
            true,
            false,
            false,
        );
        // 4. Additional inspection shots (Full Vault Light + Posture Drawer)
        if let Ok(inspect_dir) = std::env::var("CLIPAEGIS_INSPECT_DIR") {
            let idir = PathBuf::from(inspect_dir);
            rasterize_scene(
                &idir.join("full-light.png"),
                1360,
                840,
                false,
                false,
                false,
                false,
                "",
                true,
                false,
                false,
            );
            rasterize_scene(
                &idir.join("full-dark-posture.png"),
                1360,
                840,
                true,
                false,
                false,
                false,
                "",
                false,
                true,
                false,
            );
            rasterize_scene(
                &idir.join("exclusions-modal.png"),
                1360,
                840,
                false,
                false,
                false,
                false,
                "",
                false,
                false,
                true,
            );
        }
    }
}
