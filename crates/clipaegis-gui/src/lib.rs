mod app;
mod demo;
mod exclusions;
mod i18n;
mod icons;
mod theme;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use clipaegis_crypto::Vault;

use crate::app::{CaptureResultSlot, ClipAegisApp};
use crate::demo::{populate_demo_vault, DemoCaptureController, DEMO_SCENES};

/// Launches the live ClipAegis desktop vault GUI (or compact `Alt+V` HUD when `popup_mode = true`).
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

/// Captures 5 deterministic showcase screenshots (`01-vault-overview-en.png` .. `05-quick-popup-incognito.png`)
/// inside an isolated temporary vault without registering global hotkeys or OS clipboard listeners.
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
    fn theme_visuals_harden_both_dark_and_light_modes() {
        let ctx = egui::Context::default();
        theme::configure_visuals(&ctx);

        let dark_style = ctx.style_of(egui::Theme::Dark);
        let light_style = ctx.style_of(egui::Theme::Light);

        assert!(dark_style.visuals.dark_mode);
        assert!(light_style.visuals.dark_mode);
        assert_eq!(dark_style.visuals.panel_fill, theme::BG_OBSIDIAN);
        assert_eq!(light_style.visuals.panel_fill, theme::BG_OBSIDIAN);
        assert_eq!(dark_style.visuals.window_fill, theme::SURFACE_SLATE);
        assert_eq!(light_style.visuals.window_fill, theme::SURFACE_SLATE);
    }

    #[test]
    fn bidi_layout_job_isolates_arabic_and_ascii_runs() {
        let sample = "إعدادات الأمان AES-256-GCM و 14 حجب";
        // RTL mode reverses visual run order per line while keeping Latin/digit runs LTR
        // and isolating inter-run whitespace cleanly so harfrust shapes each script accurately.
        let rtl_job = i18n::bidi_layout_job(
            sample,
            egui::FontId::proportional(14.0),
            theme::TEXT_PRIMARY,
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
            theme::TEXT_PRIMARY,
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
        assert!(fonts_dir.ends_with("Fonts"));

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
            theme::TEXT_PRIMARY,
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
}
