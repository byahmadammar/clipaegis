use std::collections::{HashMap, HashSet};
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use chrono::Utc;
use clipaegis_crypto::{ClipEntry, ClipKind, Vault};
use clipaegis_guard::{
    clean_tracking_urls, detector_catalog, inspect_clipboard_text, sanitize_and_redact,
    scan_secrets, search_score, FirewallDecision,
};
use clipaegis_win::{
    clear_clipboard_now, current_external_foreground_hwnd,
    read_clipboard_text_for_paste_with_exclusions, read_current_clipboard_with_exclusions,
    restore_focus_and_autopaste, run_offline_ocr_rgba, schedule_secret_auto_clear,
    start_listener_thread, write_clipboard_text, ClipboardSnapshot, HotkeyAction, ListenerHandle,
    WinEvent,
};
use egui::{
    Align, Button, Color32, ColorImage, CornerRadius, FontId, Frame, Id, Key, Layout, Margin,
    Modifiers, RichText, ScrollArea, Sense, Stroke, StrokeKind, TextEdit, TextureHandle,
    TextureOptions, Ui, Vec2, ViewportCommand,
};
use zeroize::Zeroize;

use crate::demo::{demo_secret_banner, ClipFilter, DemoCaptureController, SecretShieldBanner};
use crate::exclusions::{is_builtin_excluded_process, ExclusionError, ExclusionList};
use crate::i18n::{self, bidi_layout_job, contains_arabic};
use crate::icons;
use crate::theme::{self, *};

const PINNED_STRIP_MAX: usize = 6;

/// Shared output sink for `capture_demo_screenshots` so `eframe::run_native` can return saved paths.
#[derive(Debug, Default)]
pub struct CaptureResultSlot {
    pub paths: Vec<PathBuf>,
    pub error: Option<String>,
}

struct ActiveSecretAlert {
    banner: SecretShieldBanner,
    auto_clear_at: Option<Instant>,
    expires_at: Option<Instant>,
}

struct ToastNotice {
    message: String,
    accent: Color32,
    expires_at: Instant,
}

#[derive(Debug, Clone, Copy)]
enum ClipAction {
    AutoPaste,
    PasteClean,
    PasteRedacted,
    TogglePin,
    CopyOcr,
    Delete,
}

/// Layered `Esc` key outcome resolved in priority order:
/// modal -> non-empty search -> HUD hide / search blur -> no-op.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EscapeAction {
    CloseModal,
    ClearSearch,
    BlurSearch,
    HideHud,
    NoOp,
}

fn search_input_id() -> Id {
    Id::unique("aegis_search_input")
}

struct CachedInspectorDiff {
    entry_id: String,
    sha256_hex: String,
    cleaned: String,
    redacted: String,
    secret_hits_count: usize,
}

impl Drop for CachedInspectorDiff {
    fn drop(&mut self) {
        self.entry_id.zeroize();
        self.sha256_hex.zeroize();
        self.cleaned.zeroize();
        self.redacted.zeroize();
    }
}

pub struct ClipAegisApp {
    vault: Vault,
    data_dir: Option<PathBuf>,
    exclusions: ExclusionList,
    exclusions_modal_open: bool,
    exclusion_input: String,
    exclusion_error: Option<ExclusionError>,
    popup_mode: bool,
    filter: ClipFilter,
    search_query: String,
    focus_search_requested: bool,
    scroll_to_selected: bool,
    selected_id: Option<String>,
    panic_armed_until: Option<Instant>,
    secret_alert: Option<ActiveSecretAlert>,
    toast: Option<ToastNotice>,
    textures: HashMap<String, TextureHandle>,
    failed_textures: HashSet<String>,
    scrubbable_cache: HashMap<String, (String, bool)>,
    inspector_cache: Option<CachedInspectorDiff>,
    listener_rx: Option<Receiver<WinEvent>>,
    _listener_handle: Option<ListenerHandle>,
    last_external_hwnd: Option<isize>,
    capture: Option<DemoCaptureController>,
    capture_slot: Option<Arc<Mutex<CaptureResultSlot>>>,
}

impl Drop for ClipAegisApp {
    fn drop(&mut self) {
        self.search_query.zeroize();
        self.exclusion_input.zeroize();
        self.inspector_cache = None;
        self.scrubbable_cache.clear();
        self.textures.clear();
        self.failed_textures.clear();
    }
}

impl ClipAegisApp {
    pub fn new_live(
        cc: &eframe::CreationContext<'_>,
        vault: Vault,
        data_dir: PathBuf,
        popup_mode: bool,
    ) -> Self {
        theme::configure_fonts(&cc.egui_ctx);
        theme::configure_visuals(&cc.egui_ctx);

        let exclusions = ExclusionList::load_from_dir(&data_dir);
        let selected_id = vault.entries().first().map(|e| e.id.clone());
        let (listener_rx, listener_handle) = match start_listener_thread() {
            Ok((rx, handle)) => (Some(rx), Some(handle)),
            Err(_) => (None, None),
        };

        Self {
            vault,
            data_dir: Some(data_dir),
            exclusions,
            exclusions_modal_open: false,
            exclusion_input: String::new(),
            exclusion_error: None,
            popup_mode,
            filter: ClipFilter::All,
            search_query: String::new(),
            focus_search_requested: popup_mode,
            scroll_to_selected: false,
            selected_id,
            panic_armed_until: None,
            secret_alert: None,
            toast: None,
            textures: HashMap::new(),
            failed_textures: HashSet::new(),
            scrubbable_cache: HashMap::new(),
            inspector_cache: None,
            listener_rx,
            _listener_handle: listener_handle,
            last_external_hwnd: current_external_foreground_hwnd(),
            capture: None,
            capture_slot: None,
        }
    }

    pub fn new_demo_capture(
        cc: &eframe::CreationContext<'_>,
        vault: Vault,
        controller: DemoCaptureController,
        result_slot: Arc<Mutex<CaptureResultSlot>>,
    ) -> Self {
        theme::configure_fonts(&cc.egui_ctx);
        theme::configure_visuals(&cc.egui_ctx);

        let selected_id = vault.entries().first().map(|e| e.id.clone());

        Self {
            vault,
            data_dir: None,
            exclusions: ExclusionList::default_list(),
            exclusions_modal_open: false,
            exclusion_input: String::new(),
            exclusion_error: None,
            popup_mode: false,
            filter: ClipFilter::All,
            search_query: String::new(),
            focus_search_requested: false,
            scroll_to_selected: false,
            selected_id,
            panic_armed_until: None,
            secret_alert: Some(ActiveSecretAlert {
                banner: demo_secret_banner(),
                auto_clear_at: None,
                expires_at: None,
            }),
            toast: None,
            textures: HashMap::new(),
            failed_textures: HashSet::new(),
            scrubbable_cache: HashMap::new(),
            inspector_cache: None,
            listener_rx: None,
            _listener_handle: None,
            last_external_hwnd: None,
            capture: Some(controller),
            capture_slot: Some(result_slot),
        }
    }

    fn is_arabic(&self) -> bool {
        self.vault.config().language_ar
    }

    fn set_arabic(&mut self, ar: bool) {
        let mut cfg = self.vault.config().clone();
        cfg.language_ar = ar;
        let _ = self.vault.update_config(cfg);
    }

    fn persist_exclusions(&mut self) {
        if let Some(dir) = &self.data_dir {
            if let Err(err) = self.exclusions.save_to_dir(dir) {
                self.show_toast(err, ACCENT_CRIMSON);
            }
        }
    }

    fn try_add_excluded_process(&mut self) {
        let raw = self.exclusion_input.clone();
        match self.exclusions.add(&raw) {
            Ok(added) => {
                self.exclusion_input.clear();
                self.exclusion_error = None;
                self.persist_exclusions();
                let msg = if self.is_arabic() {
                    format!("تمت إضافة {added} إلى قائمة الاستبعاد")
                } else {
                    format!("Added {added} to excluded processes")
                };
                self.show_toast(msg, ACCENT_EMERALD);
            }
            Err(err) => {
                self.exclusion_error = Some(err);
            }
        }
    }

    fn remove_excluded_process(&mut self, name: &str) {
        if self.exclusions.remove(name) {
            self.exclusion_error = None;
            self.persist_exclusions();
        }
    }

    fn reset_excluded_defaults(&mut self) {
        self.exclusions.reset_defaults();
        self.exclusion_error = None;
        self.persist_exclusions();
        let msg = if self.is_arabic() {
            "تمت استعادة قائمة مديري كلمات المرور الافتراضية".to_owned()
        } else {
            "Restored default password-manager exclusions".to_owned()
        };
        self.show_toast(msg, ACCENT_CYAN);
    }

    fn filtered_entries(&self) -> Vec<ClipEntry> {
        let mut scored: Vec<(i64, usize, ClipEntry)> = self
            .vault
            .entries()
            .iter()
            .enumerate()
            .filter(|(_, e)| match self.filter {
                ClipFilter::All => true,
                ClipFilter::Pinned => e.pinned,
                ClipFilter::Code => e.kind == ClipKind::Code,
                ClipFilter::Links => e.kind == ClipKind::Link,
                ClipFilter::ImagesOcr => e.kind == ClipKind::ImageOcr,
            })
            .filter_map(|(idx, e)| {
                if self.search_query.trim().is_empty() {
                    Some((1000, idx, e.clone()))
                } else {
                    let haystack = format!(
                        "{} {} {} {}",
                        e.text,
                        e.ocr_text.as_deref().unwrap_or(""),
                        e.source_app,
                        e.tags.join(" ")
                    );
                    search_score(&self.search_query, &haystack).map(|s| (s, idx, e.clone()))
                }
            })
            .collect();

        if !self.search_query.trim().is_empty() {
            scored.sort_by_key(|a| (std::cmp::Reverse(a.0), a.1));
        }

        scored.into_iter().map(|(_, _, e)| e).collect()
    }

    fn filter_counts(&self) -> (usize, usize, usize, usize, usize) {
        let entries = self.vault.entries();
        let all = entries.len();
        let pinned = entries.iter().filter(|e| e.pinned).count();
        let code = entries.iter().filter(|e| e.kind == ClipKind::Code).count();
        let links = entries.iter().filter(|e| e.kind == ClipKind::Link).count();
        let ocr = entries
            .iter()
            .filter(|e| e.kind == ClipKind::ImageOcr)
            .count();
        (all, pinned, code, links, ocr)
    }

    fn poll_background_events(&mut self, ctx: &egui::Context) {
        if self.capture.is_some() {
            return;
        }

        // Track last external foreground window when ClipAegis is not focused
        let is_focused = ctx.input(|i| i.viewport().focused).unwrap_or(true);
        if !is_focused {
            self.last_external_hwnd =
                current_external_foreground_hwnd().or(self.last_external_hwnd);
        }

        // Expire transient armed states and notices
        let now = Instant::now();
        if self.panic_armed_until.is_some_and(|until| now >= until) {
            self.panic_armed_until = None;
        }
        if self
            .secret_alert
            .as_ref()
            .and_then(|alert| alert.expires_at)
            .is_some_and(|exp| now >= exp)
        {
            self.secret_alert = None;
        }
        if self
            .toast
            .as_ref()
            .is_some_and(|toast| now >= toast.expires_at)
        {
            self.toast = None;
        }

        let mut pending = Vec::new();
        if let Some(rx) = &self.listener_rx {
            while let Ok(ev) = rx.try_recv() {
                pending.push(ev);
            }
        }

        for ev in pending {
            match ev {
                WinEvent::ClipboardUpdated => self.handle_clipboard_update(),
                WinEvent::Hotkey(HotkeyAction::TogglePopup) => {
                    if let Some(hwnd) = current_external_foreground_hwnd() {
                        self.last_external_hwnd = Some(hwnd);
                    }
                    self.focus_search_requested = true;
                    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(ViewportCommand::Focus);
                }
                WinEvent::Hotkey(HotkeyAction::PasteRedacted) => {
                    self.handle_hotkey_paste_redacted();
                }
                WinEvent::Hotkey(HotkeyAction::PanicWipe) => {
                    self.handle_panic_hotkey_press();
                }
            }
        }

        ctx.request_repaint_after(Duration::from_millis(200));
    }

    fn raise_secret_alert(
        &mut self,
        rule_name: String,
        masked_preview: String,
        source_app: String,
        seq_no: u32,
        auto_clear_clipboard: bool,
    ) {
        let _ = self.vault.record_blocked_secret();
        let clear_secs = self.vault.config().auto_clear_secrets_secs;
        let active_auto_clear = auto_clear_clipboard && clear_secs > 0;
        let now = Instant::now();
        let (clamped_secs, auto_clear_at, expires_at) =
            compute_secret_alert_deadlines(now, clear_secs, active_auto_clear);
        if active_auto_clear {
            schedule_secret_auto_clear(seq_no, clamped_secs);
        }
        self.secret_alert = Some(ActiveSecretAlert {
            banner: SecretShieldBanner {
                rule_name,
                masked_preview,
                source_app,
                remaining_secs: clamped_secs,
            },
            auto_clear_at,
            expires_at: Some(expires_at),
        });
    }

    fn handle_clipboard_update(&mut self) {
        if self.vault.is_incognito() {
            return;
        }

        let snapshot = match read_current_clipboard_with_exclusions(|app| {
            self.exclusions.matches_process(app)
        }) {
            Ok(s) => s,
            Err(_) => return,
        };

        match snapshot {
            ClipboardSnapshot::IgnoredSelfWrite | ClipboardSnapshot::EmptyOrUnsupported => {}
            ClipboardSnapshot::ExcludedByFormat { reason } => {
                let msg = if self.is_arabic() {
                    format!("تم استبعاد عنصر مدير كلمات المرور ({reason}) | 0 كتابة على القرص")
                } else {
                    format!("Excluded password-manager item ({reason}) | 0 Disk Writes")
                };
                self.show_toast(msg, ACCENT_EMERALD);
            }
            ClipboardSnapshot::Text {
                mut text,
                source_app,
                seq_no,
                exclude_monitor,
                can_include_history,
                can_upload_cloud,
            } => {
                if source_app
                    .as_deref()
                    .is_some_and(|app| self.exclusions.matches_process(app))
                {
                    text.zeroize();
                    let app_name = source_app.as_deref().unwrap_or("Windows");
                    let msg = if self.is_arabic() {
                        format!("تم استبعاد التطبيق ({app_name}) | 0 كتابة على القرص")
                    } else {
                        format!("Excluded app ({app_name}) | 0 Disk Writes")
                    };
                    self.show_toast(msg, ACCENT_EMERALD);
                    return;
                }

                let source = source_app.unwrap_or_else(|| "Windows".to_owned());
                match inspect_clipboard_text(
                    &text,
                    Some(&source),
                    exclude_monitor,
                    can_include_history,
                    can_upload_cloud,
                ) {
                    FirewallDecision::BlockExcludedSource { reason } => {
                        let mut blocked_text = text;
                        blocked_text.zeroize();
                        let msg = if self.is_arabic() {
                            format!("مصدر مستبعد ({reason}) | 0 كتابة على القرص")
                        } else {
                            format!("Excluded source ({reason}) | 0 Disk Writes")
                        };
                        self.show_toast(msg, ACCENT_EMERALD);
                    }
                    FirewallDecision::BlockSecret {
                        matches,
                        auto_clear_clipboard,
                    } => {
                        // NEVER persist secrets to disk (0 disk writes for secret payload)
                        // and immediately zeroize the rejected secret buffer in RAM.
                        let mut blocked_text = text;
                        blocked_text.zeroize();
                        let (rule_name, preview) = matches.first().map_or_else(
                            || ("Sensitive Secret".to_owned(), "***".to_owned()),
                            |m| (m.rule_id.clone(), m.masked_preview.clone()),
                        );
                        self.raise_secret_alert(
                            rule_name,
                            preview,
                            source,
                            seq_no,
                            auto_clear_clipboard,
                        );
                    }
                    FirewallDecision::Allow { detected_kind_hint } => {
                        let kind = ClipKind::from_hint(detected_kind_hint);
                        match self
                            .vault
                            .insert_text(text, kind, source, Vec::new(), false)
                        {
                            Ok(Some(entry)) => {
                                self.selected_id = Some(entry.id.clone());
                                self.prune_entry_caches();
                            }
                            Ok(None) => {}
                            Err(err) => self
                                .show_toast(format!("Vault save blocked: {err}"), ACCENT_CRIMSON),
                        }
                    }
                }
            }
            ClipboardSnapshot::ImageRgba {
                width,
                height,
                mut rgba,
                mut png_bytes,
                source_app,
                seq_no,
            } => {
                if source_app
                    .as_deref()
                    .is_some_and(|app| self.exclusions.matches_process(app))
                {
                    rgba.zeroize();
                    png_bytes.zeroize();
                    let app_name = source_app.as_deref().unwrap_or("Windows");
                    let msg = if self.is_arabic() {
                        format!("تم استبعاد التطبيق ({app_name}) | 0 كتابة على القرص")
                    } else {
                        format!("Excluded app ({app_name}) | 0 Disk Writes")
                    };
                    self.show_toast(msg, ACCENT_EMERALD);
                    return;
                }

                let source = source_app.unwrap_or_else(|| "SnippingTool.exe".to_owned());
                let mut ocr = run_offline_ocr_rgba(width, height, &rgba, self.is_arabic());
                rgba.zeroize();
                let secret_hits = scan_secrets(&ocr.text);
                if !secret_hits.is_empty() {
                    ocr.text.zeroize();
                    png_bytes.zeroize();
                    let first = &secret_hits[0];
                    self.raise_secret_alert(
                        format!("OCR {}", first.rule_id),
                        first.masked_preview.clone(),
                        source,
                        seq_no,
                        true,
                    );
                    return;
                }

                let ocr_text = if ocr.text.trim().is_empty() {
                    ocr.fallback_note
                        .unwrap_or_else(|| format!("Encrypted screenshot ({width}x{height} px)"))
                } else {
                    ocr.text
                };

                match self.vault.insert_image_ocr(
                    &png_bytes,
                    (width, height),
                    ocr_text,
                    source,
                    vec!["ocr".to_owned()],
                ) {
                    Ok(Some(entry)) => {
                        self.selected_id = Some(entry.id.clone());
                        self.prune_entry_caches();
                    }
                    Ok(None) => {}
                    Err(err) => {
                        self.show_toast(format!("Vault save blocked: {err}"), ACCENT_CRIMSON);
                    }
                }
                png_bytes.zeroize();
            }
        }
    }

    fn handle_hotkey_paste_redacted(&mut self) {
        let ar = self.is_arabic();
        match read_clipboard_text_for_paste_with_exclusions(|app| {
            self.exclusions.matches_process(app)
        }) {
            Ok(Some(mut raw)) if !raw.is_empty() => {
                let mut redacted = sanitize_and_redact(&raw);
                raw.zeroize();
                if !scan_secrets(&redacted).is_empty() {
                    redacted.zeroize();
                    let msg = if ar {
                        "تم إيقاف اللصق لحماية أسرار لم يتم تنقيحها بالكامل".to_owned()
                    } else {
                        "Redacted auto-paste aborted fail-closed: residual secret detected"
                            .to_owned()
                    };
                    self.show_toast(msg, ACCENT_CRIMSON);
                    return;
                }
                let target = self.last_external_hwnd;
                match restore_focus_and_autopaste(target, &redacted) {
                    Ok(dur) => {
                        let msg = if ar {
                            format!("تم اللصق المنقّح خلال {} ms", dur.as_millis())
                        } else {
                            format!("Redacted auto-paste completed in {} ms", dur.as_millis())
                        };
                        self.show_toast(msg, ACCENT_EMERALD);
                    }
                    Err(err) => self.show_toast(format!("Auto-paste error: {err}"), ACCENT_CRIMSON),
                }
            }
            Ok(_) => {
                let msg = if ar {
                    "لا يوجد نص مؤهل للتنقيح في الحافظة حالياً".to_owned()
                } else {
                    "Clipboard has no redaction-eligible text (empty, image, or excluded source)"
                        .to_owned()
                };
                self.show_toast(msg, ACCENT_AMBER);
            }
            Err(err) => self.show_toast(format!("Clipboard read failed: {err}"), ACCENT_CRIMSON),
        }
    }

    /// Double-press confirmation guard for `Ctrl+Alt+Backspace` (both global and in-window)
    /// so European/international `AltGr+Backspace` chords never trigger an accidental wipe.
    fn handle_panic_hotkey_press(&mut self) {
        let now = Instant::now();
        if advance_panic_hotkey_arm(&mut self.panic_armed_until, now) {
            self.execute_panic_wipe();
        } else {
            let msg = if self.is_arabic() {
                "اضغط Ctrl+Alt+Backspace مرة أخرى خلال ثانيتين للمسح الطارئ".to_owned()
            } else {
                "Press Ctrl+Alt+Backspace again within 2 s to WIPE".to_owned()
            };
            self.show_toast(msg, ACCENT_CRIMSON);
        }
    }

    fn execute_panic_wipe(&mut self) {
        self.panic_armed_until = None;
        let ar = self.is_arabic();
        match self.vault.panic_wipe() {
            Ok(dur) => {
                let _ = clear_clipboard_now();
                self.textures.clear();
                self.failed_textures.clear();
                self.scrubbable_cache.clear();
                self.inspector_cache = None;
                self.search_query.zeroize();
                self.search_query.clear();
                self.selected_id = None;
                self.secret_alert = None;
                let ms = dur.as_secs_f64() * 1000.0;
                let msg = if ar {
                    format!("اكتمل المسح الطارئ خلال {ms:.2} ms | تم إتلاف المفتاح والخزنة")
                } else {
                    format!("Panic Wipe completed in {ms:.2} ms | Key & Vault destroyed")
                };
                self.show_toast(msg, ACCENT_CRIMSON);
            }
            Err(err) => self.show_toast(format!("Panic Wipe failed: {err}"), ACCENT_CRIMSON),
        }
    }

    fn show_toast(&mut self, message: String, accent: Color32) {
        self.toast = Some(ToastNotice {
            message,
            accent,
            expires_at: Instant::now() + Duration::from_secs(4),
        });
    }

    fn execute_clip_action(&mut self, entry: &ClipEntry, action: ClipAction) {
        let ar = self.is_arabic();
        match action {
            ClipAction::AutoPaste => {
                let text = entry.text.clone();
                match restore_focus_and_autopaste(self.last_external_hwnd, &text) {
                    Ok(d) => {
                        let msg = if ar {
                            format!("تم اللصق خلال {} ms", d.as_millis())
                        } else {
                            format!("Pasted in {} ms", d.as_millis())
                        };
                        self.show_toast(msg, ACCENT_CYAN);
                    }
                    Err(e) => self.show_toast(format!("Paste failed: {e}"), ACCENT_CRIMSON),
                }
            }
            ClipAction::PasteClean => {
                let cleaned = clean_tracking_urls(&entry.text);
                match restore_focus_and_autopaste(self.last_external_hwnd, &cleaned) {
                    Ok(d) => {
                        let msg = if ar {
                            format!("تم لصق الرابط النظيف خلال {} ms", d.as_millis())
                        } else {
                            format!("Clean URL pasted in {} ms", d.as_millis())
                        };
                        self.show_toast(msg, ACCENT_EMERALD);
                    }
                    Err(e) => self.show_toast(format!("Paste clean failed: {e}"), ACCENT_CRIMSON),
                }
            }
            ClipAction::PasteRedacted => {
                let mut redacted = sanitize_and_redact(&entry.text);
                if !scan_secrets(&redacted).is_empty() {
                    redacted.zeroize();
                    let msg = if ar {
                        "تم إيقاف اللصق لحماية أسرار لم يتم تنقيحها بالكامل".to_owned()
                    } else {
                        "Paste redacted aborted fail-closed: residual secret detected".to_owned()
                    };
                    self.show_toast(msg, ACCENT_CRIMSON);
                    return;
                }
                match restore_focus_and_autopaste(self.last_external_hwnd, &redacted) {
                    Ok(d) => {
                        let msg = if ar {
                            format!("تم اللصق المنقّح خلال {} ms", d.as_millis())
                        } else {
                            format!("AI-Safe Redacted pasted in {} ms", d.as_millis())
                        };
                        self.show_toast(msg, ACCENT_EMERALD);
                    }
                    Err(e) => {
                        self.show_toast(format!("Paste redacted failed: {e}"), ACCENT_CRIMSON);
                    }
                }
            }
            ClipAction::TogglePin => {
                if let Ok(pinned) = self.vault.toggle_pin(&entry.id) {
                    let msg = match (ar, pinned) {
                        (true, true) => "تم تثبيت العنصر (محمي من الحذف التلقائي)".to_owned(),
                        (true, false) => "تم إلغاء التثبيت".to_owned(),
                        (false, true) => "Clip pinned (protected from eviction)".to_owned(),
                        (false, false) => "Clip unpinned".to_owned(),
                    };
                    self.show_toast(msg, ACCENT_CYAN);
                }
            }
            ClipAction::CopyOcr => {
                let ocr_text = entry.ocr_text.clone().unwrap_or_else(|| entry.text.clone());
                match write_clipboard_text(&ocr_text, true, false) {
                    Ok(_) => {
                        let msg = if ar {
                            "تم نسخ النص المستخرج من الصورة".to_owned()
                        } else {
                            "Copied extracted OCR text".to_owned()
                        };
                        self.show_toast(msg, ACCENT_VIOLET);
                    }
                    Err(e) => self.show_toast(format!("Copy OCR failed: {e}"), ACCENT_CRIMSON),
                }
            }
            ClipAction::Delete => {
                self.textures.remove(&entry.id);
                self.failed_textures.remove(&entry.id);
                self.scrubbable_cache.remove(&entry.id);
                if self
                    .inspector_cache
                    .as_ref()
                    .is_some_and(|c| c.entry_id == entry.id)
                {
                    self.inspector_cache = None;
                }
                if self.vault.delete_entry(&entry.id).unwrap_or(false) {
                    self.selected_id = self.vault.entries().first().map(|e| e.id.clone());
                    let msg = if ar {
                        "تم حذف العنصر نهائياً من الخزنة".to_owned()
                    } else {
                        "Clip permanently removed from vault".to_owned()
                    };
                    self.show_toast(msg, ACCENT_AMBER);
                }
            }
        }
    }

    fn handle_keyboard_shortcuts(&mut self, ctx: &egui::Context, filtered: &[ClipEntry]) {
        if self.capture.is_some() {
            return;
        }

        // Safety panic chord always stays active even if a modal is open
        let ctrl_alt_bksp = ctx.input(|i| is_non_repeat_panic_chord(&i.events));
        if ctrl_alt_bksp {
            self.handle_panic_hotkey_press();
            return;
        }

        let search_id = search_input_id();
        let search_focused = ctx.memory(|m| m.has_focus(search_id));

        // Layered Esc handling: Close modal -> Clear search -> Hide HUD / Blur search
        if ctx.input(|i| !i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift)
            && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape))
        {
            match resolve_escape_action(
                self.exclusions_modal_open,
                !self.search_query.is_empty(),
                search_focused,
                self.popup_mode,
            ) {
                EscapeAction::CloseModal => {
                    self.exclusions_modal_open = false;
                    self.exclusion_error = None;
                }
                EscapeAction::ClearSearch => {
                    self.search_query.clear();
                }
                EscapeAction::BlurSearch => {
                    ctx.memory_mut(|m| m.surrender_focus(search_id));
                }
                EscapeAction::HideHud => {
                    ctx.memory_mut(|m| m.surrender_focus(search_id));
                    ctx.send_viewport_cmd(ViewportCommand::Visible(false));
                }
                EscapeAction::NoOp => {}
            }
            return;
        }

        // Do not let vault shortcuts fire behind an open modal
        if self.exclusions_modal_open {
            return;
        }

        // Ctrl+F focuses the vault search box
        if ctx.input(|i| i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift)
            && ctx.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::F))
        {
            ctx.memory_mut(|m| m.request_focus(search_id));
            return;
        }

        // Tab toggles focus between search input and keyboard-only list navigation (1..9 / P / Del)
        if ctx.input(|i| !i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift)
            && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Tab))
        {
            if search_focused {
                ctx.memory_mut(|m| m.surrender_focus(search_id));
            } else {
                ctx.memory_mut(|m| m.request_focus(search_id));
            }
            return;
        }

        // Ctrl+I toggles Incognito Pause mode
        if ctx.input(|i| i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift)
            && ctx.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::I))
        {
            let next = !self.vault.is_incognito();
            let _ = self.vault.set_incognito(next);
            return;
        }

        // Ctrl+1..6 instant paste from Pinned Clips strip
        let pinned_keys = [
            Key::Num1,
            Key::Num2,
            Key::Num3,
            Key::Num4,
            Key::Num5,
            Key::Num6,
        ];
        if ctx.input(|i| i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift) {
            for (slot, key) in pinned_keys.iter().enumerate() {
                if ctx.input_mut(|i| i.consume_key(Modifiers::CTRL, *key)) {
                    let target = pinned_strip_entries(self.vault.entries(), PINNED_STRIP_MAX)
                        .get(slot)
                        .copied()
                        .cloned();
                    if let Some(entry) = target {
                        self.selected_id = Some(entry.id.clone());
                        self.execute_clip_action(&entry, ClipAction::AutoPaste);
                    }
                    return;
                }
            }
        }

        let selected_idx = self
            .selected_id
            .as_ref()
            .and_then(|id| filtered.iter().position(|e| &e.id == id))
            .unwrap_or(0);

        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown)) {
            if let Some(next) = resolve_navigation_index(selected_idx, filtered.len(), 1) {
                self.selected_id = Some(filtered[next].id.clone());
                self.scroll_to_selected = true;
            }
            return;
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp)) {
            if let Some(prev) = resolve_navigation_index(selected_idx, filtered.len(), -1) {
                self.selected_id = Some(filtered[prev].id.clone());
                self.scroll_to_selected = true;
            }
            return;
        }

        let selected_entry = filtered.get(selected_idx).cloned();

        if ctx.input(|i| i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift)
            && ctx.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::R))
        {
            if let Some(entry) = &selected_entry {
                self.execute_clip_action(entry, ClipAction::PasteRedacted);
            }
            return;
        }

        if ctx.input(|i| i.modifiers.shift && !i.modifiers.ctrl && !i.modifiers.alt)
            && ctx.input_mut(|i| i.consume_key(Modifiers::SHIFT, Key::Enter))
        {
            if let Some(entry) = &selected_entry {
                self.execute_clip_action(entry, ClipAction::PasteClean);
            }
            return;
        }

        if ctx.input(|i| !i.modifiers.any())
            && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter))
        {
            if let Some(entry) = &selected_entry {
                self.execute_clip_action(entry, ClipAction::AutoPaste);
            }
            return;
        }

        let text_editing = search_focused || ctx.egui_wants_keyboard_input();

        // Quick-paste 1..9 when search input is not focused
        let digit_keys = [
            Key::Num1,
            Key::Num2,
            Key::Num3,
            Key::Num4,
            Key::Num5,
            Key::Num6,
            Key::Num7,
            Key::Num8,
            Key::Num9,
        ];
        for key in digit_keys {
            if ctx.input(|i| !i.modifiers.any() && i.key_pressed(key)) {
                if let Some(slot) = resolve_quick_paste_slot(
                    key,
                    text_editing,
                    self.exclusions_modal_open,
                    filtered.len(),
                ) {
                    let entry = filtered[slot].clone();
                    self.selected_id = Some(entry.id.clone());
                    self.execute_clip_action(&entry, ClipAction::AutoPaste);
                    return;
                }
            }
        }

        if text_editing {
            return;
        }

        if let Some(entry) = &selected_entry {
            if ctx.input(|i| !i.modifiers.any() && i.key_pressed(Key::P)) {
                self.execute_clip_action(entry, ClipAction::TogglePin);
            } else if ctx.input(|i| !i.modifiers.any() && i.key_pressed(Key::O))
                && entry.kind == ClipKind::ImageOcr
            {
                self.execute_clip_action(entry, ClipAction::CopyOcr);
            } else if ctx.input(|i| i.key_pressed(Key::Delete)) {
                self.execute_clip_action(entry, ClipAction::Delete);
            }
        }
    }

    fn prune_entry_caches(&mut self) {
        self.textures
            .retain(|id, _| self.vault.get_by_id(id).is_some());
        self.failed_textures
            .retain(|id| self.vault.get_by_id(id).is_some());
        self.scrubbable_cache
            .retain(|id, _| self.vault.get_by_id(id).is_some());
        if self
            .inspector_cache
            .as_ref()
            .is_some_and(|c| self.vault.get_by_id(&c.entry_id).is_none())
        {
            self.inspector_cache = None;
        }
    }

    fn entry_is_scrubbable(&mut self, entry: &ClipEntry) -> bool {
        if let Some((cached_hash, scrubbable)) = self.scrubbable_cache.get(&entry.id) {
            if cached_hash == &entry.sha256_hex {
                return *scrubbable;
            }
        }
        let scrubbable = sanitize_and_redact(&entry.text) != entry.text;
        self.scrubbable_cache
            .insert(entry.id.clone(), (entry.sha256_hex.clone(), scrubbable));
        scrubbable
    }

    fn get_or_compute_inspector_diff(&mut self, entry: &ClipEntry) -> (&str, &str, usize) {
        let hit = self
            .inspector_cache
            .as_ref()
            .is_some_and(|c| c.entry_id == entry.id && c.sha256_hex == entry.sha256_hex);
        if !hit {
            let cleaned = clean_tracking_urls(&entry.text);
            let redacted = sanitize_and_redact(&entry.text);
            let secret_hits_count = scan_secrets(&entry.text).len();
            self.inspector_cache = Some(CachedInspectorDiff {
                entry_id: entry.id.clone(),
                sha256_hex: entry.sha256_hex.clone(),
                cleaned,
                redacted,
                secret_hits_count,
            });
        }
        let cached = self
            .inspector_cache
            .as_ref()
            .expect("inspector_cache populated above");
        (
            cached.cleaned.as_str(),
            cached.redacted.as_str(),
            cached.secret_hits_count,
        )
    }

    fn get_or_decode_texture(
        &mut self,
        ctx: &egui::Context,
        entry: &ClipEntry,
    ) -> Option<TextureHandle> {
        const MAX_TEXTURE_DIM: u32 = 8192;
        const MAX_TEXTURE_PIXELS: usize = 16_777_216;

        if let Some(handle) = self.textures.get(&entry.id) {
            return Some(handle.clone());
        }
        if self.failed_textures.contains(&entry.id) {
            return None;
        }
        let b64 = entry.image_png_b64.as_ref()?;
        let Ok(png_bytes) = base64::engine::general_purpose::STANDARD.decode(b64) else {
            self.failed_textures.insert(entry.id.clone());
            return None;
        };

        let make_limits = || {
            let mut limits = image::Limits::default();
            limits.max_image_width = Some(MAX_TEXTURE_DIM);
            limits.max_image_height = Some(MAX_TEXTURE_DIM);
            limits.max_alloc = Some(256 * 1024 * 1024);
            limits
        };

        let mut dim_reader =
            image::ImageReader::with_format(Cursor::new(&png_bytes), image::ImageFormat::Png);
        dim_reader.limits(make_limits());
        let Ok((width, height)) = dim_reader.into_dimensions() else {
            self.failed_textures.insert(entry.id.clone());
            return None;
        };
        let valid_dims = width > 0
            && height > 0
            && width <= MAX_TEXTURE_DIM
            && height <= MAX_TEXTURE_DIM
            && (width as usize)
                .checked_mul(height as usize)
                .is_some_and(|px| px <= MAX_TEXTURE_PIXELS);
        if !valid_dims {
            self.failed_textures.insert(entry.id.clone());
            return None;
        }

        let mut reader =
            image::ImageReader::with_format(Cursor::new(&png_bytes), image::ImageFormat::Png);
        reader.limits(make_limits());
        let Ok(dyn_img) = reader.decode() else {
            self.failed_textures.insert(entry.id.clone());
            return None;
        };
        let rgba = dyn_img.to_rgba8();
        let size = [rgba.width() as usize, rgba.height() as usize];
        let color_image = ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
        let handle = ctx.load_texture(
            format!("clip-img-{}", entry.id),
            color_image,
            TextureOptions::LINEAR,
        );
        self.textures.insert(entry.id.clone(), handle.clone());
        Some(handle)
    }

    fn apply_demo_scene_if_needed(&mut self) {
        let Some(ctrl) = self.capture.as_mut() else {
            return;
        };
        if !ctrl.needs_scene_apply() {
            return;
        }
        let Some(scene) = ctrl.current_scene() else {
            return;
        };
        let target_id = ctrl.resolve_target_id(scene.select_target);
        ctrl.mark_scene_applied();

        self.set_arabic(scene.arabic);
        self.popup_mode = scene.popup_mode;
        let _ = self.vault.set_incognito(scene.incognito);
        self.filter = scene.filter;
        self.search_query = scene.search_query.to_owned();
        self.selected_id = Some(target_id);
        self.exclusions_modal_open = false;
        self.secret_alert = Some(ActiveSecretAlert {
            banner: demo_secret_banner(),
            auto_clear_at: None,
            expires_at: None,
        });
    }

    fn sync_capture_slot(&self) {
        if let (Some(ctrl), Some(slot)) = (&self.capture, &self.capture_slot) {
            if let Ok(mut guard) = slot.lock() {
                guard.paths = ctrl.saved_paths.clone();
                guard.error = ctrl.capture_error.clone();
            }
        }
    }

    fn render_top_header(&mut self, ui: &mut Ui) {
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let blocked_count = self.vault.config().blocked_secrets_count;
        let incognito = self.vault.is_incognito();
        let panic_armed = self
            .panic_armed_until
            .is_some_and(|until| Instant::now() < until);
        let mut trigger_live_redact_paste = false;

        egui::Panel::top("aegis_top_header")
            .frame(
                Frame::new()
                    .fill(SURFACE_SLATE)
                    .inner_margin(Margin::symmetric(14, 10))
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    // Brand emblem + title
                    let shield_rect = icons::icon_slot(ui, 34.0);
                    icons::draw_aegis_shield(ui.painter(), shield_rect, ACCENT_CYAN, ACCENT_EMERALD);

                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("ClipAegis")
                                    .size(18.0)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            render_pill_badge(
                                ui,
                                concat!("v", env!("CARGO_PKG_VERSION")),
                                ACCENT_CYAN_SOFT,
                                ACCENT_CYAN,
                                ACCENT_CYAN,
                            );
                            if self.popup_mode {
                                render_pill_badge(
                                    ui,
                                    "HUD Alt+V",
                                    ACCENT_VIOLET_SOFT,
                                    ACCENT_VIOLET,
                                    ACCENT_VIOLET,
                                );
                            }
                        });
                        if ar {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(s.subtitle_ar)
                                        .size(11.5)
                                        .color(TEXT_SECONDARY),
                                );
                                render_pill_badge(
                                    ui,
                                    "DPAPI",
                                    SURFACE_ELEVATED,
                                    BORDER_SUBTLE,
                                    ACCENT_CYAN,
                                );
                            });
                        } else {
                            ui.label(
                                RichText::new(s.subtitle_en)
                                    .size(11.5)
                                    .color(TEXT_SECONDARY),
                            );
                        }
                    });

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 7.0;

                        // Panic Wipe (<10 ms) two-click armed button
                        let (wipe_fill, wipe_stroke, wipe_text_color, wipe_label) = if panic_armed {
                            (
                                ACCENT_CRIMSON,
                                ACCENT_CRIMSON,
                                TEXT_PRIMARY,
                                s.panic_confirm,
                            )
                        } else {
                            (
                                ACCENT_CRIMSON_SOFT,
                                ACCENT_CRIMSON,
                                Color32::from_rgb(0xFC, 0xA5, 0xA5),
                                s.panic_wipe,
                            )
                        };
                        let wipe_clicked = render_icon_action_pill(
                            ui,
                            wipe_fill,
                            wipe_stroke,
                            wipe_text_color,
                            wipe_label,
                            Some("<10 ms"),
                            |p, r| icons::draw_bolt_wipe_icon(p, r, wipe_text_color),
                        );
                        if wipe_clicked {
                            if panic_armed {
                                self.execute_panic_wipe();
                            } else {
                                self.panic_armed_until =
                                    Some(Instant::now() + Duration::from_secs(5));
                                let msg = if ar {
                                    "المسح الطارئ جاهز — انقر مرة أخرى خلال 5 ثوانٍ لإتلاف الخزنة والمفتاح"
                                        .to_owned()
                                } else {
                                    "Panic Wipe ARMED — click again within 5s to destroy vault & key"
                                        .to_owned()
                                };
                                self.show_toast(msg, ACCENT_CRIMSON);
                            }
                        }

                        // English / العربية live toggle
                        let lang_clicked = render_icon_action_pill(
                            ui,
                            SURFACE_ELEVATED,
                            BORDER_SUBTLE,
                            TEXT_PRIMARY,
                            s.lang_toggle_target,
                            None,
                            |p, r| icons::draw_globe_icon(p, r, ACCENT_CYAN),
                        );
                        if lang_clicked {
                            self.set_arabic(!ar);
                        }

                        // Incognito Pause toggle (Ctrl+I)
                        let (inc_fill, inc_border, inc_fg, inc_label) = if incognito {
                            (
                                ACCENT_AMBER_SOFT,
                                ACCENT_AMBER,
                                ACCENT_AMBER,
                                s.incognito_active,
                            )
                        } else {
                            (
                                SURFACE_ELEVATED,
                                BORDER_SUBTLE,
                                TEXT_SECONDARY,
                                s.incognito_off,
                            )
                        };
                        let inc_clicked = render_icon_action_pill(
                            ui,
                            inc_fill,
                            inc_border,
                            inc_fg,
                            inc_label,
                            Some("Ctrl+I"),
                            |p, r| icons::draw_incognito_icon(p, r, inc_fg),
                        );
                        if inc_clicked {
                            let _ = self.vault.set_incognito(!incognito);
                        }

                        // Blocked Secrets Shield Counter pill (BiDi-isolated digits & Arabic)
                        Frame::new()
                            .fill(ACCENT_AMBER_SOFT)
                            .stroke(Stroke::new(1.0, Color32::from_rgb(0x92, 0x5E, 0x0A)))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::symmetric(9, 5))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    if ar {
                                        ui.label(
                                            RichText::new(s.zero_disk_unit)
                                                .size(11.5)
                                                .color(ACCENT_EMERALD),
                                        );
                                        ui.label(
                                            RichText::new("0")
                                                .size(11.5)
                                                .strong()
                                                .color(ACCENT_EMERALD),
                                        );
                                        ui.label(
                                            RichText::new("|").size(11.0).color(TEXT_MUTED),
                                        );
                                        ui.label(
                                            RichText::new(s.blocked_label)
                                                .size(11.5)
                                                .color(TEXT_PRIMARY),
                                        );
                                        ui.label(
                                            RichText::new(blocked_count.to_string())
                                                .size(12.0)
                                                .strong()
                                                .color(ACCENT_AMBER),
                                        );
                                        let r = icons::icon_slot(ui, 14.0);
                                        icons::draw_warning_icon(ui.painter(), r, ACCENT_AMBER);
                                    } else {
                                        let r = icons::icon_slot(ui, 14.0);
                                        icons::draw_warning_icon(ui.painter(), r, ACCENT_AMBER);
                                        ui.label(
                                            RichText::new(blocked_count.to_string())
                                                .size(12.0)
                                                .strong()
                                                .color(ACCENT_AMBER),
                                        );
                                        ui.label(
                                            RichText::new(s.blocked_label)
                                                .size(11.5)
                                                .color(TEXT_PRIMARY),
                                        );
                                        ui.label(
                                            RichText::new("|").size(11.0).color(TEXT_MUTED),
                                        );
                                        ui.label(
                                            RichText::new(s.zero_disk_label)
                                                .size(11.5)
                                                .color(ACCENT_EMERALD),
                                        );
                                    }
                                });
                            });

                        // DPAPI + AES-256-GCM Encryption status pill
                        Frame::new()
                            .fill(ACCENT_EMERALD_SOFT)
                            .stroke(Stroke::new(1.0, Color32::from_rgb(0x0E, 0x74, 0x52)))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::symmetric(9, 5))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    let r = icons::icon_slot(ui, 14.0);
                                    icons::draw_lock_icon(ui.painter(), r, ACCENT_EMERALD);
                                    ui.label(
                                        RichText::new("DPAPI + AES-256-GCM")
                                            .size(11.5)
                                            .strong()
                                            .color(ACCENT_EMERALD),
                                    );
                                });
                            });
                    });
                });

                // C2: "Secret Blocked!" Live Toast & Quick-Sanitize Action Banner
                if let Some(alert) = &self.secret_alert {
                    let secs = match alert.auto_clear_at {
                        Some(exp) => exp.saturating_duration_since(Instant::now()).as_secs(),
                        None => alert.banner.remaining_secs,
                    };
                    let rule_text = truncate_badge(&alert.banner.rule_name, 26);
                    let preview_text = truncate_badge(&alert.banner.masked_preview, 18);
                    let source_text = truncate_badge(&alert.banner.source_app, 22);

                    ui.add_space(7.0);
                    Frame::new()
                        .fill(Color32::from_rgb(0x28, 0x18, 0x12))
                        .stroke(Stroke::new(1.0, ACCENT_AMBER))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                let r = icons::icon_slot(ui, 15.0);
                                icons::draw_warning_icon(ui.painter(), r, ACCENT_AMBER);
                                ui.label(
                                    RichText::new(s.secret_blocked_title)
                                        .size(12.0)
                                        .strong()
                                        .color(Color32::from_rgb(0xFD, 0xBA, 0x74)),
                                );
                                render_pill_badge(
                                    ui,
                                    &rule_text,
                                    ACCENT_CRIMSON_SOFT,
                                    ACCENT_CRIMSON,
                                    Color32::from_rgb(0xFC, 0xA5, 0xA5),
                                );
                                render_pill_badge(
                                    ui,
                                    &preview_text,
                                    SURFACE_ELEVATED,
                                    BORDER_SUBTLE,
                                    TEXT_PRIMARY,
                                );
                                render_pill_badge(
                                    ui,
                                    &source_text,
                                    SURFACE_ELEVATED,
                                    BORDER_SUBTLE,
                                    ACCENT_CYAN,
                                );
                                if ar {
                                    render_bidi_pill_badge(
                                        ui,
                                        &["0", s.zero_disk_unit],
                                        true,
                                        ACCENT_EMERALD_SOFT,
                                        ACCENT_EMERALD,
                                        ACCENT_EMERALD,
                                    );
                                } else {
                                    render_pill_badge(
                                        ui,
                                        s.zero_disk_label,
                                        ACCENT_EMERALD_SOFT,
                                        ACCENT_EMERALD,
                                        ACCENT_EMERALD,
                                    );
                                }

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;

                                    // 1-click live clipboard redact-and-paste action
                                    if render_icon_action_pill(
                                        ui,
                                        ACCENT_EMERALD_SOFT,
                                        ACCENT_EMERALD,
                                        ACCENT_EMERALD,
                                        s.btn_paste_redacted,
                                        Some("Ctrl+Shift+R"),
                                        |p, r| {
                                            icons::draw_aegis_shield(
                                                p,
                                                r,
                                                ACCENT_EMERALD,
                                                TEXT_PRIMARY,
                                            )
                                        },
                                    ) {
                                        trigger_live_redact_paste = true;
                                    }

                                    if ar {
                                        ui.label(
                                            RichText::new(s.auto_clear_prefix)
                                                .size(11.5)
                                                .color(TEXT_SECONDARY),
                                        );
                                        render_pill_badge(
                                            ui,
                                            &format!("{secs}s"),
                                            ACCENT_AMBER_SOFT,
                                            ACCENT_AMBER,
                                            ACCENT_AMBER,
                                        );
                                    } else {
                                        render_pill_badge(
                                            ui,
                                            &format!("{secs}s"),
                                            ACCENT_AMBER_SOFT,
                                            ACCENT_AMBER,
                                            ACCENT_AMBER,
                                        );
                                        ui.label(
                                            RichText::new(s.auto_clear_prefix)
                                                .size(11.5)
                                                .color(TEXT_SECONDARY),
                                        );
                                    }
                                });
                            });
                        });
                }

                // Live transient toast notice
                if let Some(toast) = &self.toast {
                    ui.add_space(5.0);
                    Frame::new()
                        .fill(SURFACE_ELEVATED)
                        .stroke(Stroke::new(1.0, toast.accent))
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::symmetric(10, 5))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let r = icons::icon_slot(ui, 14.0);
                                icons::draw_check_icon(ui.painter(), r, toast.accent);
                                let job = bidi_layout_job(
                                    &toast.message,
                                    FontId::proportional(12.0),
                                    TEXT_PRIMARY,
                                    ui.available_width().max(220.0),
                                    ar && contains_arabic(&toast.message),
                                );
                                ui.label(job);
                            });
                        });
                }
            });

        if trigger_live_redact_paste {
            self.handle_hotkey_paste_redacted();
        }
    }

    fn render_bottom_shortcut_bar(&mut self, ui: &mut Ui) {
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let rules_count = detector_catalog().len();
        let excluded_len = self.exclusions.len();
        let modal_open = self.exclusions_modal_open;
        let mut toggle_exclusions = false;

        egui::Panel::bottom("aegis_shortcut_bar")
            .frame(
                Frame::new()
                    .fill(SURFACE_SLATE)
                    .inner_margin(Margin::symmetric(14, 7))
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    render_shortcut_hint(ui, "1..9", s.shortcut_quick);
                    render_shortcut_hint(ui, "Enter", s.shortcut_paste);
                    render_shortcut_hint(ui, "Shift+Enter", s.shortcut_clean);
                    render_shortcut_hint(ui, "Ctrl+R", s.shortcut_redact);
                    if self.popup_mode {
                        render_shortcut_hint(ui, "Tab", s.shortcut_search);
                        render_shortcut_hint(ui, "Esc", s.shortcut_esc);
                    } else {
                        render_shortcut_hint(ui, "P", s.shortcut_pin);
                        render_shortcut_hint(ui, "O", s.shortcut_ocr);
                        render_shortcut_hint(ui, "Del", s.shortcut_del);
                        render_shortcut_hint(ui, "Tab", s.shortcut_search);
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;

                        if ar {
                            render_bidi_pill_badge(
                                ui,
                                &["MCP", s.footer_mcp_label],
                                true,
                                ACCENT_CYAN_SOFT,
                                ACCENT_CYAN,
                                ACCENT_CYAN,
                            );
                            let rules_num = rules_count.to_string();
                            render_bidi_pill_badge(
                                ui,
                                &[&rules_num, s.footer_rules_label],
                                true,
                                ACCENT_EMERALD_SOFT,
                                ACCENT_EMERALD,
                                ACCENT_EMERALD,
                            );
                        } else {
                            render_pill_badge(
                                ui,
                                i18n::format_mcp_pill(false),
                                ACCENT_CYAN_SOFT,
                                ACCENT_CYAN,
                                ACCENT_CYAN,
                            );
                            render_pill_badge(
                                ui,
                                &i18n::format_rules_pill(rules_count, false),
                                ACCENT_EMERALD_SOFT,
                                ACCENT_EMERALD,
                                ACCENT_EMERALD,
                            );
                        }

                        // C3: Interactive Excluded Apps & Password Managers trigger pill
                        let (ex_fill, ex_border, ex_fg) = if modal_open {
                            (ACCENT_CYAN_SOFT, ACCENT_CYAN, TEXT_PRIMARY)
                        } else {
                            (SURFACE_ELEVATED, BORDER_SUBTLE, TEXT_SECONDARY)
                        };
                        let ex_resp = if ar {
                            let ex_num = excluded_len.to_string();
                            render_interactive_bidi_pill(
                                ui,
                                &[&ex_num, s.footer_excluded_label],
                                true,
                                ex_fill,
                                ex_border,
                                ex_fg,
                            )
                        } else {
                            let ex_text = i18n::format_excluded_pill(excluded_len, false);
                            render_interactive_bidi_pill(
                                ui,
                                &[&ex_text],
                                false,
                                ex_fill,
                                ex_border,
                                ex_fg,
                            )
                        }
                        .on_hover_text(s.exclusions_footer_tooltip);

                        if ex_resp.clicked() {
                            toggle_exclusions = true;
                        }
                    });
                });
            });

        if toggle_exclusions {
            self.exclusions_modal_open = !self.exclusions_modal_open;
            self.exclusion_error = None;
        }
    }

    fn render_exclusions_modal(&mut self, ctx: &egui::Context) {
        if !self.exclusions_modal_open {
            return;
        }

        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let modal_w = (ctx.content_rect().width() - 48.0).clamp(360.0, 520.0);

        let mut close_requested = false;
        let mut add_requested = false;
        let mut remove_target: Option<String> = None;
        let mut reset_requested = false;

        let modal_resp = egui::Modal::new(Id::unique("aegis_exclusions_modal"))
            .backdrop_color(Color32::from_rgba_unmultiplied(0x04, 0x07, 0x0D, 180))
            .frame(
                Frame::new()
                    .fill(SURFACE_SLATE)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(16)),
            )
            .show(ctx, |ui| {
                ui.set_width(modal_w);

                // Modal header
                ui.horizontal(|ui| {
                    let r = icons::icon_slot(ui, 18.0);
                    icons::draw_aegis_shield(ui.painter(), r, ACCENT_CYAN, ACCENT_EMERALD);
                    ui.label(
                        RichText::new(s.exclusions_title)
                            .size(15.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    render_pill_badge(
                        ui,
                        &self.exclusions.len().to_string(),
                        ACCENT_CYAN_SOFT,
                        ACCENT_CYAN,
                        ACCENT_CYAN,
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(
                                Button::new(RichText::new("X").size(11.5).color(TEXT_SECONDARY))
                                    .fill(SURFACE_ELEVATED)
                                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                    .corner_radius(CornerRadius::same(6)),
                            )
                            .clicked()
                        {
                            close_requested = true;
                        }
                    });
                });

                ui.add_space(6.0);
                let sub_job = bidi_layout_job(
                    s.exclusions_subtitle,
                    FontId::proportional(12.0),
                    TEXT_SECONDARY,
                    modal_w,
                    ar,
                );
                ui.label(sub_job);

                ui.add_space(10.0);

                // Add executable filename row
                ui.horizontal(|ui| {
                    let input_w = (modal_w - 86.0).max(180.0);
                    let input_resp = ui.add(
                        TextEdit::singleline(&mut self.exclusion_input)
                            .id(Id::unique("aegis_exclusion_input"))
                            .hint_text(s.exclusions_input_hint)
                            .desired_width(input_w),
                    );
                    if input_resp.changed() {
                        self.exclusion_error = None;
                    }
                    if input_resp.lost_focus() && ctx.input(|i| i.key_pressed(Key::Enter)) {
                        add_requested = true;
                        input_resp.request_focus();
                    }

                    if ui
                        .add(
                            Button::new(
                                RichText::new(s.exclusions_btn_add)
                                    .size(12.0)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            )
                            .fill(ACCENT_CYAN_SOFT)
                            .stroke(Stroke::new(1.0, ACCENT_CYAN))
                            .corner_radius(CornerRadius::same(7)),
                        )
                        .clicked()
                    {
                        add_requested = true;
                    }
                });

                if let Some(err) = self.exclusion_error {
                    ui.add_space(4.0);
                    let err_text = match err {
                        ExclusionError::Empty => s.exclusions_err_empty,
                        ExclusionError::NotAscii => s.exclusions_err_non_ascii,
                        ExclusionError::InvalidChars | ExclusionError::InvalidFilename => {
                            s.exclusions_err_invalid
                        }
                        ExclusionError::TooLong => s.exclusions_err_too_long,
                        ExclusionError::Duplicate => s.exclusions_err_duplicate,
                    };
                    let err_job = bidi_layout_job(
                        err_text,
                        FontId::proportional(11.5),
                        ACCENT_CRIMSON,
                        modal_w,
                        ar,
                    );
                    ui.label(err_job);
                }

                ui.add_space(10.0);

                // Removable chips list
                Frame::new()
                    .fill(BG_OBSIDIAN)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(9))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ScrollArea::vertical()
                            .id_salt("exclusions_chips_scroll")
                            .max_height(210.0)
                            .show(ui, |ui| {
                                if self.exclusions.is_empty() {
                                    let empty_job = bidi_layout_job(
                                        s.exclusions_empty,
                                        FontId::proportional(12.0),
                                        TEXT_MUTED,
                                        (modal_w - 24.0).max(200.0),
                                        ar,
                                    );
                                    ui.label(empty_job);
                                } else {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing = egui::vec2(7.0, 7.0);
                                        for proc_name in self.exclusions.processes() {
                                            let builtin = is_builtin_excluded_process(proc_name);
                                            Frame::new()
                                                .fill(SURFACE_ELEVATED)
                                                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                                .corner_radius(CornerRadius::same(7))
                                                .inner_margin(Margin::symmetric(8, 4))
                                                .show(ui, |ui| {
                                                    ui.horizontal(|ui| {
                                                        ui.spacing_mut().item_spacing.x = 6.0;
                                                        ui.label(
                                                            RichText::new(proc_name.as_str())
                                                                .monospace()
                                                                .size(12.0)
                                                                .color(TEXT_PRIMARY),
                                                        );
                                                        if builtin {
                                                            ui.label(
                                                                RichText::new(
                                                                    s.exclusions_builtin_badge,
                                                                )
                                                                .size(10.0)
                                                                .color(TEXT_MUTED),
                                                            );
                                                        }
                                                        let rm = ui.add(
                                                            Button::new(
                                                                RichText::new("x")
                                                                    .size(11.0)
                                                                    .strong()
                                                                    .color(Color32::from_rgb(
                                                                        0xFC, 0xA5, 0xA5,
                                                                    )),
                                                            )
                                                            .fill(ACCENT_CRIMSON_SOFT)
                                                            .stroke(Stroke::new(
                                                                1.0,
                                                                Color32::from_rgb(0x6E, 0x26, 0x2F),
                                                            ))
                                                            .corner_radius(CornerRadius::same(4))
                                                            .min_size(Vec2::new(18.0, 18.0)),
                                                        );
                                                        if rm.clicked() {
                                                            remove_target = Some(proc_name.clone());
                                                        }
                                                    });
                                                });
                                        }
                                    });
                                }
                            });
                    });

                ui.add_space(10.0);

                // Quiet OS clipboard exclusion formats note
                Frame::new()
                    .fill(SURFACE_ELEVATED)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 7))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 7.0;
                            let r = icons::icon_slot(ui, 14.0);
                            icons::draw_lock_icon(ui.painter(), r, ACCENT_EMERALD);
                            let note_job = bidi_layout_job(
                                s.exclusions_os_note,
                                FontId::proportional(11.5),
                                TEXT_SECONDARY,
                                (modal_w - 46.0).max(220.0),
                                ar,
                            );
                            ui.label(note_job);
                        });
                    });

                ui.add_space(12.0);

                // Modal footer actions
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            Button::new(
                                RichText::new(s.exclusions_btn_reset)
                                    .size(12.0)
                                    .color(TEXT_SECONDARY),
                            )
                            .fill(SURFACE_ELEVATED)
                            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                            .corner_radius(CornerRadius::same(7)),
                        )
                        .clicked()
                    {
                        reset_requested = true;
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(
                                Button::new(
                                    RichText::new(s.exclusions_btn_done)
                                        .size(12.0)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                )
                                .fill(ACCENT_CYAN_SOFT)
                                .stroke(Stroke::new(1.0, ACCENT_CYAN))
                                .corner_radius(CornerRadius::same(7)),
                            )
                            .clicked()
                        {
                            close_requested = true;
                        }
                    });
                });
            });

        if add_requested {
            self.try_add_excluded_process();
        }
        if let Some(target) = remove_target {
            self.remove_excluded_process(&target);
        }
        if reset_requested {
            self.reset_excluded_defaults();
        }
        if modal_resp.should_close() || close_requested {
            self.exclusions_modal_open = false;
            self.exclusion_error = None;
        }
    }

    fn render_search_and_filters(&mut self, ui: &mut Ui) {
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let (all_c, pin_c, code_c, link_c, ocr_c) = self.filter_counts();
        let search_id = search_input_id();

        if self.focus_search_requested {
            self.focus_search_requested = false;
            ui.ctx().memory_mut(|m| m.request_focus(search_id));
        }
        let search_focused = ui.ctx().memory(|m| m.has_focus(search_id));

        // Search box with crisp vector magnifying glass
        Frame::new()
            .fill(Color32::from_rgb(0x0B, 0x12, 0x20))
            .stroke(Stroke::new(
                1.0,
                if self.search_query.is_empty() && !search_focused {
                    BORDER_SUBTLE
                } else {
                    ACCENT_CYAN
                },
            ))
            .corner_radius(CornerRadius::same(9))
            .inner_margin(Margin::symmetric(10, 7))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let r = icons::icon_slot(ui, 16.0);
                    icons::draw_search_icon(ui.painter(), r, ACCENT_CYAN);
                    let input_w = if self.search_query.is_empty() {
                        (ui.available_width() - 8.0).max(120.0)
                    } else {
                        (ui.available_width() - 68.0).max(120.0)
                    };
                    ui.add(
                        TextEdit::singleline(&mut self.search_query)
                            .id(search_id)
                            .frame(Frame::NONE)
                            .hint_text(s.search_hint)
                            .desired_width(input_w),
                    );
                    if !self.search_query.is_empty()
                        && ui
                            .add(
                                Button::new(
                                    RichText::new(s.btn_clear).size(11.0).color(TEXT_SECONDARY),
                                )
                                .fill(SURFACE_ELEVATED)
                                .corner_radius(CornerRadius::same(5)),
                            )
                            .clicked()
                    {
                        self.search_query.clear();
                    }
                });
            });

        ui.add_space(7.0);

        // Filter pills row with live numeric badge counts
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(6.0, 5.0);
            let tabs = [
                (ClipFilter::All, s.filter_all, all_c),
                (ClipFilter::Pinned, s.filter_pinned, pin_c),
                (ClipFilter::Code, s.filter_code, code_c),
                (ClipFilter::Links, s.filter_links, link_c),
                (ClipFilter::ImagesOcr, s.filter_ocr, ocr_c),
            ];
            for (kind, label, count) in tabs {
                let active = self.filter == kind;
                let fill = if active {
                    ACCENT_CYAN_SOFT
                } else {
                    SURFACE_SLATE
                };
                let stroke = if active { ACCENT_CYAN } else { BORDER_SUBTLE };
                let text_col = if active { TEXT_PRIMARY } else { TEXT_SECONDARY };

                let resp = Frame::new()
                    .fill(fill)
                    .stroke(Stroke::new(1.0, stroke))
                    .corner_radius(CornerRadius::same(7))
                    .inner_margin(Margin::symmetric(9, 4))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            ui.label(RichText::new(label).size(12.0).color(text_col));
                            render_pill_badge(
                                ui,
                                &count.to_string(),
                                if active {
                                    Color32::from_rgb(0x08, 0x52, 0x6A)
                                } else {
                                    SURFACE_ELEVATED
                                },
                                stroke,
                                if active { TEXT_PRIMARY } else { TEXT_MUTED },
                            );
                        });
                    })
                    .response
                    .interact(Sense::click());

                if resp.clicked() {
                    self.filter = kind;
                }
            }
        });
    }

    /// C4: Compact Pinned Clips quick-access strip right above the clip feed.
    fn render_pinned_strip(&mut self, ui: &mut Ui) {
        let total_pinned = self.vault.entries().iter().filter(|e| e.pinned).count();
        if total_pinned == 0 {
            return;
        }

        let pinned: Vec<ClipEntry> = pinned_strip_entries(self.vault.entries(), PINNED_STRIP_MAX)
            .into_iter()
            .cloned()
            .collect();
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let mut pending_paste: Option<ClipEntry> = None;
        let mut pending_select: Option<String> = None;
        let mut open_pinned_filter = false;

        Frame::new()
            .fill(SURFACE_SLATE)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(9, 5))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 5.0);

                    let pr = icons::icon_slot(ui, 13.0);
                    icons::draw_pin_icon(ui.painter(), pr, ACCENT_CYAN, true);
                    ui.label(
                        RichText::new(s.pinned_strip_title)
                            .size(11.5)
                            .strong()
                            .color(TEXT_SECONDARY),
                    );

                    for (idx, entry) in pinned.iter().enumerate() {
                        let is_selected = self.selected_id.as_deref() == Some(entry.id.as_str());
                        let chip_fill = if is_selected {
                            SURFACE_SELECTED
                        } else {
                            SURFACE_ELEVATED
                        };
                        let chip_border = if is_selected {
                            ACCENT_CYAN
                        } else {
                            BORDER_SUBTLE
                        };
                        let chip_label = pinned_chip_label(entry, 24);
                        let key_hint = format!("Ctrl+{}", idx + 1);

                        let chip_resp = Frame::new()
                            .fill(chip_fill)
                            .stroke(Stroke::new(1.0, chip_border))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(7, 3))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    ui.label(
                                        RichText::new(key_hint.as_str())
                                            .size(10.0)
                                            .color(TEXT_MUTED),
                                    );
                                    if contains_arabic(&chip_label) {
                                        let job = bidi_layout_job(
                                            &chip_label,
                                            FontId::proportional(11.5),
                                            TEXT_PRIMARY,
                                            170.0,
                                            ar,
                                        );
                                        ui.label(job);
                                    } else {
                                        ui.label(
                                            RichText::new(chip_label.as_str())
                                                .size(11.5)
                                                .color(TEXT_PRIMARY),
                                        );
                                    }
                                });
                            })
                            .response
                            .interact(Sense::click())
                            .on_hover_text(format!(
                                "{} ({key_hint})\n{}",
                                s.pinned_chip_tooltip,
                                truncate_preview(&entry.text, 96)
                            ));

                        if chip_resp.hovered() {
                            ui.painter().rect_stroke(
                                chip_resp.rect,
                                CornerRadius::same(6),
                                Stroke::new(1.1, ACCENT_CYAN),
                                StrokeKind::Inside,
                            );
                        }

                        if chip_resp.clicked() {
                            pending_select = Some(entry.id.clone());
                            if self.capture.is_none() {
                                pending_paste = Some(entry.clone());
                            }
                        } else if chip_resp.secondary_clicked() {
                            pending_select = Some(entry.id.clone());
                            if self.filter != ClipFilter::All && self.filter != ClipFilter::Pinned {
                                self.filter = ClipFilter::All;
                            }
                        }
                    }

                    if total_pinned > PINNED_STRIP_MAX {
                        let extra = format!("+{}", total_pinned - PINNED_STRIP_MAX);
                        let more_resp = render_interactive_bidi_pill(
                            ui,
                            &[&extra],
                            false,
                            SURFACE_ELEVATED,
                            BORDER_SUBTLE,
                            ACCENT_CYAN,
                        );
                        if more_resp.clicked() {
                            open_pinned_filter = true;
                        }
                    }
                });
            });

        if open_pinned_filter {
            self.filter = ClipFilter::Pinned;
        }
        if let Some(id) = pending_select {
            self.selected_id = Some(id);
        }
        if let Some(entry) = pending_paste {
            self.execute_clip_action(&entry, ClipAction::AutoPaste);
        }
    }

    fn render_clip_feed(&mut self, ui: &mut Ui, filtered: &[ClipEntry]) {
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let ctx = ui.ctx().clone();

        if filtered.is_empty() {
            ui.add_space(28.0);
            Frame::new()
                .fill(SURFACE_SLATE)
                .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(18))
                .show(ui, |ui| {
                    let msg = if self.vault.entries().is_empty() {
                        s.empty_vault
                    } else {
                        s.empty_search
                    };
                    let job = bidi_layout_job(
                        msg,
                        FontId::proportional(13.0),
                        TEXT_SECONDARY,
                        ui.available_width().max(200.0),
                        ar,
                    );
                    ui.label(job);
                });
            return;
        }

        let mut pending_action: Option<(ClipEntry, ClipAction)> = None;
        let should_scroll = std::mem::take(&mut self.scroll_to_selected);

        ScrollArea::vertical()
            .id_salt("clip_feed_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 7.0;
                for (idx, entry) in filtered.iter().enumerate() {
                    let is_selected = self.selected_id.as_deref() == Some(entry.id.as_str());
                    let card_fill = if is_selected {
                        SURFACE_SELECTED
                    } else {
                        SURFACE_SLATE
                    };
                    let card_stroke = if is_selected {
                        Stroke::new(1.4, BORDER_ACTIVE)
                    } else {
                        Stroke::new(1.0, BORDER_SUBTLE)
                    };

                    let card_resp = Frame::new()
                        .fill(card_fill)
                        .stroke(card_stroke)
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::symmetric(11, 9))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());

                            // Card header row: [1..9] keycap, kind badge, pin vector, source app, timestamp
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                if idx < 9 {
                                    render_keycap_badge(ui, &format!("{}", idx + 1), is_selected);
                                }
                                render_kind_badge(ui, entry.kind);
                                if entry.pinned {
                                    let pr = icons::icon_slot(ui, 13.0);
                                    icons::draw_pin_icon(ui.painter(), pr, ACCENT_CYAN, true);
                                }
                                render_pill_badge(
                                    ui,
                                    &entry.source_app,
                                    SURFACE_ELEVATED,
                                    BORDER_SUBTLE,
                                    TEXT_SECONDARY,
                                );

                                // Check cached scrubbability (O(1) per frame instead of rescanning every card)
                                if self.entry_is_scrubbable(entry) {
                                    if ar {
                                        render_bidi_pill_badge(
                                            ui,
                                            &["Ctrl+R", s.card_scrub_label],
                                            true,
                                            ACCENT_AMBER_SOFT,
                                            ACCENT_AMBER,
                                            ACCENT_AMBER,
                                        );
                                    } else {
                                        render_pill_badge(
                                            ui,
                                            "Ctrl+R Scrub",
                                            ACCENT_AMBER_SOFT,
                                            ACCENT_AMBER,
                                            ACCENT_AMBER,
                                        );
                                    }
                                }

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    match entry.image_dims {
                                        Some((w, h)) => {
                                            ui.label(
                                                RichText::new(format!("{w}x{h} px"))
                                                    .size(11.0)
                                                    .color(TEXT_MUTED),
                                            );
                                        }
                                        None => {
                                            let char_tokens =
                                                i18n::char_count_tokens(entry.char_count, ar);
                                            render_bidi_muted_tokens(ui, &char_tokens, ar);
                                        }
                                    }

                                    let diff_secs = safe_elapsed_secs(
                                        Utc::now().timestamp_millis(),
                                        entry.updated_at_ms,
                                    );
                                    let time_tokens = i18n::relative_time_tokens(diff_secs, ar);
                                    render_bidi_muted_tokens(ui, &time_tokens, ar);
                                });
                            });

                            ui.add_space(5.0);

                            // Card content preview (with thumbnail for ImageOcr)
                            if entry.kind == ClipKind::ImageOcr {
                                ui.horizontal(|ui| {
                                    if let Some(tex) = self.get_or_decode_texture(&ctx, entry) {
                                        Frame::new()
                                            .fill(BG_OBSIDIAN)
                                            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                            .corner_radius(CornerRadius::same(6))
                                            .inner_margin(Margin::same(2))
                                            .show(ui, |ui| {
                                                ui.add(
                                                    egui::Image::from_texture(&tex)
                                                        .max_size(Vec2::new(108.0, 62.0))
                                                        .corner_radius(CornerRadius::same(4)),
                                                );
                                            });
                                    }
                                    ui.vertical(|ui| {
                                        let snippet = truncate_preview(
                                            entry.ocr_text.as_deref().unwrap_or(&entry.text),
                                            150,
                                        );
                                        let job = bidi_layout_job(
                                            &snippet,
                                            FontId::proportional(12.5),
                                            TEXT_PRIMARY,
                                            ui.available_width().max(140.0),
                                            ar && contains_arabic(&snippet),
                                        );
                                        ui.label(job);
                                    });
                                });
                            } else {
                                let preview = truncate_preview(&entry.text, 170);
                                let font = if entry.kind == ClipKind::Code {
                                    FontId::monospace(12.0)
                                } else {
                                    FontId::proportional(13.0)
                                };
                                let color = if entry.kind == ClipKind::Link {
                                    ACCENT_CYAN
                                } else {
                                    TEXT_PRIMARY
                                };
                                let job = bidi_layout_job(
                                    &preview,
                                    font,
                                    color,
                                    ui.available_width().max(180.0),
                                    ar && contains_arabic(&preview),
                                );
                                ui.label(job);
                            }

                            // Compact quick-action strip in HUD popup mode
                            if self.popup_mode && is_selected {
                                ui.add_space(6.0);
                                ui.horizontal(|ui| {
                                    if ui
                                        .add(
                                            Button::new(
                                                RichText::new(s.btn_paste)
                                                    .size(11.5)
                                                    .color(TEXT_PRIMARY),
                                            )
                                            .fill(ACCENT_CYAN_SOFT)
                                            .stroke(Stroke::new(1.0, ACCENT_CYAN)),
                                        )
                                        .clicked()
                                    {
                                        pending_action =
                                            Some((entry.clone(), ClipAction::AutoPaste));
                                    }
                                    if ui
                                        .add(
                                            Button::new(
                                                RichText::new(s.btn_paste_redacted)
                                                    .size(11.5)
                                                    .color(ACCENT_EMERALD),
                                            )
                                            .fill(ACCENT_EMERALD_SOFT)
                                            .stroke(Stroke::new(1.0, ACCENT_EMERALD)),
                                        )
                                        .clicked()
                                    {
                                        pending_action =
                                            Some((entry.clone(), ClipAction::PasteRedacted));
                                    }
                                });
                            }
                        })
                        .response
                        .interact(Sense::click());

                    if should_scroll && is_selected {
                        card_resp.scroll_to_me(Some(Align::Center));
                    }
                    if card_resp.clicked() {
                        self.selected_id = Some(entry.id.clone());
                    }
                    if card_resp.double_clicked() {
                        pending_action = Some((entry.clone(), ClipAction::AutoPaste));
                    }
                }
            });

        if let Some((entry, action)) = pending_action {
            self.execute_clip_action(&entry, action);
        }
    }

    fn render_inspector_panel(&mut self, ui: &mut Ui, selected: Option<&ClipEntry>) {
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let ctx = ui.ctx().clone();

        let mut pending_action: Option<(ClipEntry, ClipAction)> = None;

        egui::Panel::right("aegis_inspector_panel")
            .default_size(600.0)
            .min_size(430.0)
            .resizable(true)
            .frame(
                Frame::new()
                    .fill(SURFACE_SLATE)
                    .inner_margin(Margin::symmetric(14, 12))
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE)),
            )
            .show(ui, |ui| {
                let Some(entry) = selected else {
                    ui.vertical_centered(|ui| {
                        ui.add_space(60.0);
                        ui.label(RichText::new(s.empty_vault).color(TEXT_SECONDARY));
                    });
                    return;
                };

                // Inspector title + metadata badges
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(s.inspector_title)
                            .size(15.5)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    render_kind_badge(ui, entry.kind);
                    render_pill_badge(
                        ui,
                        &entry.source_app,
                        SURFACE_ELEVATED,
                        BORDER_SUBTLE,
                        TEXT_SECONDARY,
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let short_hash = &entry.sha256_hex[..entry.sha256_hex.len().min(10)];
                        render_pill_badge(
                            ui,
                            &format!("SHA256:{short_hash}"),
                            SURFACE_ELEVATED,
                            BORDER_SUBTLE,
                            TEXT_MUTED,
                        );
                    });
                });

                ui.add_space(8.0);

                // Action buttons row
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 5.0);

                    if render_icon_action_pill(
                        ui,
                        ACCENT_CYAN_SOFT,
                        ACCENT_CYAN,
                        TEXT_PRIMARY,
                        s.btn_paste,
                        Some("Enter"),
                        |p, r| icons::draw_check_icon(p, r, ACCENT_CYAN),
                    ) {
                        pending_action = Some((entry.clone(), ClipAction::AutoPaste));
                    }

                    if render_icon_action_pill(
                        ui,
                        SURFACE_ELEVATED,
                        BORDER_SUBTLE,
                        ACCENT_CYAN,
                        s.btn_paste_clean,
                        Some("Shift+Enter"),
                        |p, r| icons::draw_link_icon(p, r, ACCENT_CYAN),
                    ) {
                        pending_action = Some((entry.clone(), ClipAction::PasteClean));
                    }

                    if render_icon_action_pill(
                        ui,
                        ACCENT_EMERALD_SOFT,
                        ACCENT_EMERALD,
                        ACCENT_EMERALD,
                        s.btn_paste_redacted,
                        Some("Ctrl+R"),
                        |p, r| icons::draw_aegis_shield(p, r, ACCENT_EMERALD, TEXT_PRIMARY),
                    ) {
                        pending_action = Some((entry.clone(), ClipAction::PasteRedacted));
                    }

                    if render_icon_action_pill(
                        ui,
                        SURFACE_ELEVATED,
                        if entry.pinned {
                            ACCENT_CYAN
                        } else {
                            BORDER_SUBTLE
                        },
                        if entry.pinned {
                            ACCENT_CYAN
                        } else {
                            TEXT_PRIMARY
                        },
                        if entry.pinned { s.btn_unpin } else { s.btn_pin },
                        Some("P"),
                        |p, r| icons::draw_pin_icon(p, r, ACCENT_CYAN, entry.pinned),
                    ) {
                        pending_action = Some((entry.clone(), ClipAction::TogglePin));
                    }

                    if entry.kind == ClipKind::ImageOcr
                        && render_icon_action_pill(
                            ui,
                            ACCENT_VIOLET_SOFT,
                            ACCENT_VIOLET,
                            Color32::from_rgb(0xC4, 0xB5, 0xFD),
                            s.btn_copy_ocr,
                            Some("O"),
                            |p, r| icons::draw_ocr_frame_icon(p, r, ACCENT_VIOLET),
                        )
                    {
                        pending_action = Some((entry.clone(), ClipAction::CopyOcr));
                    }

                    if render_icon_action_pill(
                        ui,
                        ACCENT_CRIMSON_SOFT,
                        ACCENT_CRIMSON,
                        Color32::from_rgb(0xFC, 0xA5, 0xA5),
                        s.btn_delete,
                        Some("Del"),
                        |p, r| icons::draw_trash_icon(p, r, ACCENT_CRIMSON),
                    ) {
                        pending_action = Some((entry.clone(), ClipAction::Delete));
                    }
                });

                ui.add_space(10.0);

                ScrollArea::vertical()
                    .id_salt("inspector_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // Image + Extracted OCR Preview for ImageOcr entries
                        if entry.kind == ClipKind::ImageOcr {
                            if let Some(tex) = self.get_or_decode_texture(&ctx, entry) {
                                ui.horizontal(|ui| {
                                    let r = icons::icon_slot(ui, 15.0);
                                    icons::draw_ocr_frame_icon(ui.painter(), r, ACCENT_VIOLET);
                                    ui.label(
                                        RichText::new(s.ocr_image_preview)
                                            .size(12.5)
                                            .strong()
                                            .color(TEXT_PRIMARY),
                                    );
                                    if let Some((w, h)) = entry.image_dims {
                                        render_pill_badge(
                                            ui,
                                            &format!("{w}x{h} PNG"),
                                            ACCENT_VIOLET_SOFT,
                                            ACCENT_VIOLET,
                                            Color32::from_rgb(0xC4, 0xB5, 0xFD),
                                        );
                                    }
                                });
                                ui.add_space(5.0);
                                Frame::new()
                                    .fill(BG_OBSIDIAN)
                                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                    .corner_radius(CornerRadius::same(10))
                                    .inner_margin(Margin::same(8))
                                    .show(ui, |ui| {
                                        let max_w =
                                            (ui.available_width() - 4.0).clamp(260.0, 560.0);
                                        ui.add(
                                            egui::Image::from_texture(&tex)
                                                .max_size(Vec2::new(max_w, 290.0))
                                                .corner_radius(CornerRadius::same(6)),
                                        );
                                    });
                                ui.add_space(10.0);
                            }

                            let ocr_body = entry.ocr_text.as_deref().unwrap_or(&entry.text);
                            render_inspector_box(
                                ui,
                                s.ocr_extracted_label,
                                Some("WinRT Offline OCR"),
                                ACCENT_VIOLET,
                                SURFACE_ELEVATED,
                                ocr_body,
                                false,
                                ar,
                            );
                            ui.add_space(10.0);
                        } else {
                            // Raw Encrypted Clip Box
                            let is_mono =
                                entry.kind == ClipKind::Code || entry.kind == ClipKind::Link;
                            render_inspector_box(
                                ui,
                                s.raw_clip_label,
                                Some("AES-256-GCM"),
                                BORDER_SUBTLE,
                                Color32::from_rgb(0x0B, 0x12, 0x20),
                                &entry.text,
                                is_mono,
                                ar,
                            );
                            ui.add_space(10.0);
                        }

                        // Live Smart Paste Sanitizer Diff Pane (cached per entry hash)
                        let (cleaned, redacted, secret_hits_count) =
                            self.get_or_compute_inspector_diff(entry);
                        let url_changed = cleaned != entry.text;
                        let redact_changed = redacted != entry.text;

                        ui.horizontal(|ui| {
                            let r = icons::icon_slot(ui, 16.0);
                            icons::draw_aegis_shield(ui.painter(), r, ACCENT_EMERALD, ACCENT_CYAN);
                            ui.label(
                                RichText::new(s.smart_paste_title)
                                    .size(13.5)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            if secret_hits_count > 0 {
                                let count_str = secret_hits_count.to_string();
                                render_bidi_pill_badge(
                                    ui,
                                    &[&count_str, s.secrets_scrubbed_label],
                                    ar,
                                    ACCENT_AMBER_SOFT,
                                    ACCENT_AMBER,
                                    ACCENT_AMBER,
                                );
                            }
                            if !entry.text.contains("[USER]") && redacted.contains("[USER]") {
                                render_bidi_pill_badge(
                                    ui,
                                    &[s.path_label, "-> [USER]"],
                                    ar,
                                    ACCENT_CYAN_SOFT,
                                    ACCENT_CYAN,
                                    ACCENT_CYAN,
                                );
                            }
                            if url_changed {
                                render_pill_badge(
                                    ui,
                                    s.trackers_stripped_label,
                                    ACCENT_EMERALD_SOFT,
                                    ACCENT_EMERALD,
                                    ACCENT_EMERALD,
                                );
                            }
                        });

                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(if redact_changed || url_changed {
                                s.diff_changes_applied
                            } else {
                                s.no_changes_needed
                            })
                            .size(11.5)
                            .color(if redact_changed || url_changed {
                                ACCENT_EMERALD
                            } else {
                                TEXT_MUTED
                            }),
                        );
                        ui.add_space(6.0);

                        // Shift+Enter Clean URL Preview Box
                        render_inspector_box(
                            ui,
                            s.clean_url_label,
                            Some("Shift+Enter"),
                            if url_changed {
                                ACCENT_CYAN
                            } else {
                                BORDER_SUBTLE
                            },
                            Color32::from_rgb(0x0B, 0x16, 0x24),
                            cleaned,
                            true,
                            ar,
                        );
                        ui.add_space(8.0);

                        // Ctrl+R AI-Safe Redacted Preview Box
                        render_inspector_box(
                            ui,
                            s.redacted_ai_label,
                            Some("Ctrl+R"),
                            if redact_changed {
                                ACCENT_EMERALD
                            } else {
                                BORDER_SUBTLE
                            },
                            Color32::from_rgb(0x0A, 0x1D, 0x1B),
                            redacted,
                            true,
                            ar,
                        );
                    });
            });

        if let Some((entry, action)) = pending_action {
            self.execute_clip_action(&entry, action);
        }
    }

    fn render_popup_posture_strip(&self, ui: &mut Ui) {
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let rules_count = detector_catalog().len();

        if self.vault.is_incognito() {
            Frame::new()
                .fill(ACCENT_AMBER_SOFT)
                .stroke(Stroke::new(1.2, ACCENT_AMBER))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let r = icons::icon_slot(ui, 16.0);
                        icons::draw_incognito_icon(ui.painter(), r, ACCENT_AMBER);
                        ui.label(
                            RichText::new(s.posture_incognito_banner)
                                .size(12.5)
                                .strong()
                                .color(ACCENT_AMBER),
                        );
                    });
                });
            ui.add_space(8.0);
        }

        // Security Posture Telemetry Card
        Frame::new()
            .fill(SURFACE_SLATE)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let r = icons::icon_slot(ui, 16.0);
                    icons::draw_aegis_shield(ui.painter(), r, ACCENT_CYAN, ACCENT_EMERALD);
                    ui.label(
                        RichText::new(s.posture_title)
                            .size(13.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        render_pill_badge(
                            ui,
                            s.quick_hud_title,
                            ACCENT_VIOLET_SOFT,
                            ACCENT_VIOLET,
                            Color32::from_rgb(0xC4, 0xB5, 0xFD),
                        );
                    });
                });
                ui.add_space(7.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
                    render_posture_chip(
                        ui,
                        "DPAPI + AES-256-GCM",
                        s.posture_encrypted_label,
                        ACCENT_EMERALD,
                        |p, r| icons::draw_lock_icon(p, r, ACCENT_EMERALD),
                    );
                    let rules_badge = if ar {
                        rules_count.to_string()
                    } else {
                        format!("{rules_count}+")
                    };
                    render_posture_chip(
                        ui,
                        &rules_badge,
                        s.posture_rules_label,
                        ACCENT_AMBER,
                        |p, r| icons::draw_warning_icon(p, r, ACCENT_AMBER),
                    );
                    render_posture_chip(ui, "MCP", s.posture_mcp_label, ACCENT_CYAN, |p, r| {
                        icons::draw_aegis_shield(p, r, ACCENT_CYAN, ACCENT_EMERALD)
                    });
                    render_posture_chip(
                        ui,
                        "0 %APPDATA%",
                        s.posture_appdata_label,
                        ACCENT_VIOLET,
                        |p, r| icons::draw_check_icon(p, r, ACCENT_VIOLET),
                    );
                });
            });
        ui.add_space(8.0);
    }
}

impl eframe::App for ClipAegisApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        BG_OBSIDIAN.to_normalized_gamma_f32()
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        self.apply_demo_scene_if_needed();
        self.poll_background_events(&ctx);

        let filtered = self.filtered_entries();
        if self
            .selected_id
            .as_ref()
            .is_none_or(|id| !filtered.iter().any(|e| &e.id == id))
        {
            self.selected_id = filtered.first().map(|e| e.id.clone());
        }

        self.handle_keyboard_shortcuts(&ctx, &filtered);

        let selected_entry = self
            .selected_id
            .as_ref()
            .and_then(|id| filtered.iter().find(|e| &e.id == id))
            .cloned();

        // Top Telemetry Header
        self.render_top_header(ui);

        // Bottom Keyboard Shortcut Bar
        self.render_bottom_shortcut_bar(ui);

        // Right Inspector Pane (Full Vault Mode only; hidden in compact HUD popup_mode)
        if !self.popup_mode {
            self.render_inspector_panel(ui, selected_entry.as_ref());
        }

        // Main Workspace (Left Clip Feed in Full Mode, or Centered Streamlined HUD in Popup Mode)
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(BG_OBSIDIAN)
                    .inner_margin(Margin::symmetric(14, 12)),
            )
            .show(ui, |ui| {
                if self.popup_mode {
                    let avail = ui.available_rect_before_wrap();
                    let max_hud_w = avail.width().min(860.0);
                    let side_pad = ((avail.width() - max_hud_w) * 0.5).max(0.0);
                    let hud_rect = egui::Rect::from_min_size(
                        egui::pos2(avail.left() + side_pad, avail.top()),
                        egui::vec2(max_hud_w, avail.height()),
                    );
                    ui.scope_builder(egui::UiBuilder::new().max_rect(hud_rect), |ui| {
                        self.render_popup_posture_strip(ui);
                        self.render_search_and_filters(ui);
                        ui.add_space(7.0);
                        self.render_pinned_strip(ui);
                        if self.vault.entries().iter().any(|e| e.pinned) {
                            ui.add_space(7.0);
                        }
                        self.render_clip_feed(ui, &filtered);
                    });
                } else {
                    self.render_search_and_filters(ui);
                    ui.add_space(7.0);
                    self.render_pinned_strip(ui);
                    if self.vault.entries().iter().any(|e| e.pinned) {
                        ui.add_space(7.0);
                    }
                    self.render_clip_feed(ui, &filtered);
                }
            });

        // C3: Excluded Apps & Password Managers modal overlay
        self.render_exclusions_modal(&ctx);

        if let Some(ctrl) = self.capture.as_mut() {
            ctrl.tick(&ctx);
        }
        self.sync_capture_slot();
    }
}

fn render_pill_badge(ui: &mut Ui, text: &str, fill: Color32, border: Color32, text_color: Color32) {
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.0).strong().color(text_color));
        });
}

/// Renders a pill badge with BiDi-isolated tokens in logical reading order so Arabic text and
/// ASCII/digits stay properly ordered without reversing numbers or tokens.
fn render_bidi_pill_badge(
    ui: &mut Ui,
    tokens: &[&str],
    rtl: bool,
    fill: Color32,
    border: Color32,
    text_color: Color32,
) {
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                if rtl {
                    for token in tokens.iter().rev() {
                        ui.label(RichText::new(*token).size(11.0).strong().color(text_color));
                    }
                } else {
                    for token in tokens {
                        ui.label(RichText::new(*token).size(11.0).strong().color(text_color));
                    }
                }
            });
        });
}

/// Interactive clickable pill badge with crisp hover highlight and BiDi-isolated tokens.
fn render_interactive_bidi_pill(
    ui: &mut Ui,
    tokens: &[&str],
    rtl: bool,
    fill: Color32,
    border: Color32,
    text_color: Color32,
) -> egui::Response {
    let resp = Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                if rtl {
                    for token in tokens.iter().rev() {
                        ui.label(RichText::new(*token).size(11.0).strong().color(text_color));
                    }
                } else {
                    for token in tokens {
                        ui.label(RichText::new(*token).size(11.0).strong().color(text_color));
                    }
                }
            });
        })
        .response
        .interact(Sense::click());

    if resp.hovered() {
        ui.painter().rect_stroke(
            resp.rect,
            CornerRadius::same(5),
            Stroke::new(1.1, ACCENT_CYAN),
            StrokeKind::Inside,
        );
    }

    resp
}

/// Renders muted card-metadata tokens in logical reading order while keeping digits LTR in RTL mode.
fn render_bidi_muted_tokens(ui: &mut Ui, tokens: &[String], rtl: bool) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 3.0;
        if rtl {
            for token in tokens.iter().rev() {
                ui.label(RichText::new(token.as_str()).size(11.0).color(TEXT_MUTED));
            }
        } else {
            for token in tokens {
                ui.label(RichText::new(token.as_str()).size(11.0).color(TEXT_MUTED));
            }
        }
    });
}

fn render_keycap_badge(ui: &mut Ui, key: &str, active: bool) {
    let fill = if active {
        ACCENT_CYAN
    } else {
        SURFACE_ELEVATED
    };
    let border = if active { ACCENT_CYAN } else { BORDER_SUBTLE };
    let text_color = if active { BG_OBSIDIAN } else { TEXT_SECONDARY };
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(5, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(key).size(11.0).strong().color(text_color));
        });
}

fn render_kind_badge(ui: &mut Ui, kind: ClipKind) {
    let (label, fill, border, fg) = match kind {
        ClipKind::Code => ("CODE", ACCENT_CYAN_SOFT, ACCENT_CYAN, ACCENT_CYAN),
        ClipKind::Link => ("LINK", ACCENT_EMERALD_SOFT, ACCENT_EMERALD, ACCENT_EMERALD),
        ClipKind::ImageOcr => (
            "OCR",
            ACCENT_VIOLET_SOFT,
            ACCENT_VIOLET,
            Color32::from_rgb(0xC4, 0xB5, 0xFD),
        ),
        ClipKind::Text => ("TEXT", SURFACE_ELEVATED, BORDER_SUBTLE, TEXT_SECONDARY),
    };
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                if kind == ClipKind::Code {
                    let r = icons::icon_slot(ui, 11.0);
                    icons::draw_code_icon(ui.painter(), r, fg);
                } else if kind == ClipKind::Link {
                    let r = icons::icon_slot(ui, 11.0);
                    icons::draw_link_icon(ui.painter(), r, fg);
                } else if kind == ClipKind::ImageOcr {
                    let r = icons::icon_slot(ui, 11.0);
                    icons::draw_ocr_frame_icon(ui.painter(), r, fg);
                }
                ui.label(RichText::new(label).size(10.5).strong().color(fg));
            });
        });
}

fn render_icon_action_pill(
    ui: &mut Ui,
    fill: Color32,
    border: Color32,
    text_color: Color32,
    label: &str,
    shortcut: Option<&str>,
    draw_icon: impl FnOnce(&egui::Painter, egui::Rect),
) -> bool {
    let rtl_parent = ui.layout().prefer_right_to_left();
    let resp = Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(8, 5))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                if rtl_parent {
                    if let Some(sc) = shortcut {
                        ui.label(RichText::new(sc).size(10.5).color(TEXT_MUTED));
                    }
                    ui.label(RichText::new(label).size(12.0).strong().color(text_color));
                    let r = icons::icon_slot(ui, 14.0);
                    draw_icon(ui.painter(), r);
                } else {
                    let r = icons::icon_slot(ui, 14.0);
                    draw_icon(ui.painter(), r);
                    ui.label(RichText::new(label).size(12.0).strong().color(text_color));
                    if let Some(sc) = shortcut {
                        ui.label(RichText::new(sc).size(10.5).color(TEXT_MUTED));
                    }
                }
            });
        })
        .response
        .interact(Sense::click());

    if resp.hovered() {
        ui.painter().rect_stroke(
            resp.rect,
            CornerRadius::same(7),
            Stroke::new(1.2, ACCENT_CYAN),
            StrokeKind::Inside,
        );
    }

    resp.clicked()
}

fn render_shortcut_hint(ui: &mut Ui, key: &str, action_label: &str) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        render_pill_badge(ui, key, SURFACE_ELEVATED, BORDER_SUBTLE, TEXT_PRIMARY);
        ui.label(RichText::new(action_label).size(11.0).color(TEXT_SECONDARY));
    });
}

fn render_posture_chip(
    ui: &mut Ui,
    value_ascii: &str,
    label: &str,
    accent: Color32,
    draw_icon: impl FnOnce(&egui::Painter, egui::Rect),
) {
    Frame::new()
        .fill(SURFACE_ELEVATED)
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let r = icons::icon_slot(ui, 15.0);
                draw_icon(ui.painter(), r);
                ui.label(RichText::new(value_ascii).size(12.0).strong().color(accent));
                ui.label(RichText::new(label).size(11.5).color(TEXT_SECONDARY));
            });
        });
}

#[allow(clippy::too_many_arguments)]
fn render_inspector_box(
    ui: &mut Ui,
    title: &str,
    badge: Option<&str>,
    border: Color32,
    fill: Color32,
    content: &str,
    monospace: bool,
    ar: bool,
) {
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(11, 9))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(title)
                        .size(12.0)
                        .strong()
                        .color(TEXT_SECONDARY),
                );
                if let Some(b) = badge {
                    render_pill_badge(ui, b, SURFACE_ELEVATED, border, TEXT_PRIMARY);
                }
            });
            ui.add_space(5.0);
            let font = if monospace && !contains_arabic(content) {
                FontId::monospace(12.0)
            } else {
                FontId::proportional(13.0)
            };
            let job = bidi_layout_job(
                content,
                font,
                TEXT_PRIMARY,
                (ui.available_width() - 4.0).max(200.0),
                ar && contains_arabic(content),
            );
            ui.label(job);
        });
}

/// Returns `true` only when a fresh, non-repeat `Ctrl+Alt+Backspace` key-down event is present
/// so holding `AltGr+Backspace` (OS key auto-repeat) can never satisfy the double-press confirmation.
pub(crate) fn is_non_repeat_panic_chord(events: &[egui::Event]) -> bool {
    events.iter().any(|ev| {
        matches!(
            ev,
            egui::Event::Key {
                key: Key::Backspace,
                pressed: true,
                repeat: false,
                modifiers,
                ..
            } if modifiers.ctrl && modifiers.alt
        )
    })
}

const MAX_UI_AUTO_CLEAR_SECS: u64 = 86_400;

/// Computes bounded, overflow-safe deadlines for the live Secret Shield alert banner so a
/// crafted `config.json` with `auto_clear_secrets_secs = u64::MAX` can never panic/abort.
pub(crate) fn compute_secret_alert_deadlines(
    now: Instant,
    clear_secs: u64,
    active_auto_clear: bool,
) -> (u64, Option<Instant>, Instant) {
    let clamped_secs = clear_secs.min(MAX_UI_AUTO_CLEAR_SECS);
    let auto_clear_at = active_auto_clear.then(|| {
        now.checked_add(Duration::from_secs(clamped_secs))
            .unwrap_or(now)
    });
    let expires_at = now
        .checked_add(Duration::from_secs(clamped_secs.max(8)))
        .unwrap_or(now);
    (clamped_secs, auto_clear_at, expires_at)
}

/// Computes elapsed seconds between two millisecond timestamps without signed overflow.
pub(crate) fn safe_elapsed_secs(now_ms: i64, then_ms: i64) -> i64 {
    now_ms.saturating_sub(then_ms) / 1000
}

/// Advances the 2-second double-press confirmation window for `Ctrl+Alt+Backspace`.
/// Returns `true` only when a second press arrives while already armed (`now < until`),
/// clearing the armed timestamp so the caller executes the wipe.
pub(crate) fn advance_panic_hotkey_arm(armed_until: &mut Option<Instant>, now: Instant) -> bool {
    if armed_until.is_some_and(|until| now < until) {
        *armed_until = None;
        true
    } else {
        *armed_until = Some(now + Duration::from_secs(2));
        false
    }
}

/// Resolves layered `Esc` behavior: close modal -> clear search -> hide HUD / blur search -> no-op.
pub(crate) fn resolve_escape_action(
    modal_open: bool,
    search_non_empty: bool,
    search_focused: bool,
    popup_mode: bool,
) -> EscapeAction {
    if modal_open {
        EscapeAction::CloseModal
    } else if search_non_empty {
        EscapeAction::ClearSearch
    } else if popup_mode {
        EscapeAction::HideHud
    } else if search_focused {
        EscapeAction::BlurSearch
    } else {
        EscapeAction::NoOp
    }
}

/// Computes the next bounded selection index for `Up`/`Down` keyboard navigation.
pub(crate) fn resolve_navigation_index(current: usize, len: usize, delta: isize) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let clamped_current = current.min(len - 1);
    if delta < 0 {
        Some(clamped_current.saturating_sub(delta.unsigned_abs()))
    } else {
        Some(clamped_current.saturating_add(delta as usize).min(len - 1))
    }
}

/// Resolves `1`..`9` instant quick-paste slot index when neither text editing nor a modal is active.
pub(crate) fn resolve_quick_paste_slot(
    key: Key,
    text_editing: bool,
    modal_open: bool,
    filtered_len: usize,
) -> Option<usize> {
    if text_editing || modal_open {
        return None;
    }
    let slot = match key {
        Key::Num1 => 0,
        Key::Num2 => 1,
        Key::Num3 => 2,
        Key::Num4 => 3,
        Key::Num5 => 4,
        Key::Num6 => 5,
        Key::Num7 => 6,
        Key::Num8 => 7,
        Key::Num9 => 8,
        _ => return None,
    };
    (slot < filtered_len).then_some(slot)
}

/// Selects up to `limit` pinned clips in vault display order for the Pinned Clips strip.
pub(crate) fn pinned_strip_entries(entries: &[ClipEntry], limit: usize) -> Vec<&ClipEntry> {
    entries.iter().filter(|e| e.pinned).take(limit).collect()
}

/// Formats a compact single-line chip label for a pinned entry in the Pinned Clips strip.
pub(crate) fn pinned_chip_label(entry: &ClipEntry, max_chars: usize) -> String {
    let source = if entry.kind == ClipKind::ImageOcr {
        entry.ocr_text.as_deref().unwrap_or(&entry.text)
    } else {
        &entry.text
    };
    let first_line = source
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or(&entry.source_app);
    let mut chars = first_line.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{taken}...")
    } else {
        taken
    }
}

fn truncate_badge(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{taken}...")
    } else {
        taken
    }
}

fn truncate_preview(text: &str, max_chars: usize) -> String {
    let single_line: String = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("  ");
    let mut chars = single_line.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{taken}...")
    } else {
        taken
    }
}
