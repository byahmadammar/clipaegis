use std::collections::HashMap;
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
    clear_clipboard_now, current_external_foreground_hwnd, read_clipboard_text_for_paste,
    read_current_clipboard, restore_focus_and_autopaste, run_offline_ocr_rgba,
    schedule_secret_auto_clear, start_listener_thread, write_clipboard_text, ClipboardSnapshot,
    HotkeyAction, ListenerHandle, WinEvent,
};
use egui::{
    Align, Button, Color32, ColorImage, CornerRadius, FontId, Frame, Key, Layout, Margin, RichText,
    ScrollArea, Sense, Stroke, StrokeKind, TextEdit, TextureHandle, TextureOptions, Ui, Vec2,
    ViewportCommand,
};

use crate::demo::{demo_secret_banner, ClipFilter, DemoCaptureController, SecretShieldBanner};
use crate::i18n::{self, bidi_layout_job, contains_arabic};
use crate::icons;
use crate::theme::{self, *};

/// Shared output sink for `capture_demo_screenshots` so `eframe::run_native` can return saved paths.
#[derive(Debug, Default)]
pub struct CaptureResultSlot {
    pub paths: Vec<PathBuf>,
    pub error: Option<String>,
}

struct ActiveSecretAlert {
    banner: SecretShieldBanner,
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

pub struct ClipAegisApp {
    vault: Vault,
    popup_mode: bool,
    filter: ClipFilter,
    search_query: String,
    selected_id: Option<String>,
    panic_armed_until: Option<Instant>,
    secret_alert: Option<ActiveSecretAlert>,
    toast: Option<ToastNotice>,
    excluded_count: u64,
    textures: HashMap<String, TextureHandle>,
    listener_rx: Option<Receiver<WinEvent>>,
    _listener_handle: Option<ListenerHandle>,
    last_external_hwnd: Option<isize>,
    capture: Option<DemoCaptureController>,
    capture_slot: Option<Arc<Mutex<CaptureResultSlot>>>,
}

impl ClipAegisApp {
    pub fn new_live(cc: &eframe::CreationContext<'_>, vault: Vault, popup_mode: bool) -> Self {
        theme::configure_fonts(&cc.egui_ctx);
        theme::configure_visuals(&cc.egui_ctx);

        let selected_id = vault.entries().first().map(|e| e.id.clone());
        let (listener_rx, listener_handle) = match start_listener_thread() {
            Ok((rx, handle)) => (Some(rx), Some(handle)),
            Err(_) => (None, None),
        };

        Self {
            vault,
            popup_mode,
            filter: ClipFilter::All,
            search_query: String::new(),
            selected_id,
            panic_armed_until: None,
            secret_alert: None,
            toast: None,
            excluded_count: 0,
            textures: HashMap::new(),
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
            popup_mode: false,
            filter: ClipFilter::All,
            search_query: String::new(),
            selected_id,
            panic_armed_until: None,
            secret_alert: Some(ActiveSecretAlert {
                banner: demo_secret_banner(),
                expires_at: None,
            }),
            toast: None,
            excluded_count: 3,
            textures: HashMap::new(),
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

    fn handle_clipboard_update(&mut self) {
        if self.vault.is_incognito() {
            return;
        }

        let snapshot = match read_current_clipboard() {
            Ok(s) => s,
            Err(_) => return,
        };

        match snapshot {
            ClipboardSnapshot::IgnoredSelfWrite | ClipboardSnapshot::EmptyOrUnsupported => {}
            ClipboardSnapshot::ExcludedByFormat { reason } => {
                self.excluded_count += 1;
                self.show_toast(
                    format!("Excluded password-manager item ({reason}) | 0 Disk Writes"),
                    ACCENT_EMERALD,
                );
            }
            ClipboardSnapshot::Text {
                text,
                source_app,
                seq_no,
                exclude_monitor,
                can_include_history,
                can_upload_cloud,
            } => {
                let source = source_app.unwrap_or_else(|| "Windows".to_owned());
                match inspect_clipboard_text(
                    &text,
                    Some(&source),
                    exclude_monitor,
                    can_include_history,
                    can_upload_cloud,
                ) {
                    FirewallDecision::BlockExcludedSource { reason } => {
                        self.excluded_count += 1;
                        self.show_toast(
                            format!("Excluded source ({reason}) | 0 Disk Writes"),
                            ACCENT_EMERALD,
                        );
                    }
                    FirewallDecision::BlockSecret {
                        matches,
                        auto_clear_clipboard,
                    } => {
                        // NEVER persist secrets to disk (0 disk writes for secret payload)
                        let _ = self.vault.record_blocked_secret();
                        let clear_secs = self.vault.config().auto_clear_secrets_secs;
                        if auto_clear_clipboard && clear_secs > 0 {
                            schedule_secret_auto_clear(seq_no, clear_secs);
                        }
                        let (rule_name, preview) = matches.first().map_or_else(
                            || ("Sensitive Secret".to_owned(), "***".to_owned()),
                            |m| (m.rule_id.clone(), m.masked_preview.clone()),
                        );
                        self.secret_alert = Some(ActiveSecretAlert {
                            banner: SecretShieldBanner {
                                rule_name,
                                masked_preview: preview,
                                source_app: source,
                                remaining_secs: clear_secs,
                            },
                            expires_at: Some(
                                Instant::now() + Duration::from_secs(clear_secs.max(1)),
                            ),
                        });
                    }
                    FirewallDecision::Allow { detected_kind_hint } => {
                        let kind = ClipKind::from_hint(detected_kind_hint);
                        match self
                            .vault
                            .insert_text(text, kind, source, Vec::new(), false)
                        {
                            Ok(Some(entry)) => self.selected_id = Some(entry.id),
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
                rgba,
                png_bytes,
                source_app,
                seq_no,
            } => {
                let source = source_app.unwrap_or_else(|| "SnippingTool.exe".to_owned());
                let ocr = run_offline_ocr_rgba(width, height, &rgba, self.is_arabic());
                let secret_hits = scan_secrets(&ocr.text);
                if !secret_hits.is_empty() {
                    let _ = self.vault.record_blocked_secret();
                    let clear_secs = self.vault.config().auto_clear_secrets_secs;
                    if clear_secs > 0 {
                        schedule_secret_auto_clear(seq_no, clear_secs);
                    }
                    let first = &secret_hits[0];
                    self.secret_alert = Some(ActiveSecretAlert {
                        banner: SecretShieldBanner {
                            rule_name: format!("OCR {}", first.rule_id),
                            masked_preview: first.masked_preview.clone(),
                            source_app: source,
                            remaining_secs: clear_secs,
                        },
                        expires_at: Some(Instant::now() + Duration::from_secs(clear_secs.max(1))),
                    });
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
                    Ok(Some(entry)) => self.selected_id = Some(entry.id),
                    Ok(None) => {}
                    Err(err) => {
                        self.show_toast(format!("Vault save blocked: {err}"), ACCENT_CRIMSON);
                    }
                }
            }
        }
    }

    fn handle_hotkey_paste_redacted(&mut self) {
        match read_clipboard_text_for_paste() {
            Ok(Some(raw)) if !raw.is_empty() => {
                let redacted = sanitize_and_redact(&raw);
                let target = self.last_external_hwnd;
                match restore_focus_and_autopaste(target, &redacted) {
                    Ok(dur) => self.show_toast(
                        format!("Redacted auto-paste completed in {} ms", dur.as_millis()),
                        ACCENT_EMERALD,
                    ),
                    Err(err) => self.show_toast(format!("Auto-paste error: {err}"), ACCENT_CRIMSON),
                }
            }
            Ok(_) => self.show_toast(
                "Clipboard has no redaction-eligible text (empty, image, or excluded source)"
                    .to_owned(),
                ACCENT_AMBER,
            ),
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
            self.show_toast(
                "Press Ctrl+Alt+Backspace again within 2 s to WIPE".to_owned(),
                ACCENT_CRIMSON,
            );
        }
    }

    fn execute_panic_wipe(&mut self) {
        self.panic_armed_until = None;
        match self.vault.panic_wipe() {
            Ok(dur) => {
                let _ = clear_clipboard_now();
                self.textures.clear();
                self.selected_id = None;
                self.secret_alert = None;
                self.show_toast(
                    format!(
                        "Panic Wipe completed in {:.2} ms | Key & Vault destroyed",
                        dur.as_secs_f64() * 1000.0
                    ),
                    ACCENT_CRIMSON,
                );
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
        match action {
            ClipAction::AutoPaste => {
                let text = entry.text.clone();
                match restore_focus_and_autopaste(self.last_external_hwnd, &text) {
                    Ok(d) => {
                        self.show_toast(format!("Pasted in {} ms", d.as_millis()), ACCENT_CYAN)
                    }
                    Err(e) => self.show_toast(format!("Paste failed: {e}"), ACCENT_CRIMSON),
                }
            }
            ClipAction::PasteClean => {
                let cleaned = clean_tracking_urls(&entry.text);
                match restore_focus_and_autopaste(self.last_external_hwnd, &cleaned) {
                    Ok(d) => self.show_toast(
                        format!("Clean URL pasted in {} ms", d.as_millis()),
                        ACCENT_EMERALD,
                    ),
                    Err(e) => self.show_toast(format!("Paste clean failed: {e}"), ACCENT_CRIMSON),
                }
            }
            ClipAction::PasteRedacted => {
                let redacted = sanitize_and_redact(&entry.text);
                match restore_focus_and_autopaste(self.last_external_hwnd, &redacted) {
                    Ok(d) => self.show_toast(
                        format!("AI-Safe Redacted pasted in {} ms", d.as_millis()),
                        ACCENT_EMERALD,
                    ),
                    Err(e) => {
                        self.show_toast(format!("Paste redacted failed: {e}"), ACCENT_CRIMSON);
                    }
                }
            }
            ClipAction::TogglePin => {
                if let Ok(pinned) = self.vault.toggle_pin(&entry.id) {
                    let msg = if pinned {
                        "Clip pinned (protected from eviction)".to_owned()
                    } else {
                        "Clip unpinned".to_owned()
                    };
                    self.show_toast(msg, ACCENT_CYAN);
                }
            }
            ClipAction::CopyOcr => {
                let ocr_text = entry.ocr_text.clone().unwrap_or_else(|| entry.text.clone());
                match write_clipboard_text(&ocr_text, true, false) {
                    Ok(_) => self.show_toast("Copied extracted OCR text".to_owned(), ACCENT_VIOLET),
                    Err(e) => self.show_toast(format!("Copy OCR failed: {e}"), ACCENT_CRIMSON),
                }
            }
            ClipAction::Delete => {
                self.textures.remove(&entry.id);
                if self.vault.delete_entry(&entry.id).unwrap_or(false) {
                    self.selected_id = self.vault.entries().first().map(|e| e.id.clone());
                    self.show_toast(
                        "Clip permanently removed from vault".to_owned(),
                        ACCENT_AMBER,
                    );
                }
            }
        }
    }

    fn handle_keyboard_shortcuts(&mut self, ctx: &egui::Context, filtered: &[ClipEntry]) {
        if self.capture.is_some() {
            return;
        }

        let text_editing = ctx.egui_wants_keyboard_input();

        // Global-in-window shortcuts that work even while search is focused
        let ctrl_i = ctx.input(|i| i.modifiers.ctrl && i.key_pressed(Key::I));
        if ctrl_i {
            let next = !self.vault.is_incognito();
            let _ = self.vault.set_incognito(next);
            return;
        }

        let ctrl_alt_bksp = ctx.input(|i| is_non_repeat_panic_chord(&i.events));
        if ctrl_alt_bksp {
            self.handle_panic_hotkey_press();
            return;
        }

        let selected_idx = self
            .selected_id
            .as_ref()
            .and_then(|id| filtered.iter().position(|e| &e.id == id))
            .unwrap_or(0);

        if ctx.input(|i| i.key_pressed(Key::ArrowDown)) && !filtered.is_empty() {
            let next = (selected_idx + 1).min(filtered.len() - 1);
            self.selected_id = Some(filtered[next].id.clone());
            return;
        }
        if ctx.input(|i| i.key_pressed(Key::ArrowUp)) && !filtered.is_empty() {
            let prev = selected_idx.saturating_sub(1);
            self.selected_id = Some(filtered[prev].id.clone());
            return;
        }

        let selected_entry = filtered.get(selected_idx).cloned();

        let ctrl_r = ctx.input(|i| i.modifiers.ctrl && i.key_pressed(Key::R));
        if ctrl_r {
            if let Some(entry) = &selected_entry {
                self.execute_clip_action(entry, ClipAction::PasteRedacted);
            }
            return;
        }

        let shift_enter = ctx.input(|i| i.modifiers.shift && i.key_pressed(Key::Enter));
        if shift_enter {
            if let Some(entry) = &selected_entry {
                self.execute_clip_action(entry, ClipAction::PasteClean);
            }
            return;
        }

        if ctx.input(|i| !i.modifiers.any() && i.key_pressed(Key::Enter)) {
            if let Some(entry) = &selected_entry {
                self.execute_clip_action(entry, ClipAction::AutoPaste);
            }
            return;
        }

        if text_editing {
            return;
        }

        // Quick-paste 1..9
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
        for (idx, key) in digit_keys.iter().enumerate() {
            if ctx.input(|i| !i.modifiers.any() && i.key_pressed(*key)) {
                if let Some(entry) = filtered.get(idx).cloned() {
                    self.selected_id = Some(entry.id.clone());
                    self.execute_clip_action(&entry, ClipAction::AutoPaste);
                }
                return;
            }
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

    fn get_or_decode_texture(
        &mut self,
        ctx: &egui::Context,
        entry: &ClipEntry,
    ) -> Option<TextureHandle> {
        if let Some(handle) = self.textures.get(&entry.id) {
            return Some(handle.clone());
        }
        let b64 = entry.image_png_b64.as_ref()?;
        let png_bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
        let dyn_img =
            image::load_from_memory_with_format(&png_bytes, image::ImageFormat::Png).ok()?;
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
        self.secret_alert = Some(ActiveSecretAlert {
            banner: demo_secret_banner(),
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
                                "v1.0.0",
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
                                self.show_toast(
                                    "Panic Wipe ARMED — click again within 5s to destroy vault & key"
                                        .to_owned(),
                                    ACCENT_CRIMSON,
                                );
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

                        // Blocked Secrets Shield Counter pill (numbers & labels isolated for BiDi!)
                        // Note: inside right_to_left header, widgets added first appear on the right.
                        Frame::new()
                            .fill(ACCENT_AMBER_SOFT)
                            .stroke(Stroke::new(1.0, Color32::from_rgb(0x92, 0x5E, 0x0A)))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::symmetric(9, 5))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    ui.label(
                                        RichText::new(s.zero_disk_label)
                                            .size(11.5)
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
                                    ui.label(
                                        RichText::new("DPAPI + AES-256-GCM")
                                            .size(11.5)
                                            .strong()
                                            .color(ACCENT_EMERALD),
                                    );
                                    let r = icons::icon_slot(ui, 14.0);
                                    icons::draw_lock_icon(ui.painter(), r, ACCENT_EMERALD);
                                });
                            });
                    });
                });

                // Active Secret-Shield Alert Banner (if triggered or in demo)
                if let Some(alert) = &self.secret_alert {
                    let secs = match alert.expires_at {
                        Some(exp) => exp.saturating_duration_since(Instant::now()).as_secs(),
                        None => alert.banner.remaining_secs,
                    };
                    ui.add_space(7.0);
                    Frame::new()
                        .fill(Color32::from_rgb(0x2A, 0x1B, 0x0B))
                        .stroke(Stroke::new(1.0, ACCENT_AMBER))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                let r = icons::icon_slot(ui, 15.0);
                                icons::draw_warning_icon(ui.painter(), r, ACCENT_AMBER);
                                ui.label(
                                    RichText::new(s.secret_shield_prefix)
                                        .size(12.0)
                                        .strong()
                                        .color(ACCENT_AMBER),
                                );
                                render_pill_badge(
                                    ui,
                                    &alert.banner.rule_name,
                                    ACCENT_CRIMSON_SOFT,
                                    ACCENT_CRIMSON,
                                    Color32::from_rgb(0xFC, 0xA5, 0xA5),
                                );
                                render_pill_badge(
                                    ui,
                                    &alert.banner.masked_preview,
                                    SURFACE_ELEVATED,
                                    BORDER_SUBTLE,
                                    TEXT_PRIMARY,
                                );
                                render_pill_badge(
                                    ui,
                                    &alert.banner.source_app,
                                    SURFACE_ELEVATED,
                                    BORDER_SUBTLE,
                                    ACCENT_CYAN,
                                );
                                render_pill_badge(
                                    ui,
                                    "0 Disk Writes",
                                    ACCENT_EMERALD_SOFT,
                                    ACCENT_EMERALD,
                                    ACCENT_EMERALD,
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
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
                                ui.label(
                                    RichText::new(&toast.message)
                                        .size(12.0)
                                        .color(TEXT_PRIMARY),
                                );
                            });
                        });
                }
            });
    }

    fn render_bottom_shortcut_bar(&self, ui: &mut Ui) {
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let rules_count = detector_catalog().len();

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
                    render_shortcut_hint(ui, "P", s.shortcut_pin);
                    render_shortcut_hint(ui, "O", s.shortcut_ocr);
                    render_shortcut_hint(ui, "Del", s.shortcut_del);

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        render_pill_badge(
                            ui,
                            "MCP Redacted",
                            ACCENT_CYAN_SOFT,
                            ACCENT_CYAN,
                            ACCENT_CYAN,
                        );
                        render_pill_badge(
                            ui,
                            &format!("{rules_count}+ Rules"),
                            ACCENT_EMERALD_SOFT,
                            ACCENT_EMERALD,
                            ACCENT_EMERALD,
                        );
                        if self.excluded_count > 0 {
                            render_pill_badge(
                                ui,
                                &format!("{} Excluded", self.excluded_count),
                                SURFACE_ELEVATED,
                                BORDER_SUBTLE,
                                TEXT_SECONDARY,
                            );
                        }
                    });
                });
            });
    }

    fn render_search_and_filters(&mut self, ui: &mut Ui) {
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let (all_c, pin_c, code_c, link_c, ocr_c) = self.filter_counts();

        // Search box with crisp vector magnifying glass
        Frame::new()
            .fill(Color32::from_rgb(0x0B, 0x12, 0x20))
            .stroke(Stroke::new(
                1.0,
                if self.search_query.is_empty() {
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
                    ui.add(
                        TextEdit::singleline(&mut self.search_query)
                            .frame(Frame::NONE)
                            .hint_text(s.search_hint)
                            .desired_width(ui.available_width() - 62.0),
                    );
                    if !self.search_query.is_empty()
                        && ui
                            .add(
                                Button::new(
                                    RichText::new("Clear").size(11.0).color(TEXT_SECONDARY),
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
                    ui.label(RichText::new(msg).size(13.0).color(TEXT_SECONDARY));
                });
            return;
        }

        let mut pending_action: Option<(ClipEntry, ClipAction)> = None;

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

                                // Check if clip contains scrubbable paths, trackers, or patterns
                                if sanitize_and_redact(&entry.text) != entry.text {
                                    render_pill_badge(
                                        ui,
                                        "Ctrl+R Scrub",
                                        ACCENT_AMBER_SOFT,
                                        ACCENT_AMBER,
                                        ACCENT_AMBER,
                                    );
                                }

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let meta = match entry.image_dims {
                                        Some((w, h)) => format!("{w}x{h} px"),
                                        None => format!("{} chars", entry.char_count),
                                    };
                                    ui.label(RichText::new(meta).size(11.0).color(TEXT_MUTED));
                                    ui.label(
                                        RichText::new(relative_time_label(entry.updated_at_ms))
                                            .size(11.0)
                                            .color(TEXT_MUTED),
                                    );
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

                        // Live Smart Paste Sanitizer Diff Pane
                        let cleaned = clean_tracking_urls(&entry.text);
                        let redacted = sanitize_and_redact(&entry.text);
                        let url_changed = cleaned != entry.text;
                        let redact_changed = redacted != entry.text;
                        let secret_hits = scan_secrets(&entry.text);

                        ui.horizontal(|ui| {
                            let r = icons::icon_slot(ui, 16.0);
                            icons::draw_aegis_shield(ui.painter(), r, ACCENT_EMERALD, ACCENT_CYAN);
                            ui.label(
                                RichText::new(s.smart_paste_title)
                                    .size(13.5)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            if !secret_hits.is_empty() {
                                render_pill_badge(
                                    ui,
                                    &format!("{} Secret(s) Scrubbed", secret_hits.len()),
                                    ACCENT_AMBER_SOFT,
                                    ACCENT_AMBER,
                                    ACCENT_AMBER,
                                );
                            }
                            if entry.text.contains("C:\\Users\\")
                                && redacted.contains("C:\\Users\\[USER]\\")
                            {
                                render_pill_badge(
                                    ui,
                                    "Path -> [USER]",
                                    ACCENT_CYAN_SOFT,
                                    ACCENT_CYAN,
                                    ACCENT_CYAN,
                                );
                            }
                            if url_changed {
                                render_pill_badge(
                                    ui,
                                    "Trackers Stripped",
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
                            &cleaned,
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
                            &redacted,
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
                        "Local Vault Encrypted",
                        ACCENT_EMERALD,
                        |p, r| icons::draw_lock_icon(p, r, ACCENT_EMERALD),
                    );
                    render_posture_chip(
                        ui,
                        &format!("{rules_count}+"),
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
                        ui.add_space(8.0);
                        self.render_clip_feed(ui, &filtered);
                    });
                } else {
                    self.render_search_and_filters(ui);
                    ui.add_space(8.0);
                    self.render_clip_feed(ui, &filtered);
                }
            });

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

fn relative_time_label(updated_at_ms: i64) -> String {
    let now_ms = Utc::now().timestamp_millis();
    let diff_secs = ((now_ms - updated_at_ms) / 1000).max(0);
    if diff_secs < 60 {
        "just now".to_owned()
    } else if diff_secs < 3600 {
        format!("{}m ago", diff_secs / 60)
    } else if diff_secs < 86_400 {
        format!("{}h ago", diff_secs / 3600)
    } else {
        format!("{}d ago", diff_secs / 86_400)
    }
}
