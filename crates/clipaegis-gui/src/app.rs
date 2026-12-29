use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use chrono::Utc;
use clipaegis_crypto::{ClipEntry, ClipKind, Vault};
use clipaegis_guard::{
    clean_tracking_urls, detector_catalog, inspect_clipboard_text, sanitize_and_redact,
    sanitize_for_display, sanitize_single_line_display, scan_secrets, search_score,
    FirewallDecision,
};
#[cfg(windows)]
use clipaegis_win::start_listener_thread_with_wake;
use clipaegis_win::{
    clear_clipboard_now, current_external_foreground_hwnd,
    read_clipboard_text_for_paste_with_exclusions,
    read_current_clipboard_with_context_and_exclusions, restore_focus_and_autopaste,
    run_offline_ocr_rgba_on_current_thread, schedule_secret_auto_clear, write_clipboard_text,
    ClipboardSnapshot, ClipboardUpdateContext, HotkeyAction, ListenerHandle, WinEvent,
};
use egui::{
    Align, Color32, ColorImage, CornerRadius, FontId, Frame, Id, Key, Layout, Margin, Modifiers,
    Rect, RichText, ScrollArea, Sense, Stroke, StrokeKind, TextEdit, TextureHandle, TextureOptions,
    Ui, Vec2, ViewportCommand,
};
use image::imageops::FilterType;
use zeroize::{Zeroize, Zeroizing};

use crate::demo::{demo_secret_banner, ClipFilter, DemoCaptureController, SecretShieldBanner};
use crate::exclusions::{is_builtin_excluded_process, ExclusionError, ExclusionList};
use crate::i18n::{self, bidi_layout_job, contains_arabic};
use crate::icons;
use crate::theme::{self, ThemePalette};

const PINNED_STRIP_MAX: usize = 6;
/// Maximum GPU textures retained simultaneously in VRAM (LRU eviction).
const MAX_CACHED_TEXTURES: usize = 16;
/// Maximum preview texture dimension uploaded to GPU (inspector displays <= 560x290).
const MAX_PREVIEW_TEXTURE_DIM: u32 = 1024;
/// Maximum characters formatted in an inspector text box to prevent multi-MB UI layout stalls.
const INSPECTOR_MAX_DISPLAY_CHARS: usize = 16_384;
/// Maximum bytes scanned per entry in the interactive GUI search haystack.
const MAX_SEARCH_HAYSTACK_BYTES: usize = 65_536;
/// Maximum length accepted in the interactive GUI search input box.
const MAX_SEARCH_QUERY_CHARS: usize = 512;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToastTone {
    Accent,
    Safe,
    Warn,
    Danger,
}

impl ToastTone {
    fn color(self, p: ThemePalette) -> Color32 {
        match self {
            Self::Accent => p.accent,
            Self::Safe => p.safe,
            Self::Warn => p.warn,
            Self::Danger => p.danger,
        }
    }
}

struct ToastNotice {
    message: String,
    tone: ToastTone,
    expires_at: Instant,
}

impl Drop for ToastNotice {
    fn drop(&mut self) {
        self.message.zeroize();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClipAction {
    AutoPaste,
    PasteClean,
    PasteRedacted,
    TogglePin,
    CopyOcr,
    Delete,
}

/// Layered `Esc` key outcome resolved in priority order:
/// modal/drawer -> non-empty search -> HUD hide / search blur -> no-op.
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

/// Result emitted asynchronously by the background clipboard/OCR worker thread.
enum CaptureOutcome {
    ExcludedByFormat {
        reason: Zeroizing<String>,
    },
    ExcludedApp {
        app_name: Zeroizing<String>,
    },
    BlockedSecret {
        rule_name: Zeroizing<String>,
        masked_preview: Zeroizing<String>,
        source_app: Zeroizing<String>,
        seq_no: u32,
        auto_clear_clipboard: bool,
    },
    AllowText {
        text: Zeroizing<String>,
        kind: ClipKind,
        source_app: String,
    },
    AllowImage {
        png_bytes: Zeroizing<Vec<u8>>,
        dims: (u32, u32),
        ocr_text: Zeroizing<String>,
        source_app: String,
    },
}

struct EpochCaptureOutcome {
    epoch: u64,
    outcome: CaptureOutcome,
}

struct CaptureWorkerShared {
    pending: Mutex<Option<ClipboardUpdateContext>>,
    cvar: Condvar,
    epoch: AtomicU64,
    shutdown: AtomicBool,
    incognito: AtomicBool,
    prefer_arabic: AtomicBool,
    exclusions: Mutex<ExclusionList>,
}

struct CaptureWorkerHandle {
    shared: Arc<CaptureWorkerShared>,
    result_rx: Receiver<EpochCaptureOutcome>,
}

impl CaptureWorkerHandle {
    fn spawn(
        egui_ctx: egui::Context,
        exclusions: ExclusionList,
        incognito: bool,
        prefer_arabic: bool,
    ) -> Option<Self> {
        let shared = Arc::new(CaptureWorkerShared {
            pending: Mutex::new(None),
            cvar: Condvar::new(),
            epoch: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
            incognito: AtomicBool::new(incognito),
            prefer_arabic: AtomicBool::new(prefer_arabic),
            exclusions: Mutex::new(exclusions),
        });
        let (result_tx, result_rx) = mpsc::channel::<EpochCaptureOutcome>();
        let worker_shared = Arc::clone(&shared);

        thread::Builder::new()
            .name("clipaegis-capture-worker".to_owned())
            .spawn(move || loop {
                let (update_ctx, job_epoch) = {
                    let mut guard = match worker_shared.pending.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    while guard.is_none() && !worker_shared.shutdown.load(Ordering::Acquire) {
                        guard = match worker_shared.cvar.wait(guard) {
                            Ok(g) => g,
                            Err(p) => p.into_inner(),
                        };
                    }
                    if worker_shared.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let ep = worker_shared.epoch.load(Ordering::Acquire);
                    (guard.take(), ep)
                };

                let Some(update_ctx) = update_ctx else {
                    continue;
                };
                if worker_shared.incognito.load(Ordering::Acquire)
                    || worker_shared.epoch.load(Ordering::Acquire) != job_epoch
                {
                    continue;
                }

                let exclusions_snapshot = match worker_shared.exclusions.lock() {
                    Ok(g) => g.clone(),
                    Err(p) => p.into_inner().clone(),
                };
                let prefer_ar = worker_shared.prefer_arabic.load(Ordering::Acquire);

                if let Some(outcome) = process_clipboard_update_off_thread(
                    &update_ctx,
                    &exclusions_snapshot,
                    prefer_ar,
                ) {
                    // Discard & zeroize immediately if Panic Wipe or Incognito invalidated
                    // this job while WinRT OCR or clipboard reading was in flight.
                    if worker_shared.incognito.load(Ordering::Acquire)
                        || worker_shared.epoch.load(Ordering::Acquire) != job_epoch
                    {
                        drop(outcome);
                        continue;
                    }
                    if result_tx
                        .send(EpochCaptureOutcome {
                            epoch: job_epoch,
                            outcome,
                        })
                        .is_err()
                    {
                        break;
                    }
                    egui_ctx.request_repaint();
                }
            })
            .ok()?;

        Some(Self { shared, result_rx })
    }

    fn enqueue(&self, ctx: ClipboardUpdateContext) {
        let mut guard = match self.shared.pending.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *guard = Some(ctx);
        self.shared.cvar.notify_one();
    }

    /// Advances the worker invalidation epoch, cancels any queued pre-wipe clipboard job,
    /// and drains/zeroizes all completed results already sitting in `result_rx`.
    fn invalidate_and_drain(&self) -> u64 {
        let next_epoch = self
            .shared
            .epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        {
            let mut guard = match self.shared.pending.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            *guard = None;
        }
        while self.result_rx.try_recv().is_ok() {}
        next_epoch
    }

    fn set_incognito(&self, paused: bool) {
        self.shared.incognito.store(paused, Ordering::Release);
    }

    fn set_prefer_arabic(&self, ar: bool) {
        self.shared.prefer_arabic.store(ar, Ordering::Release);
    }

    fn sync_exclusions(&self, list: &ExclusionList) {
        let mut guard = match self.shared.exclusions.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *guard = list.clone();
    }
}

impl Drop for CaptureWorkerHandle {
    fn drop(&mut self) {
        self.shared.shutdown.store(true, Ordering::Release);
        self.shared.cvar.notify_one();
    }
}

/// Runs Win32 clipboard reading, DIB/PNG decode, dual-language WinRT OCR, and Secret Firewall
/// scanning entirely off the GUI thread so the UI never blocks or stalls.
fn process_clipboard_update_off_thread(
    update_ctx: &ClipboardUpdateContext,
    exclusions: &ExclusionList,
    prefer_arabic: bool,
) -> Option<CaptureOutcome> {
    let snapshot = read_current_clipboard_with_context_and_exclusions(Some(update_ctx), |app| {
        exclusions.matches_process(app)
    })
    .ok()?;

    match snapshot {
        ClipboardSnapshot::IgnoredSelfWrite | ClipboardSnapshot::EmptyOrUnsupported => None,
        ClipboardSnapshot::ExcludedByFormat { reason } => Some(CaptureOutcome::ExcludedByFormat {
            reason: Zeroizing::new(reason),
        }),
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
                .is_some_and(|app| exclusions.matches_process(app))
            {
                text.zeroize();
                return Some(CaptureOutcome::ExcludedApp {
                    app_name: Zeroizing::new(source_app.unwrap_or_else(|| "Windows".to_owned())),
                });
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
                    text.zeroize();
                    Some(CaptureOutcome::ExcludedByFormat {
                        reason: Zeroizing::new(reason),
                    })
                }
                FirewallDecision::BlockSecret {
                    matches,
                    auto_clear_clipboard,
                } => {
                    text.zeroize();
                    let (rule_name, masked_preview) = matches.first().map_or_else(
                        || ("Sensitive Secret".to_owned(), "[REDACTED]".to_owned()),
                        |m| (m.rule_id.clone(), m.masked_preview.clone()),
                    );
                    Some(CaptureOutcome::BlockedSecret {
                        rule_name: Zeroizing::new(rule_name),
                        masked_preview: Zeroizing::new(masked_preview),
                        source_app: Zeroizing::new(source),
                        seq_no,
                        auto_clear_clipboard,
                    })
                }
                FirewallDecision::Allow { detected_kind_hint } => Some(CaptureOutcome::AllowText {
                    text: Zeroizing::new(text),
                    kind: ClipKind::from_hint(detected_kind_hint),
                    source_app: source,
                }),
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
            let mut png_bytes = Zeroizing::new(png_bytes);
            if source_app
                .as_deref()
                .is_some_and(|app| exclusions.matches_process(app))
            {
                let mut rgba = Zeroizing::new(rgba);
                rgba.zeroize();
                png_bytes.zeroize();
                return Some(CaptureOutcome::ExcludedApp {
                    app_name: Zeroizing::new(source_app.unwrap_or_else(|| "Windows".to_owned())),
                });
            }

            let source = source_app.unwrap_or_else(|| "SnippingTool.exe".to_owned());
            // Run dual-language WinRT OCR directly on this background worker thread (implicit MTA).
            let mut ocr =
                run_offline_ocr_rgba_on_current_thread(width, height, rgba, prefer_arabic);
            let secret_hits = scan_secrets(&ocr.text);
            if !secret_hits.is_empty() {
                ocr.text.zeroize();
                png_bytes.zeroize();
                let first = &secret_hits[0];
                return Some(CaptureOutcome::BlockedSecret {
                    rule_name: Zeroizing::new(format!("OCR {}", first.rule_id)),
                    masked_preview: Zeroizing::new(first.masked_preview.clone()),
                    source_app: Zeroizing::new(source),
                    seq_no,
                    auto_clear_clipboard: true,
                });
            }

            let ocr_text = if ocr.text.trim().is_empty() {
                ocr.fallback_note
                    .unwrap_or_else(|| format!("Encrypted screenshot ({width}x{height} px)"))
            } else {
                ocr.text
            };

            Some(CaptureOutcome::AllowImage {
                png_bytes,
                dims: (width, height),
                ocr_text: Zeroizing::new(ocr_text),
                source_app: source,
            })
        }
    }
}

pub struct ClipAegisApp {
    vault: Vault,
    vault_revision: u64,
    data_dir: Option<PathBuf>,
    exclusions: ExclusionList,
    exclusions_modal_open: bool,
    posture_drawer_open: bool,
    exclusion_input: String,
    exclusion_error: Option<ExclusionError>,
    popup_mode: bool,
    hud_visible: bool,
    filter: ClipFilter,
    search_query: String,
    filtered_cache: Vec<usize>,
    filtered_cache_rev: u64,
    filtered_cache_filter: ClipFilter,
    filtered_cache_query: String,
    focus_search_requested: bool,
    scroll_to_selected: bool,
    selected_id: Option<String>,
    panic_armed_until: Option<Instant>,
    secret_alert: Option<ActiveSecretAlert>,
    toast: Option<ToastNotice>,
    max_texture_dim: u32,
    textures: HashMap<String, TextureHandle>,
    texture_lru: VecDeque<String>,
    failed_textures: HashSet<String>,
    scrubbable_cache: HashMap<String, (String, bool)>,
    inspector_cache: Option<CachedInspectorDiff>,
    listener_rx: Option<Receiver<WinEvent>>,
    _listener_handle: Option<ListenerHandle>,
    capture_worker: Option<CaptureWorkerHandle>,
    capture_epoch: u64,
    last_dispatched_seq_no: Option<u32>,
    last_external_hwnd: Option<isize>,
    capture: Option<DemoCaptureController>,
    capture_slot: Option<Arc<Mutex<CaptureResultSlot>>>,
}

impl Drop for ClipAegisApp {
    fn drop(&mut self) {
        self.clear_sensitive_ui_buffers();
    }
}

impl ClipAegisApp {
    fn clear_sensitive_ui_buffers(&mut self) {
        self.search_query.zeroize();
        self.search_query.clear();
        self.filtered_cache_query.zeroize();
        self.filtered_cache_query.clear();
        self.exclusion_input.zeroize();
        self.exclusion_input.clear();
        if let Some(id) = self.selected_id.as_mut() {
            id.zeroize();
        }
        self.selected_id = None;
        self.inspector_cache = None;
        for (mut k, (mut h, _)) in self.scrubbable_cache.drain() {
            k.zeroize();
            h.zeroize();
        }
        self.textures.clear();
        self.texture_lru.clear();
        self.failed_textures.clear();
        self.filtered_cache.clear();
        self.secret_alert = None;
        self.toast = None;
    }

    #[cfg(windows)]
    pub fn new_live(
        cc: &eframe::CreationContext<'_>,
        vault: Vault,
        data_dir: PathBuf,
        popup_mode: bool,
    ) -> Self {
        let dark_mode = vault.config().dark_mode;
        theme::configure_fonts(&cc.egui_ctx);
        theme::configure_visuals(&cc.egui_ctx, dark_mode);

        let max_texture_dim = cc
            .wgpu_render_state
            .as_ref()
            .map(|rs| rs.device.limits().max_texture_dimension_2d)
            .unwrap_or(4096)
            .clamp(256, 8192);

        let mut exclusions = ExclusionList::load_from_dir(&data_dir);
        exclusions.ensure_builtins();
        let selected_id = vault.entries().first().map(|e| e.id.clone());
        let ar = vault.config().language_ar;

        let wake_ctx = cc.egui_ctx.clone();
        let wake_cb: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            wake_ctx.request_repaint();
        });

        let mut startup_toast: Option<ToastNotice> = None;
        let (listener_rx, listener_handle) = match start_listener_thread_with_wake(Some(wake_cb)) {
            Ok((rx, handle)) => {
                let hk = handle.hotkey_status();
                if !hk.all_registered() {
                    let failed_list = hk.failed_hotkey_names().join(", ");
                    let msg = if ar {
                        format!(
                            "تعذّر تسجيل بعض الاختصارات العالمية ({failed_list}) — قد تكون مستخدمة من تطبيق آخر"
                        )
                    } else {
                        format!(
                            "Global hotkey registration skipped for {failed_list} (in use by another app)"
                        )
                    };
                    startup_toast = Some(ToastNotice {
                        message: msg,
                        tone: ToastTone::Warn,
                        expires_at: Instant::now() + Duration::from_secs(8),
                    });
                }
                (Some(rx), Some(handle))
            }
            Err(err) => {
                let msg = if ar {
                    format!("تعذّر تشغيل مراقب الحافظة والاختصارات العالمية ({err})")
                } else {
                    format!("Clipboard monitor & global hotkeys unavailable ({err})")
                };
                startup_toast = Some(ToastNotice {
                    message: msg,
                    tone: ToastTone::Danger,
                    expires_at: Instant::now() + Duration::from_secs(10),
                });
                (None, None)
            }
        };

        let capture_worker = CaptureWorkerHandle::spawn(
            cc.egui_ctx.clone(),
            exclusions.clone(),
            vault.is_incognito(),
            ar,
        );

        Self {
            vault,
            vault_revision: 1,
            data_dir: Some(data_dir),
            exclusions,
            exclusions_modal_open: false,
            posture_drawer_open: false,
            exclusion_input: String::new(),
            exclusion_error: None,
            popup_mode,
            hud_visible: true,
            filter: ClipFilter::All,
            search_query: String::new(),
            filtered_cache: Vec::new(),
            filtered_cache_rev: 0,
            filtered_cache_filter: ClipFilter::All,
            filtered_cache_query: String::new(),
            focus_search_requested: popup_mode,
            scroll_to_selected: false,
            selected_id,
            panic_armed_until: None,
            secret_alert: None,
            toast: startup_toast,
            max_texture_dim,
            textures: HashMap::new(),
            texture_lru: VecDeque::new(),
            failed_textures: HashSet::new(),
            scrubbable_cache: HashMap::new(),
            inspector_cache: None,
            listener_rx,
            _listener_handle: listener_handle,
            capture_worker,
            capture_epoch: 0,
            last_dispatched_seq_no: None,
            last_external_hwnd: current_external_foreground_hwnd(),
            capture: None,
            capture_slot: None,
        }
    }

    #[cfg(windows)]
    pub fn new_demo_capture(
        cc: &eframe::CreationContext<'_>,
        vault: Vault,
        controller: DemoCaptureController,
        result_slot: Arc<Mutex<CaptureResultSlot>>,
    ) -> Self {
        let dark_mode = vault.config().dark_mode;
        theme::configure_fonts(&cc.egui_ctx);
        theme::configure_visuals(&cc.egui_ctx, dark_mode);

        let max_texture_dim = cc
            .wgpu_render_state
            .as_ref()
            .map(|rs| rs.device.limits().max_texture_dimension_2d)
            .unwrap_or(4096)
            .clamp(256, 8192);

        let selected_id = vault.entries().first().map(|e| e.id.clone());

        Self {
            vault,
            vault_revision: 1,
            data_dir: None,
            exclusions: ExclusionList::default_list(),
            exclusions_modal_open: false,
            posture_drawer_open: false,
            exclusion_input: String::new(),
            exclusion_error: None,
            popup_mode: false,
            hud_visible: true,
            filter: ClipFilter::All,
            search_query: String::new(),
            filtered_cache: Vec::new(),
            filtered_cache_rev: 0,
            filtered_cache_filter: ClipFilter::All,
            filtered_cache_query: String::new(),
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
            max_texture_dim,
            textures: HashMap::new(),
            texture_lru: VecDeque::new(),
            failed_textures: HashSet::new(),
            scrubbable_cache: HashMap::new(),
            inspector_cache: None,
            listener_rx: None,
            _listener_handle: None,
            capture_worker: None,
            capture_epoch: 0,
            last_dispatched_seq_no: None,
            last_external_hwnd: None,
            capture: Some(controller),
            capture_slot: Some(result_slot),
        }
    }

    /// Headless constructor used by automated UI control, theme, RTL, and security unit tests.
    #[cfg(test)]
    pub(crate) fn new_for_headless_test(
        ctx: &egui::Context,
        vault: Vault,
        data_dir: Option<PathBuf>,
        popup_mode: bool,
    ) -> Self {
        let dark_mode = vault.config().dark_mode;
        theme::configure_visuals(ctx, dark_mode);
        let exclusions = match &data_dir {
            Some(dir) => {
                let mut list = ExclusionList::load_from_dir(dir);
                list.ensure_builtins();
                list
            }
            None => ExclusionList::default_list(),
        };
        let selected_id = vault.entries().first().map(|e| e.id.clone());

        Self {
            vault,
            vault_revision: 1,
            data_dir,
            exclusions,
            exclusions_modal_open: false,
            posture_drawer_open: false,
            exclusion_input: String::new(),
            exclusion_error: None,
            popup_mode,
            hud_visible: true,
            filter: ClipFilter::All,
            search_query: String::new(),
            filtered_cache: Vec::new(),
            filtered_cache_rev: 0,
            filtered_cache_filter: ClipFilter::All,
            filtered_cache_query: String::new(),
            focus_search_requested: false,
            scroll_to_selected: false,
            selected_id,
            panic_armed_until: None,
            secret_alert: None,
            toast: None,
            max_texture_dim: 4096,
            textures: HashMap::new(),
            texture_lru: VecDeque::new(),
            failed_textures: HashSet::new(),
            scrubbable_cache: HashMap::new(),
            inspector_cache: None,
            listener_rx: None,
            _listener_handle: None,
            capture_worker: None,
            capture_epoch: 0,
            last_dispatched_seq_no: None,
            last_external_hwnd: None,
            capture: None,
            capture_slot: None,
        }
    }

    fn bump_vault_revision(&mut self) {
        self.vault_revision = self.vault_revision.wrapping_add(1);
    }

    pub(crate) fn is_arabic(&self) -> bool {
        self.vault.config().language_ar
    }

    pub(crate) fn is_dark_mode(&self) -> bool {
        self.vault.config().dark_mode
    }

    fn palette(&self) -> ThemePalette {
        theme::palette(self.is_dark_mode())
    }

    pub(crate) fn set_arabic(&mut self, ar: bool) {
        let mut cfg = self.vault.config().clone();
        cfg.language_ar = ar;
        let _ = self.vault.update_config(cfg);
        if let Some(worker) = &self.capture_worker {
            worker.set_prefer_arabic(ar);
        }
    }

    pub(crate) fn set_dark_mode(&mut self, ctx: &egui::Context, dark: bool) {
        let mut cfg = self.vault.config().clone();
        cfg.dark_mode = dark;
        let _ = self.vault.update_config(cfg);
        theme::set_theme_mode(ctx, dark);
    }

    pub(crate) fn set_incognito_mode(&mut self, paused: bool) {
        let _ = self.vault.set_incognito(paused);
        if let Some(worker) = &self.capture_worker {
            worker.set_incognito(paused);
            if paused {
                self.capture_epoch = worker.invalidate_and_drain();
            }
        }
    }

    fn persist_exclusions(&mut self) {
        if let Some(worker) = &self.capture_worker {
            worker.sync_exclusions(&self.exclusions);
        }
        if let Some(dir) = &self.data_dir {
            if let Err(err) = self.exclusions.save_to_dir(dir) {
                self.show_toast(err, ToastTone::Danger);
            }
        }
    }

    fn try_add_excluded_process(&mut self) {
        let raw = self.exclusion_input.clone();
        match self.exclusions.add(&raw) {
            Ok(added) => {
                self.exclusion_input.zeroize();
                self.exclusion_input.clear();
                self.exclusion_error = None;
                self.persist_exclusions();
                let msg = if self.is_arabic() {
                    format!("تمت إضافة {added} إلى قائمة الاستبعاد")
                } else {
                    format!("Added {added} to excluded processes")
                };
                self.show_toast(msg, ToastTone::Safe);
            }
            Err(err) => {
                self.exclusion_error = Some(err);
            }
        }
    }

    fn remove_excluded_process(&mut self, name: &str) {
        // Built-in password managers are permanently enforced at runtime and cannot be removed.
        if is_builtin_excluded_process(name) {
            return;
        }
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
        self.show_toast(msg, ToastTone::Accent);
    }

    /// Recomputes `self.filtered_cache` (indices into `self.vault.entries()`) ONLY when the vault
    /// revision, active filter tab, or search query changes — zero per-frame `ClipEntry` cloning.
    fn ensure_filtered_cache(&mut self) {
        if self.filtered_cache_rev == self.vault_revision
            && self.filtered_cache_filter == self.filter
            && self.filtered_cache_query == self.search_query
        {
            return;
        }

        let trimmed_query = self.search_query.trim();
        let has_query = !trimmed_query.is_empty();
        let mut scored: Vec<(i64, usize)> = self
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
                if !has_query {
                    Some((1000, idx))
                } else {
                    let bounded_text = prefix_on_char_boundary(&e.text, MAX_SEARCH_HAYSTACK_BYTES);
                    let ocr_slice = match e.ocr_text.as_deref() {
                        Some(ocr) if ocr != e.text.as_str() => {
                            prefix_on_char_boundary(ocr, MAX_SEARCH_HAYSTACK_BYTES)
                        }
                        _ => "",
                    };
                    let haystack = format!(
                        "{bounded_text} {ocr_slice} {} {}",
                        e.source_app,
                        e.tags.join(" ")
                    );
                    search_score(trimmed_query, &haystack).map(|s| (s, idx))
                }
            })
            .collect();

        if has_query {
            scored.sort_by_key(|a| (std::cmp::Reverse(a.0), a.1));
        }

        self.filtered_cache.clear();
        self.filtered_cache
            .extend(scored.into_iter().map(|(_, idx)| idx));
        self.filtered_cache_rev = self.vault_revision;
        self.filtered_cache_filter = self.filter;
        self.filtered_cache_query.clone_from(&self.search_query);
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

        // 1. Drain Win32 listener events, coalescing duplicate ClipboardUpdated bursts by seq_no.
        let mut latest_clipboard_update: Option<ClipboardUpdateContext> = None;
        let mut pending_hotkeys: Vec<HotkeyAction> = Vec::new();
        if let Some(rx) = &self.listener_rx {
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    WinEvent::ClipboardUpdated(update_ctx) => {
                        latest_clipboard_update = Some(update_ctx);
                    }
                    WinEvent::Hotkey(action) => pending_hotkeys.push(action),
                }
            }
        }

        let panic_pending = pending_hotkeys.contains(&HotkeyAction::PanicWipe);

        if !panic_pending {
            if let Some(update_ctx) = latest_clipboard_update {
                let duplicate_seq = self.last_dispatched_seq_no == Some(update_ctx.seq_no);
                if !duplicate_seq && !self.vault.is_incognito() {
                    self.last_dispatched_seq_no = Some(update_ctx.seq_no);
                    if let Some(worker) = &self.capture_worker {
                        worker.enqueue(update_ctx);
                    }
                }
            }

            // 2. Drain completed off-thread clipboard/OCR capture outcomes, discarding stale epochs.
            let mut capture_outcomes = Vec::new();
            let active_epoch = self.capture_epoch;
            if let Some(worker) = &self.capture_worker {
                while let Ok(msg) = worker.result_rx.try_recv() {
                    if msg.epoch == active_epoch {
                        capture_outcomes.push(msg.outcome);
                    }
                }
            }
            for outcome in capture_outcomes {
                self.apply_capture_outcome(outcome);
            }
        }

        // 3. Dispatch global hotkeys.
        for action in pending_hotkeys {
            match action {
                HotkeyAction::TogglePopup => {
                    self.handle_toggle_popup_hotkey(ctx, is_focused);
                }
                HotkeyAction::PasteRedacted => {
                    self.handle_hotkey_paste_redacted();
                }
                HotkeyAction::PanicWipe => {
                    self.handle_panic_hotkey_press();
                }
            }
        }

        // Listener & worker callbacks trigger immediate repaints on events; keep a light
        // timer strictly for countdown / toast expiry / foreground HWND tracking.
        ctx.request_repaint_after(Duration::from_millis(250));
    }

    fn handle_toggle_popup_hotkey(&mut self, ctx: &egui::Context, is_focused: bool) {
        if self.popup_mode && self.hud_visible && is_focused {
            self.hud_visible = false;
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            return;
        }
        if let Some(hwnd) = current_external_foreground_hwnd() {
            self.last_external_hwnd = Some(hwnd);
        }
        self.hud_visible = true;
        self.focus_search_requested = true;
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Focus);
    }

    pub(crate) fn raise_secret_alert(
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

        // Defense-in-depth: scan full input BEFORE truncation so a truncated raw secret can
        // never slip below a detector's minimum length and leak secret entropy into the banner.
        let safe_rule = sanitize_single_line_display(&rule_name, 36);
        let safe_source = sanitize_single_line_display(&source_app, 32);
        let safe_preview = if !scan_secrets(&masked_preview).is_empty() {
            "[REDACTED]".to_owned()
        } else {
            let candidate = sanitize_single_line_display(&masked_preview, 24);
            if candidate.is_empty() || !scan_secrets(&candidate).is_empty() {
                "[REDACTED]".to_owned()
            } else {
                candidate
            }
        };

        self.secret_alert = Some(ActiveSecretAlert {
            banner: SecretShieldBanner {
                rule_name: safe_rule,
                masked_preview: safe_preview,
                source_app: safe_source,
                remaining_secs: clamped_secs,
            },
            auto_clear_at,
            expires_at: Some(expires_at),
        });
    }

    fn apply_capture_outcome(&mut self, outcome: CaptureOutcome) {
        if self.vault.is_incognito() {
            return;
        }
        match outcome {
            CaptureOutcome::ExcludedByFormat { reason } => {
                let safe_reason = sanitize_single_line_display(&reason, 80);
                let msg = if self.is_arabic() {
                    format!("تم استبعاد عنصر مدير كلمات المرور ({safe_reason}) · 0 كتابة على القرص")
                } else {
                    format!("Excluded password-manager item ({safe_reason}) · 0 disk writes")
                };
                self.show_toast(msg, ToastTone::Safe);
            }
            CaptureOutcome::ExcludedApp { app_name } => {
                let safe_app = sanitize_single_line_display(&app_name, 48);
                let msg = if self.is_arabic() {
                    format!("تم استبعاد التطبيق ({safe_app}) · 0 كتابة على القرص")
                } else {
                    format!("Excluded app ({safe_app}) · 0 disk writes")
                };
                self.show_toast(msg, ToastTone::Safe);
            }
            CaptureOutcome::BlockedSecret {
                rule_name,
                masked_preview,
                source_app,
                seq_no,
                auto_clear_clipboard,
            } => {
                self.raise_secret_alert(
                    rule_name.to_string(),
                    masked_preview.to_string(),
                    source_app.to_string(),
                    seq_no,
                    auto_clear_clipboard,
                );
            }
            CaptureOutcome::AllowText {
                mut text,
                kind,
                source_app,
            } => {
                let owned_text = std::mem::take(&mut *text);
                match self
                    .vault
                    .insert_text(owned_text, kind, source_app, Vec::new(), false)
                {
                    Ok(Some(entry)) => {
                        self.selected_id = Some(entry.id.clone());
                        self.bump_vault_revision();
                        self.prune_entry_caches();
                    }
                    Ok(None) => {}
                    Err(err) => {
                        self.show_toast(format!("Vault save blocked: {err}"), ToastTone::Danger);
                    }
                }
            }
            CaptureOutcome::AllowImage {
                png_bytes,
                dims,
                mut ocr_text,
                source_app,
            } => {
                let owned_ocr = std::mem::take(&mut *ocr_text);
                match self.vault.insert_image_ocr(
                    &png_bytes,
                    dims,
                    owned_ocr,
                    source_app,
                    vec!["ocr".to_owned()],
                ) {
                    Ok(Some(entry)) => {
                        self.selected_id = Some(entry.id.clone());
                        self.bump_vault_revision();
                        self.prune_entry_caches();
                    }
                    Ok(None) => {}
                    Err(err) => {
                        self.show_toast(format!("Vault save blocked: {err}"), ToastTone::Danger);
                    }
                }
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
                        "Redacted paste aborted fail-closed: residual secret detected".to_owned()
                    };
                    self.show_toast(msg, ToastTone::Danger);
                    return;
                }
                let target = self.last_external_hwnd;
                match restore_focus_and_autopaste(target, &redacted) {
                    Ok(outcome) => {
                        let msg = if outcome.pasted_to_target {
                            if ar {
                                format!("تم اللصق المنقّح خلال {} ms", outcome.elapsed.as_millis())
                            } else {
                                format!(
                                    "Redacted paste completed in {} ms",
                                    outcome.elapsed.as_millis()
                                )
                            }
                        } else if ar {
                            "تم نسخ النص المنقّح إلى الحافظة (لا توجد نافذة خارجية نشطة)".to_owned()
                        } else {
                            "Redacted text copied to clipboard (no external target window)"
                                .to_owned()
                        };
                        self.show_toast(msg, ToastTone::Safe);
                    }
                    Err(err) => self.show_toast(format!("Paste error: {err}"), ToastTone::Danger),
                }
                redacted.zeroize();
            }
            Ok(_) => {
                let msg = if ar {
                    "لا يوجد نص مؤهل للتنقيح في الحافظة حالياً".to_owned()
                } else {
                    "Clipboard has no redaction-eligible text (empty, image, or excluded source)"
                        .to_owned()
                };
                self.show_toast(msg, ToastTone::Warn);
            }
            Err(err) => self.show_toast(format!("Clipboard read failed: {err}"), ToastTone::Danger),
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
                "Press Ctrl+Alt+Backspace again within 2s to wipe vault & clipboard".to_owned()
            };
            self.show_toast(msg, ToastTone::Danger);
        }
    }

    pub(crate) fn execute_panic_wipe(&mut self) {
        self.panic_armed_until = None;
        let ar = self.is_arabic();
        let started = Instant::now();

        // Advance worker epoch and drain queued/completed capture jobs BEFORE wiping the vault
        // so any in-flight background OCR or clipboard read can never re-insert pre-wipe data.
        if let Some(worker) = &self.capture_worker {
            self.capture_epoch = worker.invalidate_and_drain();
        }
        self.last_dispatched_seq_no = None;

        let wipe_res = self.vault.panic_wipe();
        let clip_res = clear_clipboard_now();
        let total_elapsed = started.elapsed();

        // Always zeroize & clear ALL GUI plaintext caches, GPU textures, search buffers, inputs,
        // modals, and alerts unconditionally even if `vault.panic_wipe()` returned a partial error.
        self.clear_sensitive_ui_buffers();
        self.exclusions_modal_open = false;
        self.posture_drawer_open = false;
        self.exclusion_error = None;
        self.bump_vault_revision();
        if let Some(worker) = &self.capture_worker {
            while worker.result_rx.try_recv().is_ok() {}
        }

        match (wipe_res, clip_res) {
            (Ok(_), Ok(())) => {
                let ms = total_elapsed.as_secs_f64() * 1000.0;
                let msg = if ar {
                    format!("اكتمل المسح الطارئ خلال {ms:.2} ms · تم إتلاف المفتاح والخزنة والحافظة")
                } else {
                    format!("Panic wipe completed in {ms:.2} ms · Key, vault & clipboard cleared")
                };
                self.show_toast(msg, ToastTone::Danger);
            }
            (Err(err), _) => self.show_toast(
                format!("Panic wipe partial failure (RAM & clipboard cleared): {err}"),
                ToastTone::Danger,
            ),
            (Ok(_), Err(clip_err)) => self.show_toast(
                format!("Vault wiped, but OS clipboard clear failed: {clip_err}"),
                ToastTone::Danger,
            ),
        }
    }

    fn show_toast(&mut self, message: String, tone: ToastTone) {
        self.toast = Some(ToastNotice {
            message: sanitize_single_line_display(&message, 180),
            tone,
            expires_at: Instant::now() + Duration::from_secs(4),
        });
    }

    pub(crate) fn execute_clip_action(&mut self, entry: &ClipEntry, action: ClipAction) {
        let ar = self.is_arabic();
        match action {
            ClipAction::AutoPaste => {
                let mut text = Zeroizing::new(entry.text.clone());
                match restore_focus_and_autopaste(self.last_external_hwnd, &text) {
                    Ok(outcome) => {
                        let msg = if outcome.pasted_to_target {
                            if ar {
                                format!("تم اللصق خلال {} ms", outcome.elapsed.as_millis())
                            } else {
                                format!("Pasted in {} ms", outcome.elapsed.as_millis())
                            }
                        } else if ar {
                            "تم النسخ إلى الحافظة (لا توجد نافذة خارجية نشطة)".to_owned()
                        } else {
                            "Copied to clipboard (no external target window)".to_owned()
                        };
                        self.show_toast(msg, ToastTone::Accent);
                    }
                    Err(e) => self.show_toast(format!("Paste failed: {e}"), ToastTone::Danger),
                }
                text.zeroize();
            }
            ClipAction::PasteClean => {
                let mut cleaned = Zeroizing::new(clean_tracking_urls(&entry.text));
                match restore_focus_and_autopaste(self.last_external_hwnd, &cleaned) {
                    Ok(outcome) => {
                        let msg = if outcome.pasted_to_target {
                            if ar {
                                format!(
                                    "تم لصق الرابط النظيف خلال {} ms",
                                    outcome.elapsed.as_millis()
                                )
                            } else {
                                format!("Clean URL pasted in {} ms", outcome.elapsed.as_millis())
                            }
                        } else if ar {
                            "تم نسخ الرابط النظيف إلى الحافظة (لا توجد نافذة خارجية نشطة)".to_owned()
                        } else {
                            "Clean URL copied to clipboard (no external target window)".to_owned()
                        };
                        self.show_toast(msg, ToastTone::Safe);
                    }
                    Err(e) => {
                        self.show_toast(format!("Paste clean failed: {e}"), ToastTone::Danger)
                    }
                }
                cleaned.zeroize();
            }
            ClipAction::PasteRedacted => {
                let mut redacted = Zeroizing::new(sanitize_and_redact(&entry.text));
                if !scan_secrets(&redacted).is_empty() {
                    redacted.zeroize();
                    let msg = if ar {
                        "تم إيقاف اللصق لحماية أسرار لم يتم تنقيحها بالكامل".to_owned()
                    } else {
                        "Paste redacted aborted fail-closed: residual secret detected".to_owned()
                    };
                    self.show_toast(msg, ToastTone::Danger);
                    return;
                }
                match restore_focus_and_autopaste(self.last_external_hwnd, &redacted) {
                    Ok(outcome) => {
                        let msg = if outcome.pasted_to_target {
                            if ar {
                                format!("تم اللصق المنقّح خلال {} ms", outcome.elapsed.as_millis())
                            } else {
                                format!(
                                    "AI-safe redacted pasted in {} ms",
                                    outcome.elapsed.as_millis()
                                )
                            }
                        } else if ar {
                            "تم نسخ النص المنقّح إلى الحافظة (لا توجد نافذة خارجية نشطة)".to_owned()
                        } else {
                            "AI-safe redacted copied to clipboard (no external target window)"
                                .to_owned()
                        };
                        self.show_toast(msg, ToastTone::Safe);
                    }
                    Err(e) => {
                        self.show_toast(format!("Paste redacted failed: {e}"), ToastTone::Danger);
                    }
                }
                redacted.zeroize();
            }
            ClipAction::TogglePin => {
                if let Ok(pinned) = self.vault.toggle_pin(&entry.id) {
                    self.bump_vault_revision();
                    let msg = match (ar, pinned) {
                        (true, true) => "تم تثبيت العنصر (محمي من الحذف التلقائي)".to_owned(),
                        (true, false) => "تم إلغاء التثبيت".to_owned(),
                        (false, true) => "Clip pinned (protected from eviction)".to_owned(),
                        (false, false) => "Clip unpinned".to_owned(),
                    };
                    self.show_toast(msg, ToastTone::Accent);
                }
            }
            ClipAction::CopyOcr => {
                let mut ocr_text =
                    Zeroizing::new(entry.ocr_text.clone().unwrap_or_else(|| entry.text.clone()));
                match write_clipboard_text(&ocr_text, true, true) {
                    Ok(_) => {
                        let msg = if ar {
                            "تم نسخ النص المستخرج من الصورة".to_owned()
                        } else {
                            "Copied extracted OCR text".to_owned()
                        };
                        self.show_toast(msg, ToastTone::Accent);
                    }
                    Err(e) => self.show_toast(format!("Copy OCR failed: {e}"), ToastTone::Danger),
                }
                ocr_text.zeroize();
            }
            ClipAction::Delete => {
                self.textures.remove(&entry.id);
                self.texture_lru.retain(|k| k != &entry.id);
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
                    self.bump_vault_revision();
                    self.selected_id = self.vault.entries().first().map(|e| e.id.clone());
                    let msg = if ar {
                        "تم حذف العنصر نهائياً من الخزنة".to_owned()
                    } else {
                        "Clip permanently removed from vault".to_owned()
                    };
                    self.show_toast(msg, ToastTone::Warn);
                }
            }
        }
    }

    fn handle_keyboard_shortcuts(&mut self, ctx: &egui::Context, filtered_indices: &[usize]) {
        if self.capture.is_some() {
            return;
        }

        // Safety panic chord always stays active even if a modal is open.
        let ctrl_alt_bksp = ctx.input(|i| is_non_repeat_panic_chord(&i.events));
        if ctrl_alt_bksp {
            self.handle_panic_hotkey_press();
            return;
        }

        let search_id = search_input_id();
        let search_focused = ctx.memory(|m| m.has_focus(search_id));
        let overlay_open = self.exclusions_modal_open || self.posture_drawer_open;

        // Layered Esc handling: Close modal/drawer -> Clear search -> Hide HUD / Blur search
        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
            match resolve_escape_action(
                overlay_open,
                !self.search_query.is_empty(),
                search_focused,
                self.popup_mode,
            ) {
                EscapeAction::CloseModal => {
                    if self.exclusions_modal_open {
                        self.exclusions_modal_open = false;
                        self.exclusion_error = None;
                    } else {
                        self.posture_drawer_open = false;
                    }
                }
                EscapeAction::ClearSearch => {
                    self.search_query.zeroize();
                    self.search_query.clear();
                }
                EscapeAction::BlurSearch => {
                    ctx.memory_mut(|m| m.surrender_focus(search_id));
                }
                EscapeAction::HideHud => {
                    ctx.memory_mut(|m| m.surrender_focus(search_id));
                    self.hud_visible = false;
                    ctx.send_viewport_cmd(ViewportCommand::Visible(false));
                }
                EscapeAction::NoOp => {}
            }
            return;
        }

        // Do not let vault shortcuts fire behind an open modal.
        if self.exclusions_modal_open {
            return;
        }

        // In-window Alt+V fallback (mirrors global TogglePopup hotkey if OS registration collided)
        if ctx.input_mut(|i| i.consume_key(Modifiers::ALT, Key::V)) {
            let is_focused = ctx.input(|i| i.viewport().focused).unwrap_or(true);
            self.handle_toggle_popup_hotkey(ctx, is_focused);
            return;
        }

        // In-window Ctrl+Shift+R fallback (mirrors global live-clipboard Paste Redacted hotkey)
        if ctx.input_mut(|i| i.consume_key(Modifiers::CTRL | Modifiers::SHIFT, Key::R)) {
            self.handle_hotkey_paste_redacted();
            return;
        }

        // Ctrl+F focuses the vault search box
        if ctx.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::F)) {
            ctx.memory_mut(|m| m.request_focus(search_id));
            return;
        }

        // Tab toggles focus between search input and keyboard-only list navigation (1..9 / P / Del)
        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Tab)) {
            if search_focused {
                ctx.memory_mut(|m| m.surrender_focus(search_id));
            } else {
                ctx.memory_mut(|m| m.request_focus(search_id));
            }
            return;
        }

        // Ctrl+I toggles Incognito Pause mode
        if ctx.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::I)) {
            let next = !self.vault.is_incognito();
            self.set_incognito_mode(next);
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

        let entries = self.vault.entries();
        let selected_pos = self
            .selected_id
            .as_ref()
            .and_then(|id| {
                filtered_indices
                    .iter()
                    .position(|&entry_idx| entries.get(entry_idx).is_some_and(|e| &e.id == id))
            })
            .unwrap_or(0);

        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown)) {
            if let Some(next) = resolve_navigation_index(selected_pos, filtered_indices.len(), 1) {
                if let Some(entry) = entries.get(filtered_indices[next]) {
                    self.selected_id = Some(entry.id.clone());
                    self.scroll_to_selected = true;
                }
            }
            return;
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp)) {
            if let Some(prev) = resolve_navigation_index(selected_pos, filtered_indices.len(), -1) {
                if let Some(entry) = entries.get(filtered_indices[prev]) {
                    self.selected_id = Some(entry.id.clone());
                    self.scroll_to_selected = true;
                }
            }
            return;
        }

        let selected_entry_idx = filtered_indices.get(selected_pos).copied();

        if ctx.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::R)) {
            if let Some(entry) = selected_entry_idx
                .and_then(|idx| self.vault.entries().get(idx))
                .cloned()
            {
                self.execute_clip_action(&entry, ClipAction::PasteRedacted);
            }
            return;
        }

        if ctx.input_mut(|i| i.consume_key(Modifiers::SHIFT, Key::Enter)) {
            if let Some(entry) = selected_entry_idx
                .and_then(|idx| self.vault.entries().get(idx))
                .cloned()
            {
                self.execute_clip_action(&entry, ClipAction::PasteClean);
            }
            return;
        }

        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter)) {
            if let Some(entry) = selected_entry_idx
                .and_then(|idx| self.vault.entries().get(idx))
                .cloned()
            {
                self.execute_clip_action(&entry, ClipAction::AutoPaste);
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
                    filtered_indices.len(),
                ) {
                    if let Some(entry) = self.vault.entries().get(filtered_indices[slot]).cloned() {
                        self.selected_id = Some(entry.id.clone());
                        self.execute_clip_action(&entry, ClipAction::AutoPaste);
                    }
                    return;
                }
            }
        }

        if text_editing {
            return;
        }

        if let Some(entry_idx) = selected_entry_idx {
            if ctx.input(|i| !i.modifiers.any() && i.key_pressed(Key::P)) {
                if let Some(entry) = self.vault.entries().get(entry_idx).cloned() {
                    self.execute_clip_action(&entry, ClipAction::TogglePin);
                }
            } else if ctx.input(|i| !i.modifiers.any() && i.key_pressed(Key::O))
                && self
                    .vault
                    .entries()
                    .get(entry_idx)
                    .is_some_and(|e| e.kind == ClipKind::ImageOcr)
            {
                if let Some(entry) = self.vault.entries().get(entry_idx).cloned() {
                    self.execute_clip_action(&entry, ClipAction::CopyOcr);
                }
            } else if ctx.input(|i| i.key_pressed(Key::Delete)) {
                if let Some(entry) = self.vault.entries().get(entry_idx).cloned() {
                    self.execute_clip_action(&entry, ClipAction::Delete);
                }
            }
        }
    }

    fn prune_entry_caches(&mut self) {
        self.textures
            .retain(|id, _| self.vault.get_by_id(id).is_some());
        self.texture_lru.retain(|id| self.textures.contains_key(id));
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

    fn entry_is_scrubbable_at(&mut self, entry_idx: usize) -> bool {
        let Some(entry) = self.vault.entries().get(entry_idx) else {
            return false;
        };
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

    fn ensure_inspector_diff_at(&mut self, entry_idx: usize) {
        let Some(entry) = self.vault.entries().get(entry_idx) else {
            self.inspector_cache = None;
            return;
        };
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
    }

    fn touch_texture_lru(&mut self, entry_id: &str) {
        if let Some(pos) = self.texture_lru.iter().position(|k| k == entry_id) {
            self.texture_lru.remove(pos);
        }
        self.texture_lru.push_back(entry_id.to_owned());
        while self.textures.len() > MAX_CACHED_TEXTURES {
            if let Some(oldest) = self.texture_lru.pop_front() {
                self.textures.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn get_or_decode_texture_at(
        &mut self,
        ctx: &egui::Context,
        entry_idx: usize,
    ) -> Option<TextureHandle> {
        const MAX_DECODE_DIM: u32 = 8192;
        const MAX_DECODE_PIXELS: usize = 16_777_216;

        let entry = self.vault.entries().get(entry_idx)?;
        let entry_id = entry.id.clone();

        if let Some(handle) = self.textures.get(&entry_id).cloned() {
            self.touch_texture_lru(&entry_id);
            return Some(handle);
        }
        if self.failed_textures.contains(&entry_id) {
            return None;
        }
        let b64 = entry.image_png_b64.as_ref()?;
        let Ok(png_bytes) = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map(Zeroizing::new)
        else {
            self.failed_textures.insert(entry_id);
            return None;
        };

        let make_limits = || {
            let mut limits = image::Limits::default();
            limits.max_image_width = Some(MAX_DECODE_DIM);
            limits.max_image_height = Some(MAX_DECODE_DIM);
            limits.max_alloc = Some(256 * 1024 * 1024);
            limits
        };

        let mut dim_reader =
            image::ImageReader::with_format(Cursor::new(&*png_bytes), image::ImageFormat::Png);
        dim_reader.limits(make_limits());
        let Ok((width, height)) = dim_reader.into_dimensions() else {
            self.failed_textures.insert(entry_id);
            return None;
        };
        let valid_dims = width > 0
            && height > 0
            && width <= MAX_DECODE_DIM
            && height <= MAX_DECODE_DIM
            && (width as usize)
                .checked_mul(height as usize)
                .is_some_and(|px| px <= MAX_DECODE_PIXELS);
        if !valid_dims {
            self.failed_textures.insert(entry_id);
            return None;
        }

        let mut reader =
            image::ImageReader::with_format(Cursor::new(&*png_bytes), image::ImageFormat::Png);
        reader.limits(make_limits());
        let Ok(dyn_img) = reader.decode() else {
            self.failed_textures.insert(entry_id);
            return None;
        };
        let mut rgba = dyn_img.to_rgba8();

        let upload_cap = self.max_texture_dim.clamp(64, MAX_PREVIEW_TEXTURE_DIM);
        if rgba.width() > upload_cap || rgba.height() > upload_cap {
            let scale = f64::from(upload_cap) / f64::from(rgba.width().max(rgba.height()));
            let new_w = ((f64::from(rgba.width()) * scale).round() as u32).clamp(1, upload_cap);
            let new_h = ((f64::from(rgba.height()) * scale).round() as u32).clamp(1, upload_cap);
            rgba = image::imageops::resize(&rgba, new_w, new_h, FilterType::Triangle);
        }

        let size = [rgba.width() as usize, rgba.height() as usize];
        let color_image = ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
        let handle = ctx.load_texture(
            format!("clip-img-{entry_id}"),
            color_image,
            TextureOptions::LINEAR,
        );
        self.textures.insert(entry_id.clone(), handle.clone());
        self.touch_texture_lru(&entry_id);
        Some(handle)
    }

    fn apply_demo_scene_if_needed(&mut self, ctx: &egui::Context) {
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
        self.set_dark_mode(ctx, scene.dark_mode);
        self.popup_mode = scene.popup_mode;
        self.set_incognito_mode(scene.incognito);
        self.filter = scene.filter;
        self.search_query = scene.search_query.to_owned();
        self.selected_id = Some(target_id);
        self.exclusions_modal_open = false;
        self.posture_drawer_open = false;
        self.bump_vault_revision();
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

    /// Minimal native top bar: App mark + subtle status dot, Incognito toggle, Theme Light/Dark
    /// toggle, EN/العربية toggle, Exclusions button, and Panic Wipe danger action.
    fn render_top_header(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let p = self.palette();
        let ar = self.is_arabic();
        let dark = self.is_dark_mode();
        let s = i18n::strings(ar);
        let blocked_count = self.vault.config().blocked_secrets_count;
        let incognito = self.vault.is_incognito();
        let excluded_len = self.exclusions.len();
        let panic_armed = self
            .panic_armed_until
            .is_some_and(|until| Instant::now() < until);

        let mut toggle_posture = false;
        let mut toggle_exclusions = false;
        let mut toggle_theme = false;
        let mut toggle_lang = false;
        let mut toggle_incognito = false;
        let mut panic_clicked = false;

        egui::Panel::top("aegis_top_header")
            .frame(
                Frame::new()
                    .fill(p.panel)
                    .inner_margin(Margin::symmetric(16, 10))
                    .stroke(Stroke::NONE),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;

                    // Brand mark + clean title
                    let shield_rect = icons::icon_slot(ui, 22.0);
                    icons::draw_aegis_shield(ui.painter(), shield_rect, p.accent, p.safe);

                    ui.label(
                        RichText::new("ClipAegis")
                            .size(15.5)
                            .strong()
                            .color(p.ink_primary),
                    );
                    ui.label(
                        RichText::new(concat!("v", env!("CARGO_PKG_VERSION")))
                            .size(11.0)
                            .color(p.ink_muted),
                    );

                    ui.add_space(4.0);

                    // Subtle status dot + clickable status trigger for Security Posture drawer
                    let dot_color = if incognito { p.warn } else { p.safe };
                    let status_text = if incognito {
                        s.status_paused
                    } else {
                        s.status_encrypted
                    };
                    let status_resp = Frame::new()
                        .fill(if self.posture_drawer_open {
                            p.elevated
                        } else {
                            Color32::TRANSPARENT
                        })
                        .stroke(if self.posture_drawer_open {
                            Stroke::new(1.0, p.hairline)
                        } else {
                            Stroke::NONE
                        })
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(7, 3))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0;
                                let (dot_rect, _) =
                                    ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                                ui.painter()
                                    .circle_filled(dot_rect.center(), 3.5, dot_color);
                                ui.label(
                                    RichText::new(status_text).size(11.5).color(p.ink_secondary),
                                );
                                if blocked_count > 0 && !self.popup_mode {
                                    ui.label(RichText::new("·").size(11.5).color(p.ink_muted));
                                    if ar {
                                        ui.label(
                                            RichText::new(s.blocked_label)
                                                .size(11.5)
                                                .color(p.ink_muted),
                                        );
                                        ui.label(
                                            RichText::new(blocked_count.to_string())
                                                .size(11.5)
                                                .color(p.ink_secondary),
                                        );
                                    } else {
                                        ui.label(
                                            RichText::new(format!("{blocked_count} blocked"))
                                                .size(11.5)
                                                .color(p.ink_muted),
                                        );
                                    }
                                }
                            });
                        })
                        .response
                        .interact(Sense::click())
                        .on_hover_text(s.btn_posture_details);

                    if status_resp.hovered() && !self.posture_drawer_open {
                        ui.painter().rect_stroke(
                            status_resp.rect,
                            CornerRadius::same(6),
                            Stroke::new(1.0, p.hairline),
                            StrokeKind::Inside,
                        );
                    }
                    if status_resp.clicked() {
                        toggle_posture = true;
                    }

                    // Right-aligned calm native controls (zero rainbow pill soup)
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 5.0;

                        // 1. Panic Wipe danger action
                        let (wipe_fill, wipe_stroke, wipe_fg, wipe_label) = if panic_armed {
                            (
                                p.danger,
                                Stroke::new(1.0, p.danger),
                                p.accent_ink,
                                s.panic_confirm,
                            )
                        } else {
                            (
                                Color32::TRANSPARENT,
                                Stroke::new(1.0, p.hairline),
                                p.danger,
                                s.panic_wipe,
                            )
                        };
                        if render_native_button(
                            ui,
                            p,
                            wipe_fill,
                            wipe_stroke,
                            wipe_fg,
                            wipe_label,
                            if panic_armed {
                                Some("Click again to wipe vault & clipboard")
                            } else {
                                Some("Ctrl+Alt+Backspace x2")
                            },
                            |painter, r| icons::draw_bolt_wipe_icon(painter, r, wipe_fg),
                        ) {
                            panic_clicked = true;
                        }

                        // 2. Exclusions manager button
                        let ex_label = format!("{} ({excluded_len})", s.btn_exclusions);
                        let (ex_fill, ex_stroke, ex_fg) = if self.exclusions_modal_open {
                            (p.accent_soft, Stroke::new(1.0, p.accent), p.accent)
                        } else {
                            (
                                Color32::TRANSPARENT,
                                Stroke::new(1.0, p.hairline),
                                p.ink_secondary,
                            )
                        };
                        if render_native_button(
                            ui,
                            p,
                            ex_fill,
                            ex_stroke,
                            ex_fg,
                            &ex_label,
                            Some(s.exclusions_footer_tooltip),
                            |painter, r| icons::draw_exclusions_icon(painter, r, ex_fg),
                        ) {
                            toggle_exclusions = true;
                        }

                        // 3. Language EN / العربية toggle
                        if render_native_button(
                            ui,
                            p,
                            Color32::TRANSPARENT,
                            Stroke::new(1.0, p.hairline),
                            p.ink_secondary,
                            s.lang_toggle_target,
                            None,
                            |painter, r| icons::draw_globe_icon(painter, r, p.ink_secondary),
                        ) {
                            toggle_lang = true;
                        }

                        // 4. Light / Dark theme toggle
                        let (theme_label, theme_tip) = if dark {
                            (s.theme_light, s.theme_tooltip_to_light)
                        } else {
                            (s.theme_dark, s.theme_tooltip_to_dark)
                        };
                        if render_native_button(
                            ui,
                            p,
                            Color32::TRANSPARENT,
                            Stroke::new(1.0, p.hairline),
                            p.ink_secondary,
                            theme_label,
                            Some(theme_tip),
                            |painter, r| {
                                if dark {
                                    icons::draw_sun_icon(painter, r, p.ink_secondary);
                                } else {
                                    icons::draw_moon_icon(painter, r, p.ink_secondary);
                                }
                            },
                        ) {
                            toggle_theme = true;
                        }

                        // 5. Incognito Pause toggle (Ctrl+I)
                        let (inc_fill, inc_stroke, inc_fg, inc_label) = if incognito {
                            (
                                p.warn_soft,
                                Stroke::new(1.0, p.warn),
                                p.warn,
                                s.incognito_active,
                            )
                        } else {
                            (
                                Color32::TRANSPARENT,
                                Stroke::new(1.0, p.hairline),
                                p.ink_secondary,
                                s.incognito_off,
                            )
                        };
                        if render_native_button(
                            ui,
                            p,
                            inc_fill,
                            inc_stroke,
                            inc_fg,
                            inc_label,
                            Some("Ctrl+I"),
                            |painter, r| icons::draw_incognito_icon(painter, r, inc_fg),
                        ) {
                            toggle_incognito = true;
                        }
                    });
                });

                // Crisp single 1px bottom hairline divider across the header panel
                let rect = ui.max_rect();
                ui.painter().line_segment(
                    [
                        egui::pos2(rect.left() - 16.0, rect.bottom() + 10.0),
                        egui::pos2(rect.right() + 16.0, rect.bottom() + 10.0),
                    ],
                    Stroke::new(1.0, p.hairline),
                );
            });

        if toggle_posture {
            self.posture_drawer_open = !self.posture_drawer_open;
        }
        if toggle_exclusions {
            self.exclusions_modal_open = !self.exclusions_modal_open;
            self.exclusion_error = None;
        }
        if toggle_theme {
            self.set_dark_mode(&ctx, !dark);
        }
        if toggle_lang {
            self.set_arabic(!ar);
        }
        if toggle_incognito {
            self.set_incognito_mode(!incognito);
        }
        if panic_clicked {
            if panic_armed {
                self.execute_panic_wipe();
            } else {
                self.panic_armed_until = Some(Instant::now() + Duration::from_secs(5));
                let msg = if ar {
                    "المسح الطارئ جاهز — انقر مرة أخرى خلال 5 ثوانٍ لإتلاف الخزنة والمفتاح".to_owned()
                } else {
                    "Panic wipe armed — click again within 5s to destroy vault & key".to_owned()
                };
                self.show_toast(msg, ToastTone::Danger);
            }
        }
    }

    /// ONE unified, compact inline notification strip rendered ONLY when a secret was blocked
    /// or Incognito mode is paused (never two stacked warning boxes or rainbow pills).
    fn render_inline_notification_strip(&mut self, ui: &mut Ui) {
        let p = self.palette();
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let incognito = self.vault.is_incognito();

        let mut trigger_live_redact = false;
        let mut dismiss_alert = false;
        let mut resume_incognito = false;

        if let Some(alert) = &self.secret_alert {
            let secs = match alert.auto_clear_at {
                Some(exp) => exp.saturating_duration_since(Instant::now()).as_secs(),
                None => alert.banner.remaining_secs,
            };
            let rule_text = sanitize_single_line_display(&alert.banner.rule_name, 26);
            let preview_text = sanitize_single_line_display(&alert.banner.masked_preview, 18);
            let source_text = sanitize_single_line_display(&alert.banner.source_app, 22);

            let resp = Frame::new()
                .fill(p.warn_soft)
                .stroke(Stroke::new(1.0, p.hairline))
                .corner_radius(CornerRadius::same(7))
                .inner_margin(Margin::symmetric(12, 7))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        let r = icons::icon_slot(ui, 14.0);
                        icons::draw_warning_icon(ui.painter(), r, p.warn);

                        ui.label(
                            RichText::new(s.secret_blocked_title)
                                .size(12.0)
                                .strong()
                                .color(p.ink_primary),
                        );

                        let summary = if ar {
                            if incognito {
                                format!(
                                    "{rule_text} ({preview_text}) · {source_text} · {secs}s · {}",
                                    s.status_paused
                                )
                            } else {
                                format!("{rule_text} ({preview_text}) · {source_text} · {secs}s")
                            }
                        } else if incognito {
                            format!(
                                "{rule_text} ({preview_text}) {} {source_text} · {} {secs}s · {}",
                                s.secret_blocked_from, s.auto_clear_prefix, s.status_paused
                            )
                        } else {
                            format!(
                                "{rule_text} ({preview_text}) {} {source_text} · {} {secs}s",
                                s.secret_blocked_from, s.auto_clear_prefix
                            )
                        };
                        ui.label(RichText::new(summary).size(12.0).color(p.ink_secondary));

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;

                            if render_icon_only_button(
                                ui,
                                p,
                                p.ink_muted,
                                s.dismiss_tooltip,
                                |painter, r| icons::draw_close_icon(painter, r, p.ink_muted),
                            ) {
                                dismiss_alert = true;
                            }

                            if render_native_button(
                                ui,
                                p,
                                p.panel,
                                Stroke::new(1.0, p.safe),
                                p.safe,
                                s.btn_paste_redacted,
                                Some("Ctrl+Shift+R"),
                                |painter, r| icons::draw_aegis_shield(painter, r, p.safe, p.safe),
                            ) {
                                trigger_live_redact = true;
                            }
                        });
                    });
                })
                .response;

            paint_leading_accent_bar(ui.painter(), resp.rect, p.warn, ar);
            ui.add_space(8.0);
        } else if incognito {
            let resp = Frame::new()
                .fill(p.warn_soft)
                .stroke(Stroke::new(1.0, p.hairline))
                .corner_radius(CornerRadius::same(7))
                .inner_margin(Margin::symmetric(12, 7))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 7.0;
                        let r = icons::icon_slot(ui, 14.0);
                        icons::draw_incognito_icon(ui.painter(), r, p.warn);

                        let job = bidi_layout_job(
                            s.posture_incognito_banner,
                            FontId::proportional(12.0),
                            p.ink_primary,
                            (ui.available_width() - 100.0).max(160.0),
                            ar,
                        );
                        ui.label(job);

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if render_native_text_button(
                                ui,
                                p,
                                p.panel,
                                Stroke::new(1.0, p.hairline),
                                p.ink_primary,
                                s.btn_resume,
                                Some("Ctrl+I"),
                            ) {
                                resume_incognito = true;
                            }
                        });
                    });
                })
                .response;

            paint_leading_accent_bar(ui.painter(), resp.rect, p.warn, ar);
            ui.add_space(8.0);
        }

        // Transient action feedback toast (single quiet strip with dismiss)
        let mut dismiss_toast = false;
        if let Some(toast) = &self.toast {
            let accent = toast.tone.color(p);
            let resp = Frame::new()
                .fill(p.panel)
                .stroke(Stroke::new(1.0, p.hairline))
                .corner_radius(CornerRadius::same(7))
                .inner_margin(Margin::symmetric(11, 6))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 7.0;
                        let r = icons::icon_slot(ui, 13.0);
                        icons::draw_check_icon(ui.painter(), r, accent);
                        let job = bidi_layout_job(
                            &toast.message,
                            FontId::proportional(12.0),
                            p.ink_primary,
                            (ui.available_width() - 32.0).max(160.0),
                            ar && contains_arabic(&toast.message),
                        );
                        ui.label(job);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if render_icon_only_button(
                                ui,
                                p,
                                p.ink_muted,
                                s.dismiss_tooltip,
                                |painter, r| icons::draw_close_icon(painter, r, p.ink_muted),
                            ) {
                                dismiss_toast = true;
                            }
                        });
                    });
                })
                .response;
            paint_leading_accent_bar(ui.painter(), resp.rect, accent, ar);
            ui.add_space(8.0);
        }

        if dismiss_toast {
            self.toast = None;
        }
        if dismiss_alert {
            self.secret_alert = None;
        }
        if resume_incognito {
            self.set_incognito_mode(false);
        }
        if trigger_live_redact {
            self.handle_hotkey_paste_redacted();
        }
    }

    /// Compact, toggleable Security Posture details drawer (collapsed by default so the main
    /// vault/HUD stays calm and content-first).
    fn render_posture_drawer(&mut self, ui: &mut Ui) {
        if !self.posture_drawer_open {
            return;
        }

        let p = self.palette();
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let rules_count = detector_catalog().len();
        let blocked_count = self.vault.config().blocked_secrets_count;
        let excluded_len = self.exclusions.len();

        let mut close_drawer = false;
        let mut open_exclusions = false;

        Frame::new()
            .fill(p.panel)
            .stroke(Stroke::new(1.0, p.hairline))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let r = icons::icon_slot(ui, 14.0);
                    icons::draw_lock_icon(ui.painter(), r, p.safe);
                    ui.label(
                        RichText::new(s.posture_title)
                            .size(12.5)
                            .strong()
                            .color(p.ink_primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if render_icon_only_button(
                            ui,
                            p,
                            p.ink_muted,
                            s.dismiss_tooltip,
                            |painter, r| icons::draw_close_icon(painter, r, p.ink_muted),
                        ) {
                            close_drawer = true;
                        }
                        if render_native_text_button(
                            ui,
                            p,
                            p.elevated,
                            Stroke::new(1.0, p.hairline),
                            p.accent,
                            &format!("{} ({excluded_len})", s.posture_manage_exclusions),
                            None,
                        ) {
                            open_exclusions = true;
                        }
                    });
                });

                ui.add_space(6.0);
                let firewall_val = if ar {
                    format!(
                        "{rules_count} {} · {blocked_count} {}",
                        s.footer_rules_label, s.blocked_label
                    )
                } else {
                    format!("{rules_count} active rules · {blocked_count} blocked")
                };

                let val_max_w = (ui.available_width() - 140.0).max(200.0);
                egui::Grid::new("aegis_posture_grid")
                    .num_columns(2)
                    .spacing([18.0, 4.0])
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(s.posture_encryption_key)
                                .size(11.5)
                                .color(p.ink_muted),
                        );
                        ui.label(
                            RichText::new("DPAPI + AES-256-GCM (Header AAD)")
                                .size(11.5)
                                .color(p.ink_primary),
                        );
                        ui.end_row();

                        ui.label(
                            RichText::new(s.posture_firewall_key)
                                .size(11.5)
                                .color(p.ink_muted),
                        );
                        if ar {
                            ui.label(bidi_layout_job(
                                &firewall_val,
                                FontId::proportional(11.5),
                                p.ink_primary,
                                val_max_w,
                                true,
                            ));
                        } else {
                            ui.label(RichText::new(firewall_val).size(11.5).color(p.ink_primary));
                        }
                        ui.end_row();

                        ui.label(
                            RichText::new(s.posture_storage_key)
                                .size(11.5)
                                .color(p.ink_muted),
                        );
                        if ar {
                            ui.label(bidi_layout_job(
                                s.posture_storage_val,
                                FontId::proportional(11.5),
                                p.ink_primary,
                                val_max_w,
                                true,
                            ));
                        } else {
                            ui.label(
                                RichText::new(s.posture_storage_val)
                                    .size(11.5)
                                    .color(p.ink_primary),
                            );
                        }
                        ui.end_row();

                        ui.label(
                            RichText::new(s.posture_mcp_key)
                                .size(11.5)
                                .color(p.ink_muted),
                        );
                        if ar {
                            ui.label(bidi_layout_job(
                                s.posture_mcp_val,
                                FontId::proportional(11.5),
                                p.ink_primary,
                                val_max_w,
                                true,
                            ));
                        } else {
                            ui.label(
                                RichText::new(s.posture_mcp_val)
                                    .size(11.5)
                                    .color(p.ink_primary),
                            );
                        }
                        ui.end_row();
                    });
            });

        ui.add_space(8.0);

        if close_drawer {
            self.posture_drawer_open = false;
        }
        if open_exclusions {
            self.posture_drawer_open = false;
            self.exclusions_modal_open = true;
            self.exclusion_error = None;
        }
    }

    /// Quiet native status footer: muted keyboard hints on the left, factual security status
    /// summary + Security details trigger on the right (no bordered keycap/pill soup).
    fn render_bottom_shortcut_bar(&mut self, ui: &mut Ui) {
        let p = self.palette();
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let rules_count = detector_catalog().len();
        let mut toggle_posture = false;

        egui::Panel::bottom("aegis_shortcut_bar")
            .frame(
                Frame::new()
                    .fill(p.panel)
                    .inner_margin(Margin::symmetric(16, 6))
                    .stroke(Stroke::NONE),
            )
            .show(ui, |ui| {
                // Crisp single 1px top hairline across footer
                let rect = ui.max_rect();
                ui.painter().line_segment(
                    [
                        egui::pos2(rect.left() - 16.0, rect.top() - 6.0),
                        egui::pos2(rect.right() + 16.0, rect.top() - 6.0),
                    ],
                    Stroke::new(1.0, p.hairline),
                );

                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    render_quiet_shortcut_hint(ui, p, "1–9", s.shortcut_quick);
                    render_quiet_shortcut_hint(ui, p, "Enter", s.shortcut_paste);
                    render_quiet_shortcut_hint(ui, p, "Shift+Enter", s.shortcut_clean);
                    render_quiet_shortcut_hint(ui, p, "Ctrl+R", s.shortcut_redact);
                    if self.popup_mode {
                        render_quiet_shortcut_hint(ui, p, "Tab", s.shortcut_search);
                        render_quiet_shortcut_hint(ui, p, "Esc", s.shortcut_esc);
                    } else {
                        render_quiet_shortcut_hint(ui, p, "P", s.shortcut_pin);
                        render_quiet_shortcut_hint(ui, p, "O", s.shortcut_ocr);
                        render_quiet_shortcut_hint(ui, p, "Del", s.shortcut_del);
                        render_quiet_shortcut_hint(ui, p, "Tab", s.shortcut_search);
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;

                        let details_fg = if self.posture_drawer_open {
                            p.accent
                        } else {
                            p.ink_secondary
                        };
                        let details_resp = Frame::new()
                            .fill(Color32::TRANSPARENT)
                            .corner_radius(CornerRadius::same(4))
                            .inner_margin(Margin::symmetric(5, 1))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 4.0;
                                    let ir = icons::icon_slot(ui, 12.0);
                                    icons::draw_info_icon(ui.painter(), ir, details_fg);
                                    ui.label(
                                        RichText::new(s.btn_posture_details)
                                            .size(11.0)
                                            .color(details_fg),
                                    );
                                });
                            })
                            .response
                            .interact(Sense::click());
                        if details_resp.clicked() {
                            toggle_posture = true;
                        }

                        if ar {
                            // Keep Arabic & ASCII tokens in isolated labels so harfrust shapes
                            // every Arabic word cleanly without BiDi reversal.
                            ui.label(RichText::new("·").size(11.0).color(p.ink_muted));
                            ui.label(
                                RichText::new(s.footer_mcp_label)
                                    .size(11.0)
                                    .color(p.ink_muted),
                            );
                            ui.label(RichText::new("MCP").size(11.0).color(p.ink_muted));
                            ui.label(RichText::new("·").size(11.0).color(p.ink_muted));
                            ui.label(
                                RichText::new(s.footer_rules_label)
                                    .size(11.0)
                                    .color(p.ink_muted),
                            );
                            ui.label(
                                RichText::new(rules_count.to_string())
                                    .size(11.0)
                                    .color(p.ink_muted),
                            );
                            ui.label(RichText::new("·").size(11.0).color(p.ink_muted));
                            ui.label(
                                RichText::new("DPAPI + AES-256-GCM")
                                    .size(11.0)
                                    .color(p.ink_muted),
                            );
                        } else {
                            let footer_summary = format!(
                                "DPAPI + AES-256-GCM · {rules_count} rules · {}",
                                i18n::format_mcp_pill(false)
                            );
                            ui.label(RichText::new(footer_summary).size(11.0).color(p.ink_muted));
                        }
                    });
                });
            });

        if toggle_posture {
            self.posture_drawer_open = !self.posture_drawer_open;
        }
    }

    fn render_exclusions_modal(&mut self, ctx: &egui::Context) {
        if !self.exclusions_modal_open {
            return;
        }

        let p = self.palette();
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let modal_w = (ctx.content_rect().width() - 48.0).clamp(380.0, 580.0);

        let mut close_requested = false;
        let mut add_requested = false;
        let mut remove_target: Option<String> = None;
        let mut reset_requested = false;

        let modal_resp = egui::Modal::new(Id::unique("aegis_exclusions_modal"))
            .backdrop_color(p.backdrop)
            .frame(
                Frame::new()
                    .fill(p.panel)
                    .stroke(Stroke::new(1.0, p.hairline))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(18)),
            )
            .show(ctx, |ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(modal_w, 0.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_min_width(modal_w);
                        ui.set_max_width(modal_w);

                        // Modal header
                        ui.horizontal(|ui| {
                            let r = icons::icon_slot(ui, 16.0);
                            icons::draw_aegis_shield(ui.painter(), r, p.accent, p.safe);
                            ui.label(
                                RichText::new(s.exclusions_title)
                                    .size(15.0)
                                    .strong()
                                    .color(p.ink_primary),
                            );
                            ui.label(
                                RichText::new(format!("({})", self.exclusions.len()))
                                    .size(12.5)
                                    .color(p.ink_muted),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if render_icon_only_button(
                                    ui,
                                    p,
                                    p.ink_secondary,
                                    s.dismiss_tooltip,
                                    |painter, r| {
                                        icons::draw_close_icon(painter, r, p.ink_secondary)
                                    },
                                ) {
                                    close_requested = true;
                                }
                            });
                        });

                        ui.add_space(6.0);
                        let sub_job = bidi_layout_job(
                            s.exclusions_subtitle,
                            FontId::proportional(12.0),
                            p.ink_secondary,
                            modal_w,
                            ar,
                        );
                        ui.label(sub_job);

                        ui.add_space(12.0);

                        // Add executable filename row
                        ui.horizontal(|ui| {
                            let input_w = (modal_w - 64.0).max(200.0);
                            let input_resp = ui.add(
                                TextEdit::singleline(&mut self.exclusion_input)
                                    .id(Id::unique("aegis_exclusion_input"))
                                    .hint_text(s.exclusions_input_hint)
                                    .char_limit(128)
                                    .desired_width(input_w),
                            );
                            if input_resp.changed() {
                                self.exclusion_error = None;
                            }
                            if input_resp.lost_focus() && ctx.input(|i| i.key_pressed(Key::Enter)) {
                                add_requested = true;
                                input_resp.request_focus();
                            }

                            if render_native_text_button(
                                ui,
                                p,
                                p.accent,
                                Stroke::new(1.0, p.accent),
                                p.accent_ink,
                                s.exclusions_btn_add,
                                None,
                            ) {
                                add_requested = true;
                            }
                        });

                        if let Some(err) = self.exclusion_error {
                            ui.add_space(5.0);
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
                                p.danger,
                                modal_w,
                                ar,
                            );
                            ui.label(err_job);
                        }

                        ui.add_space(10.0);

                        // Configured processes list (explicitly bounded 3-column grid so Modal never overflows)
                        let inner_w = (modal_w - 22.0).max(240.0);
                        Frame::new()
                            .fill(p.recessed)
                            .stroke(Stroke::new(1.0, p.hairline))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::same(10))
                            .show(ui, |ui| {
                                ui.set_min_width(inner_w);
                                ui.set_max_width(inner_w);
                                ScrollArea::vertical()
                                    .id_salt("exclusions_chips_scroll")
                                    .min_scrolled_height(152.0)
                                    .max_height(220.0)
                                    .auto_shrink([false, true])
                                    .show(ui, |ui| {
                                        if self.exclusions.is_empty() {
                                            let empty_job = bidi_layout_job(
                                                s.exclusions_empty,
                                                FontId::proportional(12.0),
                                                p.ink_muted,
                                                inner_w,
                                                ar,
                                            );
                                            ui.label(empty_job);
                                        } else {
                                            egui::Grid::new("exclusions_proc_grid")
                                                .num_columns(3)
                                                .spacing([8.0, 6.0])
                                                .show(ui, |ui| {
                                                    for (idx, proc_name) in self
                                                        .exclusions
                                                        .processes()
                                                        .iter()
                                                        .enumerate()
                                                    {
                                                        let builtin =
                                                            is_builtin_excluded_process(proc_name);
                                                        let safe_proc =
                                                            sanitize_single_line_display(
                                                                proc_name, 22,
                                                            );
                                                        Frame::new()
                                                            .fill(p.panel)
                                                            .stroke(Stroke::new(1.0, p.hairline))
                                                            .corner_radius(CornerRadius::same(6))
                                                            .inner_margin(Margin::symmetric(8, 4))
                                                            .show(ui, |ui| {
                                                                ui.horizontal(|ui| {
                                                                    ui.spacing_mut()
                                                                        .item_spacing
                                                                        .x = 5.0;
                                                                    ui.label(
                                                                        RichText::new(
                                                                            safe_proc.as_str(),
                                                                        )
                                                                        .monospace()
                                                                        .size(11.0)
                                                                        .color(p.ink_primary),
                                                                    );
                                                                    if builtin {
                                                                        let (lock_rect, lock_resp) =
                                                                            ui.allocate_exact_size(
                                                                                Vec2::splat(12.0),
                                                                                Sense::hover(),
                                                                            );
                                                                        icons::draw_lock_icon(
                                                                            ui.painter(),
                                                                            lock_rect,
                                                                            p.safe,
                                                                        );
                                                                        let tip = if ar {
                                                                            "حماية مضمّنة لمدير كلمات المرور (مفعّلة دائماً ولا يمكن إزالتها)"
                                                                        } else {
                                                                            "Built-in password-manager protection (permanently enforced at runtime)"
                                                                        };
                                                                        lock_resp
                                                                            .on_hover_text(tip);
                                                                    } else if render_icon_only_button(
                                                                        ui,
                                                                        p,
                                                                        p.danger,
                                                                        s.btn_delete,
                                                                        |painter, r| {
                                                                            icons::draw_close_icon(
                                                                                painter, r,
                                                                                p.danger,
                                                                            )
                                                                        },
                                                                    ) {
                                                                        remove_target =
                                                                            Some(proc_name.clone());
                                                                    }
                                                                });
                                                            });
                                                        if (idx + 1) % 3 == 0 {
                                                            ui.end_row();
                                                        }
                                                    }
                                                });
                                        }
                                    });
                            });

                        ui.add_space(10.0);

                        // Quiet OS clipboard exclusion formats note (strictly wrapped inside inner_w)
                        Frame::new()
                            .fill(p.elevated)
                            .stroke(Stroke::new(1.0, p.hairline))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.set_min_width(inner_w);
                                ui.set_max_width(inner_w);
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 7.0;
                                    let r = icons::icon_slot(ui, 13.0);
                                    icons::draw_lock_icon(ui.painter(), r, p.safe);
                                    let note_w = (inner_w - 24.0).max(200.0);
                                    ui.allocate_ui(Vec2::new(note_w, 0.0), |ui| {
                                        let mut note_job = bidi_layout_job(
                                            s.exclusions_os_note,
                                            FontId::proportional(11.5),
                                            p.ink_secondary,
                                            note_w,
                                            ar,
                                        );
                                        note_job.wrap.max_width = note_w;
                                        ui.add(egui::Label::new(note_job).wrap());
                                    });
                                });
                            });

                        ui.add_space(14.0);

                        // Modal footer actions
                        ui.horizontal(|ui| {
                            if render_native_text_button(
                                ui,
                                p,
                                p.elevated,
                                Stroke::new(1.0, p.hairline),
                                p.ink_secondary,
                                s.exclusions_btn_reset,
                                None,
                            ) {
                                reset_requested = true;
                            }

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if render_native_text_button(
                                    ui,
                                    p,
                                    p.accent,
                                    Stroke::new(1.0, p.accent),
                                    p.accent_ink,
                                    s.exclusions_btn_done,
                                    None,
                                ) {
                                    close_requested = true;
                                }
                            });
                        });
                    },
                );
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

    /// Clean native search input + segmented underline filter tabs (zero pill soup).
    fn render_search_and_filters(&mut self, ui: &mut Ui) {
        let p = self.palette();
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let (all_c, pin_c, code_c, link_c, ocr_c) = self.filter_counts();
        let search_id = search_input_id();

        if self.focus_search_requested {
            self.focus_search_requested = false;
            ui.ctx().memory_mut(|m| m.request_focus(search_id));
        }
        let search_focused = ui.ctx().memory(|m| m.has_focus(search_id));

        // Clean native search box with crisp focus ring
        let search_fill = if p.dark_mode { p.recessed } else { p.panel };
        let search_stroke = if search_focused {
            Stroke::new(1.5, p.accent)
        } else {
            Stroke::new(1.0, p.hairline)
        };
        Frame::new()
            .fill(search_fill)
            .stroke(search_stroke)
            .corner_radius(CornerRadius::same(7))
            .inner_margin(Margin::symmetric(10, 7))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let r = icons::icon_slot(ui, 15.0);
                    icons::draw_search_icon(
                        ui.painter(),
                        r,
                        if search_focused {
                            p.accent
                        } else {
                            p.ink_muted
                        },
                    );
                    let input_w = if self.search_query.is_empty() {
                        (ui.available_width() - 8.0).max(120.0)
                    } else {
                        (ui.available_width() - 62.0).max(120.0)
                    };
                    ui.add(
                        TextEdit::singleline(&mut self.search_query)
                            .id(search_id)
                            .frame(Frame::NONE)
                            .hint_text(s.search_hint)
                            .char_limit(MAX_SEARCH_QUERY_CHARS)
                            .desired_width(input_w),
                    );
                    if !self.search_query.is_empty()
                        && render_native_text_button(
                            ui,
                            p,
                            p.elevated,
                            Stroke::new(1.0, p.hairline),
                            p.ink_secondary,
                            s.btn_clear,
                            None,
                        )
                    {
                        self.search_query.zeroize();
                        self.search_query.clear();
                    }
                });
            });

        ui.add_space(6.0);

        // Clean underline filter tabs (Fluent Pivot style — zero nested pill borders)
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(4.0, 2.0);
            let tabs = [
                (ClipFilter::All, s.filter_all, all_c),
                (ClipFilter::Pinned, s.filter_pinned, pin_c),
                (ClipFilter::Code, s.filter_code, code_c),
                (ClipFilter::Links, s.filter_links, link_c),
                (ClipFilter::ImagesOcr, s.filter_ocr, ocr_c),
            ];
            for (kind, label, count) in tabs {
                let active = self.filter == kind;
                let text_col = if active { p.accent } else { p.ink_secondary };
                let count_col = if active { p.accent } else { p.ink_muted };

                let resp = Frame::new()
                    .fill(Color32::TRANSPARENT)
                    .corner_radius(CornerRadius::same(5))
                    .inner_margin(Margin::symmetric(9, 5))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            let mut lbl = RichText::new(label).size(12.5).color(text_col);
                            if active {
                                lbl = lbl.strong();
                            }
                            ui.label(lbl);
                            ui.label(RichText::new(count.to_string()).size(11.0).color(count_col));
                        });
                    })
                    .response
                    .interact(Sense::click());

                if resp.hovered() && !active {
                    ui.painter().rect_filled(
                        resp.rect,
                        CornerRadius::same(5),
                        Color32::from_rgba_unmultiplied(
                            p.ink_primary.r(),
                            p.ink_primary.g(),
                            p.ink_primary.b(),
                            12,
                        ),
                    );
                }
                if active {
                    let y = resp.rect.bottom() - 1.0;
                    ui.painter().line_segment(
                        [
                            egui::pos2(resp.rect.left() + 6.0, y),
                            egui::pos2(resp.rect.right() - 6.0, y),
                        ],
                        Stroke::new(2.0, p.accent),
                    );
                }
                if resp.clicked() {
                    self.filter = kind;
                }
            }
        });
    }

    /// Quiet, compact Pinned Clips quick-access row right above the clip list.
    fn render_pinned_strip(&mut self, ui: &mut Ui) {
        let total_pinned = self.vault.entries().iter().filter(|e| e.pinned).count();
        if total_pinned == 0 {
            return;
        }

        let p = self.palette();
        let pinned_indices: Vec<usize> = self
            .vault
            .entries()
            .iter()
            .enumerate()
            .filter(|(_, e)| e.pinned)
            .take(PINNED_STRIP_MAX)
            .map(|(i, _)| i)
            .collect();
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let mut pending_paste_idx: Option<usize> = None;
        let mut pending_select: Option<String> = None;
        let mut open_pinned_filter = false;

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(6.0, 5.0);

            let pr = icons::icon_slot(ui, 12.0);
            icons::draw_pin_icon(ui.painter(), pr, p.ink_muted, true);
            ui.label(
                RichText::new(s.pinned_strip_title)
                    .size(11.5)
                    .color(p.ink_muted),
            );

            for (slot, &entry_idx) in pinned_indices.iter().enumerate() {
                let Some(entry) = self.vault.entries().get(entry_idx) else {
                    continue;
                };
                let is_selected = self.selected_id.as_deref() == Some(entry.id.as_str());
                let chip_fill = if is_selected {
                    p.selected_tint
                } else {
                    p.panel
                };
                let chip_border = if is_selected { p.accent } else { p.hairline };
                let chip_label = pinned_chip_label(entry, 24);
                let key_hint = format!("Ctrl+{}", slot + 1);
                let hover_preview = safe_feed_preview(&entry.text, 96);
                let entry_id = entry.id.clone();

                let chip_resp = Frame::new()
                    .fill(chip_fill)
                    .stroke(Stroke::new(1.0, chip_border))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(8, 3))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            ui.label(
                                RichText::new(key_hint.as_str())
                                    .size(10.5)
                                    .color(p.ink_muted),
                            );
                            if contains_arabic(&chip_label) {
                                let job = bidi_layout_job(
                                    &chip_label,
                                    FontId::proportional(11.5),
                                    p.ink_primary,
                                    180.0,
                                    ar,
                                );
                                ui.label(job);
                            } else {
                                ui.label(
                                    RichText::new(chip_label.as_str())
                                        .size(11.5)
                                        .color(p.ink_primary),
                                );
                            }
                        });
                    })
                    .response
                    .interact(Sense::click())
                    .on_hover_text(format!(
                        "{} ({key_hint})\n{hover_preview}",
                        s.pinned_chip_tooltip
                    ));

                if chip_resp.hovered() && !is_selected {
                    ui.painter().rect_stroke(
                        chip_resp.rect,
                        CornerRadius::same(6),
                        Stroke::new(1.0, p.border_strong),
                        StrokeKind::Inside,
                    );
                }

                if chip_resp.clicked() {
                    pending_select = Some(entry_id);
                    if self.capture.is_none() {
                        pending_paste_idx = Some(entry_idx);
                    }
                } else if chip_resp.secondary_clicked() {
                    pending_select = Some(entry_id);
                    if self.filter != ClipFilter::All && self.filter != ClipFilter::Pinned {
                        self.filter = ClipFilter::All;
                    }
                }
            }

            if total_pinned > PINNED_STRIP_MAX {
                let extra = format!("+{}", total_pinned - PINNED_STRIP_MAX);
                if render_native_text_button(
                    ui,
                    p,
                    p.panel,
                    Stroke::new(1.0, p.hairline),
                    p.accent,
                    &extra,
                    None,
                ) {
                    open_pinned_filter = true;
                }
            }
        });

        if open_pinned_filter {
            self.filter = ClipFilter::Pinned;
        }
        if let Some(id) = pending_select {
            self.selected_id = Some(id);
        }
        if let Some(entry_idx) = pending_paste_idx {
            if let Some(entry) = self.vault.entries().get(entry_idx).cloned() {
                self.execute_clip_action(&entry, ClipAction::AutoPaste);
            }
        }
    }

    /// Flat list surface with hairline separators, muted metadata, crisp 2px leading accent bar
    /// on the selected row, and clear inline actions (Paste, Paste Redacted, Pin, Delete).
    fn render_clip_feed(&mut self, ui: &mut Ui, filtered_indices: &[usize]) {
        let p = self.palette();
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let ctx = ui.ctx().clone();

        if filtered_indices.is_empty() {
            ui.add_space(20.0);
            Frame::new()
                .fill(p.panel)
                .stroke(Stroke::new(1.0, p.hairline))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(20))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let msg = if self.vault.entries().is_empty() {
                        s.empty_vault
                    } else {
                        s.empty_search
                    };
                    let job = bidi_layout_job(
                        msg,
                        FontId::proportional(13.0),
                        p.ink_secondary,
                        ui.available_width().max(200.0),
                        ar,
                    );
                    ui.label(job);
                });
            return;
        }

        let mut pending_action: Option<(usize, ClipAction)> = None;
        let should_scroll = std::mem::take(&mut self.scroll_to_selected);

        Frame::new()
            .fill(p.panel)
            .stroke(Stroke::new(1.0, p.hairline))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ScrollArea::vertical()
                    .id_salt("clip_feed_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;

                        for (display_idx, &entry_idx) in filtered_indices.iter().enumerate() {
                            let Some(entry_ref) = self.vault.entries().get(entry_idx) else {
                                continue;
                            };
                            let is_selected =
                                self.selected_id.as_deref() == Some(entry_ref.id.as_str());
                            let entry_id = entry_ref.id.clone();
                            let entry_kind = entry_ref.kind;
                            let entry_pinned = entry_ref.pinned;
                            let entry_image_dims = entry_ref.image_dims;
                            let entry_char_count = entry_ref.char_count;
                            let entry_updated_at_ms = entry_ref.updated_at_ms;

                            // Pre-compute O(1)-cached scrubbability before entering the row closure.
                            let is_scrubbable = self.entry_is_scrubbable_at(entry_idx);

                            // Visibility-gated LRU thumbnail decode for ImageOcr rows.
                            let approx_row_rect = Rect::from_min_size(
                                ui.cursor().min,
                                Vec2::new(ui.available_width().max(120.0), 86.0),
                            );
                            let row_visible = ui.is_rect_visible(approx_row_rect);
                            let thumb_tex = if entry_kind == ClipKind::ImageOcr && row_visible {
                                self.get_or_decode_texture_at(&ctx, entry_idx)
                            } else {
                                None
                            };

                            let Some(entry) = self.vault.entries().get(entry_idx) else {
                                continue;
                            };
                            let safe_source = sanitize_single_line_display(&entry.source_app, 32);

                            if display_idx > 0 {
                                let sep_y = ui.cursor().top();
                                let x0 = ui.max_rect().left();
                                let x1 = ui.max_rect().right();
                                ui.painter().line_segment(
                                    [egui::pos2(x0, sep_y), egui::pos2(x1, sep_y)],
                                    Stroke::new(1.0, p.hairline),
                                );
                            }

                            let row_fill = if is_selected {
                                p.selected_tint
                            } else {
                                Color32::TRANSPARENT
                            };

                            let row_resp = Frame::new()
                                .fill(row_fill)
                                .stroke(Stroke::NONE)
                                .inner_margin(Margin::symmetric(14, 10))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());

                                    // Row metadata header: muted slot #, type label, source app, pin, scrubbable hint, time/size
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;

                                        if display_idx < 9 {
                                            let slot_col =
                                                if is_selected { p.accent } else { p.ink_muted };
                                            let mut slot_txt =
                                                RichText::new(format!("{}", display_idx + 1))
                                                    .monospace()
                                                    .size(11.0)
                                                    .color(slot_col);
                                            if is_selected {
                                                slot_txt = slot_txt.strong();
                                            }
                                            ui.label(slot_txt);
                                        }

                                        render_quiet_kind_tag(ui, p, entry_kind);

                                        ui.label(RichText::new("·").size(11.0).color(p.ink_muted));
                                        ui.label(
                                            RichText::new(safe_source.as_str())
                                                .size(11.5)
                                                .color(p.ink_secondary),
                                        );

                                        if entry_pinned {
                                            let pr = icons::icon_slot(ui, 11.5);
                                            icons::draw_pin_icon(ui.painter(), pr, p.accent, true);
                                        }

                                        if is_scrubbable {
                                            ui.label(
                                                RichText::new("·").size(11.0).color(p.ink_muted),
                                            );
                                            ui.label(
                                                RichText::new(s.scrubbable_hint)
                                                    .size(11.0)
                                                    .color(p.warn),
                                            );
                                        }

                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                ui.spacing_mut().item_spacing.x = 6.0;
                                                match entry_image_dims {
                                                    Some((w, h)) => {
                                                        ui.label(
                                                            RichText::new(format!("{w}×{h}"))
                                                                .size(11.0)
                                                                .color(p.ink_muted),
                                                        );
                                                    }
                                                    None => {
                                                        let char_tokens = i18n::char_count_tokens(
                                                            entry_char_count,
                                                            ar,
                                                        );
                                                        render_bidi_muted_tokens(
                                                            ui,
                                                            p,
                                                            &char_tokens,
                                                            ar,
                                                        );
                                                    }
                                                }
                                                ui.label(
                                                    RichText::new("·")
                                                        .size(11.0)
                                                        .color(p.ink_muted),
                                                );
                                                let diff_secs = safe_elapsed_secs(
                                                    Utc::now().timestamp_millis(),
                                                    entry_updated_at_ms,
                                                );
                                                let time_tokens =
                                                    i18n::relative_time_tokens(diff_secs, ar);
                                                render_bidi_muted_tokens(ui, p, &time_tokens, ar);
                                            },
                                        );
                                    });

                                    ui.add_space(4.0);

                                    // Row content preview
                                    if entry_kind == ClipKind::ImageOcr {
                                        ui.horizontal(|ui| {
                                            if let Some(tex) = &thumb_tex {
                                                Frame::new()
                                                    .fill(p.recessed)
                                                    .stroke(Stroke::new(1.0, p.hairline))
                                                    .corner_radius(CornerRadius::same(5))
                                                    .inner_margin(Margin::same(2))
                                                    .show(ui, |ui| {
                                                        ui.add(
                                                            egui::Image::from_texture(tex)
                                                                .max_size(Vec2::new(92.0, 52.0))
                                                                .corner_radius(CornerRadius::same(
                                                                    3,
                                                                )),
                                                        );
                                                    });
                                            } else if !row_visible {
                                                ui.allocate_space(Vec2::new(96.0, 56.0));
                                            }
                                            ui.vertical(|ui| {
                                                let snippet = safe_feed_preview(
                                                    entry
                                                        .ocr_text
                                                        .as_deref()
                                                        .unwrap_or(&entry.text),
                                                    145,
                                                );
                                                let job = bidi_layout_job(
                                                    &snippet,
                                                    FontId::proportional(12.5),
                                                    p.ink_primary,
                                                    ui.available_width().max(140.0),
                                                    ar && contains_arabic(&snippet),
                                                );
                                                ui.label(job);
                                            });
                                        });
                                    } else {
                                        let preview = safe_feed_preview(&entry.text, 165);
                                        let font = if entry_kind == ClipKind::Code {
                                            FontId::monospace(12.0)
                                        } else {
                                            FontId::proportional(13.0)
                                        };
                                        let color = if entry_kind == ClipKind::Link {
                                            p.accent
                                        } else {
                                            p.ink_primary
                                        };
                                        let job = bidi_layout_job(
                                            &preview,
                                            font,
                                            color,
                                            ui.available_width().max(180.0),
                                            ar && contains_arabic(&preview),
                                        );
                                        if ar && contains_arabic(&preview) {
                                            ui.with_layout(Layout::top_down(Align::Max), |ui| {
                                                ui.label(job);
                                            });
                                        } else {
                                            ui.label(job);
                                        }
                                    }

                                    // Clear inline actions on selected row (Paste, Paste Redacted, Pin, Delete)
                                    if is_selected {
                                        ui.add_space(7.0);
                                        ui.horizontal_wrapped(|ui| {
                                            ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);

                                            if render_native_button(
                                                ui,
                                                p,
                                                p.accent,
                                                Stroke::new(1.0, p.accent),
                                                p.accent_ink,
                                                s.btn_paste_short,
                                                Some("Enter"),
                                                |painter, r| {
                                                    icons::draw_check_icon(painter, r, p.accent_ink)
                                                },
                                            ) {
                                                pending_action =
                                                    Some((entry_idx, ClipAction::AutoPaste));
                                            }

                                            if render_native_button(
                                                ui,
                                                p,
                                                p.panel,
                                                Stroke::new(1.0, p.hairline),
                                                p.safe,
                                                s.btn_paste_redacted,
                                                Some("Ctrl+R"),
                                                |painter, r| {
                                                    icons::draw_aegis_shield(
                                                        painter, r, p.safe, p.safe,
                                                    )
                                                },
                                            ) {
                                                pending_action =
                                                    Some((entry_idx, ClipAction::PasteRedacted));
                                            }

                                            if entry_kind == ClipKind::Link
                                                && render_native_button(
                                                    ui,
                                                    p,
                                                    p.panel,
                                                    Stroke::new(1.0, p.hairline),
                                                    p.accent,
                                                    s.btn_paste_clean,
                                                    Some("Shift+Enter"),
                                                    |painter, r| {
                                                        icons::draw_link_icon(painter, r, p.accent)
                                                    },
                                                )
                                            {
                                                pending_action =
                                                    Some((entry_idx, ClipAction::PasteClean));
                                            }

                                            if render_native_button(
                                                ui,
                                                p,
                                                p.panel,
                                                Stroke::new(1.0, p.hairline),
                                                if entry_pinned {
                                                    p.accent
                                                } else {
                                                    p.ink_secondary
                                                },
                                                if entry_pinned { s.btn_unpin } else { s.btn_pin },
                                                Some("P"),
                                                |painter, r| {
                                                    icons::draw_pin_icon(
                                                        painter,
                                                        r,
                                                        if entry_pinned {
                                                            p.accent
                                                        } else {
                                                            p.ink_secondary
                                                        },
                                                        entry_pinned,
                                                    )
                                                },
                                            ) {
                                                pending_action =
                                                    Some((entry_idx, ClipAction::TogglePin));
                                            }

                                            if render_native_button(
                                                ui,
                                                p,
                                                Color32::TRANSPARENT,
                                                Stroke::new(1.0, p.hairline),
                                                p.danger,
                                                s.btn_delete,
                                                Some("Del"),
                                                |painter, r| {
                                                    icons::draw_trash_icon(painter, r, p.danger)
                                                },
                                            ) {
                                                pending_action =
                                                    Some((entry_idx, ClipAction::Delete));
                                            }
                                        });
                                    }
                                })
                                .response
                                .interact(Sense::click());

                            if is_selected {
                                paint_leading_accent_bar(ui.painter(), row_resp.rect, p.accent, ar);
                            } else if row_resp.hovered() {
                                ui.painter().rect_filled(
                                    row_resp.rect,
                                    CornerRadius::ZERO,
                                    Color32::from_rgba_unmultiplied(
                                        p.ink_primary.r(),
                                        p.ink_primary.g(),
                                        p.ink_primary.b(),
                                        8,
                                    ),
                                );
                            }

                            if should_scroll && is_selected {
                                row_resp.scroll_to_me(Some(Align::Center));
                            }
                            if row_resp.clicked() {
                                self.selected_id = Some(entry_id);
                            }
                            if row_resp.double_clicked() {
                                pending_action = Some((entry_idx, ClipAction::AutoPaste));
                            }
                        }
                    });
            });

        if let Some((entry_idx, action)) = pending_action {
            if let Some(entry) = self.vault.entries().get(entry_idx).cloned() {
                self.execute_clip_action(&entry, action);
            }
        }
    }

    fn render_inspector_panel(&mut self, ui: &mut Ui, selected_idx: Option<usize>) {
        let p = self.palette();
        let ar = self.is_arabic();
        let s = i18n::strings(ar);
        let ctx = ui.ctx().clone();

        // Pre-populate cached inspector diff & image texture BEFORE borrowing `self.vault.entries()`.
        let inspector_tex = selected_idx.and_then(|idx| {
            self.ensure_inspector_diff_at(idx);
            if self
                .vault
                .entries()
                .get(idx)
                .is_some_and(|e| e.kind == ClipKind::ImageOcr)
            {
                self.get_or_decode_texture_at(&ctx, idx)
            } else {
                None
            }
        });

        let mut pending_action: Option<(usize, ClipAction)> = None;

        egui::Panel::right("aegis_inspector_panel")
            .default_size(580.0)
            .min_size(400.0)
            .resizable(true)
            .frame(
                Frame::new()
                    .fill(p.panel)
                    .inner_margin(Margin::symmetric(16, 14))
                    .stroke(Stroke::NONE),
            )
            .show(ui, |ui| {
                // Crisp 1px vertical hairline on leading edge of inspector panel
                let panel_rect = ui.max_rect();
                ui.painter().line_segment(
                    [
                        egui::pos2(panel_rect.left() - 16.0, panel_rect.top() - 14.0),
                        egui::pos2(panel_rect.left() - 16.0, panel_rect.bottom() + 14.0),
                    ],
                    Stroke::new(1.0, p.hairline),
                );

                let Some(entry_idx) = selected_idx else {
                    ui.vertical_centered(|ui| {
                        ui.add_space(60.0);
                        ui.label(RichText::new(s.empty_vault).color(p.ink_secondary));
                    });
                    return;
                };
                let Some(entry) = self.vault.entries().get(entry_idx) else {
                    ui.vertical_centered(|ui| {
                        ui.add_space(60.0);
                        ui.label(RichText::new(s.empty_vault).color(p.ink_secondary));
                    });
                    return;
                };

                let safe_source = sanitize_single_line_display(&entry.source_app, 36);
                let short_hash = entry
                    .sha256_hex
                    .char_indices()
                    .nth(10)
                    .map_or(entry.sha256_hex.as_str(), |(i, _)| &entry.sha256_hex[..i]);

                // Calm inspector header + muted metadata line
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 7.0;
                    ui.label(
                        RichText::new(s.inspector_title)
                            .size(14.5)
                            .strong()
                            .color(p.ink_primary),
                    );
                    render_quiet_kind_tag(ui, p, entry.kind);
                    ui.label(RichText::new("·").size(11.5).color(p.ink_muted));
                    ui.label(
                        RichText::new(safe_source.as_str())
                            .size(11.5)
                            .color(p.ink_secondary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("SHA256:{short_hash}"))
                                .monospace()
                                .size(10.5)
                                .color(p.ink_muted),
                        );
                    });
                });

                ui.add_space(10.0);

                // Clean action bar: 1 primary CTA (Paste), subtle hairline secondary actions
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 5.0);

                    if render_native_button(
                        ui,
                        p,
                        p.accent,
                        Stroke::new(1.0, p.accent),
                        p.accent_ink,
                        s.btn_paste,
                        Some("Enter"),
                        |painter, r| icons::draw_check_icon(painter, r, p.accent_ink),
                    ) {
                        pending_action = Some((entry_idx, ClipAction::AutoPaste));
                    }

                    if render_native_button(
                        ui,
                        p,
                        p.panel,
                        Stroke::new(1.0, p.hairline),
                        p.ink_primary,
                        s.btn_paste_clean,
                        Some("Shift+Enter"),
                        |painter, r| icons::draw_link_icon(painter, r, p.accent),
                    ) {
                        pending_action = Some((entry_idx, ClipAction::PasteClean));
                    }

                    if render_native_button(
                        ui,
                        p,
                        p.panel,
                        Stroke::new(1.0, p.hairline),
                        p.safe,
                        s.btn_paste_redacted,
                        Some("Ctrl+R"),
                        |painter, r| icons::draw_aegis_shield(painter, r, p.safe, p.safe),
                    ) {
                        pending_action = Some((entry_idx, ClipAction::PasteRedacted));
                    }

                    if render_native_button(
                        ui,
                        p,
                        p.panel,
                        Stroke::new(1.0, p.hairline),
                        if entry.pinned {
                            p.accent
                        } else {
                            p.ink_secondary
                        },
                        if entry.pinned { s.btn_unpin } else { s.btn_pin },
                        Some("P"),
                        |painter, r| {
                            icons::draw_pin_icon(
                                painter,
                                r,
                                if entry.pinned {
                                    p.accent
                                } else {
                                    p.ink_secondary
                                },
                                entry.pinned,
                            )
                        },
                    ) {
                        pending_action = Some((entry_idx, ClipAction::TogglePin));
                    }

                    if entry.kind == ClipKind::ImageOcr
                        && render_native_button(
                            ui,
                            p,
                            p.panel,
                            Stroke::new(1.0, p.hairline),
                            p.accent,
                            s.btn_copy_ocr,
                            Some("O"),
                            |painter, r| icons::draw_ocr_frame_icon(painter, r, p.accent),
                        )
                    {
                        pending_action = Some((entry_idx, ClipAction::CopyOcr));
                    }

                    if render_native_button(
                        ui,
                        p,
                        Color32::TRANSPARENT,
                        Stroke::new(1.0, p.hairline),
                        p.danger,
                        s.btn_delete,
                        Some("Del"),
                        |painter, r| icons::draw_trash_icon(painter, r, p.danger),
                    ) {
                        pending_action = Some((entry_idx, ClipAction::Delete));
                    }
                });

                ui.add_space(12.0);

                ScrollArea::vertical()
                    .id_salt("inspector_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // Image + Extracted OCR Preview for ImageOcr entries
                        if entry.kind == ClipKind::ImageOcr {
                            if let Some(tex) = &inspector_tex {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(s.ocr_image_preview)
                                            .size(12.0)
                                            .strong()
                                            .color(p.ink_secondary),
                                    );
                                    if let Some((w, h)) = entry.image_dims {
                                        ui.label(
                                            RichText::new(format!("· {w}×{h} PNG"))
                                                .size(11.0)
                                                .color(p.ink_muted),
                                        );
                                    }
                                });
                                ui.add_space(5.0);
                                Frame::new()
                                    .fill(p.recessed)
                                    .stroke(Stroke::new(1.0, p.hairline))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(Margin::same(8))
                                    .show(ui, |ui| {
                                        let max_w =
                                            (ui.available_width() - 4.0).clamp(240.0, 540.0);
                                        ui.add(
                                            egui::Image::from_texture(tex)
                                                .max_size(Vec2::new(max_w, 280.0))
                                                .corner_radius(CornerRadius::same(5)),
                                        );
                                    });
                                ui.add_space(12.0);
                            }

                            let ocr_body = entry.ocr_text.as_deref().unwrap_or(&entry.text);
                            render_inspector_well(
                                ui,
                                p,
                                s.ocr_extracted_label,
                                Some("WinRT Offline OCR"),
                                None,
                                ocr_body,
                                false,
                                ar,
                            );
                            ui.add_space(12.0);
                        } else {
                            let is_mono =
                                entry.kind == ClipKind::Code || entry.kind == ClipKind::Link;
                            render_inspector_well(
                                ui,
                                p,
                                s.raw_clip_label,
                                Some("AES-256-GCM"),
                                None,
                                &entry.text,
                                is_mono,
                                ar,
                            );
                            ui.add_space(12.0);
                        }

                        // Smart Paste Sanitizer section
                        let (cleaned, redacted, secret_hits_count) =
                            match self.inspector_cache.as_ref() {
                                Some(cached) => (
                                    cached.cleaned.as_str(),
                                    cached.redacted.as_str(),
                                    cached.secret_hits_count,
                                ),
                                None => (entry.text.as_str(), entry.text.as_str(), 0),
                            };
                        let url_changed = cleaned != entry.text;
                        let redact_changed = redacted != entry.text;

                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            let r = icons::icon_slot(ui, 14.0);
                            icons::draw_aegis_shield(ui.painter(), r, p.safe, p.safe);
                            ui.label(
                                RichText::new(s.smart_paste_title)
                                    .size(12.5)
                                    .strong()
                                    .color(p.ink_primary),
                            );
                            if secret_hits_count > 0 {
                                ui.label(RichText::new("·").size(11.5).color(p.ink_muted));
                                ui.label(
                                    RichText::new(format!(
                                        "{secret_hits_count} {}",
                                        s.secrets_scrubbed_label
                                    ))
                                    .size(11.5)
                                    .color(p.warn),
                                );
                            }
                            if !entry.text.contains("[USER]") && redacted.contains("[USER]") {
                                ui.label(RichText::new("·").size(11.5).color(p.ink_muted));
                                ui.label(
                                    RichText::new(format!("{} -> [USER]", s.path_label))
                                        .size(11.5)
                                        .color(p.accent),
                                );
                            }
                            if url_changed {
                                ui.label(RichText::new("·").size(11.5).color(p.ink_muted));
                                ui.label(
                                    RichText::new(s.trackers_stripped_label)
                                        .size(11.5)
                                        .color(p.safe),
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
                                p.safe
                            } else {
                                p.ink_muted
                            }),
                        );

                        if url_changed {
                            ui.add_space(8.0);
                            render_inspector_well(
                                ui,
                                p,
                                s.clean_url_label,
                                Some("Shift+Enter"),
                                Some(p.accent),
                                cleaned,
                                true,
                                ar,
                            );
                        }

                        if redact_changed {
                            ui.add_space(8.0);
                            render_inspector_well(
                                ui,
                                p,
                                s.redacted_ai_label,
                                Some("Ctrl+R"),
                                Some(p.safe),
                                redacted,
                                true,
                                ar,
                            );
                        }
                    });
            });

        if let Some((entry_idx, action)) = pending_action {
            if let Some(entry) = self.vault.entries().get(entry_idx).cloned() {
                self.execute_clip_action(&entry, action);
            }
        }
    }

    /// Drives one full UI frame on `ui`. Extracted so both `eframe::App::ui` and headless
    /// integration tests execute the exact same rendering & interaction codepath.
    pub(crate) fn render_frame(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();

        self.apply_demo_scene_if_needed(&ctx);
        self.poll_background_events(&ctx);

        self.ensure_filtered_cache();
        let filtered_indices = self.filtered_cache.clone();

        let entries = self.vault.entries();
        if self.selected_id.as_ref().is_none_or(|id| {
            !filtered_indices
                .iter()
                .any(|&idx| entries.get(idx).is_some_and(|e| &e.id == id))
        }) {
            self.selected_id = filtered_indices
                .first()
                .and_then(|&idx| entries.get(idx))
                .map(|e| e.id.clone());
        }

        self.handle_keyboard_shortcuts(&ctx, &filtered_indices);

        // Re-sync cached indices if a keyboard shortcut mutated the vault (pin / delete / wipe).
        self.ensure_filtered_cache();
        let filtered_indices = self.filtered_cache.clone();

        let selected_idx = self.selected_id.as_ref().and_then(|id| {
            let entries = self.vault.entries();
            filtered_indices
                .iter()
                .copied()
                .find(|&idx| entries.get(idx).is_some_and(|e| &e.id == id))
        });

        // 1. Minimal native top bar
        self.render_top_header(ui);

        // 2. Quiet native status footer
        self.render_bottom_shortcut_bar(ui);

        // 3. Right Inspector Panel (Full Vault Mode only; hidden in compact HUD popup_mode)
        if !self.popup_mode {
            self.render_inspector_panel(ui, selected_idx);
        }

        // Re-sync indices if an inspector action (pin/delete) mutated the vault this frame.
        self.ensure_filtered_cache();
        let filtered_indices = self.filtered_cache.clone();

        let p = self.palette();

        // 4. Main Workspace (Left Clip Feed in Full Mode, or Centered Streamlined HUD in Popup Mode)
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(p.canvas)
                    .inner_margin(Margin::symmetric(16, 12)),
            )
            .show(ui, |ui| {
                if self.popup_mode {
                    let avail = ui.available_rect_before_wrap();
                    let max_hud_w = avail.width().min(860.0);
                    let side_pad = ((avail.width() - max_hud_w) * 0.5).max(0.0);
                    let hud_rect = Rect::from_min_size(
                        egui::pos2(avail.left() + side_pad, avail.top()),
                        egui::vec2(max_hud_w, avail.height()),
                    );
                    ui.scope_builder(egui::UiBuilder::new().max_rect(hud_rect), |ui| {
                        self.render_inline_notification_strip(ui);
                        self.render_posture_drawer(ui);
                        self.render_search_and_filters(ui);
                        ui.add_space(7.0);
                        self.render_pinned_strip(ui);
                        if self.vault.entries().iter().any(|e| e.pinned) {
                            ui.add_space(7.0);
                        }
                        self.render_clip_feed(ui, &filtered_indices);
                    });
                } else {
                    self.render_inline_notification_strip(ui);
                    self.render_posture_drawer(ui);
                    self.render_search_and_filters(ui);
                    ui.add_space(7.0);
                    self.render_pinned_strip(ui);
                    if self.vault.entries().iter().any(|e| e.pinned) {
                        ui.add_space(7.0);
                    }
                    self.render_clip_feed(ui, &filtered_indices);
                }
            });

        // 5. Excluded Apps & Password Managers modal overlay
        self.render_exclusions_modal(&ctx);

        if let Some(ctrl) = self.capture.as_mut() {
            ctrl.tick(&ctx);
        }
        self.sync_capture_slot();
    }

    #[cfg(test)]
    pub(crate) fn test_vault(&self) -> &Vault {
        &self.vault
    }

    #[cfg(test)]
    pub(crate) fn test_exclusions(&self) -> &ExclusionList {
        &self.exclusions
    }

    #[cfg(test)]
    pub(crate) fn test_set_filter(&mut self, filter: ClipFilter) {
        self.filter = filter;
    }

    #[cfg(test)]
    pub(crate) fn test_set_search(&mut self, query: &str) {
        self.search_query = query.to_owned();
    }

    #[cfg(test)]
    pub(crate) fn test_search_query(&self) -> &str {
        &self.search_query
    }

    #[cfg(test)]
    pub(crate) fn test_filtered_len(&mut self) -> usize {
        self.ensure_filtered_cache();
        self.filtered_cache.len()
    }

    #[cfg(test)]
    pub(crate) fn test_selected_id(&self) -> Option<&str> {
        self.selected_id.as_deref()
    }

    #[cfg(test)]
    pub(crate) fn test_secret_alert_banner(&self) -> Option<&SecretShieldBanner> {
        self.secret_alert.as_ref().map(|a| &a.banner)
    }

    #[cfg(test)]
    pub(crate) fn test_set_exclusions_modal(&mut self, open: bool) {
        self.exclusions_modal_open = open;
    }

    #[cfg(test)]
    pub(crate) fn test_exclusions_modal_open(&self) -> bool {
        self.exclusions_modal_open
    }

    #[cfg(test)]
    pub(crate) fn test_set_posture_drawer(&mut self, open: bool) {
        self.posture_drawer_open = open;
    }

    #[cfg(test)]
    pub(crate) fn test_posture_drawer_open(&self) -> bool {
        self.posture_drawer_open
    }

    #[cfg(test)]
    pub(crate) fn test_set_exclusion_input(&mut self, text: &str) {
        self.exclusion_input = text.to_owned();
    }

    #[cfg(test)]
    pub(crate) fn test_exclusion_input(&self) -> &str {
        &self.exclusion_input
    }

    #[cfg(test)]
    pub(crate) fn test_try_add_exclusion(&mut self) {
        self.try_add_excluded_process();
    }

    #[cfg(test)]
    pub(crate) fn test_remove_exclusion(&mut self, name: &str) {
        self.remove_excluded_process(name);
    }

    #[cfg(test)]
    pub(crate) fn test_reset_exclusions(&mut self) {
        self.reset_excluded_defaults();
    }
}

#[cfg(windows)]
impl eframe::App for ClipAegisApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        self.palette().canvas.to_normalized_gamma_f32()
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.render_frame(ui);
    }
}

fn paint_leading_accent_bar(painter: &egui::Painter, rect: Rect, color: Color32, rtl: bool) {
    let bar_w = 2.5;
    let bar = if rtl {
        Rect::from_min_max(
            egui::pos2(rect.right() - bar_w, rect.top() + 3.0),
            egui::pos2(rect.right(), rect.bottom() - 3.0),
        )
    } else {
        Rect::from_min_max(
            egui::pos2(rect.left(), rect.top() + 3.0),
            egui::pos2(rect.left() + bar_w, rect.bottom() - 3.0),
        )
    };
    painter.rect_filled(bar, CornerRadius::same(1), color);
}

#[allow(clippy::too_many_arguments)]
fn render_native_button(
    ui: &mut Ui,
    p: ThemePalette,
    fill: Color32,
    stroke: Stroke,
    text_color: Color32,
    label: &str,
    tooltip: Option<&str>,
    draw_icon: impl FnOnce(&egui::Painter, Rect),
) -> bool {
    let rtl_parent = ui.layout().prefer_right_to_left();
    let resp = Frame::new()
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                if rtl_parent {
                    ui.label(RichText::new(label).size(12.0).color(text_color));
                    let r = icons::icon_slot(ui, 13.0);
                    draw_icon(ui.painter(), r);
                } else {
                    let r = icons::icon_slot(ui, 13.0);
                    draw_icon(ui.painter(), r);
                    ui.label(RichText::new(label).size(12.0).color(text_color));
                }
            });
        })
        .response
        .interact(Sense::click());

    if resp.hovered() {
        ui.painter().rect_stroke(
            resp.rect,
            CornerRadius::same(6),
            Stroke::new(1.0, p.border_strong),
            StrokeKind::Inside,
        );
    }

    let resp = match tooltip {
        Some(tip) => resp.on_hover_text(tip),
        None => resp,
    };
    resp.clicked()
}

fn render_native_text_button(
    ui: &mut Ui,
    p: ThemePalette,
    fill: Color32,
    stroke: Stroke,
    text_color: Color32,
    label: &str,
    tooltip: Option<&str>,
) -> bool {
    let resp = Frame::new()
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(9, 4))
        .show(ui, |ui| {
            ui.label(RichText::new(label).size(12.0).color(text_color));
        })
        .response
        .interact(Sense::click());

    if resp.hovered() {
        ui.painter().rect_stroke(
            resp.rect,
            CornerRadius::same(6),
            Stroke::new(1.0, p.border_strong),
            StrokeKind::Inside,
        );
    }

    let resp = match tooltip {
        Some(tip) => resp.on_hover_text(tip),
        None => resp,
    };
    resp.clicked()
}

fn render_icon_only_button(
    ui: &mut Ui,
    p: ThemePalette,
    _color: Color32,
    tooltip: &str,
    draw_icon: impl FnOnce(&egui::Painter, Rect),
) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::click());
    if resp.hovered() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(4), p.hover);
    }
    let icon_rect = rect.shrink(4.0);
    draw_icon(ui.painter(), icon_rect);
    resp.on_hover_text(tooltip).clicked()
}

fn render_quiet_kind_tag(ui: &mut Ui, p: ThemePalette, kind: ClipKind) {
    let (label, fg) = match kind {
        ClipKind::Code => ("CODE", p.accent),
        ClipKind::Link => ("LINK", p.safe),
        ClipKind::ImageOcr => ("OCR", p.accent),
        ClipKind::Text => ("TEXT", p.ink_muted),
    };
    ui.label(RichText::new(label).size(10.5).strong().color(fg));
}

fn render_quiet_shortcut_hint(ui: &mut Ui, p: ThemePalette, key: &str, action_label: &str) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        ui.label(
            RichText::new(key)
                .monospace()
                .size(10.5)
                .strong()
                .color(p.ink_secondary),
        );
        ui.label(RichText::new(action_label).size(11.0).color(p.ink_muted));
    });
}

/// Renders muted card-metadata tokens in logical reading order while keeping digits LTR in RTL mode.
fn render_bidi_muted_tokens(ui: &mut Ui, p: ThemePalette, tokens: &[String], rtl: bool) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 3.0;
        if rtl {
            for token in tokens.iter().rev() {
                ui.label(RichText::new(token.as_str()).size(11.0).color(p.ink_muted));
            }
        } else {
            for token in tokens {
                ui.label(RichText::new(token.as_str()).size(11.0).color(p.ink_muted));
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn render_inspector_well(
    ui: &mut Ui,
    p: ThemePalette,
    title: &str,
    meta: Option<&str>,
    accent_bar: Option<Color32>,
    content: &str,
    monospace: bool,
    ar: bool,
) {
    let (mut display_text, truncated) = sanitize_for_display(content, INSPECTOR_MAX_DISPLAY_CHARS);
    if truncated {
        let notice = if ar {
            format!(
                "\n\n... [تم اختصار المعاينة عند {INSPECTOR_MAX_DISPLAY_CHARS} حرف لتسريع الواجهة — يتم لصق النص الكامل عند اللصق]"
            )
        } else {
            format!(
                "\n\n... [preview truncated at {INSPECTOR_MAX_DISPLAY_CHARS} chars for responsive UI — full text is used on Paste]"
            )
        };
        display_text.push_str(&notice);
    }

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.label(
            RichText::new(title)
                .size(11.5)
                .strong()
                .color(p.ink_secondary),
        );
        if let Some(m) = meta {
            ui.label(RichText::new("·").size(11.0).color(p.ink_muted));
            ui.label(RichText::new(m).monospace().size(10.5).color(p.ink_muted));
        }
    });
    ui.add_space(4.0);

    let resp = Frame::new()
        .fill(p.recessed)
        .stroke(Stroke::new(1.0, p.hairline))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let font = if monospace && !contains_arabic(&display_text) {
                FontId::monospace(12.0)
            } else {
                FontId::proportional(13.0)
            };
            let job = bidi_layout_job(
                &display_text,
                font,
                p.ink_primary,
                (ui.available_width() - 4.0).max(200.0),
                ar && contains_arabic(&display_text),
            );
            if ar && contains_arabic(&display_text) {
                ui.with_layout(Layout::top_down(Align::Max), |ui| {
                    ui.label(job);
                });
            } else {
                ui.label(job);
            }
        })
        .response;

    if let Some(bar_col) = accent_bar {
        paint_leading_accent_bar(ui.painter(), resp.rect, bar_col, ar);
    }
}

/// Safely slices a UTF-8 prefix bounded by `max_bytes` strictly on a valid UTF-8 character boundary.
fn prefix_on_char_boundary(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Sanitizes untrusted clip text into a bounded single-line display preview (stripping BiDi
/// overrides, C0/C1 controls, and ANSI escapes in O(max_chars)) and defense-in-depth masks
/// any secret pattern (including secrets straddling the `max_chars` boundary) if a poisoned
/// clip exists in the vault.
pub(crate) fn safe_feed_preview(text: &str, max_chars: usize) -> String {
    let window_bytes = max_chars.saturating_mul(4).saturating_add(1024);
    let window = prefix_on_char_boundary(text, window_bytes);
    if !scan_secrets(window).is_empty() {
        let scrubbed = sanitize_and_redact(window);
        return sanitize_single_line_display(&scrubbed, max_chars);
    }
    sanitize_single_line_display(text, max_chars)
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

/// Resolves layered `Esc` behavior: close modal/drawer -> clear search -> hide HUD / blur search -> no-op.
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

/// Formats a compact, BiDi-sanitized single-line chip label for a pinned entry in the Pinned
/// Clips strip. If the first non-empty line is punctuation-only (e.g. `"{"`), compacts the
/// leading lines so JSON/code chips stay readable instead of showing a lone brace.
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

    let candidate = if first_line.chars().any(char::is_alphanumeric) {
        first_line
    } else {
        source
    };
    safe_feed_preview(candidate, max_chars)
}
