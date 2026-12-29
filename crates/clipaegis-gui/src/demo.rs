use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;

use clipaegis_crypto::{ClipKind, Vault};
use egui::{ColorImage, Context, ViewportCommand};

/// Identifiers of deterministic showcase clips inserted into the demo vault.
#[derive(Debug, Clone)]
pub struct DemoClipIds {
    pub rust_id: String,
    pub prompt_id: String,
    pub ocr_id: String,
    pub arabic_id: String,
}

/// Active Secret-Shield alert banner data shown in the compact inline notification strip.
#[derive(Clone)]
pub struct SecretShieldBanner {
    pub rule_name: String,
    pub masked_preview: String,
    pub source_app: String,
    pub remaining_secs: u64,
}

impl std::fmt::Debug for SecretShieldBanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretShieldBanner")
            .field("rule_name", &self.rule_name)
            .field("masked_preview", &"[MASKED]")
            .field("source_app", &self.source_app)
            .field("remaining_secs", &self.remaining_secs)
            .finish()
    }
}

impl Drop for SecretShieldBanner {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.rule_name.zeroize();
        self.masked_preview.zeroize();
        self.source_app.zeroize();
    }
}

/// Filter tabs for the clip feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipFilter {
    All,
    Pinned,
    Code,
    Links,
    ImagesOcr,
}

/// Deterministic scene descriptor for `capture_demo_screenshots`.
#[derive(Debug, Clone, Copy)]
pub struct DemoSceneSpec {
    pub filename: &'static str,
    pub arabic: bool,
    pub dark_mode: bool,
    pub popup_mode: bool,
    pub incognito: bool,
    pub filter: ClipFilter,
    pub search_query: &'static str,
    pub select_target: DemoTarget,
}

#[derive(Debug, Clone, Copy)]
pub enum DemoTarget {
    RustSnippet,
    PromptRedaction,
    OcrEntry,
    ArabicNote,
}

pub const DEMO_SCENES: [DemoSceneSpec; 5] = [
    DemoSceneSpec {
        filename: "01-vault-overview-en.png",
        arabic: false,
        dark_mode: false,
        popup_mode: false,
        incognito: false,
        filter: ClipFilter::All,
        search_query: "",
        select_target: DemoTarget::RustSnippet,
    },
    DemoSceneSpec {
        filename: "02-secret-firewall-redactor.png",
        arabic: false,
        dark_mode: false,
        popup_mode: false,
        incognito: false,
        filter: ClipFilter::All,
        search_query: "",
        select_target: DemoTarget::PromptRedaction,
    },
    DemoSceneSpec {
        filename: "03-offline-ocr-vault.png",
        arabic: false,
        dark_mode: true,
        popup_mode: false,
        incognito: false,
        filter: ClipFilter::ImagesOcr,
        search_query: "",
        select_target: DemoTarget::OcrEntry,
    },
    DemoSceneSpec {
        filename: "04-arabic-rtl-vault.png",
        arabic: true,
        dark_mode: false,
        popup_mode: false,
        incognito: false,
        filter: ClipFilter::All,
        search_query: "اعدادات الامان",
        select_target: DemoTarget::ArabicNote,
    },
    DemoSceneSpec {
        filename: "05-quick-popup-incognito.png",
        arabic: false,
        dark_mode: false,
        popup_mode: true,
        incognito: true,
        filter: ClipFilter::All,
        search_query: "",
        select_target: DemoTarget::RustSnippet,
    },
];

/// Drives deterministic 5-scene screenshot capture inside a single `eframe` window.
pub struct DemoCaptureController {
    out_dir: PathBuf,
    ids: DemoClipIds,
    scene_index: usize,
    applied_scene: Option<usize>,
    warmup_frames: u32,
    waiting_for_image: bool,
    wait_frames: u32,
    tx: Sender<Arc<ColorImage>>,
    rx: Receiver<Arc<ColorImage>>,
    pub saved_paths: Vec<PathBuf>,
    pub capture_error: Option<String>,
    pub finished: bool,
}

impl DemoCaptureController {
    pub fn new(out_dir: PathBuf, ids: DemoClipIds) -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            out_dir,
            ids,
            scene_index: 0,
            applied_scene: None,
            warmup_frames: 0,
            waiting_for_image: false,
            wait_frames: 0,
            tx,
            rx,
            saved_paths: Vec::new(),
            capture_error: None,
            finished: false,
        }
    }

    pub fn current_scene(&self) -> Option<DemoSceneSpec> {
        DEMO_SCENES.get(self.scene_index).copied()
    }

    pub fn needs_scene_apply(&self) -> bool {
        !self.finished && self.applied_scene != Some(self.scene_index)
    }

    pub fn mark_scene_applied(&mut self) {
        self.applied_scene = Some(self.scene_index);
        self.warmup_frames = 0;
        self.waiting_for_image = false;
        self.wait_frames = 0;
    }

    pub fn resolve_target_id(&self, target: DemoTarget) -> String {
        match target {
            DemoTarget::RustSnippet => self.ids.rust_id.clone(),
            DemoTarget::PromptRedaction => self.ids.prompt_id.clone(),
            DemoTarget::OcrEntry => self.ids.ocr_id.clone(),
            DemoTarget::ArabicNote => self.ids.arabic_id.clone(),
        }
    }

    /// Advances the screenshot state machine once per frame.
    pub fn tick(&mut self, ctx: &Context) {
        if self.finished {
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }

        let Some(scene) = self.current_scene() else {
            self.finished = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        };

        if self.waiting_for_image {
            if let Ok(image) = self.rx.try_recv() {
                let target_path = self.out_dir.join(scene.filename);
                match save_color_image_png(&target_path, &image) {
                    Ok(()) => {
                        self.saved_paths.push(target_path);
                        self.scene_index += 1;
                        self.waiting_for_image = false;
                        self.wait_frames = 0;
                        if self.scene_index >= DEMO_SCENES.len() {
                            self.finished = true;
                            ctx.send_viewport_cmd(ViewportCommand::Close);
                        } else {
                            ctx.request_repaint();
                        }
                    }
                    Err(err) => {
                        self.capture_error = Some(err);
                        self.finished = true;
                        ctx.send_viewport_cmd(ViewportCommand::Close);
                    }
                }
                return;
            }

            self.wait_frames += 1;
            if self.wait_frames > 180 {
                self.capture_error = Some(format!(
                    "Timed out waiting for screenshot readback on scene {}",
                    scene.filename
                ));
                self.finished = true;
                ctx.send_viewport_cmd(ViewportCommand::Close);
                return;
            }
            ctx.request_repaint();
            return;
        }

        self.warmup_frames += 1;
        if self.warmup_frames >= 6 {
            self.waiting_for_image = true;
            self.wait_frames = 0;
            let tx = self.tx.clone();
            let repaint_ctx = ctx.clone();
            ctx.request_screenshot(move |img| {
                let _ = tx.send(img);
                repaint_ctx.request_repaint();
            });
        }
        ctx.request_repaint();
    }
}

/// Encodes an `egui::ColorImage` to an opaque RGBA PNG file on disk.
pub fn save_color_image_png(path: &Path, image: &ColorImage) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create screenshot directory: {e}"))?;
    }

    let width = image.resolution()[0] as u32;
    let height = image.resolution()[1] as u32;
    if width == 0 || height == 0 {
        return Err("Captured screenshot image has zero dimensions".to_owned());
    }

    // Ensure full opacity so window compositor alpha never fades canvas backgrounds.
    let pixels = image.pixels();
    let mut rgba = Vec::with_capacity(pixels.len() * 4);
    for px in pixels {
        let [r, g, b, _] = px.to_array();
        rgba.extend_from_slice(&[r, g, b, 0xFF]);
    }

    let file = std::fs::File::create(path)
        .map_err(|e| format!("Failed to create PNG {}: {e}", path.display()))?;
    let writer = BufWriter::new(file);
    let mut encoder = png::Encoder::new(writer, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut png_writer = encoder
        .write_header()
        .map_err(|e| format!("Failed to write PNG header: {e}"))?;
    png_writer
        .write_image_data(&rgba)
        .map_err(|e| format!("Failed to encode PNG data: {e}"))?;

    Ok(())
}

/// Populates an isolated temporary demo vault with realistic zero-PII showcase clips.
pub fn populate_demo_vault(vault: &mut Vault) -> Result<DemoClipIds, String> {
    // 1. Arabic security note (matches normalized Arabic query "اعدادات الامان")
    let arabic_entry = vault
        .insert_text(
            "إعدادات الأمان: مراجعة مفاتيح التشفير المحلية قبل النشر، وتفعيل المسح التلقائي للحافظة بعد اكتشاف الأسرار الحساسة لحماية بيئة العمل.".to_owned(),
            ClipKind::Text,
            "Notepad.exe".to_owned(),
            vec!["arabic".to_owned(), "security".to_owned()],
            false,
        )
        .map_err(|e| format!("Demo insert arabic failed: {e}"))?
        .ok_or_else(|| "Demo arabic clip skipped".to_owned())?;

    // 2. Cleanable marketing / release documentation URL
    let _link_entry = vault
        .insert_text(
            "https://docs.clipaegis.dev/v1/security-model?tab=dpapi&utm_source=github&utm_medium=release&gclid=Cj0KCQdemo9981#zero-cloud".to_owned(),
            ClipKind::Link,
            "msedge.exe".to_owned(),
            vec!["docs".to_owned(), "url-clean".to_owned()],
            false,
        )
        .map_err(|e| format!("Demo insert link failed: {e}"))?;

    // 3. Procedural dark terminal/architecture PNG screenshot with bilingual OCR text
    let png_bytes = generate_demo_ocr_png()?;
    let ocr_text = concat!(
        "ClipAegis v",
        env!("CARGO_PKG_VERSION"),
        " — Zero-Cloud Architecture\n",
        "Master Key: Windows DPAPI (CRYPTPROTECT_UI_FORBIDDEN)\n",
        "Vault Cipher: AES-256-GCM + 96-bit CSPRNG Nonce + AAD\n",
        "Firewall: 65 Secret Detectors | WinRT Offline OCR\n",
        "إعدادات الأمان المحلية: تشفير كامل بدون سحابة أو تتبع"
    )
    .to_owned();
    let ocr_entry = vault
        .insert_image_ocr(
            &png_bytes,
            (640, 360),
            ocr_text,
            "SnippingTool.exe".to_owned(),
            vec![
                "ocr".to_owned(),
                "architecture".to_owned(),
                "arabic".to_owned(),
            ],
        )
        .map_err(|e| format!("Demo insert OCR failed: {e}"))?
        .ok_or_else(|| "Demo OCR clip skipped".to_owned())?;

    // 4. Developer AI prompt containing a local user path and tracking URL (0 live secrets,
    //    since the Secret Firewall blocks live secrets before they ever enter the vault).
    let prompt_text = concat!(
        "Review auth middleware in C:\\Users\\alex\\projects\\api-gateway\\config.toml\n",
        "Staging request trace: X-Request-ID: req-2026-0419-gateway | env=staging\n",
        "Spec reference: https://docs.example.dev/guide/auth?section=tokens&utm_source=newsletter&fbclid=IwAR3x9DemoTag#verify"
    )
    .to_owned();
    let prompt_entry = vault
        .insert_text(
            prompt_text,
            ClipKind::Text,
            "WindowsTerminal.exe".to_owned(),
            vec!["prompt".to_owned(), "sanitizer".to_owned()],
            false,
        )
        .map_err(|e| format!("Demo insert prompt failed: {e}"))?
        .ok_or_else(|| "Demo prompt clip skipped".to_owned())?;

    // 5. Pinned MCP server configuration JSON
    let mcp_entry = vault
        .insert_text(
            "{\n  \"mcpServers\": {\n    \"clipaegis\": {\n      \"command\": \"clipaegis.exe\",\n      \"args\": [\"mcp\"]\n    }\n  }\n}".to_owned(),
            ClipKind::Code,
            "WindowsTerminal.exe".to_owned(),
            vec!["mcp".to_owned(), "claude".to_owned()],
            false,
        )
        .map_err(|e| format!("Demo insert MCP failed: {e}"))?
        .ok_or_else(|| "Demo MCP clip skipped".to_owned())?;
    let _ = vault.set_pinned(&mcp_entry.id, true);

    // 6. Pinned Rust AEAD encryption snippet (top card in overview)
    let rust_entry = vault
        .insert_text(
            "pub fn seal_vault_frame(key: &[u8; 32], header_aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {\n    let cipher = Aes256Gcm::new_from_slice(key)?;\n    let nonce = fresh_csprng_nonce_96bit()?;\n    cipher.encrypt(&nonce, Payload { msg: plaintext, aad: header_aad })\n}".to_owned(),
            ClipKind::Code,
            "Code.exe".to_owned(),
            vec!["rust".to_owned(), "crypto".to_owned(), "aegis".to_owned()],
            false,
        )
        .map_err(|e| format!("Demo insert rust failed: {e}"))?
        .ok_or_else(|| "Demo rust clip skipped".to_owned())?;
    let _ = vault.set_pinned(&rust_entry.id, true);

    // Pre-set Secret-Shield blocked counter for realistic telemetry
    let mut cfg = vault.config().clone();
    cfg.blocked_secrets_count = 14;
    cfg.auto_clear_secrets_secs = 30;
    vault
        .update_config(cfg)
        .map_err(|e| format!("Demo config update failed: {e}"))?;

    Ok(DemoClipIds {
        rust_id: rust_entry.id.clone(),
        prompt_id: prompt_entry.id.clone(),
        ocr_id: ocr_entry.id.clone(),
        arabic_id: arabic_entry.id.clone(),
    })
}

/// Default demo Secret-Shield alert banner matching the showcase specification.
pub fn demo_secret_banner() -> SecretShieldBanner {
    SecretShieldBanner {
        rule_name: "OpenAI Key".to_owned(),
        masked_preview: "sk-proj-***".to_owned(),
        source_app: "WindowsTerminal.exe".to_owned(),
        remaining_secs: 27,
    }
}

/// Generates a crisp 640x360 dark terminal / architecture diagram PNG for the offline OCR showcase.
pub fn generate_demo_ocr_png() -> Result<Vec<u8>, String> {
    let width = 640usize;
    let height = 360usize;
    let mut buf = vec![0u8; width * height * 4];

    let set_px = |b: &mut [u8], x: usize, y: usize, c: [u8; 4]| {
        if x < width && y < height {
            let i = (y * width + x) * 4;
            b[i..i + 4].copy_from_slice(&c);
        }
    };

    let fill_rect = |b: &mut [u8], rx: usize, ry: usize, rw: usize, rh: usize, c: [u8; 4]| {
        for y in ry..(ry + rh).min(height) {
            for x in rx..(rx + rw).min(width) {
                set_px(b, x, y, c);
            }
        }
    };

    let stroke_rect = |b: &mut [u8], rx: usize, ry: usize, rw: usize, rh: usize, c: [u8; 4]| {
        for x in rx..(rx + rw).min(width) {
            set_px(b, x, ry, c);
            set_px(b, x, (ry + rh).saturating_sub(1), c);
        }
        for y in ry..(ry + rh).min(height) {
            set_px(b, rx, y, c);
            set_px(b, (rx + rw).saturating_sub(1), y, c);
        }
    };

    // Deep obsidian backdrop with subtle cyber grid
    fill_rect(&mut buf, 0, 0, width, height, [0x09, 0x0E, 0x17, 0xFF]);
    for gx in (0..width).step_by(32) {
        for y in 0..height {
            set_px(&mut buf, gx, y, [0x11, 0x1A, 0x2B, 0xFF]);
        }
    }
    for gy in (0..height).step_by(32) {
        for x in 0..width {
            set_px(&mut buf, x, gy, [0x11, 0x1A, 0x2B, 0xFF]);
        }
    }

    // Terminal header bar
    fill_rect(&mut buf, 16, 16, 608, 36, [0x13, 0x1E, 0x31, 0xFF]);
    stroke_rect(&mut buf, 16, 16, 608, 36, [0x24, 0x36, 0x52, 0xFF]);
    // Window status dots (emerald, cyan, amber)
    fill_rect(&mut buf, 30, 30, 8, 8, [0x10, 0xB9, 0x81, 0xFF]);
    fill_rect(&mut buf, 44, 30, 8, 8, [0x06, 0xB6, 0xD4, 0xFF]);
    fill_rect(&mut buf, 58, 30, 8, 8, [0xF5, 0x9E, 0x0B, 0xFF]);
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        82,
        27,
        2,
        "CLIPAEGIS ZERO-CLOUD PIPELINE",
        [0xF1, 0xF5, 0xF9, 0xFF],
    );

    // Outer frame
    stroke_rect(&mut buf, 16, 16, 608, 328, [0x24, 0x36, 0x52, 0xFF]);

    // Pipeline Node 1: Secret Firewall
    fill_rect(&mut buf, 36, 84, 168, 108, [0x12, 0x22, 0x34, 0xFF]);
    stroke_rect(&mut buf, 36, 84, 168, 108, [0xF5, 0x9E, 0x0B, 0xFF]);
    fill_rect(&mut buf, 36, 84, 168, 6, [0xF5, 0x9E, 0x0B, 0xFF]);
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        50,
        106,
        2,
        "FIREWALL",
        [0xF5, 0x9E, 0x0B, 0xFF],
    );
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        50,
        134,
        1,
        "65 SECRET RULES",
        [0xCB, 0xD5, 0xE1, 0xFF],
    );
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        50,
        152,
        1,
        "30S AUTO-CLEAR",
        [0x94, 0xA3, 0xB8, 0xFF],
    );
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        50,
        170,
        1,
        "0 DISK WRITES",
        [0x10, 0xB9, 0x81, 0xFF],
    );

    // Connector Arrow 1 -> 2
    fill_rect(&mut buf, 206, 136, 30, 4, [0x06, 0xB6, 0xD4, 0xFF]);
    fill_rect(&mut buf, 228, 131, 6, 14, [0x06, 0xB6, 0xD4, 0xFF]);

    // Pipeline Node 2: DPAPI + AES-256-GCM Vault
    fill_rect(&mut buf, 238, 84, 168, 108, [0x11, 0x28, 0x36, 0xFF]);
    stroke_rect(&mut buf, 238, 84, 168, 108, [0x06, 0xB6, 0xD4, 0xFF]);
    fill_rect(&mut buf, 238, 84, 168, 6, [0x06, 0xB6, 0xD4, 0xFF]);
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        252,
        106,
        2,
        "AEAD VAULT",
        [0x06, 0xB6, 0xD4, 0xFF],
    );
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        252,
        134,
        1,
        "DPAPI MASTER KEY",
        [0xCB, 0xD5, 0xE1, 0xFF],
    );
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        252,
        152,
        1,
        "AES-256-GCM + AAD",
        [0x94, 0xA3, 0xB8, 0xFF],
    );
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        252,
        170,
        1,
        "PANIC WIPE <10MS",
        [0x10, 0xB9, 0x81, 0xFF],
    );

    // Connector Arrow 2 -> 3
    fill_rect(&mut buf, 408, 136, 30, 4, [0x10, 0xB9, 0x81, 0xFF]);
    fill_rect(&mut buf, 430, 131, 6, 14, [0x10, 0xB9, 0x81, 0xFF]);

    // Pipeline Node 3: Offline WinRT OCR + MCP
    fill_rect(&mut buf, 440, 84, 164, 108, [0x0E, 0x2A, 0x26, 0xFF]);
    stroke_rect(&mut buf, 440, 84, 164, 108, [0x10, 0xB9, 0x81, 0xFF]);
    fill_rect(&mut buf, 440, 84, 164, 6, [0x10, 0xB9, 0x81, 0xFF]);
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        454,
        106,
        2,
        "OCR + MCP",
        [0x10, 0xB9, 0x81, 0xFF],
    );
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        454,
        134,
        1,
        "WINRT LOCAL OCR",
        [0xCB, 0xD5, 0xE1, 0xFF],
    );
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        454,
        152,
        1,
        "REDACTED JSON-RPC",
        [0x94, 0xA3, 0xB8, 0xFF],
    );
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        454,
        170,
        1,
        "ZERO TELEMETRY",
        [0x06, 0xB6, 0xD4, 0xFF],
    );

    // Bottom Terminal Verification Log Box
    fill_rect(&mut buf, 36, 214, 568, 108, [0x0C, 0x14, 0x22, 0xFF]);
    stroke_rect(&mut buf, 36, 214, 568, 108, [0x24, 0x36, 0x52, 0xFF]);
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        52,
        232,
        1,
        "$ clipaegis doctor --json",
        [0x06, 0xB6, 0xD4, 0xFF],
    );
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        52,
        254,
        1,
        "[OK] DPAPI CRYPTPROTECT_UI_FORBIDDEN   VERIFIED",
        [0x10, 0xB9, 0x81, 0xFF],
    );
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        52,
        274,
        1,
        "[OK] AES-256-GCM 96-BIT NONCE + AAD    VERIFIED",
        [0x10, 0xB9, 0x81, 0xFF],
    );
    draw_bitmap_text(
        &mut buf,
        width,
        height,
        52,
        294,
        1,
        "[OK] ZERO APPDATA WRITES / AIR-GAPPED  VERIFIED",
        [0xF5, 0x9E, 0x0B, 0xFF],
    );

    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width as u32, height as u32);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder
            .write_header()
            .map_err(|e| format!("Demo PNG header error: {e}"))?;
        writer
            .write_image_data(&buf)
            .map_err(|e| format!("Demo PNG write error: {e}"))?;
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn draw_bitmap_text(
    buf: &mut [u8],
    width: usize,
    height: usize,
    start_x: usize,
    start_y: usize,
    scale: usize,
    text: &str,
    color: [u8; 4],
) {
    let mut cursor_x = start_x;
    for ch in text.chars() {
        let glyph = glyph_5x7(ch.to_ascii_uppercase());
        for (row_idx, row_bits) in glyph.iter().enumerate() {
            for col_idx in 0..5usize {
                if (row_bits >> (4 - col_idx)) & 1 == 1 {
                    for sy in 0..scale {
                        for sx in 0..scale {
                            let px = cursor_x + col_idx * scale + sx;
                            let py = start_y + row_idx * scale + sy;
                            if px < width && py < height {
                                let i = (py * width + px) * 4;
                                buf[i..i + 4].copy_from_slice(&color);
                            }
                        }
                    }
                }
            }
        }
        cursor_x += 6 * scale;
    }
}

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x0E, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x1C],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        '<' => [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02],
        '[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        ']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '$' => [0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        _ => [0x00; 7],
    }
}
