use std::path::PathBuf;
use std::sync::Arc;

#[cfg(windows)]
use eframe::egui_wgpu::{SurfaceConfig, WgpuConfiguration, WgpuSetup, WgpuSetupCreateNew};
#[cfg(windows)]
use egui::ViewportBuilder;
use egui::{
    Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, IconData, Margin, Stroke,
    TextStyle, Theme, ThemePreference, Visuals,
};

/// Semantic color tokens for the "Aegis Native" Windows 11 Fluent / precision-engineering theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemePalette {
    pub dark_mode: bool,
    pub canvas: Color32,
    pub panel: Color32,
    pub recessed: Color32,
    pub elevated: Color32,
    pub hover: Color32,
    pub selected_tint: Color32,
    pub hairline: Color32,
    pub border_strong: Color32,
    pub ink_primary: Color32,
    pub ink_secondary: Color32,
    pub ink_muted: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub accent_ink: Color32,
    pub safe: Color32,
    pub safe_soft: Color32,
    pub warn: Color32,
    pub warn_soft: Color32,
    pub danger: Color32,
    pub danger_soft: Color32,
    pub backdrop: Color32,
}

impl ThemePalette {
    /// Calm native Light theme (Windows 11 Fluent precision palette).
    pub const LIGHT: Self = Self {
        dark_mode: false,
        canvas: Color32::from_rgb(0xF6, 0xF8, 0xFB),
        panel: Color32::from_rgb(0xFF, 0xFF, 0xFF),
        recessed: Color32::from_rgb(0xEE, 0xF2, 0xF7),
        elevated: Color32::from_rgb(0xF1, 0xF5, 0xF9),
        hover: Color32::from_rgb(0xE8, 0xEE, 0xF6),
        selected_tint: Color32::from_rgb(0xEB, 0xF3, 0xFB),
        hairline: Color32::from_rgb(0xDC, 0xE3, 0xEC),
        border_strong: Color32::from_rgb(0xBF, 0xCC, 0xDC),
        ink_primary: Color32::from_rgb(0x0B, 0x12, 0x20),
        ink_secondary: Color32::from_rgb(0x47, 0x55, 0x69),
        ink_muted: Color32::from_rgb(0x5B, 0x6B, 0x7F),
        accent: Color32::from_rgb(0x00, 0x67, 0xC0),
        accent_soft: Color32::from_rgb(0xE6, 0xF0, 0xFA),
        accent_ink: Color32::from_rgb(0xFF, 0xFF, 0xFF),
        safe: Color32::from_rgb(0x10, 0x7C, 0x41),
        safe_soft: Color32::from_rgb(0xEA, 0xF6, 0xEF),
        warn: Color32::from_rgb(0x9A, 0x67, 0x00),
        warn_soft: Color32::from_rgb(0xFE, 0xF6, 0xE4),
        danger: Color32::from_rgb(0xC4, 0x2B, 0x1C),
        danger_soft: Color32::from_rgb(0xFD, 0xEC, 0xEC),
        backdrop: Color32::from_rgba_premultiplied(4, 7, 13, 110),
    };

    /// Neutral graphite Dark theme (precision desktop HUD palette).
    pub const DARK: Self = Self {
        dark_mode: true,
        canvas: Color32::from_rgb(0x11, 0x13, 0x18),
        panel: Color32::from_rgb(0x18, 0x1B, 0x22),
        recessed: Color32::from_rgb(0x13, 0x16, 0x1C),
        elevated: Color32::from_rgb(0x20, 0x24, 0x2E),
        hover: Color32::from_rgb(0x26, 0x2B, 0x37),
        selected_tint: Color32::from_rgb(0x1A, 0x23, 0x34),
        hairline: Color32::from_rgb(0x2A, 0x30, 0x3C),
        border_strong: Color32::from_rgb(0x3D, 0x46, 0x58),
        ink_primary: Color32::from_rgb(0xF1, 0xF5, 0xF9),
        ink_secondary: Color32::from_rgb(0x94, 0xA3, 0xB8),
        ink_muted: Color32::from_rgb(0x82, 0x92, 0xA8),
        accent: Color32::from_rgb(0x3B, 0x82, 0xF6),
        accent_soft: Color32::from_rgb(0x1B, 0x28, 0x40),
        accent_ink: Color32::from_rgb(0xFF, 0xFF, 0xFF),
        safe: Color32::from_rgb(0x34, 0xD3, 0x99),
        safe_soft: Color32::from_rgb(0x12, 0x2B, 0x24),
        warn: Color32::from_rgb(0xFB, 0xBF, 0x24),
        warn_soft: Color32::from_rgb(0x2D, 0x24, 0x12),
        danger: Color32::from_rgb(0xF8, 0x71, 0x71),
        danger_soft: Color32::from_rgb(0x31, 0x18, 0x1C),
        backdrop: Color32::from_rgba_premultiplied(4, 5, 9, 180),
    };
}

/// Returns the active semantic [`ThemePalette`] for Light (`false`) or Dark (`true`) mode.
pub const fn palette(dark_mode: bool) -> ThemePalette {
    if dark_mode {
        ThemePalette::DARK
    } else {
        ThemePalette::LIGHT
    }
}

/// Resolves the active Windows Fonts directory via `%WINDIR%\Fonts` or `%SystemRoot%\Fonts`,
/// falling back to `C:\Windows\Fonts` when environment variables are unset.
pub(crate) fn windows_fonts_dir() -> PathBuf {
    if let Some(windir) = std::env::var_os("WINDIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(windir).join("Fonts");
    }
    if let Some(sysroot) = std::env::var_os("SystemRoot").filter(|v| !v.is_empty()) {
        return PathBuf::from(sysroot).join("Fonts");
    }
    PathBuf::from(r"C:\Windows\Fonts")
}

/// Loads Windows Segoe UI (full Arabic + Latin shaping via harfrust) and Consolas at index 0
/// so Arabic glyphs and monospace code never render tofu boxes on Windows 11 or Windows Sandbox.
pub fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let fonts_dir = windows_fonts_dir();

    let segoe_path = fonts_dir.join("segoeui.ttf");
    let mut loaded_prop = false;
    if let Ok(bytes) = std::fs::read(&segoe_path) {
        fonts
            .font_data
            .insert("segoe_ui".to_owned(), Arc::new(FontData::from_owned(bytes)));
        if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
            family.insert(0, "segoe_ui".to_owned());
        }
        // Keep Segoe UI as high-priority fallback inside Monospace so Arabic lines inside
        // code/OCR boxes also shape natively without tofu boxes.
        if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
            family.insert(0, "segoe_ui".to_owned());
        }
        loaded_prop = true;
    }

    let consola_path = fonts_dir.join("consola.ttf");
    if let Ok(bytes) = std::fs::read(&consola_path) {
        fonts
            .font_data
            .insert("consolas".to_owned(), Arc::new(FontData::from_owned(bytes)));
        if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
            family.insert(0, "consolas".to_owned());
        }
    }

    // Best-effort Linux/POSIX system font fallback when running headless tests or previews off-Windows.
    if !loaded_prop {
        for (name, path) in [
            (
                "noto_arabic",
                "/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf",
            ),
            (
                "dejavu_sans",
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            ),
        ] {
            if let Ok(bytes) = std::fs::read(path) {
                fonts
                    .font_data
                    .insert(name.to_owned(), Arc::new(FontData::from_owned(bytes)));
                if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
                    family.insert(0, name.to_owned());
                }
                if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
                    family.insert(0, name.to_owned());
                }
            }
        }
        if let Ok(bytes) = std::fs::read("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf") {
            fonts.font_data.insert(
                "dejavu_mono".to_owned(),
                Arc::new(FontData::from_owned(bytes)),
            );
            if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
                family.insert(0, "dejavu_mono".to_owned());
            }
        }
    }

    ctx.set_fonts(fonts);
}

/// Constructs calibrated `egui::Visuals` for either Light or Dark Aegis Native mode.
pub fn build_visuals(dark_mode: bool) -> Visuals {
    let p = palette(dark_mode);
    let mut visuals = if dark_mode {
        Visuals::dark()
    } else {
        Visuals::light()
    };

    visuals.dark_mode = dark_mode;
    visuals.panel_fill = p.canvas;
    visuals.window_fill = p.panel;
    visuals.extreme_bg_color = p.recessed;
    visuals.faint_bg_color = p.elevated;
    visuals.text_edit_bg_color = Some(if dark_mode { p.recessed } else { p.panel });
    visuals.override_text_color = Some(p.ink_primary);
    visuals.weak_text_color = Some(p.ink_secondary);
    visuals.hyperlink_color = p.accent;
    visuals.warn_fg_color = p.warn;
    visuals.error_fg_color = p.danger;
    visuals.window_stroke = Stroke::new(1.0, p.hairline);
    visuals.window_corner_radius = CornerRadius::same(8);
    visuals.menu_corner_radius = CornerRadius::same(6);
    visuals.selection.bg_fill = p.accent_soft;
    visuals.selection.stroke = Stroke::new(1.0, p.accent);

    visuals.widgets.noninteractive.bg_fill = p.panel;
    visuals.widgets.noninteractive.weak_bg_fill = p.panel;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.hairline);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.ink_primary);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = p.elevated;
    visuals.widgets.inactive.weak_bg_fill = p.elevated;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, p.hairline);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, p.ink_primary);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = p.hover;
    visuals.widgets.hovered.weak_bg_fill = p.hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, p.border_strong);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, p.ink_primary);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

    visuals.widgets.active.bg_fill = p.accent_soft;
    visuals.widgets.active.weak_bg_fill = p.accent_soft;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.2, p.ink_primary);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    visuals
}

/// Configures BOTH true Light and true Dark themes on `ctx` and selects `dark_mode`.
pub fn configure_visuals(ctx: &egui::Context, dark_mode: bool) {
    ctx.set_visuals_of(Theme::Light, build_visuals(false));
    ctx.set_visuals_of(Theme::Dark, build_visuals(true));

    ctx.style_mut_of(Theme::Light, apply_native_typography);
    ctx.style_mut_of(Theme::Dark, apply_native_typography);

    set_theme_mode(ctx, dark_mode);
}

/// Switches the active `egui` theme immediately between Light and Dark without restarting.
pub fn set_theme_mode(ctx: &egui::Context, dark_mode: bool) {
    ctx.set_theme(if dark_mode {
        ThemePreference::Dark
    } else {
        ThemePreference::Light
    });
}

fn apply_native_typography(style: &mut egui::Style) {
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.window_margin = Margin::same(12);
    style.text_styles.insert(
        TextStyle::Heading,
        FontId::new(17.5, FontFamily::Proportional),
    );
    style
        .text_styles
        .insert(TextStyle::Body, FontId::new(13.0, FontFamily::Proportional));
    style.text_styles.insert(
        TextStyle::Button,
        FontId::new(12.5, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Small,
        FontId::new(11.5, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        FontId::new(12.0, FontFamily::Monospace),
    );
}

/// Builds `eframe::NativeOptions` with DX12 + WARP/software adapter fallback for Windows Sandbox
/// and `persist_window = false` to guarantee zero `%APPDATA%` state writes.
#[cfg(windows)]
pub fn make_native_options(
    title: &str,
    width: f32,
    height: f32,
    always_on_top: bool,
) -> eframe::NativeOptions {
    let mut viewport = ViewportBuilder::default()
        .with_title(title)
        .with_inner_size([width, height])
        .with_min_inner_size([640.0, 480.0])
        .with_icon(Arc::new(build_app_icon()));

    if always_on_top {
        viewport = viewport.with_always_on_top();
    }

    let mut wgpu_setup = WgpuSetupCreateNew::without_display_handle();
    wgpu_setup.instance_descriptor.backends = wgpu::Backends::DX12;
    wgpu_setup.power_preference = wgpu::PowerPreference::LowPower;
    wgpu_setup.native_adapter_selector = Some(Arc::new(select_best_adapter));
    wgpu_setup.device_descriptor = Arc::new(|adapter| {
        let adapter_limits = adapter.limits();
        wgpu::DeviceDescriptor {
            label: Some("clipaegis-wgpu-device"),
            required_limits: wgpu::Limits {
                max_texture_dimension_2d: adapter_limits.max_texture_dimension_2d.min(8192),
                ..wgpu::Limits::default()
            },
            ..Default::default()
        }
    });

    let wgpu_options = WgpuConfiguration {
        surface: SurfaceConfig::LOW_LATENCY,
        wgpu_setup: WgpuSetup::CreateNew(wgpu_setup),
        ..Default::default()
    };

    eframe::NativeOptions {
        viewport,
        persist_window: false,
        centered: true,
        wgpu_options,
        ..Default::default()
    }
}

#[cfg(windows)]
fn select_best_adapter(
    adapters: &[wgpu::Adapter],
    surface: Option<&wgpu::Surface<'_>>,
) -> Result<wgpu::Adapter, String> {
    if adapters.is_empty() {
        return Err("No compatible wgpu adapter available".to_owned());
    }

    let score = |adapter: &wgpu::Adapter| -> u8 {
        match adapter.get_info().device_type {
            wgpu::DeviceType::DiscreteGpu => 5,
            wgpu::DeviceType::IntegratedGpu => 4,
            wgpu::DeviceType::VirtualGpu => 3,
            wgpu::DeviceType::Other => 2,
            wgpu::DeviceType::Cpu => 1,
        }
    };

    let compatible = adapters
        .iter()
        .filter(|a| surface.is_none_or(|s| a.is_surface_supported(s)))
        .max_by_key(|a| score(a));

    if let Some(best) = compatible {
        return Ok(best.clone());
    }

    adapters
        .iter()
        .max_by_key(|a| score(a))
        .cloned()
        .ok_or_else(|| "No compatible wgpu adapter found".to_owned())
}

/// Generates a crisp 64x64 procedural RGBA Aegis Shield icon for the native window chrome.
pub fn build_app_icon() -> IconData {
    let size = 64u32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];

    for y in 0..size {
        for x in 0..size {
            let idx = ((y * size + x) * 4) as usize;
            let nx = (x as f32 + 0.5) / size as f32 * 2.0 - 1.0;
            let ny = (y as f32 + 0.5) / size as f32 * 2.0 - 1.0;

            let in_bg = nx.abs() <= 0.92 && ny.abs() <= 0.92 && (nx * nx + ny * ny) <= 1.45;
            if !in_bg {
                continue;
            }

            // Rounded precision graphite backdrop
            let mut r = 0x11u8;
            let mut g = 0x13u8;
            let mut b = 0x18u8;
            let a = 0xFFu8;

            // Shield silhouette in Fluent cobalt blue
            let shield_w = if ny < 0.05 {
                0.62
            } else {
                (0.62 * (1.0 - ((ny - 0.05) / 0.78).powf(1.35))).max(0.0)
            };
            let in_shield = (-0.68..=0.78).contains(&ny) && nx.abs() <= shield_w;
            let in_inner = (-0.54..=0.62).contains(&ny) && nx.abs() <= (shield_w - 0.11).max(0.0);

            if in_shield {
                r = 0x00;
                g = 0x67;
                b = 0xC0;
            }
            if in_inner {
                r = 0x18;
                g = 0x1B;
                b = 0x22;
            }

            // Crisp emerald checkmark inside the shield
            let d1 = ((nx + 0.12) - (ny - 0.02)).abs();
            let d2 = ((nx - 0.06) + (ny - 0.16)).abs();
            let on_left_arm =
                (-0.26..=-0.02).contains(&nx) && (-0.06..=0.24).contains(&ny) && d1 < 0.095;
            let on_right_arm =
                (-0.04..=0.28).contains(&nx) && (-0.22..=0.24).contains(&ny) && d2 < 0.095;
            if in_inner && (on_left_arm || on_right_arm) {
                r = 0x34;
                g = 0xD3;
                b = 0x99;
            }

            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = a;
        }
    }

    IconData {
        rgba,
        width: size,
        height: size,
    }
}
