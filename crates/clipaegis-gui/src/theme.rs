use std::path::PathBuf;
use std::sync::Arc;

use eframe::egui_wgpu::{SurfaceConfig, WgpuConfiguration, WgpuSetup, WgpuSetupCreateNew};
use egui::{
    Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, IconData, Margin, Stroke,
    TextStyle, Theme, ThemePreference, ViewportBuilder, Visuals,
};

// "Obsidian Aegis Vault" palette
pub const BG_OBSIDIAN: Color32 = Color32::from_rgb(0x09, 0x0E, 0x17);
pub const SURFACE_SLATE: Color32 = Color32::from_rgb(0x11, 0x19, 0x27);
pub const SURFACE_ELEVATED: Color32 = Color32::from_rgb(0x17, 0x22, 0x35);
pub const SURFACE_HOVER: Color32 = Color32::from_rgb(0x1D, 0x2B, 0x42);
pub const SURFACE_SELECTED: Color32 = Color32::from_rgb(0x12, 0x2A, 0x3A);
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(0x24, 0x32, 0x4A);
pub const BORDER_ACTIVE: Color32 = Color32::from_rgb(0x06, 0xB6, 0xD4);

pub const ACCENT_CYAN: Color32 = Color32::from_rgb(0x06, 0xB6, 0xD4);
pub const ACCENT_CYAN_SOFT: Color32 = Color32::from_rgb(0x0E, 0x33, 0x44);
pub const ACCENT_EMERALD: Color32 = Color32::from_rgb(0x10, 0xB9, 0x81);
pub const ACCENT_EMERALD_SOFT: Color32 = Color32::from_rgb(0x0B, 0x30, 0x28);
pub const ACCENT_AMBER: Color32 = Color32::from_rgb(0xF5, 0x9E, 0x0B);
pub const ACCENT_AMBER_SOFT: Color32 = Color32::from_rgb(0x36, 0x26, 0x0B);
pub const ACCENT_CRIMSON: Color32 = Color32::from_rgb(0xEF, 0x44, 0x44);
pub const ACCENT_CRIMSON_SOFT: Color32 = Color32::from_rgb(0x3A, 0x15, 0x1C);
pub const ACCENT_VIOLET: Color32 = Color32::from_rgb(0x8B, 0x5C, 0xF6);
pub const ACCENT_VIOLET_SOFT: Color32 = Color32::from_rgb(0x23, 0x1B, 0x3D);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(0xF1, 0xF5, 0xF9);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(0x94, 0xA3, 0xB8);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(0x64, 0x74, 0x8B);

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

    ctx.set_fonts(fonts);
}

/// Applies the Obsidian Aegis Vault dark palette and refined typography scale.
pub fn configure_visuals(ctx: &egui::Context) {
    ctx.set_theme(ThemePreference::Dark);

    let mut visuals = Visuals::dark();
    visuals.dark_mode = true;
    visuals.panel_fill = BG_OBSIDIAN;
    visuals.window_fill = SURFACE_SLATE;
    visuals.extreme_bg_color = Color32::from_rgb(0x06, 0x0A, 0x12);
    visuals.faint_bg_color = SURFACE_ELEVATED;
    visuals.text_edit_bg_color = Some(Color32::from_rgb(0x0B, 0x12, 0x20));
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.weak_text_color = Some(TEXT_SECONDARY);
    visuals.hyperlink_color = ACCENT_CYAN;
    visuals.warn_fg_color = ACCENT_AMBER;
    visuals.error_fg_color = ACCENT_CRIMSON;
    visuals.window_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.menu_corner_radius = CornerRadius::same(8);
    visuals.selection.bg_fill = ACCENT_CYAN_SOFT;
    visuals.selection.stroke = Stroke::new(1.0, ACCENT_CYAN);

    visuals.widgets.noninteractive.bg_fill = SURFACE_SLATE;
    visuals.widgets.noninteractive.weak_bg_fill = SURFACE_SLATE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = SURFACE_ELEVATED;
    visuals.widgets.inactive.weak_bg_fill = SURFACE_ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = SURFACE_HOVER;
    visuals.widgets.hovered.weak_bg_fill = SURFACE_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT_CYAN);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.2, TEXT_PRIMARY);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

    visuals.widgets.active.bg_fill = ACCENT_CYAN_SOFT;
    visuals.widgets.active.weak_bg_fill = ACCENT_CYAN_SOFT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.2, ACCENT_CYAN);
    visuals.widgets.active.fg_stroke = Stroke::new(1.5, TEXT_PRIMARY);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);

    ctx.set_visuals_of(Theme::Dark, visuals.clone());
    ctx.set_visuals_of(Theme::Light, visuals);

    ctx.style_mut_of(Theme::Dark, apply_obsidian_style);
    ctx.style_mut_of(Theme::Light, apply_obsidian_style);
}

fn apply_obsidian_style(style: &mut egui::Style) {
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.window_margin = Margin::same(12);
    style.text_styles.insert(
        TextStyle::Heading,
        FontId::new(19.0, FontFamily::Proportional),
    );
    style
        .text_styles
        .insert(TextStyle::Body, FontId::new(13.5, FontFamily::Proportional));
    style.text_styles.insert(
        TextStyle::Button,
        FontId::new(13.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Small,
        FontId::new(11.5, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        FontId::new(12.5, FontFamily::Monospace),
    );
}

/// Builds `eframe::NativeOptions` with DX12 + WARP/software adapter fallback for Windows Sandbox
/// and `persist_window = false` to guarantee zero `%APPDATA%` state writes.
pub fn make_native_options(
    title: &str,
    width: f32,
    height: f32,
    always_on_top: bool,
) -> eframe::NativeOptions {
    let mut viewport = ViewportBuilder::default()
        .with_title(title)
        .with_inner_size([width, height])
        .with_min_inner_size([620.0, 480.0])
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

fn select_best_adapter(
    adapters: &[wgpu::Adapter],
    surface: Option<&wgpu::Surface<'_>>,
) -> Result<wgpu::Adapter, String> {
    if adapters.is_empty() {
        return Err("No DX12 or WARP wgpu adapter available".to_owned());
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

            // Rounded obsidian backdrop
            let mut r = 0x09u8;
            let mut g = 0x0Eu8;
            let mut b = 0x17u8;
            let a = 0xFFu8;

            // Shield silhouette
            let shield_w = if ny < 0.05 {
                0.62
            } else {
                (0.62 * (1.0 - ((ny - 0.05) / 0.78).powf(1.35))).max(0.0)
            };
            let in_shield = (-0.68..=0.78).contains(&ny) && nx.abs() <= shield_w;
            let in_inner = (-0.54..=0.62).contains(&ny) && nx.abs() <= (shield_w - 0.11).max(0.0);

            if in_shield {
                r = 0x06;
                g = 0xB6;
                b = 0xD4;
            }
            if in_inner {
                r = 0x11;
                g = 0x22;
                b = 0x34;
            }

            // Emerald security chevron inside the shield
            let d1 = ((nx + 0.12) - (ny - 0.02)).abs();
            let d2 = ((nx - 0.06) + (ny - 0.16)).abs();
            let on_left_arm =
                (-0.26..=-0.02).contains(&nx) && (-0.06..=0.24).contains(&ny) && d1 < 0.095;
            let on_right_arm =
                (-0.04..=0.28).contains(&nx) && (-0.22..=0.24).contains(&ny) && d2 < 0.095;
            if in_inner && (on_left_arm || on_right_arm) {
                r = 0x10;
                g = 0xB9;
                b = 0x81;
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
