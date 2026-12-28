use std::thread;
use std::time::{Duration, Instant};

use image::imageops::FilterType;
use image::{ImageBuffer, Rgba};
use windows::core::HSTRING;
use windows::Globalization::Language;
use windows::Graphics::Imaging::{BitmapAlphaMode, BitmapPixelFormat, SoftwareBitmap};
use windows::Media::Ocr::{OcrEngine, OcrResult};
use windows::Security::Cryptography::CryptographicBuffer;
use zeroize::{Zeroize, Zeroizing};

use crate::OcrOutcome;

const FALLBACK_VM_NOTE: &str =
    "Windows.Media.Ocr language pack not installed in this VM; image encrypted in vault";
const OCR_RECOGNITION_TIMEOUT: Duration = Duration::from_secs(5);
const OCR_POLL_INTERVAL: Duration = Duration::from_millis(5);

fn unavailable_outcome(note: &str) -> OcrOutcome {
    OcrOutcome {
        text: String::new(),
        language_used: "unavailable".to_string(),
        engine_available: false,
        fallback_note: Some(note.to_string()),
    }
}

/// Converts top-down straight RGBA8 pixels to premultiplied BGRA8 for `Windows.Graphics.Imaging`.
pub(crate) fn rgba_to_premultiplied_bgra(rgba: &[u8]) -> Vec<u8> {
    let mut bgra = Vec::with_capacity(rgba.len());
    for &[r, g, b, a] in rgba.as_chunks::<4>().0 {
        if a == 255 {
            bgra.extend_from_slice(&[b, g, r, 255]);
        } else {
            let a16 = u16::from(a);
            let b_pm = ((u16::from(b) * a16 + 127) / 255) as u8;
            let g_pm = ((u16::from(g) * a16 + 127) / 255) as u8;
            let r_pm = ((u16::from(r) * a16 + 127) / 255) as u8;
            bgra.extend_from_slice(&[b_pm, g_pm, r_pm, a]);
        }
    }
    bgra
}

fn try_engine_for_tag(tag: &str) -> Option<OcrEngine> {
    let lang = Language::CreateLanguage(&HSTRING::from(tag)).ok()?;
    let supported = OcrEngine::IsLanguageSupported(&lang).ok()?;
    if !supported {
        return None;
    }
    OcrEngine::TryCreateFromLanguage(&lang).ok()
}

fn engine_language_tag(engine: &OcrEngine) -> String {
    engine
        .RecognizerLanguage()
        .and_then(|l| l.LanguageTag())
        .map(|h| h.to_string_lossy())
        .unwrap_or_else(|_| "unknown".to_string())
}

fn select_engine_for_family(arabic: bool) -> Option<OcrEngine> {
    let preferred_tags: &[&str] = if arabic {
        &["ar", "ar-SA", "ar-EG", "ar-AE", "ar-KW", "ar-QA"]
    } else {
        &["en-US", "en-GB", "en"]
    };

    for tag in preferred_tags {
        if let Some(engine) = try_engine_for_tag(tag) {
            return Some(engine);
        }
    }

    let (prefix, prefix_dash) = if arabic { ("ar", "ar-") } else { ("en", "en-") };
    if let Ok(langs) = OcrEngine::AvailableRecognizerLanguages() {
        if let Ok(count) = langs.Size() {
            for idx in 0..count {
                if let Ok(lang) = langs.GetAt(idx) {
                    if let Ok(tag) = lang.LanguageTag() {
                        let tag_str = tag.to_string_lossy().to_ascii_lowercase();
                        if tag_str == prefix || tag_str.starts_with(prefix_dash) {
                            if let Ok(engine) = OcrEngine::TryCreateFromLanguage(&lang) {
                                return Some(engine);
                            }
                        }
                    }
                }
            }
        }
    }

    None
}

/// Selects primary and secondary WinRT OCR engines so both English API keys and Arabic OTPs
/// are recognized before Secret Firewall inspection regardless of active UI language.
fn select_ocr_engines(prefer_arabic: bool) -> Vec<OcrEngine> {
    let mut engines = Vec::with_capacity(2);
    let primary = select_engine_for_family(prefer_arabic);
    let secondary = select_engine_for_family(!prefer_arabic);

    if let Some(eng) = primary {
        engines.push(eng);
    }
    if let Some(eng) = secondary {
        let sec_tag = engine_language_tag(&eng).to_ascii_lowercase();
        let dup = engines
            .iter()
            .any(|existing| engine_language_tag(existing).eq_ignore_ascii_case(&sec_tag));
        if !dup {
            engines.push(eng);
        }
    }

    if !engines.is_empty() {
        return engines;
    }

    if let Ok(engine) = OcrEngine::TryCreateFromUserProfileLanguages() {
        engines.push(engine);
        return engines;
    }

    if let Ok(langs) = OcrEngine::AvailableRecognizerLanguages() {
        if let Ok(count) = langs.Size() {
            for idx in 0..count {
                if let Ok(lang) = langs.GetAt(idx) {
                    if let Ok(engine) = OcrEngine::TryCreateFromLanguage(&lang) {
                        engines.push(engine);
                        return engines;
                    }
                }
            }
        }
    }

    engines
}

fn recognize_with_timeout(
    engine: &OcrEngine,
    bitmap: &SoftwareBitmap,
    timeout: Duration,
) -> Result<OcrResult, String> {
    let async_op = engine.RecognizeAsync(bitmap).map_err(|e| {
        format!(
            "WinRT OcrEngine::RecognizeAsync start failed (HRESULT 0x{:08X}: {})",
            e.code().0 as u32,
            e.message()
        )
    })?;

    let deadline = Instant::now() + timeout;
    loop {
        let status = async_op.Status().map_err(|e| {
            format!(
                "WinRT OCR status query failed (HRESULT 0x{:08X}: {})",
                e.code().0 as u32,
                e.message()
            )
        })?;
        // AsyncStatus: 0 = Started, 1 = Completed, 2 = Canceled, 3 = Error
        match status.0 {
            0 => {
                if Instant::now() >= deadline {
                    let _ = async_op.Cancel();
                    return Err(format!(
                        "WinRT OCR recognition timed out after {}s",
                        timeout.as_secs()
                    ));
                }
                thread::sleep(OCR_POLL_INTERVAL);
            }
            2 => {
                return Err("WinRT OCR recognition was canceled".to_string());
            }
            3 => {
                let hr = async_op
                    .ErrorCode()
                    .map(|h| h.0 as u32)
                    .unwrap_or(0x8000_4005);
                return Err(format!("WinRT OCR recognition failed (HRESULT 0x{hr:08X})"));
            }
            _ => {
                return async_op.GetResults().map_err(|e| {
                    format!(
                        "WinRT OCR GetResults failed (HRESULT 0x{:08X}: {})",
                        e.code().0 as u32,
                        e.message()
                    )
                });
            }
        }
    }
}

fn extract_ocr_lines(ocr_result: &OcrResult) -> Vec<String> {
    let mut lines = Vec::new();
    if let Ok(line_view) = ocr_result.Lines() {
        if let Ok(count) = line_view.Size() {
            for idx in 0..count {
                if let Ok(line) = line_view.GetAt(idx) {
                    if let Ok(line_text) = line.Text() {
                        let s = line_text.to_string_lossy();
                        if !s.trim().is_empty() {
                            lines.push(s);
                        }
                    }
                }
            }
        }
    }
    if lines.is_empty() {
        if let Ok(full) = ocr_result.Text() {
            let s = full.to_string_lossy();
            if !s.trim().is_empty() {
                lines.push(s);
            }
        }
    }
    lines
}

fn run_ocr_on_mta_thread(
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    prefer_arabic: bool,
) -> OcrOutcome {
    // Keep raw clipboard pixels wrapped in `Zeroizing` across every early return path.
    let mut rgba = Zeroizing::new(rgba);
    let engines = select_ocr_engines(prefer_arabic);
    if engines.is_empty() {
        return unavailable_outcome(FALLBACK_VM_NOTE);
    }

    let max_dim = OcrEngine::MaxImageDimension().unwrap_or(2600).max(64);
    let (final_w, final_h, final_rgba) = if width > max_dim || height > max_dim {
        let scale = f64::from(max_dim) / f64::from(width.max(height));
        let new_w = ((f64::from(width) * scale).round() as u32).clamp(1, max_dim);
        let new_h = ((f64::from(height) * scale).round() as u32).clamp(1, max_dim);
        let raw_taken = std::mem::take(&mut *rgba);
        match ImageBuffer::<Rgba<u8>, Vec<u8>>::from_raw(width, height, raw_taken) {
            Some(buf) => {
                let resized = image::imageops::resize(&buf, new_w, new_h, FilterType::Triangle);
                let mut orig_raw = buf.into_raw();
                orig_raw.zeroize();
                (new_w, new_h, Zeroizing::new(resized.into_raw()))
            }
            None => return unavailable_outcome("Invalid RGBA buffer for OCR resize"),
        }
    } else {
        (width, height, rgba)
    };

    let Ok(w_i32) = i32::try_from(final_w) else {
        return unavailable_outcome("Image width exceeds WinRT SoftwareBitmap bounds");
    };
    let Ok(h_i32) = i32::try_from(final_h) else {
        return unavailable_outcome("Image height exceeds WinRT SoftwareBitmap bounds");
    };

    let bgra = Zeroizing::new(rgba_to_premultiplied_bgra(&final_rgba));
    drop(final_rgba);
    let buffer_res = CryptographicBuffer::CreateFromByteArray(&bgra);
    drop(bgra);
    let buffer = match buffer_res {
        Ok(b) => b,
        Err(e) => {
            return unavailable_outcome(&format!(
                "WinRT CryptographicBuffer creation failed (HRESULT 0x{:08X}: {})",
                e.code().0 as u32,
                e.message()
            ));
        }
    };
    let bitmap = match SoftwareBitmap::CreateCopyWithAlphaFromBuffer(
        &buffer,
        BitmapPixelFormat::Bgra8,
        w_i32,
        h_i32,
        BitmapAlphaMode::Premultiplied,
    ) {
        Ok(bmp) => bmp,
        Err(e) => {
            return unavailable_outcome(&format!(
                "WinRT SoftwareBitmap creation failed (HRESULT 0x{:08X}: {})",
                e.code().0 as u32,
                e.message()
            ));
        }
    };

    let mut merged_lines: Vec<String> = Vec::new();
    let mut used_tags: Vec<String> = Vec::new();
    let mut last_err: Option<String> = None;
    let mut any_engine_succeeded = false;

    for engine in &engines {
        let tag = engine_language_tag(engine);
        match recognize_with_timeout(engine, &bitmap, OCR_RECOGNITION_TIMEOUT) {
            Ok(ocr_result) => {
                any_engine_succeeded = true;
                let mut pass_lines = extract_ocr_lines(&ocr_result);
                if (!pass_lines.is_empty() || used_tags.is_empty())
                    && !used_tags.iter().any(|t| t.eq_ignore_ascii_case(&tag))
                {
                    used_tags.push(tag);
                }
                for line in &mut pass_lines {
                    let trimmed = line.trim();
                    if !trimmed.is_empty()
                        && !merged_lines
                            .iter()
                            .any(|existing| existing.trim() == trimmed)
                    {
                        merged_lines.push(line.clone());
                    }
                    line.zeroize();
                }
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    let _ = bitmap.Close();

    if !any_engine_succeeded {
        for line in &mut merged_lines {
            line.zeroize();
        }
        return unavailable_outcome(
            last_err
                .as_deref()
                .unwrap_or("WinRT OCR failed on all installed language engines"),
        );
    }

    let text = merged_lines.join("\n");
    for line in &mut merged_lines {
        line.zeroize();
    }
    let language_used = if used_tags.is_empty() {
        "unknown".to_string()
    } else {
        used_tags.join("+")
    };

    OcrOutcome {
        text,
        language_used,
        engine_available: true,
        fallback_note: None,
    }
}

/// Runs local offline WinRT `Windows.Media.Ocr` directly on the caller's non-UI worker thread
/// (relying on `windows-core`'s implicit MTA) without spawning an additional thread.
pub fn run_offline_ocr_rgba_on_current_thread(
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    prefer_arabic: bool,
) -> OcrOutcome {
    let mut rgba = Zeroizing::new(rgba);
    if width == 0 || height == 0 {
        return unavailable_outcome("Empty image dimensions; OCR skipped");
    }
    let expected_len = (width as usize)
        .checked_mul(height as usize)
        .and_then(|p| p.checked_mul(4));
    if expected_len != Some(rgba.len()) {
        return unavailable_outcome("RGBA buffer size does not match width * height * 4");
    }
    run_ocr_on_mta_thread(width, height, std::mem::take(&mut *rgba), prefer_arabic)
}

/// Runs local offline WinRT `Windows.Media.Ocr` on an 8-bit top-down RGBA buffer.
///
/// Executes on a clean worker thread for WinRT MTA safety and degrades gracefully on VMs
/// or Windows Sandbox environments without OCR language packs installed.
pub fn run_offline_ocr_rgba(
    width: u32,
    height: u32,
    rgba: &[u8],
    prefer_arabic: bool,
) -> OcrOutcome {
    if width == 0 || height == 0 {
        return unavailable_outcome("Empty image dimensions; OCR skipped");
    }
    let expected_len = (width as usize)
        .checked_mul(height as usize)
        .and_then(|p| p.checked_mul(4));
    if expected_len != Some(rgba.len()) {
        return unavailable_outcome("RGBA buffer size does not match width * height * 4");
    }

    let owned = Zeroizing::new(rgba.to_vec());
    match thread::Builder::new()
        .name("clipaegis-winrt-ocr".to_string())
        .spawn(move || {
            let mut buf = owned;
            run_ocr_on_mta_thread(width, height, std::mem::take(&mut *buf), prefer_arabic)
        }) {
        Ok(handle) => handle
            .join()
            .unwrap_or_else(|_| unavailable_outcome("WinRT OCR worker thread panicked")),
        Err(e) => unavailable_outcome(&format!("Failed to spawn WinRT OCR worker thread: {e}")),
    }
}

/// Probes installed `Windows.Media.Ocr` recognizer language tags, returning an empty vector
/// if OCR is unavailable in the current environment.
pub fn probe_ocr_capabilities() -> Vec<String> {
    let worker = || -> Vec<String> {
        let Ok(langs) = OcrEngine::AvailableRecognizerLanguages() else {
            return Vec::new();
        };
        let Ok(count) = langs.Size() else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(count as usize);
        for idx in 0..count {
            if let Ok(lang) = langs.GetAt(idx) {
                if let Ok(tag) = lang.LanguageTag() {
                    out.push(tag.to_string_lossy());
                }
            }
        }
        out
    };

    match thread::Builder::new()
        .name("clipaegis-ocr-probe".to_string())
        .spawn(worker)
    {
        Ok(handle) => handle.join().unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}
