use std::thread;

use image::imageops::FilterType;
use image::{ImageBuffer, Rgba};
use windows::core::HSTRING;
use windows::Globalization::Language;
use windows::Graphics::Imaging::{BitmapAlphaMode, BitmapPixelFormat, SoftwareBitmap};
use windows::Media::Ocr::OcrEngine;
use windows::Security::Cryptography::CryptographicBuffer;
use zeroize::Zeroize;

use crate::OcrOutcome;

const FALLBACK_VM_NOTE: &str =
    "Windows.Media.Ocr language pack not installed in this VM; image encrypted in vault";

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

fn select_ocr_engine(prefer_arabic: bool) -> Option<OcrEngine> {
    let preferred_tags: &[&str] = if prefer_arabic {
        &["ar", "ar-SA", "ar-EG", "ar-AE", "ar-KW", "ar-QA"]
    } else {
        &["en-US", "en-GB", "en"]
    };

    for tag in preferred_tags {
        if let Some(engine) = try_engine_for_tag(tag) {
            return Some(engine);
        }
    }

    let (prefix, prefix_dash) = if prefer_arabic {
        ("ar", "ar-")
    } else {
        ("en", "en-")
    };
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

    if let Ok(engine) = OcrEngine::TryCreateFromUserProfileLanguages() {
        return Some(engine);
    }

    if let Ok(langs) = OcrEngine::AvailableRecognizerLanguages() {
        if let Ok(count) = langs.Size() {
            for idx in 0..count {
                if let Ok(lang) = langs.GetAt(idx) {
                    if let Ok(engine) = OcrEngine::TryCreateFromLanguage(&lang) {
                        return Some(engine);
                    }
                }
            }
        }
    }

    None
}

fn run_ocr_on_mta_thread(
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    prefer_arabic: bool,
) -> OcrOutcome {
    let Some(engine) = select_ocr_engine(prefer_arabic) else {
        return unavailable_outcome(FALLBACK_VM_NOTE);
    };

    let language_used = engine
        .RecognizerLanguage()
        .and_then(|l| l.LanguageTag())
        .map(|h| h.to_string_lossy())
        .unwrap_or_else(|_| "unknown".to_string());

    let max_dim = OcrEngine::MaxImageDimension().unwrap_or(2600).max(64);
    let (final_w, final_h, mut final_rgba) = if width > max_dim || height > max_dim {
        let scale = f64::from(max_dim) / f64::from(width.max(height));
        let new_w = ((f64::from(width) * scale).round() as u32).clamp(1, max_dim);
        let new_h = ((f64::from(height) * scale).round() as u32).clamp(1, max_dim);
        match ImageBuffer::<Rgba<u8>, Vec<u8>>::from_raw(width, height, rgba) {
            Some(buf) => {
                let resized = image::imageops::resize(&buf, new_w, new_h, FilterType::Triangle);
                let mut orig_raw = buf.into_raw();
                orig_raw.zeroize();
                (new_w, new_h, resized.into_raw())
            }
            None => return unavailable_outcome("Invalid RGBA buffer for OCR resize"),
        }
    } else {
        (width, height, rgba)
    };

    let Ok(w_i32) = i32::try_from(final_w) else {
        final_rgba.zeroize();
        return unavailable_outcome("Image width exceeds WinRT SoftwareBitmap bounds");
    };
    let Ok(h_i32) = i32::try_from(final_h) else {
        final_rgba.zeroize();
        return unavailable_outcome("Image height exceeds WinRT SoftwareBitmap bounds");
    };

    let mut bgra = rgba_to_premultiplied_bgra(&final_rgba);
    final_rgba.zeroize();
    let buffer_res = CryptographicBuffer::CreateFromByteArray(&bgra);
    bgra.zeroize();
    let Ok(buffer) = buffer_res else {
        return unavailable_outcome(FALLBACK_VM_NOTE);
    };
    let Ok(bitmap) = SoftwareBitmap::CreateCopyWithAlphaFromBuffer(
        &buffer,
        BitmapPixelFormat::Bgra8,
        w_i32,
        h_i32,
        BitmapAlphaMode::Premultiplied,
    ) else {
        return unavailable_outcome(FALLBACK_VM_NOTE);
    };

    let recognition = engine
        .RecognizeAsync(&bitmap)
        .and_then(|async_op| async_op.get());
    let _ = bitmap.Close();

    let Ok(ocr_result) = recognition else {
        return unavailable_outcome(FALLBACK_VM_NOTE);
    };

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

    let text = if !lines.is_empty() {
        lines.join("\n")
    } else {
        ocr_result
            .Text()
            .map(|h| h.to_string_lossy())
            .unwrap_or_default()
    };

    OcrOutcome {
        text,
        language_used,
        engine_available: true,
        fallback_note: None,
    }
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

    let owned = rgba.to_vec();
    match thread::Builder::new()
        .name("clipaegis-winrt-ocr".to_string())
        .spawn(move || run_ocr_on_mta_thread(width, height, owned, prefer_arabic))
    {
        Ok(handle) => handle
            .join()
            .unwrap_or_else(|_| unavailable_outcome(FALLBACK_VM_NOTE)),
        Err(_) => unavailable_outcome(FALLBACK_VM_NOTE),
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
