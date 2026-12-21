use egui::text::{ByteIndex, LayoutJob, LayoutSection, TextFormat, TextWrapping};
use egui::{Align, Color32, FontId};

/// Bilingual UI strings.
/// All Arabic strings use standard Unicode Arabic (`\u{0600}..=\u{06FF}`) for native `harfrust`
/// shaping, with ASCII tokens and digits rendered in separate widgets/sections so BiDi never reverses.
pub struct Strings {
    pub subtitle_ar: &'static str,
    pub subtitle_en: &'static str,
    pub blocked_label: &'static str,
    pub zero_disk_label: &'static str,
    pub incognito_active: &'static str,
    pub incognito_off: &'static str,
    pub panic_wipe: &'static str,
    pub panic_confirm: &'static str,
    pub lang_toggle_target: &'static str,
    pub search_hint: &'static str,
    pub filter_all: &'static str,
    pub filter_pinned: &'static str,
    pub filter_code: &'static str,
    pub filter_links: &'static str,
    pub filter_ocr: &'static str,
    pub empty_vault: &'static str,
    pub empty_search: &'static str,
    pub inspector_title: &'static str,
    pub smart_paste_title: &'static str,
    pub raw_clip_label: &'static str,
    pub clean_url_label: &'static str,
    pub redacted_ai_label: &'static str,
    pub ocr_extracted_label: &'static str,
    pub ocr_image_preview: &'static str,
    pub btn_paste: &'static str,
    pub btn_paste_clean: &'static str,
    pub btn_paste_redacted: &'static str,
    pub btn_pin: &'static str,
    pub btn_unpin: &'static str,
    pub btn_copy_ocr: &'static str,
    pub btn_delete: &'static str,
    pub shortcut_quick: &'static str,
    pub shortcut_paste: &'static str,
    pub shortcut_clean: &'static str,
    pub shortcut_redact: &'static str,
    pub shortcut_pin: &'static str,
    pub shortcut_ocr: &'static str,
    pub shortcut_del: &'static str,
    pub secret_shield_prefix: &'static str,
    pub auto_clear_prefix: &'static str,
    pub posture_title: &'static str,
    pub posture_incognito_banner: &'static str,
    pub posture_mcp_label: &'static str,
    pub posture_appdata_label: &'static str,
    pub posture_rules_label: &'static str,
    pub no_changes_needed: &'static str,
    pub diff_changes_applied: &'static str,
    pub quick_hud_title: &'static str,
}

pub const EN: Strings = Strings {
    subtitle_ar: "",
    subtitle_en: "Zero-Cloud DPAPI Vault  |  Smart Paste Firewall",
    blocked_label: "Blocked",
    zero_disk_label: "0 Disk Writes",
    incognito_active: "Incognito Paused",
    incognito_off: "Incognito",
    panic_wipe: "Panic Wipe",
    panic_confirm: "Confirm Wipe",
    lang_toggle_target: "العربية",
    search_hint: "Search vault (fuzzy + Arabic normalized)...",
    filter_all: "All",
    filter_pinned: "Pinned",
    filter_code: "Code",
    filter_links: "Links",
    filter_ocr: "Images / OCR",
    empty_vault: "Vault is empty. Copy text, code, links, or screenshots to encrypt locally.",
    empty_search: "No encrypted clips match your current filter or search query.",
    inspector_title: "Clip Inspector",
    smart_paste_title: "Live Smart Paste Sanitizer",
    raw_clip_label: "Raw Encrypted Clip",
    clean_url_label: "Clean URL Preview",
    redacted_ai_label: "AI-Safe Redacted Preview",
    ocr_extracted_label: "Extracted Searchable OCR Text",
    ocr_image_preview: "Encrypted Screenshot Preview",
    btn_paste: "Auto-Paste",
    btn_paste_clean: "Paste Clean",
    btn_paste_redacted: "Paste Redacted",
    btn_pin: "Pin",
    btn_unpin: "Unpin",
    btn_copy_ocr: "Copy OCR",
    btn_delete: "Delete",
    shortcut_quick: "Quick Paste",
    shortcut_paste: "Auto-Paste",
    shortcut_clean: "Paste Clean",
    shortcut_redact: "Paste Redacted",
    shortcut_pin: "Pin",
    shortcut_ocr: "Copy OCR",
    shortcut_del: "Delete",
    secret_shield_prefix: "Secret Shield Blocked:",
    auto_clear_prefix: "Auto-Clear in",
    posture_title: "Security Posture & Zero-Cloud Telemetry",
    posture_incognito_banner:
        "Incognito Pause Active — New clipboard items are ignored (0 Disk Writes)",
    posture_mcp_label: "Mandatory MCP Redaction",
    posture_appdata_label: "Zero AppData Writes",
    posture_rules_label: "Secret Rules Active",
    no_changes_needed: "Already clean — no secrets or tracking params detected.",
    diff_changes_applied: "Sanitized — secrets, user paths & tracking params scrubbed.",
    quick_hud_title: "Quick-Paste Vault HUD",
};

pub const AR: Strings = Strings {
    subtitle_ar: "خزنة حافظة محلية مشفرة بدون سحابة",
    subtitle_en: "",
    blocked_label: "أسرار محجوبة",
    zero_disk_label: "صفر كتابة على القرص",
    incognito_active: "التصفح الخفي مفعل",
    incognito_off: "إيقاف خفي",
    panic_wipe: "مسح طارئ",
    panic_confirm: "تأكيد المسح",
    lang_toggle_target: "English",
    search_hint: "ابحث في الخزنة مع توحيد الهمزات والتشكيل...",
    filter_all: "الكل",
    filter_pinned: "المثبتة",
    filter_code: "الأكواد",
    filter_links: "الروابط",
    filter_ocr: "الصور والنصوص",
    empty_vault: "الخزنة فارغة حاليا. انسخ نصوصا أو أكوادا أو صورا لتشفيرها محليا.",
    empty_search: "لا توجد عناصر مطابقة لبحثك الحالي.",
    inspector_title: "معاينة العنصر",
    smart_paste_title: "منقي اللصق الذكي الفوري",
    raw_clip_label: "المحتوى الأصلي المشفر",
    clean_url_label: "معاينة الروابط النظيفة",
    redacted_ai_label: "معاينة آمنة للذكاء الاصطناعي",
    ocr_extracted_label: "النص المستخرج من الصورة محليا",
    ocr_image_preview: "معاينة اللقطة المشفرة",
    btn_paste: "لصق تلقائي",
    btn_paste_clean: "لصق نظيف",
    btn_paste_redacted: "لصق منقح",
    btn_pin: "تثبيت",
    btn_unpin: "إلغاء التثبيت",
    btn_copy_ocr: "نسخ النص المستخرج",
    btn_delete: "حذف",
    shortcut_quick: "لصق سريع",
    shortcut_paste: "لصق",
    shortcut_clean: "لصق نظيف",
    shortcut_redact: "لصق منقح",
    shortcut_pin: "تثبيت",
    shortcut_ocr: "نسخ نص الصورة",
    shortcut_del: "حذف",
    secret_shield_prefix: "درع الأسرار حجب:",
    auto_clear_prefix: "مسح تلقائي خلال",
    posture_title: "حالة الأمان والتشفير المحلي",
    posture_incognito_banner: "الإيقاف الخفي مفعل — يتم تجاهل كل ما ينسخ الآن دون كتابة على القرص",
    posture_mcp_label: "تنقيح إجباري لبروتوكول",
    posture_appdata_label: "تخزين محمول بدون مجلد النظام",
    posture_rules_label: "قاعدة كشف أسرار فعالة",
    no_changes_needed: "المحتوى نظيف بالفعل ولا يحتوي على أسرار أو معلمات تتبع.",
    diff_changes_applied: "تم التنقيح — إخفاء الأسرار ومسارات المستخدم ومعلمات التتبع.",
    quick_hud_title: "نافذة اللصق السريع",
};

pub fn strings(arabic: bool) -> &'static Strings {
    if arabic {
        &AR
    } else {
        &EN
    }
}

/// Returns `true` if `ch` belongs to an Arabic Unicode block.
pub fn is_arabic_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{0600}'..='\u{06FF}'
            | '\u{0750}'..='\u{077F}'
            | '\u{08A0}'..='\u{08FF}'
            | '\u{FB50}'..='\u{FDFF}'
    )
}

/// Returns `true` if `text` contains at least one Arabic script character.
pub fn contains_arabic(text: &str) -> bool {
    text.chars().any(is_arabic_char)
}

/// Pre-wraps paragraphs containing Arabic at word boundaries so every logical line fits on a
/// single visual row and `egui` never wraps a right-to-left `harfrust` glyph array from index 0.
fn prewrap_arabic_paragraphs(text: &str, font_size: f32, max_width: f32) -> String {
    if !max_width.is_finite() || max_width <= 0.0 || !contains_arabic(text) {
        return text.to_owned();
    }

    let char_width = (font_size * 0.62).max(6.0);
    let max_chars = ((max_width / char_width).floor() as usize).clamp(18, 62);
    let mut out_lines: Vec<String> = Vec::new();

    for paragraph in text.split('\n') {
        if !contains_arabic(paragraph) || paragraph.chars().count() <= max_chars {
            out_lines.push(paragraph.to_owned());
            continue;
        }

        let mut current = String::new();
        let mut current_len = 0usize;
        for word in paragraph.split_whitespace() {
            let word_len = word.chars().count();
            if current_len == 0 {
                current.push_str(word);
                current_len = word_len;
            } else if current_len + 1 + word_len <= max_chars {
                current.push(' ');
                current.push_str(word);
                current_len += 1 + word_len;
            } else {
                out_lines.push(std::mem::take(&mut current));
                current.push_str(word);
                current_len = word_len;
            }
        }
        if !current.is_empty() {
            out_lines.push(current);
        }
    }

    out_lines.join("\n")
}

/// Builds a `LayoutJob` that isolates Arabic runs and Latin/digit runs into separate unmerged
/// `LayoutSection`s so `harfrust` shapes Arabic RTL and keeps ASCII/digits LTR without reversal.
pub fn bidi_layout_job(
    text: &str,
    font_id: FontId,
    color: Color32,
    max_width: f32,
    rtl_align: bool,
) -> LayoutJob {
    let prepared = prewrap_arabic_paragraphs(text, font_id.size, max_width);
    let mut job = LayoutJob {
        text: String::with_capacity(prepared.len()),
        sections: Vec::new(),
        wrap: TextWrapping {
            max_width,
            ..Default::default()
        },
        break_on_newline: true,
        halign: if rtl_align { Align::RIGHT } else { Align::LEFT },
        ..Default::default()
    };

    if prepared.is_empty() {
        return job;
    }

    let format = TextFormat::simple(font_id, color);
    let lines: Vec<&str> = prepared.split('\n').collect();

    for (line_idx, line) in lines.iter().enumerate() {
        if line_idx > 0 {
            push_unmerged_section(&mut job, "\n", format.clone());
        }
        if line.is_empty() {
            continue;
        }

        let mut run_start = 0usize;
        let mut current_is_arabic: Option<bool> = None;

        for (idx, ch) in line.char_indices() {
            // Keep neutral punctuation (':', '.', '-', '/', etc.) attached to the active run
            // so Arabic sentences are never split or reordered around punctuation.
            let char_class = if is_arabic_char(ch) {
                Some(true)
            } else if ch.is_ascii_alphanumeric() {
                Some(false)
            } else {
                None
            };

            if let (Some(prev), Some(next)) = (current_is_arabic, char_class) {
                if prev != next && idx > run_start {
                    push_unmerged_section(&mut job, &line[run_start..idx], format.clone());
                    run_start = idx;
                    current_is_arabic = Some(next);
                }
            } else if current_is_arabic.is_none() && char_class.is_some() {
                current_is_arabic = char_class;
            }
        }

        if run_start < line.len() {
            push_unmerged_section(&mut job, &line[run_start..], format.clone());
        }
    }

    job
}

/// Appends a `LayoutSection` without merging into the previous section, ensuring `harfrust`
/// performs independent script & direction detection on each run.
pub fn push_unmerged_section(job: &mut LayoutJob, segment: &str, format: TextFormat) {
    if segment.is_empty() {
        return;
    }
    let start = job.text.len();
    job.text.push_str(segment);
    let end = job.text.len();
    job.sections
        .push(LayoutSection::new(ByteIndex(start)..ByteIndex(end), format));
}
