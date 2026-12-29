use egui::text::{ByteIndex, LayoutJob, LayoutSection, TextFormat, TextWrapping};
use egui::{Align, Color32, FontId};

/// Bilingual UI strings.
/// All Arabic strings use standard Unicode Arabic (`\u{0600}..=\u{06FF}`) for native `harfrust`
/// shaping, with ASCII tokens and digits rendered in separate widgets/sections so BiDi never reverses.
pub struct Strings {
    pub blocked_label: &'static str,
    #[cfg(test)]
    pub zero_disk_label: &'static str,
    pub incognito_active: &'static str,
    pub incognito_off: &'static str,
    pub panic_wipe: &'static str,
    pub panic_confirm: &'static str,
    pub lang_toggle_target: &'static str,
    pub theme_light: &'static str,
    pub theme_dark: &'static str,
    pub theme_tooltip_to_dark: &'static str,
    pub theme_tooltip_to_light: &'static str,
    pub btn_exclusions: &'static str,
    pub btn_resume: &'static str,
    pub btn_posture_details: &'static str,
    pub status_encrypted: &'static str,
    pub status_paused: &'static str,
    pub dismiss_tooltip: &'static str,
    pub search_hint: &'static str,
    pub btn_clear: &'static str,
    pub filter_all: &'static str,
    pub filter_pinned: &'static str,
    pub filter_code: &'static str,
    pub filter_links: &'static str,
    pub filter_ocr: &'static str,
    pub pinned_strip_title: &'static str,
    pub pinned_chip_tooltip: &'static str,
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
    pub btn_paste_short: &'static str,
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
    pub shortcut_search: &'static str,
    pub shortcut_esc: &'static str,
    pub secret_blocked_title: &'static str,
    pub secret_blocked_from: &'static str,
    pub auto_clear_prefix: &'static str,
    #[cfg(test)]
    pub footer_excluded_label: &'static str,
    pub footer_rules_label: &'static str,
    pub footer_mcp_label: &'static str,
    pub scrubbable_hint: &'static str,
    pub secrets_scrubbed_label: &'static str,
    pub path_label: &'static str,
    pub trackers_stripped_label: &'static str,
    pub posture_title: &'static str,
    pub posture_incognito_banner: &'static str,
    pub posture_encryption_key: &'static str,
    pub posture_firewall_key: &'static str,
    pub posture_storage_key: &'static str,
    pub posture_mcp_key: &'static str,
    pub posture_storage_val: &'static str,
    pub posture_mcp_val: &'static str,
    pub posture_manage_exclusions: &'static str,
    pub no_changes_needed: &'static str,
    pub diff_changes_applied: &'static str,
    pub exclusions_title: &'static str,
    pub exclusions_subtitle: &'static str,
    pub exclusions_input_hint: &'static str,
    pub exclusions_btn_add: &'static str,
    pub exclusions_btn_reset: &'static str,
    pub exclusions_btn_done: &'static str,
    pub exclusions_empty: &'static str,
    pub exclusions_os_note: &'static str,
    pub exclusions_footer_tooltip: &'static str,
    pub exclusions_err_empty: &'static str,
    pub exclusions_err_non_ascii: &'static str,
    pub exclusions_err_invalid: &'static str,
    pub exclusions_err_too_long: &'static str,
    pub exclusions_err_duplicate: &'static str,
}

pub const EN: Strings = Strings {
    blocked_label: "Blocked",
    #[cfg(test)]
    zero_disk_label: "0 Disk Writes",
    incognito_active: "Incognito",
    incognito_off: "Incognito",
    panic_wipe: "Panic Wipe",
    panic_confirm: "Confirm Wipe",
    lang_toggle_target: "العربية",
    theme_light: "Light",
    theme_dark: "Dark",
    theme_tooltip_to_dark: "Switch to Dark theme",
    theme_tooltip_to_light: "Switch to Light theme",
    btn_exclusions: "Exclusions",
    btn_resume: "Resume",
    btn_posture_details: "Security details",
    status_encrypted: "Encrypted",
    status_paused: "Paused",
    dismiss_tooltip: "Dismiss",
    search_hint: "Search vault (fuzzy & Arabic normalized)...",
    btn_clear: "Clear",
    filter_all: "All",
    filter_pinned: "Pinned",
    filter_code: "Code",
    filter_links: "Links",
    filter_ocr: "Images / OCR",
    pinned_strip_title: "Pinned",
    pinned_chip_tooltip: "Click to paste pinned clip",
    empty_vault: "Vault is empty. Copy text, code, links, or screenshots to encrypt locally.",
    empty_search: "No encrypted clips match your current filter or search query.",
    inspector_title: "Clip Inspector",
    smart_paste_title: "Smart Paste Sanitizer",
    raw_clip_label: "Encrypted Clip",
    clean_url_label: "Clean URL Preview",
    redacted_ai_label: "AI-Safe Redacted Preview",
    ocr_extracted_label: "Extracted Offline OCR Text",
    ocr_image_preview: "Encrypted Screenshot",
    btn_paste: "Paste",
    btn_paste_short: "Paste",
    btn_paste_clean: "Paste Clean",
    btn_paste_redacted: "Paste Redacted",
    btn_pin: "Pin",
    btn_unpin: "Unpin",
    btn_copy_ocr: "Copy OCR",
    btn_delete: "Delete",
    shortcut_quick: "Quick paste",
    shortcut_paste: "Paste",
    shortcut_clean: "Clean URL",
    shortcut_redact: "Redacted",
    shortcut_pin: "Pin",
    shortcut_ocr: "OCR text",
    shortcut_del: "Delete",
    shortcut_search: "Search",
    shortcut_esc: "Close",
    secret_blocked_title: "Secret Blocked!",
    secret_blocked_from: "from",
    auto_clear_prefix: "Auto-clear in",
    #[cfg(test)]
    footer_excluded_label: "Excluded",
    footer_rules_label: "Rules",
    footer_mcp_label: "Redacted",
    scrubbable_hint: "Scrubbable",
    secrets_scrubbed_label: "Secret(s) scrubbed",
    path_label: "User path",
    trackers_stripped_label: "Trackers stripped",
    posture_title: "Vault Security Details",
    posture_incognito_banner:
        "Incognito paused — new clipboard items are ignored (0 disk writes).",
    posture_encryption_key: "Encryption",
    posture_firewall_key: "Secret Firewall",
    posture_storage_key: "Storage",
    posture_mcp_key: "MCP Server",
    posture_storage_val: "Portable local data/ (0 AppData writes)",
    posture_mcp_val: "Mandatory fail-closed redaction",
    posture_manage_exclusions: "Manage exclusions",
    no_changes_needed: "Already clean — no secrets, user paths, or tracking parameters found.",
    diff_changes_applied: "Sanitized — user paths, secrets, or tracking parameters scrubbed.",
    exclusions_title: "Excluded Apps & Password Managers",
    exclusions_subtitle:
        "Clipboard updates from these processes are skipped automatically with 0 disk writes.",
    exclusions_input_hint: "e.g. protonpass.exe",
    exclusions_btn_add: "Add",
    exclusions_btn_reset: "Reset Defaults",
    exclusions_btn_done: "Done",
    exclusions_empty:
        "No excluded processes configured. Add an executable filename above or reset defaults.",
    exclusions_os_note:
        "Windows OS exclusion clipboard formats (ExcludeClipboardContentFromMonitorProcessing, CanIncludeInClipboardHistory=0) are always enforced regardless of this list.",
    exclusions_footer_tooltip: "Manage excluded apps & password managers",
    exclusions_err_empty: "Enter a process filename such as protonpass.exe.",
    exclusions_err_non_ascii: "Use an ASCII executable filename (e.g. protonpass.exe).",
    exclusions_err_invalid: "Enter a bare executable filename without paths or special characters.",
    exclusions_err_too_long: "Process filename is too long.",
    exclusions_err_duplicate: "That process is already excluded.",
};

pub const AR: Strings = Strings {
    blocked_label: "أسرار محجوبة",
    #[cfg(test)]
    zero_disk_label: "0 كتابة على القرص",
    incognito_active: "خفي",
    incognito_off: "خفي",
    panic_wipe: "مسح طارئ",
    panic_confirm: "تأكيد المسح",
    lang_toggle_target: "English",
    theme_light: "فاتح",
    theme_dark: "داكن",
    theme_tooltip_to_dark: "التبديل إلى الوضع الداكن",
    theme_tooltip_to_light: "التبديل إلى الوضع الفاتح",
    btn_exclusions: "المستبعدة",
    btn_resume: "استئناف",
    btn_posture_details: "تفاصيل الأمان",
    status_encrypted: "مشفّر",
    status_paused: "متوقف مؤقتاً",
    dismiss_tooltip: "إغلاق",
    search_hint: "ابحث في الخزنة مع توحيد الهمزات والتشكيل...",
    btn_clear: "مسح",
    filter_all: "الكل",
    filter_pinned: "المثبّتة",
    filter_code: "الأكواد",
    filter_links: "الروابط",
    filter_ocr: "الصور والنصوص",
    pinned_strip_title: "المثبّتة",
    pinned_chip_tooltip: "انقر للصق العنصر المثبّت",
    empty_vault: "الخزنة فارغة حالياً. انسخ نصاً أو كوداً أو رابطاً أو لقطة شاشة لتشفيرها محلياً.",
    empty_search: "لا توجد عناصر مطابقة للبحث أو التصفية الحالية.",
    inspector_title: "معاينة العنصر",
    smart_paste_title: "منقّي اللصق الذكي",
    raw_clip_label: "المحتوى المشفّر",
    clean_url_label: "معاينة الروابط النظيفة",
    redacted_ai_label: "معاينة آمنة للذكاء الاصطناعي",
    ocr_extracted_label: "النص المستخرج من الصورة محلياً",
    ocr_image_preview: "لقطة الشاشة المشفّرة",
    btn_paste: "لصق",
    btn_paste_short: "لصق",
    btn_paste_clean: "لصق نظيف",
    btn_paste_redacted: "لصق منقّح",
    btn_pin: "تثبيت",
    btn_unpin: "إلغاء التثبيت",
    btn_copy_ocr: "نسخ النص",
    btn_delete: "حذف",
    shortcut_quick: "لصق سريع",
    shortcut_paste: "لصق",
    shortcut_clean: "لصق نظيف",
    shortcut_redact: "لصق منقّح",
    shortcut_pin: "تثبيت",
    shortcut_ocr: "نسخ نص الصورة",
    shortcut_del: "حذف",
    shortcut_search: "بحث",
    shortcut_esc: "إغلاق",
    secret_blocked_title: "تم حجب سر!",
    secret_blocked_from: "من",
    auto_clear_prefix: "مسح تلقائي خلال",
    #[cfg(test)]
    footer_excluded_label: "مستبعدة",
    footer_rules_label: "قاعدة",
    footer_mcp_label: "منقّح",
    scrubbable_hint: "قابل للتنقيح",
    secrets_scrubbed_label: "أسرار منقّحة",
    path_label: "مسار المستخدم",
    trackers_stripped_label: "إزالة التتبع",
    posture_title: "تفاصيل أمان الخزنة",
    posture_incognito_banner: "الوضع الخفي مفعّل — يتم تجاهل العناصر المنسوخة دون كتابة على القرص.",
    posture_encryption_key: "التشفير",
    posture_firewall_key: "جدار الأسرار",
    posture_storage_key: "التخزين",
    posture_mcp_key: "خادم MCP",
    posture_storage_val: "مجلد data المحلي (0 كتابة في مجلد النظام)",
    posture_mcp_val: "تنقيح إلزامي آمن عند الفشل",
    posture_manage_exclusions: "إدارة الاستثناءات",
    no_changes_needed: "المحتوى نظيف بالفعل ولا يحتوي على أسرار أو مسارات أو معلمات تتبع.",
    diff_changes_applied: "تم التنقيح — إخفاء الأسرار ومسارات المستخدم ومعلمات التتبع.",
    exclusions_title: "التطبيقات المستبعدة ومديرو كلمات المرور",
    exclusions_subtitle: "يتم تجاهل عناصر الحافظة من هذه التطبيقات تلقائياً مع 0 كتابة على القرص.",
    exclusions_input_hint: "مثال: protonpass.exe",
    exclusions_btn_add: "إضافة",
    exclusions_btn_reset: "استعادة الافتراضي",
    exclusions_btn_done: "تم",
    exclusions_empty: "لا توجد تطبيقات مستبعدة حالياً. أضف اسم ملف تنفيذي أعلاه أو استعد الافتراضي.",
    exclusions_os_note:
        "علامات استبعاد حافظة Windows (ExcludeClipboardContentFromMonitorProcessing) مفعّلة دائماً تلقائياً بغض النظر عن هذه القائمة.",
    exclusions_footer_tooltip: "إدارة التطبيقات المستبعدة ومديري كلمات المرور",
    exclusions_err_empty: "أدخل اسم ملف تنفيذي مثل protonpass.exe.",
    exclusions_err_non_ascii: "استخدم أحرفاً إنجليزية فقط لاسم الملف التنفيذي.",
    exclusions_err_invalid: "أدخل اسم الملف التنفيذي فقط بدون مسارات أو رموز غير صالحة.",
    exclusions_err_too_long: "اسم الملف التنفيذي طويل جداً.",
    exclusions_err_duplicate: "هذا التطبيق مضاف بالفعل إلى قائمة الاستبعاد.",
};

pub fn strings(arabic: bool) -> &'static Strings {
    if arabic {
        &AR
    } else {
        &EN
    }
}

/// Formats an elapsed duration in seconds into a localized relative-time label.
pub fn format_relative_time(diff_secs: i64, arabic: bool) -> String {
    let clamped = diff_secs.max(0);
    if arabic {
        if clamped < 60 {
            "الآن".to_owned()
        } else if clamped < 3600 {
            format!("منذ {} د", clamped / 60)
        } else if clamped < 86_400 {
            format!("منذ {} س", clamped / 3600)
        } else {
            format!("منذ {} ي", clamped / 86_400)
        }
    } else if clamped < 60 {
        "just now".to_owned()
    } else if clamped < 3600 {
        format!("{}m ago", clamped / 60)
    } else if clamped < 86_400 {
        format!("{}h ago", clamped / 3600)
    } else {
        format!("{}d ago", clamped / 86_400)
    }
}

/// Splits localized relative time into BiDi-isolated tokens in logical reading order
/// so digits never reverse inside Arabic RTL layouts.
pub fn relative_time_tokens(diff_secs: i64, arabic: bool) -> Vec<String> {
    let clamped = diff_secs.max(0);
    if !arabic {
        return vec![format_relative_time(clamped, false)];
    }
    if clamped < 60 {
        vec!["الآن".to_owned()]
    } else if clamped < 3600 {
        vec!["منذ".to_owned(), (clamped / 60).to_string(), "د".to_owned()]
    } else if clamped < 86_400 {
        vec![
            "منذ".to_owned(),
            (clamped / 3600).to_string(),
            "س".to_owned(),
        ]
    } else {
        vec![
            "منذ".to_owned(),
            (clamped / 86_400).to_string(),
            "ي".to_owned(),
        ]
    }
}

/// Formats a clip character count into a localized label (`132 chars` / `132 حرف`).
pub fn format_char_count(count: usize, arabic: bool) -> String {
    if arabic {
        format!("{count} حرف")
    } else {
        format!("{count} chars")
    }
}

/// Splits character count into BiDi-isolated tokens in logical reading order.
pub fn char_count_tokens(count: usize, arabic: bool) -> Vec<String> {
    if arabic {
        vec![count.to_string(), "حرف".to_owned()]
    } else {
        vec![format_char_count(count, false)]
    }
}

/// Formats the footer excluded-apps pill label (`11 Excluded` / `11 مستبعدة`).
#[cfg(test)]
pub fn format_excluded_pill(count: usize, arabic: bool) -> String {
    if arabic {
        format!("{count} {}", AR.footer_excluded_label)
    } else {
        format!("{count} {}", EN.footer_excluded_label)
    }
}

/// Formats the footer secret-rules pill label (`65+ Rules` / `65 قاعدة`).
#[cfg(test)]
pub fn format_rules_pill(count: usize, arabic: bool) -> String {
    if arabic {
        format!("{count} {}", AR.footer_rules_label)
    } else {
        format!("{count}+ {}", EN.footer_rules_label)
    }
}

/// Formats the footer MCP status pill label (`MCP Redacted` / `MCP منقّح`).
pub fn format_mcp_pill(arabic: bool) -> &'static str {
    if arabic {
        "MCP منقّح"
    } else {
        "MCP Redacted"
    }
}

/// Returns `true` if `ch` belongs to an Arabic Unicode block.
pub fn is_arabic_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{0600}'..='\u{06FF}'
            | '\u{0750}'..='\u{077F}'
            | '\u{0870}'..='\u{089F}'
            | '\u{08A0}'..='\u{08FF}'
            | '\u{FB50}'..='\u{FDFF}'
            | '\u{FE70}'..='\u{FEFC}'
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
///
/// When `rtl_align` is `true` on a mixed line containing BOTH Arabic and Latin/digit runs,
/// visual run order is reversed per line (with inter-run horizontal whitespace isolated cleanly)
/// so right-aligned reading order flows naturally from right to left while preserving LTR order
/// inside each Latin/digit token.
pub fn bidi_layout_job(
    text: &str,
    font_id: FontId,
    color: Color32,
    max_width: f32,
    rtl_align: bool,
) -> LayoutJob {
    // Strip Trojan-Source BiDi override/isolate controls, NUL, C0/C1 control codes, and ANSI
    // escapes at the UI layout boundary so malicious clipboard content can never spoof display.
    let (sanitized, _) = clipaegis_guard::sanitize_for_display(text, text.len().max(1));
    let prepared = prewrap_arabic_paragraphs(&sanitized, font_id.size, max_width);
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

        let mut logical_runs: Vec<(&str, Option<bool>)> = Vec::new();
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
                    logical_runs.push((&line[run_start..idx], Some(prev)));
                    run_start = idx;
                    current_is_arabic = Some(next);
                }
            } else if current_is_arabic.is_none() && char_class.is_some() {
                current_is_arabic = char_class;
            }
        }

        if run_start < line.len() {
            logical_runs.push((&line[run_start..], current_is_arabic));
        }

        let has_arabic = logical_runs.iter().any(|(_, dir)| *dir == Some(true));
        let has_ltr = logical_runs.iter().any(|(_, dir)| *dir == Some(false));

        if rtl_align && has_arabic && has_ltr && logical_runs.len() > 1 {
            // Split leading/trailing horizontal spaces off each directional run into neutral
            // boundary segments so reversing visual order never glues adjacent runs together.
            let mut visual_parts: Vec<&str> = Vec::with_capacity(logical_runs.len() * 2);
            for (seg, _) in logical_runs {
                let trimmed_start = seg.trim_start_matches([' ', '\t']);
                let lead_len = seg.len() - trimmed_start.len();
                if lead_len > 0 {
                    visual_parts.push(&seg[..lead_len]);
                }
                let core = trimmed_start.trim_end_matches([' ', '\t']);
                if !core.is_empty() {
                    visual_parts.push(core);
                }
                let trail_start = lead_len + core.len();
                if trail_start < seg.len() {
                    visual_parts.push(&seg[trail_start..]);
                }
            }
            for seg in visual_parts.into_iter().rev() {
                push_unmerged_section(&mut job, seg, format.clone());
            }
        } else {
            for (seg, _) in logical_runs {
                push_unmerged_section(&mut job, seg, format.clone());
            }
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
