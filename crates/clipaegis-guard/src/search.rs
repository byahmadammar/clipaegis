use std::sync::OnceLock;

use regex::Regex;

pub(crate) fn classify_text_kind_impl(text: &str) -> &'static str {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return "text";
    }

    // Single HTTP(S) URL check.
    if (trimmed.starts_with("https://") || trimmed.starts_with("http://"))
        && !trimmed.chars().any(char::is_whitespace)
        && trimmed.len() > 10
    {
        return "link";
    }

    // Valid JSON object or array check without allocating a full DOM tree.
    if ((trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.contains(':'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.contains('{')))
        && serde_json::from_str::<serde::de::IgnoredAny>(trimmed).is_ok()
    {
        return "code";
    }

    static SQL_RE: OnceLock<Regex> = OnceLock::new();
    static PS_RE: OnceLock<Regex> = OnceLock::new();

    let strong_markers = [
        "```",
        "pub fn ",
        "pub struct ",
        "pub enum ",
        "let mut ",
        "use std::",
        "use crate::",
        "#[derive(",
        "#[cfg(",
        "impl ",
        "export function ",
        "export interface ",
        "export const ",
        "export default ",
        "async function ",
        "import {",
        "console.log(",
        " => {",
        "if __name__ ==",
        "#!/usr/bin/",
        "#!/bin/",
        "#include <",
        "$env:",
        "[CmdletBinding(",
    ];
    if strong_markers.iter().any(|m| trimmed.contains(m)) {
        return "code";
    }

    // Rust / Python / JS function & structural cues.
    if (trimmed.contains("fn ") && trimmed.contains("->") && trimmed.contains('{'))
        || (trimmed.contains("def ") && trimmed.contains("):") && trimmed.contains('\n'))
        || (trimmed.contains("const ") && trimmed.contains('=') && trimmed.contains(';'))
    {
        return "code";
    }

    let sql_re = SQL_RE.get_or_init(|| {
        Regex::new(
            r"(?is)\b(?:SELECT\s+[\w\*,\s.]+\s+FROM\s+\w+\s+(?:WHERE|JOIN|LEFT|INNER|GROUP\s+BY|ORDER\s+BY|LIMIT)|SELECT\s+[\w\*,\s.]+\s+FROM\s+\w+\s*;|INSERT\s+INTO\s+\w+|CREATE\s+TABLE\b|ALTER\s+TABLE\b)",
        )
        .expect("valid SQL_RE")
    });
    if sql_re.is_match(trimmed) {
        return "code";
    }

    let ps_re = PS_RE.get_or_init(|| {
        Regex::new(
            r"\b(?:Get-ChildItem|Get-Content|Set-Content|Invoke-RestMethod|Invoke-WebRequest|Start-Process|Write-Host|Write-Output|New-Item|Set-StrictMode)\b",
        )
        .expect("valid PS_RE")
    });
    if ps_re.is_match(trimmed) {
        return "code";
    }

    // Multi-line brace/semicolon density check.
    let mut code_line_endings = 0usize;
    for line in trimmed.lines().take(40) {
        let l = line.trim();
        if l.ends_with(';') || l.ends_with('{') || l == "}" || l.starts_with("//") {
            code_line_endings += 1;
        }
    }
    if code_line_endings >= 2 {
        return "code";
    }

    "text"
}

fn is_stripped_arabic_mark_or_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{0008}' // NUL & C0 controls
            | '\u{000B}'
            | '\u{000C}'
            | '\u{000E}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}' // DEL & C1 controls
            | '\u{0610}'..='\u{061A}' // Additional Arabic diacritics
            | '\u{061C}' // Arabic Letter Mark (BiDi control)
            | '\u{0640}' // Tatweel `ـ`
            | '\u{064B}'..='\u{065F}' // Arabic tashkeel / harakat
            | '\u{0670}' // Superscript Alef
            | '\u{06D6}'..='\u{06ED}' // Quranic annotation marks
            | '\u{200B}'..='\u{200F}' // Zero-width & LRM/RLM marks
            | '\u{202A}'..='\u{202E}' // BiDi overrides
            | '\u{2066}'..='\u{2069}' // BiDi isolates
            | '\u{FEFF}'
    )
}

pub(crate) fn normalize_for_search_impl(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pending_space = false;

    for ch in input.chars() {
        if is_stripped_arabic_mark_or_invisible(ch) {
            continue;
        }
        if ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }

        if pending_space {
            out.push(' ');
            pending_space = false;
        }

        match ch {
            'أ' | 'إ' | 'آ' | 'ٱ' => out.push('ا'),
            'ة' => out.push('ه'),
            'ى' | 'ی' | 'ئ' => out.push('ي'),
            'ؤ' => out.push('و'),
            'ک' => out.push('ك'),
            '\u{0660}'..='\u{0669}' => {
                let digit = (ch as u32 - 0x0660) as u8;
                out.push((b'0' + digit) as char);
            }
            '\u{06F0}'..='\u{06F9}' => {
                let digit = (ch as u32 - 0x06F0) as u8;
                out.push((b'0' + digit) as char);
            }
            other => {
                for lower in other.to_lowercase() {
                    out.push(lower);
                }
            }
        }
    }

    out
}

fn is_search_delimiter(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '_'
            | '-'
            | '/'
            | '\\'
            | '.'
            | ':'
            | ','
            | ';'
            | '('
            | ')'
            | '['
            | ']'
            | '{'
            | '}'
            | '"'
            | '\''
            | '='
            | '،'
            | '؛'
    )
}

fn is_word_start(chars: &[char], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    is_search_delimiter(chars[idx - 1])
}

fn normalize_path_separators(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_slash = false;
    for ch in s.chars() {
        if ch == '\\' || ch == '/' {
            if !prev_slash {
                out.push('/');
                prev_slash = true;
            }
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    out
}

fn fuzzy_subsequence_score(q_chars: &[char], c_chars: &[char]) -> Option<i64> {
    let qlen = q_chars.len();
    if !(2..=128).contains(&qlen) || qlen > c_chars.len() {
        return None;
    }

    let search_cap = c_chars.len().min(2048);
    let max_allowed_span = if qlen == 2 { 3 } else { qlen * 3 + 4 };

    let mut best_score: Option<i64> = None;
    let mut search_from = 0usize;
    let mut indices = vec![0usize; qlen];

    while search_from + qlen <= search_cap {
        // Forward scan to find the end of a subsequence match.
        let mut qi = 0usize;
        let mut end_idx = 0usize;
        for (ci, &cch) in c_chars[search_from..search_cap].iter().enumerate() {
            if cch == q_chars[qi] {
                qi += 1;
                if qi == qlen {
                    end_idx = search_from + ci;
                    break;
                }
            }
        }
        if qi < qlen {
            break;
        }

        // Backward tighten from `end_idx` to locate the tightest window `[start_idx..=end_idx]`.
        let mut rev_qi = qlen;
        let mut ci = end_idx + 1;
        while ci > search_from && rev_qi > 0 {
            ci -= 1;
            if c_chars[ci] == q_chars[rev_qi - 1] {
                rev_qi -= 1;
                indices[rev_qi] = ci;
            }
        }

        let start_idx = indices[0];
        let span = end_idx - start_idx + 1;
        if span <= max_allowed_span {
            let mut consecutive = 0usize;
            let mut word_starts = 0usize;
            for (k, &pos) in indices.iter().enumerate() {
                if k > 0 && pos == indices[k - 1] + 1 {
                    consecutive += 1;
                }
                if is_word_start(c_chars, pos) {
                    word_starts += 1;
                }
            }

            // Require structural quality (adjacent pairs or acronym word starts)
            // so scattered coincidental letters in long prose do not match noise.
            if consecutive + word_starts >= qlen.div_ceil(2) {
                let gap = (span - qlen) as i64;
                let score = (2_200 + (consecutive as i64 * 90) + (word_starts as i64 * 70)
                    - gap * 30
                    - (start_idx.min(200) as i64))
                    .max(200);
                best_score = Some(best_score.map_or(score, |prev| prev.max(score)));
            }
        }

        search_from = start_idx + 1;
    }

    best_score
}

pub(crate) fn search_score_impl(query: &str, candidate: &str) -> Option<i64> {
    if query.trim().is_empty() {
        return Some(1000);
    }

    let q = normalize_for_search_impl(query);
    if q.is_empty() {
        return Some(1000);
    }

    let c = normalize_for_search_impl(candidate);
    if c.is_empty() {
        return None;
    }

    // 1. Exact full string match.
    if c == q {
        return Some(10_000);
    }

    // 2. Prefix match (which is also an exact substring at byte 0).
    if c.starts_with(&q) {
        let len_penalty = (c.len().saturating_sub(q.len())).min(300) as i64;
        return Some(9_300 - len_penalty);
    }

    // 3. Exact substring match anywhere in candidate.
    if let Some(byte_pos) = c.find(&q) {
        let boundary_bonus = if byte_pos == 0
            || c[..byte_pos]
                .chars()
                .next_back()
                .is_some_and(is_search_delimiter)
        {
            250
        } else {
            0
        };
        let pos_penalty = byte_pos.min(500) as i64;
        return Some(8_400 + boundary_bonus - pos_penalty);
    }

    // 3b. Cross-separator path match (e.g. `C:/Projects/اعدادات` vs `C:\Projects\إعدادات`
    // or JSON-escaped `C:\\Projects\\إعدادات`).
    let has_path_sep_c = c.contains('/') || c.contains('\\');
    let c_path = if has_path_sep_c && (q.contains('/') || q.contains('\\')) {
        let q_path = normalize_path_separators(&q);
        let c_norm = normalize_path_separators(&c);
        if c_norm == q_path {
            return Some(9_800);
        }
        if c_norm.starts_with(&q_path) {
            let len_penalty = (c_norm.len().saturating_sub(q_path.len())).min(250) as i64;
            return Some(8_950 - len_penalty);
        }
        if let Some(byte_pos) = c_norm.find(&q_path) {
            let boundary_bonus = if byte_pos == 0
                || c_norm[..byte_pos]
                    .chars()
                    .next_back()
                    .is_some_and(is_search_delimiter)
            {
                250
            } else {
                0
            };
            let pos_penalty = byte_pos.min(500) as i64;
            return Some(7_500 + boundary_bonus - pos_penalty);
        }
        Some(c_norm)
    } else {
        None
    };

    // 4. Multi-token in-order word-prefix match & all-whitespace-tokens-present tiers.
    let q_tokens: Vec<&str> = q.split(' ').filter(|t| !t.is_empty()).collect();
    let c_words: Vec<&str> = c
        .split(is_search_delimiter)
        .filter(|w| !w.is_empty())
        .collect();

    if q_tokens.len() > 1 {
        let mut word_cursor = 0usize;
        let mut all_in_order_prefixes = true;
        for qt in &q_tokens {
            if let Some(pos) = c_words[word_cursor..]
                .iter()
                .position(|cw| cw.starts_with(qt))
            {
                word_cursor += pos + 1;
            } else {
                all_in_order_prefixes = false;
                break;
            }
        }
        if all_in_order_prefixes {
            return Some(6_600);
        }

        if q_tokens.iter().all(|qt| {
            c.contains(qt)
                || ((qt.contains('/') || qt.contains('\\'))
                    && c_path
                        .as_deref()
                        .is_some_and(|cp| cp.contains(&normalize_path_separators(qt))))
        }) {
            return Some(5_200);
        }
    }

    // 5. Ordered character-subsequence fuzzy match with compactness threshold.
    let q_compact: Vec<char> = q.chars().filter(|&ch| ch != ' ').collect();
    let c_chars: Vec<char> = c.chars().take(2048).collect();
    fuzzy_subsequence_score(&q_compact, &c_chars)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_arabic_alef_teh_marbuta_yeh_and_hamza_variants() {
        // Alef variants: أ, إ, آ, ٱ -> ا
        assert_eq!(
            normalize_for_search_impl("أحمد إبراهيم آدم ٱلله"),
            "احمد ابراهيم ادم الله"
        );
        // NFD decomposed Alef / Waw / Yeh with combining hamza / maddah
        assert_eq!(
            normalize_for_search_impl("ا\u{0654} ا\u{0655} ا\u{0653} و\u{0654} ي\u{0654}"),
            "ا ا ا و ي"
        );
        // Teh marbuta: ة -> ه
        assert_eq!(
            normalize_for_search_impl("مكتبة الحافظة الآمنة"),
            "مكتبه الحافظه الامنه"
        );
        // Alef maqsura & Farsi Yeh: ى, ی -> ي
        assert_eq!(
            normalize_for_search_impl("مستشفى على هدى کلید فارسی"),
            "مستشفي علي هدي كليد فارسي"
        );
        // Hamza-on-waw (ؤ -> و) and hamza-on-yeh (ئ -> ي)
        assert_eq!(
            normalize_for_search_impl("مسؤول بيئة شؤون فئة"),
            "مسوول بييه شوون فيه"
        );
    }

    #[test]
    fn strips_tatweel_and_all_arabic_diacritic_and_tashkeel_ranges() {
        // Tatweel (U+0640) inside words and isolated between spaces
        assert_eq!(
            normalize_for_search_impl("تـــشـــفـــيـــر ـ آمن"),
            "تشفير امن"
        );

        // Full U+064B..=U+065F tashkeel / harakat range + U+0670 superscript alef
        let mut with_tashkeel = String::from("ا");
        for cp in 0x064Bu32..=0x065Fu32 {
            with_tashkeel.push(char::from_u32(cp).expect("valid unicode"));
        }
        with_tashkeel.push('\u{0670}');
        with_tashkeel.push('ب');
        assert_eq!(normalize_for_search_impl(&with_tashkeel), "اب");

        // Full U+06D6..=U+06ED Quranic annotation range
        let mut with_quranic = String::from("س");
        for cp in 0x06D6u32..=0x06EDu32 {
            with_quranic.push(char::from_u32(cp).expect("valid unicode"));
        }
        with_quranic.push('م');
        assert_eq!(normalize_for_search_impl(&with_quranic), "سم");

        // Realistic fully vocalized phrase matches plain unvocalized query
        assert_eq!(
            normalize_for_search_impl("إِعْدَادَاتُ الْأَمَانِ وَالتَّشْفِيرِ"),
            normalize_for_search_impl("اعدادات الامان والتشفير")
        );
        assert!(search_score_impl("اعدادات الامان", "إِعْدَادَاتُ الْأَمَانِ").is_some());
    }

    #[test]
    fn normalizes_arabic_indic_and_extended_arabic_indic_digits_to_ascii() {
        assert_eq!(normalize_for_search_impl("٠١٢٣٤٥٦٧٨٩"), "0123456789");
        assert_eq!(normalize_for_search_impl("۰۱۲۳۴۵۶۷۸۹"), "0123456789");
        assert_eq!(normalize_for_search_impl("AES-٢٥٦-GCM"), "aes-256-gcm");
        assert_eq!(normalize_for_search_impl("AES-۲۵۶-GCM"), "aes-256-gcm");

        // Bidirectional numeric search equivalence: "256" <-> "٢٥٦" <-> "۲۵۶"
        assert_eq!(search_score_impl("256", "٢٥٦"), Some(10_000));
        assert_eq!(search_score_impl("٢٥٦", "256"), Some(10_000));
        assert_eq!(search_score_impl("256", "۲۵۶"), Some(10_000));
        assert_eq!(search_score_impl("۲۵۶", "٢٥٦"), Some(10_000));

        assert!(search_score_impl("256", "تشفير AES-٢٥٦-GCM محلياً").is_some());
        assert!(search_score_impl("٢٥٦", "Local AES-256-GCM encrypted vault").is_some());
        assert!(search_score_impl("خزنه 256", "خَزْنَةُ الْحَافِظَةِ ٢٥٦").is_some());
        assert!(search_score_impl("خزنة ٢٥٦", "خزنه الحافظه 256").is_some());
    }

    #[test]
    fn mixed_arabic_english_and_windows_paths_search_cleanly_without_false_drops() {
        let win_path = r"C:\Projects\إعدادات";
        assert_eq!(normalize_for_search_impl(win_path), r"c:\projects\اعدادات");

        // Exact & normalized Arabic/case-insensitive Windows path queries
        assert_eq!(
            search_score_impl(r"C:\Projects\إعدادات", win_path),
            Some(10_000)
        );
        assert_eq!(
            search_score_impl(r"c:\projects\اعدادات", win_path),
            Some(10_000)
        );
        assert_eq!(
            search_score_impl(r"C:\Projects\إِعْدَادَات", win_path),
            Some(10_000)
        );

        // Forward-slash query against Windows backslash path
        let slash_score = search_score_impl("C:/Projects/اعدادات", win_path)
            .expect("forward-slash query must match Windows backslash path");
        assert!(slash_score >= 9_000);

        // Partial Arabic or English segment queries inside a Windows path
        assert!(search_score_impl("إعدادات", win_path).is_some());
        assert!(search_score_impl("اعدادات", win_path).is_some());
        assert!(search_score_impl("projects", win_path).is_some());
        assert!(search_score_impl("projects اعدادات", win_path).is_some());
        assert!(search_score_impl("اعدادات projects", win_path).is_some());

        // Deep mixed Arabic + English + Arabic-Indic digits + Windows path + BiDi control marks
        let deep_path = "\u{200E}C:\\Projects\\\u{061C}إِعْدَادَات\\خزنة_٢٥٦\\config.toml\u{200F}";
        assert!(search_score_impl(r"C:\Projects\اعدادات", deep_path).is_some());
        assert!(search_score_impl("C:/Projects/اعدادات", deep_path).is_some());
        assert!(search_score_impl("projects/اعدادات 256", deep_path).is_some());
        assert!(search_score_impl("خزنه 256 config", deep_path).is_some());
        assert!(search_score_impl("٢٥٦ toml", deep_path).is_some());

        // JSON-escaped double-backslash Windows path inside mixed Arabic prose
        let json_prose = r#"ملف الإعدادات: {"dir":"C:\\Projects\\إعدادات\\النسخة_٢٥٦.json"}"#;
        assert!(search_score_impl(r"C:\Projects\اعدادات", json_prose).is_some());
        assert!(search_score_impl("C:/Projects/اعدادات", json_prose).is_some());
        assert!(search_score_impl("النسخه 256", json_prose).is_some());

        // Unrelated queries must still return None (no false positives)
        assert_eq!(search_score_impl("unrelated_xyz", win_path), None);
        assert_eq!(search_score_impl("كلمةغيرموجودة", deep_path), None);
    }
}
