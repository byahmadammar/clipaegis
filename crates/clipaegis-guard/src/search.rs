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

    // Valid JSON object or array check.
    if ((trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.contains(':'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.contains('{')))
        && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()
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
        '\u{0640}' // Tatweel `ـ`
            | '\u{064B}'..='\u{065F}' // Arabic tashkeel / harakat
            | '\u{0670}' // Superscript Alef
            | '\u{06D6}'..='\u{06ED}' // Quranic annotation marks
            | '\u{0610}'..='\u{061A}' // Additional Arabic diacritics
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
            other => {
                for lower in other.to_lowercase() {
                    out.push(lower);
                }
            }
        }
    }

    out
}

fn is_word_start(chars: &[char], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    matches!(
        chars[idx - 1],
        ' ' | '_' | '-' | '/' | '\\' | '.' | ':' | '(' | '[' | '{'
    )
}

fn fuzzy_subsequence_score(q_chars: &[char], c_chars: &[char]) -> Option<i64> {
    let qlen = q_chars.len();
    if qlen < 2 || qlen > c_chars.len() {
        return None;
    }

    let search_cap = c_chars.len().min(2048);
    let max_allowed_span = if qlen == 2 { 3 } else { qlen * 3 + 4 };

    let mut best_score: Option<i64> = None;
    let mut search_from = 0usize;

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
        let mut indices = vec![0usize; qlen];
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
        let boundary_bonus = if byte_pos == 0 || c.as_bytes().get(byte_pos - 1) == Some(&b' ') {
            250
        } else {
            0
        };
        let pos_penalty = byte_pos.min(500) as i64;
        return Some(8_400 + boundary_bonus - pos_penalty);
    }

    // 4. Multi-token in-order word-prefix match & all-whitespace-tokens-present tiers.
    let q_tokens: Vec<&str> = q.split(' ').filter(|t| !t.is_empty()).collect();
    let c_words: Vec<&str> = c
        .split([' ', '_', '-', '/', '\\', '.', ':', ',', ';'])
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

        if q_tokens.iter().all(|qt| c.contains(qt)) {
            return Some(5_200);
        }
    }

    // 5. Ordered character-subsequence fuzzy match with compactness threshold.
    let q_compact: Vec<char> = q.chars().filter(|&ch| ch != ' ').collect();
    let c_chars: Vec<char> = c.chars().collect();
    fuzzy_subsequence_score(&q_compact, &c_chars)
}
