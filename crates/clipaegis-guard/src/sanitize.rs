use std::sync::OnceLock;

use regex::{Captures, Regex};

use crate::detectors::{build_normalized_view, has_stealth_or_confusable};
use crate::scan_secrets;

/// Strictly sorted tracking query parameter names stripped by `clean_tracking_urls`.
pub(crate) const TRACKING_PARAM_NAMES: &[&str] = &[
    "_hsenc",
    "_hsmi",
    "dclid",
    "fbclid",
    "gbraid",
    "gclid",
    "igshid",
    "li_fat_id",
    "mc_cid",
    "mc_eid",
    "mkt_tok",
    "msclkid",
    "oly_anon_id",
    "oly_enc_id",
    "ref_src",
    "spm",
    "srsltid",
    "ttclid",
    "twclid",
    "vero_id",
    "wbraid",
    "yclid",
];

fn is_tracking_query_param(raw_key: &str) -> bool {
    let lower = raw_key.trim().to_ascii_lowercase();
    if lower.starts_with("utm_") {
        return true;
    }
    TRACKING_PARAM_NAMES.binary_search(&lower.as_str()).is_ok()
}

fn is_url_homograph_zero_width(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{0008}'
            | '\u{000B}'
            | '\u{000C}'
            | '\u{000E}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180B}'..='\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn is_trojan_bidi_or_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{0008}'
            | '\u{000B}'
            | '\u{000C}'
            | '\u{000E}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180B}'..='\u{180E}'
            | '\u{200B}'
            | '\u{200E}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Returns `true` for BiDi override/isolate/mark controls, NUL, C0/C1 control codes,
/// DEL, and stealth format spoilers that can spoof rendered UI text or filenames,
/// while preserving `\n`, `\t`, Arabic script, emoji ZWJ (`U+200D`), and ZWNJ (`U+200C`).
pub(crate) fn is_unsafe_display_char(ch: char) -> bool {
    is_trojan_bidi_or_invisible(ch)
}

fn ansi_escape_len_bounded(bytes: &[u8]) -> Option<usize> {
    const MAX_OSC_BYTES: usize = 4096;
    if bytes.len() < 2 || bytes[0] != 0x1B {
        return None;
    }
    match bytes[1] {
        b'[' => {
            let mut j = 2usize;
            while j < bytes.len() && (0x30..=0x3F).contains(&bytes[j]) {
                j += 1;
            }
            while j < bytes.len() && (0x20..=0x2F).contains(&bytes[j]) {
                j += 1;
            }
            if j < bytes.len() && (0x40..=0x7E).contains(&bytes[j]) {
                Some(j + 1)
            } else {
                None
            }
        }
        b']' => {
            let limit = bytes.len().min(MAX_OSC_BYTES);
            let mut j = 2usize;
            while j < limit {
                if bytes[j] == 0x07 {
                    return Some(j + 1);
                }
                if bytes[j] == 0x1B && j + 1 < bytes.len() && bytes[j + 1] == b'\\' {
                    return Some(j + 2);
                }
                if bytes[j] == 0x1B {
                    return None;
                }
                j += 1;
            }
            None
        }
        _ => None,
    }
}

/// Sanitizes untrusted text for safe multiline GUI/CLI display in a single bounded pass:
/// strips BiDi override/isolate controls (`U+202A..=U+202E`, `U+2066..=U+2069`,
/// `U+200E..=U+200F`, `U+061C`), NUL, C0/C1 control codes, and ANSI CSI/OSC escape
/// sequences, normalizes `\r\n`/`\r` to `\n`, and caps output at `max_chars` Unicode
/// scalar values without scanning or allocating multi-megabyte tails.
pub(crate) fn sanitize_for_display_impl(text: &str, max_chars: usize) -> (String, bool) {
    if text.is_empty() || max_chars == 0 {
        return (String::new(), !text.is_empty());
    }

    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(text.len().min(max_chars.saturating_mul(4)));
    let mut emitted = 0usize;
    let mut i = 0usize;

    while i < len {
        if bytes[i] == 0x1B {
            if let Some(esc_len) = ansi_escape_len_bounded(&bytes[i..]) {
                i += esc_len;
                continue;
            }
            i += 1;
            continue;
        }

        let Some(ch) = text[i..].chars().next() else {
            break;
        };
        let ch_len = ch.len_utf8();

        if ch == '\r' {
            if emitted >= max_chars {
                return (out, true);
            }
            out.push('\n');
            emitted += 1;
            i += 1;
            if i < len && bytes[i] == b'\n' {
                i += 1;
            }
            continue;
        }

        if is_unsafe_display_char(ch) {
            i += ch_len;
            continue;
        }

        if emitted >= max_chars {
            return (out, true);
        }
        out.push(ch);
        emitted += 1;
        i += ch_len;
    }

    (out, false)
}

/// Sanitizes untrusted text into a single-line display label or preview bounded strictly
/// to `max_chars` characters (+ `"..."` if truncated) in a single O(max_chars) pass:
/// strips BiDi controls, NUL, C0/C1 controls, and ANSI escapes, and collapses whitespace.
pub(crate) fn sanitize_single_line_display_impl(text: &str, max_chars: usize) -> String {
    if text.is_empty() || max_chars == 0 {
        return String::new();
    }

    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(text.len().min(max_chars.saturating_mul(4) + 3));
    let mut emitted = 0usize;
    let mut pending_space = false;
    let mut truncated = false;
    let mut i = 0usize;

    while i < len {
        if bytes[i] == 0x1B {
            if let Some(esc_len) = ansi_escape_len_bounded(&bytes[i..]) {
                i += esc_len;
                continue;
            }
            i += 1;
            continue;
        }

        let Some(ch) = text[i..].chars().next() else {
            break;
        };
        let ch_len = ch.len_utf8();
        i += ch_len;

        if is_unsafe_display_char(ch) {
            continue;
        }

        if ch.is_whitespace() {
            if emitted > 0 {
                pending_space = true;
            }
            continue;
        }

        if pending_space {
            if emitted >= max_chars {
                truncated = true;
                break;
            }
            out.push(' ');
            emitted += 1;
            pending_space = false;
        }

        if emitted >= max_chars {
            truncated = true;
            break;
        }
        out.push(ch);
        emitted += 1;
    }

    if truncated {
        out.push_str("...");
    }
    out
}

fn strip_ansi_escape_sequences(input: &str) -> std::borrow::Cow<'_, str> {
    if !input.as_bytes().contains(&0x1B) {
        return std::borrow::Cow::Borrowed(input);
    }
    static ANSI_ESCAPE_RE: OnceLock<Regex> = OnceLock::new();
    let re = ANSI_ESCAPE_RE.get_or_init(|| {
        Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
            .expect("valid ANSI CSI/OSC escape regex")
    });
    re.replace_all(input, "")
}

fn has_trojan_bidi_or_control(input: &str) -> bool {
    if input.is_ascii() {
        return input
            .as_bytes()
            .iter()
            .any(|&b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F);
    }
    input.chars().any(is_trojan_bidi_or_invisible)
}

fn strip_trojan_bidi_and_zero_width(input: &str) -> String {
    let without_ansi = strip_ansi_escape_sequences(input);
    if !has_trojan_bidi_or_control(&without_ansi) {
        return without_ansi.into_owned();
    }
    without_ansi
        .chars()
        .filter(|&c| !is_trojan_bidi_or_invisible(c))
        .collect()
}

fn clean_single_url(raw_url: &str) -> String {
    let had_homographs = !raw_url.is_ascii() && raw_url.chars().any(is_url_homograph_zero_width);
    let dehomographed: String = if had_homographs {
        raw_url
            .chars()
            .filter(|&c| !is_url_homograph_zero_width(c))
            .collect()
    } else {
        raw_url.to_string()
    };

    let (before_frag, frag_opt) = match dehomographed.find('#') {
        Some(idx) => (&dehomographed[..idx], Some(&dehomographed[idx..])),
        None => (dehomographed.as_str(), None),
    };

    let Some(q_idx) = before_frag.find('?') else {
        return dehomographed;
    };

    let base = &before_frag[..q_idx];
    let query = &before_frag[q_idx + 1..];
    if query.is_empty() {
        return dehomographed;
    }

    let mut kept_params: Vec<&str> = Vec::new();
    let mut stripped_any = false;

    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let key = part.split('=').next().unwrap_or("");
        if is_tracking_query_param(key) {
            stripped_any = true;
        } else {
            kept_params.push(part);
        }
    }

    if !stripped_any && !had_homographs {
        return raw_url.to_string();
    }

    let mut out = String::with_capacity(dehomographed.len());
    out.push_str(base);
    if !kept_params.is_empty() {
        out.push('?');
        for (i, param) in kept_params.iter().enumerate() {
            if i > 0 {
                out.push('&');
            }
            out.push_str(param);
        }
    }
    if let Some(frag) = frag_opt {
        out.push_str(frag);
    }
    out
}

fn is_url_stop_char(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | '<' | '>' | '{' | '}' | '\\')
}

fn matches_http_scheme_skipping_invisibles(slice: &str) -> bool {
    let mut chars = slice.chars().filter(|&c| !is_url_homograph_zero_width(c));
    let Some(c0) = chars.next() else {
        return false;
    };
    let Some(c1) = chars.next() else {
        return false;
    };
    let Some(c2) = chars.next() else {
        return false;
    };
    let Some(c3) = chars.next() else {
        return false;
    };
    if !(c0.eq_ignore_ascii_case(&'h')
        && c1.eq_ignore_ascii_case(&'t')
        && c2.eq_ignore_ascii_case(&'t')
        && c3.eq_ignore_ascii_case(&'p'))
    {
        return false;
    }
    let Some(c4) = chars.next() else {
        return false;
    };
    let colon = if c4.eq_ignore_ascii_case(&'s') {
        match chars.next() {
            Some(c) => c,
            None => return false,
        }
    } else {
        c4
    };
    colon == ':' && chars.next() == Some('/') && chars.next() == Some('/')
}

fn find_next_http_scheme(haystack: &str) -> Option<usize> {
    let bytes = haystack.as_bytes();
    if bytes.len() < 7 {
        return None;
    }
    if haystack.is_ascii() {
        let mut i = 0usize;
        while i + 7 <= bytes.len() {
            if bytes[i].eq_ignore_ascii_case(&b'h')
                && bytes[i + 1].eq_ignore_ascii_case(&b't')
                && bytes[i + 2].eq_ignore_ascii_case(&b't')
                && bytes[i + 3].eq_ignore_ascii_case(&b'p')
            {
                if bytes[i + 4..i + 7] == *b"://" {
                    return Some(i);
                }
                if i + 8 <= bytes.len()
                    && bytes[i + 4].eq_ignore_ascii_case(&b's')
                    && bytes[i + 5..i + 8] == *b"://"
                {
                    return Some(i);
                }
            }
            i += 1;
        }
        return None;
    }

    for (idx, ch) in haystack.char_indices() {
        if ch.eq_ignore_ascii_case(&'h')
            && matches_http_scheme_skipping_invisibles(&haystack[idx..])
        {
            return Some(idx);
        }
    }
    None
}

pub(crate) fn clean_tracking_urls_impl(text: &str) -> String {
    if find_next_http_scheme(text).is_none() {
        return text.to_string();
    }

    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;

    while cursor < text.len() {
        let rest = &text[cursor..];
        let Some(rel) = find_next_http_scheme(rest) else {
            out.push_str(rest);
            break;
        };

        let url_start = cursor + rel;
        out.push_str(&text[cursor..url_start]);

        // Scan URL extent while respecting balanced parentheses inside URLs
        // (e.g. Wikipedia links inside Markdown `[title](https://...)`) and
        // `[REDACTED:...]` / IPv6 `[::1]` authority brackets.
        let mut url_end = text.len();
        let mut open_parens = 0usize;
        let mut open_brackets = 0usize;
        for (off, ch) in text[url_start..].char_indices() {
            if is_url_stop_char(ch) {
                url_end = url_start + off;
                break;
            }
            if ch == '[' {
                let abs = url_start + off;
                if text[abs..].starts_with("[REDACTED:")
                    || text[abs..].starts_with("[USER]")
                    || text[url_start..abs].ends_with("://")
                    || text[url_start..abs].ends_with('@')
                {
                    open_brackets += 1;
                } else {
                    url_end = abs;
                    break;
                }
            } else if ch == ']' {
                if open_brackets == 0 {
                    url_end = url_start + off;
                    break;
                }
                open_brackets -= 1;
            } else if ch == '(' {
                open_parens += 1;
            } else if ch == ')' {
                if open_parens == 0 {
                    url_end = url_start + off;
                    break;
                }
                open_parens -= 1;
            }
        }

        // Peel trailing sentence punctuation (`.`, `,`, `;`, `!`, `:`) that is
        // outside the URL proper.
        while url_end > url_start {
            let Some(last_ch) = text[url_start..url_end].chars().next_back() else {
                break;
            };
            if matches!(last_ch, '.' | ',' | ';' | '!' | ':') {
                url_end -= last_ch.len_utf8();
            } else {
                break;
            }
        }

        let raw_url = &text[url_start..url_end];
        out.push_str(&clean_single_url(raw_url));
        cursor = url_end;
    }

    out
}

fn redact_uri_password(uri: &str, fallback_tag: &str, password_tag: &str) -> String {
    let (scheme_sep, sep_len) = if let Some(idx) = uri.find("://") {
        (idx, 3usize)
    } else if let Some(idx) = uri.find(":\\/\\/") {
        (idx, 5usize)
    } else {
        return fallback_tag.to_string();
    };
    let userinfo_start = scheme_sep + sep_len;
    let rest = &uri[userinfo_start..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];

    let Some(at_rel) = authority.rfind('@') else {
        return fallback_tag.to_string();
    };
    let userinfo = &authority[..at_rel];
    let Some(colon_rel) = userinfo.find(':') else {
        return fallback_tag.to_string();
    };

    let prefix_end = userinfo_start + colon_rel + 1;
    let suffix_start = userinfo_start + at_rel;
    let mut masked = String::with_capacity(uri.len() + 24);
    masked.push_str(&uri[..prefix_end]);
    masked.push_str(password_tag);
    masked.push_str(&uri[suffix_start..]);
    masked
}

fn redact_secret_spans_once(input: &str, force_full_token: bool) -> (String, bool) {
    let matches = scan_secrets(input);
    if matches.is_empty() {
        return (input.to_string(), false);
    }

    let mut out = String::with_capacity(input.len() + matches.len() * 24);
    let mut cursor = 0usize;

    for mat in &matches {
        let (start, end) = mat.byte_range;
        if start < cursor || start >= end || end > input.len() {
            continue;
        }
        if !input.is_char_boundary(start) || !input.is_char_boundary(end) {
            continue;
        }
        out.push_str(&input[cursor..start]);
        if !force_full_token && mat.rule_id == "DB_URI_CREDENTIALS" {
            out.push_str(&redact_uri_password(
                &input[start..end],
                "[REDACTED:DB_URI_CREDENTIALS]",
                "[REDACTED:DB_URI_PASSWORD]",
            ));
        } else if !force_full_token && mat.rule_id == "URL_BASIC_AUTH_CREDENTIALS" {
            out.push_str(&redact_uri_password(
                &input[start..end],
                "[REDACTED:URL_BASIC_AUTH_CREDENTIALS]",
                "[REDACTED:URL_PASSWORD]",
            ));
        } else {
            out.push_str("[REDACTED:");
            out.push_str(&mat.rule_id);
            out.push(']');
        }
        cursor = end;
    }
    out.push_str(&input[cursor..]);
    (out, true)
}

fn should_skip_system_user(name: &str) -> bool {
    name.eq_ignore_ascii_case("[USER]")
        || name.eq_ignore_ascii_case("Public")
        || name.eq_ignore_ascii_case("Default")
        || name.eq_ignore_ascii_case("Default User")
        || name.eq_ignore_ascii_case("All Users")
        || name.eq_ignore_ascii_case("Shared")
}

fn rewrite_user_segment(prefix: &str, user: &str, sep: &str) -> String {
    if should_skip_system_user(user) {
        return format!("{prefix}{user}{sep}");
    }

    if user.contains(' ') {
        let char_len = user.chars().count();
        let followed_by_path_sep =
            sep == "/" || (!sep.is_empty() && sep.bytes().all(|b| b == b'\\'));
        if followed_by_path_sep && char_len <= 64 {
            return format!("{prefix}[USER]{sep}");
        }

        let has_prose_conjunction = user.split(' ').any(|tok| {
            matches!(
                tok,
                "and"
                    | "or"
                    | "from"
                    | "with"
                    | "into"
                    | "to"
                    | "for"
                    | "is"
                    | "was"
                    | "are"
                    | "by"
            )
        });
        if char_len <= 64 && !has_prose_conjunction {
            return format!("{prefix}[USER]{sep}");
        }
        if let Some((first_tok, rest)) = user.split_once(' ') {
            if should_skip_system_user(first_tok) {
                return format!("{prefix}{user}{sep}");
            }
            return format!("{prefix}[USER] {rest}{sep}");
        }
    }

    // R2-2: Always fail closed (scrub) for single-token usernames of any length.
    format!("{prefix}[USER]{sep}")
}

fn contains_ascii_case_insensitive(haystack: &str, needle_lower: &[u8]) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.len();
    if n == 0 {
        return true;
    }
    if h.len() < n {
        return false;
    }
    h.windows(n).any(|win| {
        win.iter()
            .zip(needle_lower)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

fn scrub_user_paths_core(text: &str) -> String {
    let has_backslash = text.contains('\\');
    let has_slash = text.contains('/');
    if !has_backslash && !has_slash {
        return text.to_string();
    }

    let has_users = contains_ascii_case_insensitive(text, b"users");
    let has_unix_hint = has_slash
        && (has_users
            || contains_ascii_case_insensitive(text, b"/home/")
            || contains_ascii_case_insensitive(text, b"/mnt/"));

    if !has_users && !has_unix_hint {
        return text.to_string();
    }

    static WIN_MULTI_BS_RE: OnceLock<Regex> = OnceLock::new();
    static WIN_SGL_RE: OnceLock<Regex> = OnceLock::new();
    static WIN_FWD_RE: OnceLock<Regex> = OnceLock::new();
    static UNIX_PATH_RE: OnceLock<Regex> = OnceLock::new();

    let mut current = text.to_string();

    // 1. JSON-escaped Windows multi-backslash paths of ANY escaping depth (`\\`, `\\\\`, `\\\\\\\\`, ...):
    //    `C:\\Users\\<user>`, `C:\\\\Users\\\\<user>`, `C:\\\\\\\\Users\\\\\\\\<user>`,
    //    `\\\\?\\C:\\Users\\<user>`, `\\\\?\\UNC\\HOST\\C$\\Users\\<user>`, and SMB/UNC shares.
    //    Supports space-containing usernames (<= 64 chars) terminated by `\\+`, JSON escape,
    //    closing quote/delimiter, CR, or end-of-line / end-of-text.
    if has_users && current.contains("\\\\") {
        let win_multi = WIN_MULTI_BS_RE.get_or_init(|| {
            Regex::new(
                r#"(?i)((?:\\{2,}[.?]\\{2,})?[A-Z]:\\{2,}Users\\{2,}|\\{2,}(?:[.?]\\{2,}UNC\\{2,})?[^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+\\{2,}(?:[A-Z]\$\\{2,})?Users\\{2,})(?:([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+(?: [^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)+)(\\{2,}|\\+[nrt"']|\r|["'`),;\]\}>]|(?m:$))|([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)((?:\\{2,})?))"#,
            )
            .expect("valid WIN_MULTI_BS_RE")
        });
        current = win_multi
            .replace_all(&current, |caps: &Captures<'_>| {
                let (user, sep) = if let Some(u) = caps.get(2) {
                    (u.as_str(), &caps[3])
                } else {
                    (&caps[4], &caps[5])
                };
                rewrite_user_segment(&caps[1], user, sep)
            })
            .into_owned();
    }

    // 2. Standard Windows backslash paths (`C:\Users\<username>`, `\\?\C:\Users\<username>`,
    // `\\.\C:\Users\<username>`, `\\?\UNC\HOST\C$\Users\<username>`) and SMB/UNC admin-share
    // paths (`\\HOST\C$\Users\<username>`, `\\HOST\Users\<username>`).
    if has_users && current.contains('\\') {
        let win_sgl = WIN_SGL_RE.get_or_init(|| {
            Regex::new(
                r#"(?i)((?:\\\\[.?]\\)?[A-Z]:\\Users\\|\\\\(?:[.?]\\UNC\\)?[^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+\\(?:[A-Z]\$\\)?Users\\)(?:([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+(?: [^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)+)([\\/\r]|["'`),;\]\}>]|(?m:$))|([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)([\\/]?))"#,
            )
            .expect("valid WIN_SGL_RE")
        });
        current = win_sgl
            .replace_all(&current, |caps: &Captures<'_>| {
                let (user, raw_sep) = if let Some(u) = caps.get(2) {
                    (u.as_str(), &caps[3])
                } else {
                    (&caps[4], &caps[5])
                };
                let trailing = if raw_sep == "/" { "\\" } else { raw_sep };
                rewrite_user_segment(&caps[1], user, trailing)
            })
            .into_owned();
    }

    // 3. Forward-slash (or mixed-slash) Windows paths: `C:/Users/<username>`
    if has_users && current.contains('/') {
        let win_fwd = WIN_FWD_RE.get_or_init(|| {
            Regex::new(
                r#"(?i)([A-Z]:/Users/)(?:([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+(?: [^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)+)([\\/\r]|["'`),;\]\}>]|(?m:$))|([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)([\\/]?))"#,
            )
            .expect("valid WIN_FWD_RE")
        });
        current = win_fwd
            .replace_all(&current, |caps: &Captures<'_>| {
                let (user, sep) = if let Some(u) = caps.get(2) {
                    (u.as_str(), &caps[3])
                } else {
                    (&caps[4], &caps[5])
                };
                rewrite_user_segment(&caps[1], user, sep)
            })
            .into_owned();
    }

    // 4. macOS `/Users/<username>` (case-insensitive APFS), Linux `/home/<username>`,
    // and WSL `/mnt/<drive>/Users/<username>`.
    // Guarded by leading boundary so URL paths like `https://site.com/home/page` stay untouched.
    if has_unix_hint {
        let unix_re = UNIX_PATH_RE.get_or_init(|| {
            Regex::new(
                r#"(^|[\s"'`=:\(\[\{<,;]|file://(?:localhost)?)(/(?:[Uu]sers|home|mnt/[a-zA-Z]/[Uu]sers)/)(?:([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+(?: [^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)+)([/\r]|["'`),;\]\}>]|(?m:$))|([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)(/?))"#,
            )
            .expect("valid UNIX_PATH_RE")
        });

        let replace_unix_once = |src: &str| -> String {
            unix_re
                .replace_all(src, |caps: &Captures<'_>| {
                    let prefix = format!("{}{}", &caps[1], &caps[2]);
                    let (user, sep) = if let Some(u) = caps.get(3) {
                        (u.as_str(), &caps[4])
                    } else {
                        (&caps[5], &caps[6])
                    };
                    rewrite_user_segment(&prefix, user, sep)
                })
                .into_owned()
        };

        // Run two passes so adjacent delimiter-joined spaced Unix/WSL paths
        // (e.g. `/home/John Smith,/home/Jane Doe`) both see their leading delimiter.
        let step4 = replace_unix_once(&current);
        current = replace_unix_once(&step4);
    }

    current
}

fn scrub_obfuscated_user_paths_via_view(text: &str, decode_escapes: bool) -> String {
    let view = build_normalized_view(text, decode_escapes);
    if view.text == text {
        return text.to_string();
    }
    let scrubbed_view = scrub_user_paths_core(&view.text);
    if scrubbed_view == view.text {
        return text.to_string();
    }

    // Locate the exact `[USER]` replacement spans in `view.text` by re-matching the username
    // segments in `view.text` and mapping ONLY the username span back onto `text`, preserving
    // all surrounding JSON escapes and ZWJ emojis untouched!
    static VIEW_USER_SPAN_RE: OnceLock<Regex> = OnceLock::new();
    let re = VIEW_USER_SPAN_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:(?:\\+[.?]\\+)?[A-Z]:\\+Users\\+|\\+(?:[.?]\\+UNC\\+)?[^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+\\+(?:[A-Z]\$\\+)?Users\\+|[A-Z]:/Users/|(?:^|[\s"'`=:\(\[\{<,;]|file://(?:localhost)?)/(?:Users|home|mnt/[a-zA-Z]/Users)/)([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+(?: [^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)*)"#,
        )
        .expect("valid VIEW_USER_SPAN_RE")
    });

    let mut orig_spans: Vec<(usize, usize)> = Vec::new();
    for caps in re.captures_iter(&view.text) {
        let Some(u) = caps.get(1) else {
            continue;
        };
        let raw_u = u.as_str();
        if should_skip_system_user(raw_u) {
            continue;
        }
        // If username contains space followed by a prose conjunction (and is NOT immediately
        // followed by a path separator), only scrub the first token.
        let followed_by_path_sep =
            view.text[u.end()..].starts_with('\\') || view.text[u.end()..].starts_with('/');
        let effective_end = if raw_u.contains(' ') {
            if followed_by_path_sep && raw_u.chars().count() <= 64 {
                u.end()
            } else {
                let has_conj = raw_u.split(' ').any(|tok| {
                    matches!(
                        tok,
                        "and"
                            | "or"
                            | "from"
                            | "with"
                            | "into"
                            | "to"
                            | "for"
                            | "is"
                            | "was"
                            | "are"
                            | "by"
                    )
                });
                if has_conj || raw_u.chars().count() > 64 {
                    raw_u.find(' ').map_or(u.end(), |sp| u.start() + sp)
                } else {
                    u.end()
                }
            }
        } else {
            u.end()
        };
        if let Some((os, oe)) = view.map_span(u.start(), effective_end) {
            if os < oe && oe <= text.len() && text.is_char_boundary(os) && text.is_char_boundary(oe)
            {
                orig_spans.push((os, oe));
            }
        }
    }

    if orig_spans.is_empty() {
        return text.to_string();
    }

    orig_spans.sort_unstable_by_key(|&(s, _)| s);
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (s, e) in orig_spans {
        if s < cursor {
            continue;
        }
        out.push_str(&text[cursor..s]);
        out.push_str("[USER]");
        cursor = e;
    }
    out.push_str(&text[cursor..]);
    out
}

fn scrub_user_paths(text: &str) -> String {
    let mut current = scrub_user_paths_core(text);
    if has_stealth_or_confusable(&current) {
        current = scrub_obfuscated_user_paths_via_view(&current, false);
    }
    if contains_ascii_case_insensitive(&current, b"\\u") || current.contains("\\/") {
        current = scrub_obfuscated_user_paths_via_view(&current, true);
    }
    current
}

pub(crate) fn sanitize_and_redact_impl(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }

    // Step 1: Strip Trojan-Source BiDi overrides and invisible zero-width chars first
    // so zero-width-smuggled secrets cannot evade detection.
    let mut working = strip_trojan_bidi_and_zero_width(text);

    // Step 2: Redact all matched secret spans on valid UTF-8 char boundaries.
    let (redacted, secret_changed) = redact_secret_spans_once(&working, false);
    working = redacted;

    // Step 3: Anonymize local user profile paths (`C:\Users\[USER]\`, `/Users/[USER]/`, `/home/[USER]/`).
    let after_paths = scrub_user_paths(&working);
    let paths_changed = after_paths != working;
    working = after_paths;

    // Step 4: Clean tracking URL parameters & URL zero-width homographs.
    let after_urls = clean_tracking_urls_impl(&working);
    let urls_changed = after_urls != working;
    working = after_urls;

    // Step 5: Guarantee post-redaction fixpoint (`scan_secrets(&working).is_empty()`).
    // If Steps 2-4 left `working` byte-identical to what Step 2 already proved clean, skip the
    // redundant rescan; otherwise iterate up to 3 bounded passes.
    if secret_changed || paths_changed || urls_changed {
        for _ in 0..3 {
            let (next, changed) = redact_secret_spans_once(&working, true);
            working = next;
            if !changed {
                break;
            }
        }
    }

    working
}
