use std::sync::OnceLock;

use regex::{Captures, Regex};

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
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'
            | '\u{200C}'
            | '\u{200D}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FEFF}'
    )
}

fn is_trojan_bidi_or_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'
            | '\u{200E}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn strip_trojan_bidi_and_zero_width(input: &str) -> String {
    if input.is_ascii() || !input.chars().any(is_trojan_bidi_or_invisible) {
        return input.to_string();
    }
    input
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

fn find_next_http_scheme(haystack: &str) -> Option<usize> {
    let bytes = haystack.as_bytes();
    if bytes.len() < 7 {
        return None;
    }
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
                if text[abs..].starts_with("[REDACTED:") || text[url_start..abs].ends_with("://") {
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
    let Some(scheme_sep) = uri.find("://") else {
        return fallback_tag.to_string();
    };
    let userinfo_start = scheme_sep + 3;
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
        let followed_by_path_sep = matches!(sep, "\\" | "/" | "\\\\" | "\\\\\\\\");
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
    h.windows(n)
        .any(|win| win.iter().zip(needle_lower).all(|(a, b)| a.to_ascii_lowercase() == *b))
}

fn scrub_user_paths(text: &str) -> String {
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

    static WIN_QUAD_RE: OnceLock<Regex> = OnceLock::new();
    static WIN_DBL_RE: OnceLock<Regex> = OnceLock::new();
    static WIN_SGL_RE: OnceLock<Regex> = OnceLock::new();
    static WIN_FWD_RE: OnceLock<Regex> = OnceLock::new();
    static UNIX_PATH_RE: OnceLock<Regex> = OnceLock::new();

    let mut current = text.to_string();

    // 0. Double-JSON-escaped Windows quadruple-backslash paths: `C:\\\\Users\\\\<username>`
    if has_users && current.contains("\\\\\\\\") {
        let win_quad = WIN_QUAD_RE.get_or_init(|| {
            Regex::new(
                r#"(?i)([A-Z]:\\\\\\\\Users\\\\\\\\)(?:([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+(?: [^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)+)(\\\\\\\\|\\\\[nrt"']|\\[nrt"']|\r|["'`),;\]\}>]|(?m:$))|([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)((?:\\\\\\\\)?))"#,
            )
            .expect("valid WIN_QUAD_RE")
        });
        current = win_quad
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

    // 1. JSON-escaped Windows double-backslash paths (`C:\\Users\\<username>`,
    // `\\\\?\\C:\\Users\\<username>`, and JSON-escaped SMB/UNC `\\\\HOST\\C$\\Users\\<username>`).
    // Supports space-containing usernames (<= 64 chars) terminated by `\\`, JSON escape,
    // closing quote/delimiter, CR, or end-of-line / end-of-text.
    if has_users && current.contains("\\\\") {
        let win_dbl = WIN_DBL_RE.get_or_init(|| {
            Regex::new(
                r#"(?i)((?:\\\\\\\\\?\\\\)?[A-Z]:\\\\Users\\\\|\\\\\\\\[^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+\\\\(?:[A-Z]\$\\\\)?Users\\\\)(?:([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+(?: [^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)+)(\\\\|\\[nrt"']|\r|["'`),;\]\}>]|(?m:$))|([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)((?:\\\\)?))"#,
            )
            .expect("valid WIN_DBL_RE")
        });
        current = win_dbl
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

    // 2. Standard Windows backslash paths (`C:\Users\<username>`, `\\?\C:\Users\<username>`)
    // and SMB/UNC admin-share paths (`\\HOST\C$\Users\<username>`, `\\HOST\Users\<username>`).
    if has_users && current.contains('\\') {
        let win_sgl = WIN_SGL_RE.get_or_init(|| {
            Regex::new(
                r#"(?i)((?:\\\\\?\\)?[A-Z]:\\Users\\|\\\\[^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+\\(?:[A-Z]\$\\)?Users\\)(?:([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+(?: [^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)+)([\\/\r]|["'`),;\]\}>]|(?m:$))|([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)([\\/]?))"#,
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

    // 3. Forward-slash Windows paths: `C:/Users/<username>`
    if has_users && current.contains('/') {
        let win_fwd = WIN_FWD_RE.get_or_init(|| {
            Regex::new(
                r#"(?i)([A-Z]:/Users/)(?:([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+(?: [^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)+)([/\r]|["'`),;\]\}>]|(?m:$))|([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)(/?))"#,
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
                r#"(^|[\s"'`=:\(\[\{<,;]|file://)(/(?:[Uu]sers|home|mnt/[a-zA-Z]/[Uu]sers)/)(?:([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+(?: [^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)+)([/\r]|["'`),;\]\}>]|(?m:$))|([^\\/\r\n\t "'`<>|*?\[\]:;,)}=]+)(/?))"#,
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
