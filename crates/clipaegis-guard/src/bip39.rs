use std::sync::OnceLock;

use sha2::{Digest, Sha256};

const BIP39_RAW: &str = include_str!("bip39_english.txt");

/// Maximum SHA-256 checksum probes performed per `scan_bip39_phrases` call so even
/// multi-megabyte wordlist dumps stay strictly linear-time.
const MAX_BIP39_CHECKSUM_PROBES: usize = 8192;

/// Conversational English function/grammar words that happen to exist in the
/// 2048-word BIP-39 list. Ordinary lowercase English prose sentences rely
/// heavily on these glue tokens, whereas real cryptographic mnemonics rarely
/// hit more than one or two.
pub(crate) const PROSE_GRAMMAR_WORDS: &[&str] = &[
    "also", "because", "can", "have", "into", "just", "only", "that", "then", "this", "what",
    "when", "will", "you",
];

/// Context words in BIP-39 that commonly precede or trail an inline mnemonic without
/// punctuation (e.g. `seed phrase abandon ability ...`, `master abandon ...`, or `... wallet`).
/// Must remain strictly lexicographically sorted for `binary_search`.
pub(crate) const CONTEXT_PREFIX_WORDS: &[&str] = &[
    "account", "copy", "end", "hidden", "keep", "key", "list", "master", "metal", "never", "note",
    "now", "paper", "phrase", "please", "private", "real", "remember", "safe", "save", "secret",
    "seed", "test", "token", "vault", "verify", "wallet", "word", "write",
];

pub(crate) fn wordlist() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        BIP39_RAW
            .lines()
            .map(str::trim)
            .filter(|w| !w.is_empty())
            .collect()
    })
}

/// Normalizes an ASCII BIP-39 candidate into lowercase on the stack.
/// Accepts all-lowercase (`abandon`), all-UPPERCASE (`ABANDON`), or Title-Case (`Abandon`)
/// while rejecting mixed camelCase identifiers (`aBaNdOn`).
fn normalize_bip39_word(word: &str) -> Option<([u8; 8], usize)> {
    let bytes = word.as_bytes();
    let len = bytes.len();
    if !(3..=8).contains(&len) || !bytes.iter().all(u8::is_ascii_alphabetic) {
        return None;
    }

    let first_upper = bytes[0].is_ascii_uppercase();
    let rest_all_lower = bytes[1..].iter().all(u8::is_ascii_lowercase);
    let rest_all_upper = bytes[1..].iter().all(u8::is_ascii_uppercase);
    if !rest_all_lower && !(first_upper && rest_all_upper) {
        return None;
    }

    let mut buf = [0u8; 8];
    for (i, &b) in bytes.iter().enumerate() {
        buf[i] = b.to_ascii_lowercase();
    }
    Some((buf, len))
}

fn wordlist_letter_ranges() -> &'static [(usize, usize); 26] {
    static RANGES: OnceLock<[(usize, usize); 26]> = OnceLock::new();
    RANGES.get_or_init(|| {
        let words = wordlist();
        let mut ranges = [(0usize, 0usize); 26];
        for (idx, word) in words.iter().enumerate() {
            let b = word.as_bytes()[0];
            if b.is_ascii_lowercase() {
                let slot = (b - b'a') as usize;
                if ranges[slot].1 == 0 {
                    ranges[slot].0 = idx;
                }
                ranges[slot].1 = idx + 1;
            }
        }
        ranges
    })
}

fn bip39_word_index_lower(lower: &str) -> Option<u16> {
    let first = lower.as_bytes()[0];
    if !first.is_ascii_lowercase() {
        return None;
    }
    let (start, end) = wordlist_letter_ranges()[(first - b'a') as usize];
    if start >= end {
        return None;
    }
    wordlist()[start..end]
        .binary_search(&lower)
        .ok()
        .and_then(|rel| u16::try_from(start + rel).ok())
}

fn is_in_wordlist_lower(lower: &str) -> bool {
    bip39_word_index_lower(lower).is_some()
}

pub(crate) fn is_bip39_word(word: &str) -> bool {
    let Some((buf, len)) = normalize_bip39_word(word) else {
        return false;
    };
    let Ok(lower) = std::str::from_utf8(&buf[..len]) else {
        return false;
    };
    is_in_wordlist_lower(lower)
}

fn lookup_word_meta(word: &str) -> Option<(u16, bool)> {
    let (buf, len) = normalize_bip39_word(word)?;
    let lower = std::str::from_utf8(&buf[..len]).ok()?;
    let idx = bip39_word_index_lower(lower)?;
    let is_prose = PROSE_GRAMMAR_WORDS.binary_search(&lower).is_ok();
    Some((idx, is_prose))
}

fn is_context_prefix_word(word: &str) -> bool {
    let Some((buf, len)) = normalize_bip39_word(word) else {
        return false;
    };
    let Ok(lower) = std::str::from_utf8(&buf[..len]) else {
        return false;
    };
    CONTEXT_PREFIX_WORDS.binary_search(&lower).is_ok()
}

fn is_valid_mnemonic_length(count: usize) -> bool {
    matches!(count, 12 | 15 | 18 | 21 | 24)
}

/// Validates a true BIP-39 SHA-256 checksum over 12/15/18/21/24 11-bit wordlist indices.
pub(crate) fn verify_bip39_checksum(indices: &[u16]) -> bool {
    let count = indices.len();
    if !is_valid_mnemonic_length(count) {
        return false;
    }
    let cs_bits = count / 3; // 4, 5, 6, 7, or 8 bits
    let ent_bytes = (count * 11 - cs_bits) / 8; // 16, 20, 24, 28, or 32 bytes

    // Pack `count * 11` bits into a 33-byte stack buffer (max 24 * 11 = 264 bits = 33 bytes).
    let mut packed = [0u8; 33];
    let mut bit_pos = 0usize;
    for &idx in indices {
        if idx >= 2048 {
            return false;
        }
        for shift in (0..11).rev() {
            let bit = ((idx >> shift) & 1) as u8;
            packed[bit_pos / 8] |= bit << (7 - (bit_pos % 8));
            bit_pos += 1;
        }
    }

    let hash = Sha256::digest(&packed[..ent_bytes]);
    let expected_cs = hash[0] >> (8 - cs_bits);
    let actual_cs = packed[ent_bytes] >> (8 - cs_bits);
    actual_cs == expected_cs
}

#[derive(Clone, Copy)]
struct WordSpan<'a> {
    word: &'a str,
    start: usize,
    end: usize,
}

fn validate_mnemonic_tokens(tokens: &[WordSpan<'_>]) -> bool {
    let count = tokens.len();
    if !is_valid_mnemonic_length(count) {
        return false;
    }

    let mut first_word: Option<([u8; 8], usize)> = None;
    let mut has_two_distinct = false;
    let mut prose_hits = 0usize;
    for tok in tokens {
        let Some((buf, len)) = normalize_bip39_word(tok.word) else {
            return false;
        };
        let Ok(lower) = std::str::from_utf8(&buf[..len]) else {
            return false;
        };
        if !is_in_wordlist_lower(lower) {
            return false;
        }
        match first_word {
            None => first_word = Some((buf, len)),
            Some(first) if first != (buf, len) => has_two_distinct = true,
            _ => {}
        }
        if PROSE_GRAMMAR_WORDS.binary_search(&lower).is_ok() {
            prose_hits += 1;
        }
    }

    if !has_two_distinct {
        return false;
    }

    // Reject conversational English sentences where >= 1/3 of words are pure
    // grammar glue tokens.
    if prose_hits * 3 >= count {
        return false;
    }

    true
}

fn is_clause_delimiter(ch: char) -> bool {
    matches!(
        ch,
        ',' | ';'
            | '!'
            | '?'
            | '"'
            | '\''
            | '`'
            | ':'
            | '='
            | '('
            | ')'
            | '['
            | ']'
            | '{'
            | '}'
            | '<'
            | '>'
            | '|'
    )
}

fn check_and_push_run(
    run: &[WordSpan<'_>],
    out: &mut Vec<(usize, usize)>,
    checksum_budget: &mut usize,
) {
    if run.len() < 12 {
        return;
    }

    // Tier 1: True BIP-39 SHA-256 checksum sliding window (longest valid mnemonic first).
    // Catches valid cryptographic seed phrases embedded inside arbitrary BIP-39 word runs
    // regardless of preceding/trailing words (e.g. `master <12 words>` or prose prefix).
    if *checksum_budget > 0 {
        let mut indices = Vec::with_capacity(run.len());
        let mut prose_flags = Vec::with_capacity(run.len());
        let mut all_valid = true;
        for tok in run {
            if let Some((idx, is_prose)) = lookup_word_meta(tok.word) {
                indices.push(idx);
                prose_flags.push(is_prose);
            } else {
                all_valid = false;
                break;
            }
        }

        if all_valid {
            let mut matched_any_checksum = false;
            let mut pos = 0usize;
            while pos + 12 <= run.len() && *checksum_budget > 0 {
                let mut found_len = 0usize;
                for win_len in [24usize, 21, 18, 15, 12] {
                    if pos + win_len > run.len() || *checksum_budget == 0 {
                        continue;
                    }
                    let slice = &indices[pos..pos + win_len];
                    let first_idx = slice[0];
                    if slice.iter().all(|&w| w == first_idx) {
                        continue;
                    }
                    let prose_hits = prose_flags[pos..pos + win_len]
                        .iter()
                        .filter(|&&p| p)
                        .count();
                    if prose_hits * 3 >= win_len {
                        continue;
                    }
                    *checksum_budget = checksum_budget.saturating_sub(1);
                    if verify_bip39_checksum(slice) {
                        found_len = win_len;
                        break;
                    }
                }

                if found_len > 0 {
                    let sub = &run[pos..pos + found_len];
                    if let (Some(first), Some(last)) = (sub.first(), sub.last()) {
                        out.push((first.start, last.end));
                    }
                    matched_any_checksum = true;
                    pos += found_len;
                } else {
                    pos += 1;
                }
            }

            if matched_any_checksum {
                return;
            }
        }
    }

    // Tier 2: Exact-length / context-trimmed structural fallback for Electrum/non-checksum
    // or single-typo mnemonics.
    if validate_mnemonic_tokens(run) {
        if let (Some(first), Some(last)) = (run.first(), run.last()) {
            out.push((first.start, last.end));
        }
        return;
    }

    // Handle 1-2 leading and/or trailing BIP-39 context words like
    // `seed phrase <12 words>`, `master <12 words>`, or `<12 words> wallet`.
    for trim_prefix in 0..=2 {
        for trim_suffix in 0..=2 {
            if trim_prefix == 0 && trim_suffix == 0 {
                continue;
            }
            if run.len() > trim_prefix + trim_suffix {
                let prefix_ok = run[..trim_prefix]
                    .iter()
                    .all(|t| is_context_prefix_word(t.word));
                let suffix_ok = run[run.len() - trim_suffix..]
                    .iter()
                    .all(|t| is_context_prefix_word(t.word));
                let sub = &run[trim_prefix..run.len() - trim_suffix];
                if prefix_ok && suffix_ok && validate_mnemonic_tokens(sub) {
                    if let (Some(first), Some(last)) = (sub.first(), sub.last()) {
                        out.push((first.start, last.end));
                    }
                    return;
                }
            }
        }
    }
}

fn scan_clause_runs(
    text: &str,
    clause_start: usize,
    clause_end: usize,
    out: &mut Vec<(usize, usize)>,
    checksum_budget: &mut usize,
) {
    let slice = &text[clause_start..clause_end];
    if slice.trim().is_empty() {
        return;
    }

    let mut raw_tokens: Vec<WordSpan<'_>> = Vec::new();
    let mut tok_start: Option<usize> = None;

    for (rel_idx, ch) in slice.char_indices() {
        if ch.is_whitespace() {
            if let Some(s) = tok_start.take() {
                raw_tokens.push(WordSpan {
                    word: &slice[s..rel_idx],
                    start: clause_start + s,
                    end: clause_start + rel_idx,
                });
            }
        } else if tok_start.is_none() {
            tok_start = Some(rel_idx);
        }
    }
    if let Some(s) = tok_start {
        raw_tokens.push(WordSpan {
            word: &slice[s..],
            start: clause_start + s,
            end: clause_end,
        });
    }

    if raw_tokens.len() < 12 {
        return;
    }

    // Check numbered format first: `1. word1 2. word2 ... 12. word12`
    // (also tolerates arbitrary non-numbered prefix/suffix words in the same clause).
    if raw_tokens.len() >= 24 {
        let mut numbered_words: Vec<WordSpan<'_>> = Vec::new();
        let mut idx = 0usize;
        let mut expected_num = 1usize;
        while idx + 1 < raw_tokens.len() {
            let label = raw_tokens[idx].word;
            let stripped = label
                .strip_suffix('.')
                .or_else(|| label.strip_suffix(')'))
                .unwrap_or("");
            let candidate_word = raw_tokens[idx + 1]
                .word
                .strip_suffix('.')
                .unwrap_or(raw_tokens[idx + 1].word);
            if stripped.parse::<usize>().ok() == Some(expected_num) && is_bip39_word(candidate_word)
            {
                let mut span = raw_tokens[idx + 1];
                if span.word.ends_with('.') {
                    span.word = candidate_word;
                    span.end -= 1;
                }
                numbered_words.push(span);
                expected_num += 1;
                idx += 2;
            } else {
                if validate_mnemonic_tokens(&numbered_words) {
                    break;
                }
                numbered_words.clear();
                expected_num = 1;
                idx += 1;
            }
        }
        if validate_mnemonic_tokens(&numbered_words) {
            if let (Some(first), Some(last)) = (numbered_words.first(), numbered_words.last()) {
                out.push((first.start, last.end));
                return;
            }
        }
    }

    // Scan maximal contiguous runs of valid BIP-39 words within the clause.
    let mut current_run: Vec<WordSpan<'_>> = Vec::new();
    for mut tok in raw_tokens {
        if let Some(stripped) = tok.word.strip_suffix('.') {
            if is_bip39_word(stripped) {
                tok.word = stripped;
                tok.end -= 1;
                current_run.push(tok);
                check_and_push_run(&current_run, out, checksum_budget);
                current_run.clear();
                continue;
            }
        }

        if is_bip39_word(tok.word) {
            current_run.push(tok);
        } else {
            check_and_push_run(&current_run, out, checksum_budget);
            current_run.clear();
        }
    }
    check_and_push_run(&current_run, out, checksum_budget);
}

fn strip_inline_number_prefix(token: &str) -> Option<(usize, &str, usize)> {
    let bytes = token.as_bytes();
    let mut digits_end = 0usize;
    while digits_end < bytes.len() && bytes[digits_end].is_ascii_digit() {
        digits_end += 1;
    }
    if digits_end == 0 || digits_end > 2 || digits_end >= bytes.len() {
        return None;
    }
    let sep = bytes[digits_end];
    if !matches!(sep, b'.' | b')' | b':' | b'-') {
        return None;
    }
    let num = token[..digits_end].parse::<usize>().ok()?;
    let rest_offset = digits_end + 1;
    let rest = &token[rest_offset..];
    Some((num, rest, rest_offset))
}

fn scan_char_delimited_line<'a>(
    slice: &'a str,
    line_start: usize,
    delim: char,
    out: &mut Vec<(usize, usize)>,
    checksum_budget: &mut usize,
) {
    let mut run: Vec<WordSpan<'a>> = Vec::new();
    let mut seg_start = 0usize;
    let mut process_segment = |seg_s: usize, seg_e: usize, run: &mut Vec<WordSpan<'a>>| {
        let raw_seg = &slice[seg_s..seg_e];
        let mut inner_s = 0usize;
        let mut inner_e = raw_seg.len();
        while inner_s < inner_e {
            let b = raw_seg.as_bytes()[inner_s];
            if b.is_ascii_whitespace() || matches!(b, b'[' | b'(' | b'{' | b'"' | b'\'') {
                inner_s += 1;
            } else {
                break;
            }
        }
        while inner_e > inner_s {
            let b = raw_seg.as_bytes()[inner_e - 1];
            if b.is_ascii_whitespace() || matches!(b, b']' | b')' | b'}' | b'"' | b'\'' | b';') {
                inner_e -= 1;
            } else {
                break;
            }
        }
        let cand = &raw_seg[inner_s..inner_e];
        if is_bip39_word(cand) {
            run.push(WordSpan {
                word: cand,
                start: line_start + seg_s + inner_s,
                end: line_start + seg_s + inner_e,
            });
        } else {
            check_and_push_run(run, out, checksum_budget);
            run.clear();
        }
    };

    for (rel_idx, ch) in slice.char_indices() {
        if ch == delim {
            process_segment(seg_start, rel_idx, &mut run);
            seg_start = rel_idx + delim.len_utf8();
        }
    }
    process_segment(seg_start, slice.len(), &mut run);
    check_and_push_run(&run, out, checksum_budget);
}

fn scan_inline_numbered_and_delimited_line(
    text: &str,
    line_start: usize,
    line_end: usize,
    out: &mut Vec<(usize, usize)>,
    checksum_budget: &mut usize,
) {
    let slice = &text[line_start..line_end];
    if slice.len() < 47 {
        return;
    }

    let bytes = slice.as_bytes();
    let has_one = bytes.contains(&b'1');
    let has_comma = bytes.contains(&b',');
    let has_hyphen = bytes.contains(&b'-');
    let has_pipe = bytes.contains(&b'|');
    if !has_one && !has_comma && !has_hyphen && !has_pipe {
        return;
    }

    // 1. Inline numbered formats (including `1) word`, `1: word`, `1.word`, `1- word`)
    // that clause splitting on `)` / `:` would otherwise fragment.
    let mut raw_tokens: Vec<WordSpan<'_>> = Vec::new();
    if has_one || has_hyphen {
        let mut tok_start: Option<usize> = None;
        for (rel_idx, ch) in slice.char_indices() {
            if ch.is_whitespace() {
                if let Some(s) = tok_start.take() {
                    raw_tokens.push(WordSpan {
                        word: &slice[s..rel_idx],
                        start: line_start + s,
                        end: line_start + rel_idx,
                    });
                }
            } else if tok_start.is_none() {
                tok_start = Some(rel_idx);
            }
        }
        if let Some(s) = tok_start {
            raw_tokens.push(WordSpan {
                word: &slice[s..],
                start: line_start + s,
                end: line_end,
            });
        }
    }

    if has_one && raw_tokens.len() >= 12 {
        let mut numbered_words: Vec<WordSpan<'_>> = Vec::new();
        let mut idx = 0usize;
        let mut expected_num = 1usize;
        while idx < raw_tokens.len() {
            let cur = raw_tokens[idx];
            if let Some((num, attached, rest_off)) = strip_inline_number_prefix(cur.word) {
                if num == expected_num {
                    if !attached.is_empty() {
                        let cand =
                            attached.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';' | '.'));
                        if !cand.is_empty() && is_bip39_word(cand) {
                            let lead = attached.find(cand).unwrap_or(0);
                            numbered_words.push(WordSpan {
                                word: cand,
                                start: cur.start + rest_off + lead,
                                end: cur.start + rest_off + lead + cand.len(),
                            });
                            expected_num += 1;
                            idx += 1;
                            continue;
                        }
                    } else if idx + 1 < raw_tokens.len() {
                        let next_tok = raw_tokens[idx + 1];
                        let cand = next_tok
                            .word
                            .trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';' | '.'));
                        if !cand.is_empty() && is_bip39_word(cand) {
                            let lead = next_tok.word.find(cand).unwrap_or(0);
                            numbered_words.push(WordSpan {
                                word: cand,
                                start: next_tok.start + lead,
                                end: next_tok.start + lead + cand.len(),
                            });
                            expected_num += 1;
                            idx += 2;
                            continue;
                        }
                    }
                }
            }
            if validate_mnemonic_tokens(&numbered_words) {
                if let (Some(first), Some(last)) = (numbered_words.first(), numbered_words.last()) {
                    out.push((first.start, last.end));
                }
            }
            numbered_words.clear();
            expected_num = 1;
            idx += 1;
        }
        if validate_mnemonic_tokens(&numbered_words) {
            if let (Some(first), Some(last)) = (numbered_words.first(), numbered_words.last()) {
                out.push((first.start, last.end));
            }
        }
    }

    // 2. Comma-separated / JSON-array BIP-39 sequences:
    //    `abandon, ability, ..., accident` or `["abandon", "ability", ..., "accident"]`.
    if has_comma {
        scan_char_delimited_line(slice, line_start, ',', out, checksum_budget);
    }

    // 3. Pipe-separated BIP-39 sequences (`abandon|ability|...|accident`).
    if has_pipe {
        scan_char_delimited_line(slice, line_start, '|', out, checksum_budget);
    }

    // 4. Hyphen-separated BIP-39 sequences (`abandon-ability-able-...-accident`).
    if has_hyphen {
        for tok in &raw_tokens {
            if !tok.word.as_bytes().contains(&b'-') || tok.word.len() < 47 {
                continue;
            }
            let mut hyphen_run: Vec<WordSpan<'_>> = Vec::new();
            let mut seg_start = 0usize;
            for (rel_idx, ch) in tok.word.char_indices() {
                if ch == '-' {
                    let cand = tok.word[seg_start..rel_idx].trim_matches(|c| {
                        matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | ',' | ';' | '.')
                    });
                    if is_bip39_word(cand) {
                        let lead = tok.word[seg_start..rel_idx].find(cand).unwrap_or(0);
                        hyphen_run.push(WordSpan {
                            word: cand,
                            start: tok.start + seg_start + lead,
                            end: tok.start + seg_start + lead + cand.len(),
                        });
                    } else {
                        check_and_push_run(&hyphen_run, out, checksum_budget);
                        hyphen_run.clear();
                    }
                    seg_start = rel_idx + 1;
                }
            }
            let tail = tok.word[seg_start..].trim_matches(|c| {
                matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | ',' | ';' | '.')
            });
            if is_bip39_word(tail) {
                let lead = tok.word[seg_start..].find(tail).unwrap_or(0);
                hyphen_run.push(WordSpan {
                    word: tail,
                    start: tok.start + seg_start + lead,
                    end: tok.start + seg_start + lead + tail.len(),
                });
            }
            check_and_push_run(&hyphen_run, out, checksum_budget);
        }
    }
}

fn is_json_bracket_separator_line(trimmed: &str) -> bool {
    trimmed.is_empty() || matches!(trimmed, "[" | "]" | "]," | "(" | ")" | "{" | "}")
}

fn extract_pure_bip39_line(
    text: &str,
    line_start: usize,
    line_end: usize,
) -> Option<Vec<WordSpan<'_>>> {
    let slice = &text[line_start..line_end];
    if slice.trim().is_empty() {
        return None;
    }

    let mut words = Vec::new();
    let mut tok_start: Option<usize> = None;
    let mut saw_non_bip39 = false;
    let mut inline_prefixed_only = Vec::new();
    let mut all_inline_prefixed = true;

    let mut push_tok = |s: usize, e: usize| -> bool {
        let raw_w = &slice[s..e];
        let trimmed_w = raw_w.trim_matches(|c| {
            matches!(
                c,
                '"' | '\'' | ',' | ';' | '[' | ']' | '(' | ')' | '{' | '}'
            )
        });
        if trimmed_w.is_empty() {
            // Tolerate standalone JSON/array brackets on the same line (e.g. `[ "abandon",`).
            return true;
        }
        if let Some((_num, attached, off)) = strip_inline_number_prefix(raw_w) {
            let cand = attached.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';' | '.'));
            if !cand.is_empty() && is_bip39_word(cand) {
                let lead = attached.find(cand).unwrap_or(0);
                inline_prefixed_only.push(WordSpan {
                    word: cand,
                    start: line_start + s + off + lead,
                    end: line_start + s + off + lead + cand.len(),
                });
                words.push(WordSpan {
                    word: raw_w,
                    start: line_start + s,
                    end: line_start + e,
                });
                return true;
            }
        }
        all_inline_prefixed = false;

        if is_bip39_word(trimmed_w) {
            let lead = raw_w.find(trimmed_w).unwrap_or(0);
            words.push(WordSpan {
                word: trimmed_w,
                start: line_start + s + lead,
                end: line_start + s + lead + trimmed_w.len(),
            });
            return true;
        }

        let is_num_label = raw_w
            .strip_suffix('.')
            .or_else(|| raw_w.strip_suffix(')'))
            .or_else(|| raw_w.strip_suffix(':'))
            .or_else(|| raw_w.strip_suffix('-'))
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
        if !is_num_label || !words.len().is_multiple_of(2) {
            return false;
        }
        saw_non_bip39 = true;
        words.push(WordSpan {
            word: raw_w,
            start: line_start + s,
            end: line_start + e,
        });
        true
    };

    for (rel_idx, ch) in slice.char_indices() {
        if ch.is_whitespace() {
            if let Some(s) = tok_start.take() {
                if !push_tok(s, rel_idx) {
                    return None;
                }
            }
        } else if tok_start.is_none() {
            tok_start = Some(rel_idx);
        }
    }
    if let Some(s) = tok_start {
        if !push_tok(s, slice.len()) {
            return None;
        }
    }

    if words.is_empty() {
        return None;
    }
    if all_inline_prefixed && !inline_prefixed_only.is_empty() {
        return Some(inline_prefixed_only);
    }

    // Allow optional `1. word`, `1) word`, `1: word`, or multi-column numbering on pure mnemonic lines.
    if saw_non_bip39 {
        if words.len() >= 2 && words.len().is_multiple_of(2) {
            let mut numbered = Vec::with_capacity(words.len() / 2);
            for pair in words.as_chunks::<2>().0 {
                let label = pair[0].word;
                let num_ok = label
                    .strip_suffix('.')
                    .or_else(|| label.strip_suffix(')'))
                    .or_else(|| label.strip_suffix(':'))
                    .or_else(|| label.strip_suffix('-'))
                    .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
                if num_ok && is_bip39_word(pair[1].word) {
                    numbered.push(pair[1]);
                } else {
                    return None;
                }
            }
            if !numbered.is_empty() {
                return Some(numbered);
            }
        }
        return None;
    }

    Some(words)
}

/// Scans `text` for valid 12/15/18/21/24-word BIP-39 recovery phrases while
/// rejecting ordinary 12-word English prose.
pub(crate) fn scan_bip39_phrases(text: &str) -> Vec<(usize, usize)> {
    // Shortest possible 12-word BIP-39 mnemonic is 12 * 3-letter words + 11 spaces = 47 bytes.
    if text.len() < 47 {
        return Vec::new();
    }

    let mut matches = Vec::new();
    let mut checksum_budget = MAX_BIP39_CHECKSUM_PROBES;

    // Pass 0: Line-level numbered (`1) word`, `1: word`, `1.word`) and comma-/pipe-/hyphen-separated
    // or JSON-array (`["abandon", ...]`) mnemonics before clause delimiters split them.
    let mut line_scan_start = 0usize;
    for (idx, ch) in text.char_indices() {
        if ch == '\n' {
            let mut line_end = idx;
            if line_end > line_scan_start && text.as_bytes()[line_end - 1] == b'\r' {
                line_end -= 1;
            }
            scan_inline_numbered_and_delimited_line(
                text,
                line_scan_start,
                line_end,
                &mut matches,
                &mut checksum_budget,
            );
            line_scan_start = idx + 1;
        }
    }
    if line_scan_start < text.len() {
        scan_inline_numbered_and_delimited_line(
            text,
            line_scan_start,
            text.len(),
            &mut matches,
            &mut checksum_budget,
        );
    }

    // Pass 1: Single-line clauses delimited by newlines or punctuation.
    let mut clause_start = 0usize;
    for (idx, ch) in text.char_indices() {
        if ch == '\n' || ch == '\r' || is_clause_delimiter(ch) {
            if clause_start < idx {
                scan_clause_runs(text, clause_start, idx, &mut matches, &mut checksum_budget);
            }
            clause_start = idx + ch.len_utf8();
        }
    }
    if clause_start < text.len() {
        scan_clause_runs(
            text,
            clause_start,
            text.len(),
            &mut matches,
            &mut checksum_budget,
        );
    }

    // Pass 2 only applies to multi-line grids; single-line inputs are already handled by Pass 1.
    if !text.as_bytes().contains(&b'\n') {
        return matches;
    }

    // Pass 2: Multi-line blocks of pure BIP-39 lines (e.g. 3x4, 12x1 grids, or pretty-printed
    // JSON arrays `["abandon",\n"ability", ...]`) not already captured as single-line mnemonics.
    let mut block_words: Vec<WordSpan<'_>> = Vec::new();
    let mut line_start = 0usize;
    let flush_block =
        |words: &mut Vec<WordSpan<'_>>, out: &mut Vec<(usize, usize)>, budget: &mut usize| {
            if words.len() >= 12 {
                let mut block_hits = Vec::new();
                check_and_push_run(words, &mut block_hits, budget);
                for (cs, ce) in block_hits {
                    let overlaps = out.iter().any(|&(s, e)| cs < e && s < ce);
                    if !overlaps {
                        out.push((cs, ce));
                    }
                }
            }
            words.clear();
        };

    for (idx, ch) in text.char_indices() {
        if ch == '\n' {
            let mut line_end = idx;
            if line_end > line_start && text.as_bytes()[line_end - 1] == b'\r' {
                line_end -= 1;
            }
            if is_json_bracket_separator_line(text[line_start..line_end].trim()) {
                // Allow blank separator lines or standalone `[` / `]` lines inside multi-line blocks.
            } else if let Some(line_words) = extract_pure_bip39_line(text, line_start, line_end) {
                if !is_valid_mnemonic_length(line_words.len()) {
                    block_words.extend(line_words);
                } else {
                    flush_block(&mut block_words, &mut matches, &mut checksum_budget);
                }
            } else {
                flush_block(&mut block_words, &mut matches, &mut checksum_budget);
            }
            line_start = idx + 1;
        }
    }
    if line_start <= text.len() {
        if !is_json_bracket_separator_line(text[line_start..].trim()) {
            if let Some(line_words) = extract_pure_bip39_line(text, line_start, text.len()) {
                if !is_valid_mnemonic_length(line_words.len()) {
                    block_words.extend(line_words);
                }
            }
        }
        flush_block(&mut block_words, &mut matches, &mut checksum_budget);
    }

    matches
}
