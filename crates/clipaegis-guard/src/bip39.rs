use std::collections::BTreeSet;
use std::sync::OnceLock;

const BIP39_RAW: &str = include_str!("bip39_english.txt");

/// Conversational English function/grammar words that happen to exist in the
/// 2048-word BIP-39 list. Ordinary lowercase English prose sentences rely
/// heavily on these glue tokens, whereas real cryptographic mnemonics rarely
/// hit more than one or two.
const PROSE_GRAMMAR_WORDS: &[&str] = &[
    "also", "because", "can", "have", "into", "just", "only", "that", "then", "this", "what",
    "when", "will", "you",
];

/// Context words in BIP-39 that commonly precede an inline mnemonic without
/// punctuation (e.g. `seed phrase abandon ability ...`).
const CONTEXT_PREFIX_WORDS: &[&str] = &["key", "phrase", "secret", "seed"];

fn wordlist() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        BIP39_RAW
            .lines()
            .map(str::trim)
            .filter(|w| !w.is_empty())
            .collect()
    })
}

pub(crate) fn is_bip39_word(word: &str) -> bool {
    if !(3..=8).contains(&word.len()) || !word.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    wordlist().binary_search(&word).is_ok()
}

fn is_valid_mnemonic_length(count: usize) -> bool {
    matches!(count, 12 | 15 | 18 | 21 | 24)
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

    let mut distinct = BTreeSet::new();
    let mut prose_hits = 0usize;
    for tok in tokens {
        if !is_bip39_word(tok.word) {
            return false;
        }
        distinct.insert(tok.word);
        if PROSE_GRAMMAR_WORDS.binary_search(&tok.word).is_ok() {
            prose_hits += 1;
        }
    }

    if distinct.len() < 2 {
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

fn check_and_push_run(run: &[WordSpan<'_>], out: &mut Vec<(usize, usize)>) {
    if run.len() < 12 {
        return;
    }

    if validate_mnemonic_tokens(run) {
        if let (Some(first), Some(last)) = (run.first(), run.last()) {
            out.push((first.start, last.end));
        }
        return;
    }

    // Handle 1-2 leading BIP-39 context words like `seed phrase <12 words>`.
    for trim_prefix in 1..=2 {
        if run.len() > trim_prefix {
            let prefix_ok = run[..trim_prefix]
                .iter()
                .all(|t| CONTEXT_PREFIX_WORDS.binary_search(&t.word).is_ok());
            if prefix_ok && validate_mnemonic_tokens(&run[trim_prefix..]) {
                let sub = &run[trim_prefix..];
                if let (Some(first), Some(last)) = (sub.first(), sub.last()) {
                    out.push((first.start, last.end));
                }
                return;
            }
        }
    }
}

fn scan_clause_runs(
    text: &str,
    clause_start: usize,
    clause_end: usize,
    out: &mut Vec<(usize, usize)>,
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

    // Check numbered format first: `1. word1 2. word2 ... 12. word12`.
    if raw_tokens.len() >= 24 && raw_tokens.len().is_multiple_of(2) {
        let mut numbered_words: Vec<WordSpan<'_>> = Vec::new();
        let mut idx = 0usize;
        let mut expected_num = 1usize;
        while idx + 1 < raw_tokens.len() {
            let label = raw_tokens[idx].word;
            let stripped = label
                .strip_suffix('.')
                .or_else(|| label.strip_suffix(')'))
                .unwrap_or("");
            if stripped.parse::<usize>().ok() == Some(expected_num)
                && is_bip39_word(raw_tokens[idx + 1].word)
            {
                numbered_words.push(raw_tokens[idx + 1]);
                expected_num += 1;
                idx += 2;
            } else {
                if numbered_words.len() >= 12 {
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
                check_and_push_run(&current_run, out);
                current_run.clear();
                continue;
            }
        }

        if is_bip39_word(tok.word) {
            current_run.push(tok);
        } else {
            check_and_push_run(&current_run, out);
            current_run.clear();
        }
    }
    check_and_push_run(&current_run, out);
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
    for (rel_idx, ch) in slice.char_indices() {
        if ch.is_whitespace() {
            if let Some(s) = tok_start.take() {
                words.push(WordSpan {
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
        words.push(WordSpan {
            word: &slice[s..],
            start: line_start + s,
            end: line_end,
        });
    }

    if words.is_empty() {
        return None;
    }

    // Allow optional `1. word` numbering on each pure mnemonic line.
    if words.len() == 2 {
        let label = words[0].word;
        let num_ok = label
            .strip_suffix('.')
            .or_else(|| label.strip_suffix(')'))
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
        if num_ok && is_bip39_word(words[1].word) {
            return Some(vec![words[1]]);
        }
    }

    if words.iter().all(|w| is_bip39_word(w.word)) {
        Some(words)
    } else {
        None
    }
}

/// Scans `text` for valid 12/15/18/21/24-word BIP-39 recovery phrases while
/// rejecting ordinary 12-word English prose.
pub(crate) fn scan_bip39_phrases(text: &str) -> Vec<(usize, usize)> {
    let mut matches = Vec::new();

    // Pass 1: Single-line clauses delimited by newlines or punctuation.
    let mut clause_start = 0usize;
    for (idx, ch) in text.char_indices() {
        if ch == '\n' || ch == '\r' || is_clause_delimiter(ch) {
            if clause_start < idx {
                scan_clause_runs(text, clause_start, idx, &mut matches);
            }
            clause_start = idx + ch.len_utf8();
        }
    }
    if clause_start < text.len() {
        scan_clause_runs(text, clause_start, text.len(), &mut matches);
    }

    // Pass 2: Multi-line blocks of pure BIP-39 lines (e.g. 3x4 or 12x1 grids)
    // that were not already captured as single-line 12/24-word mnemonics.
    let mut block_words: Vec<WordSpan<'_>> = Vec::new();
    let mut line_start = 0usize;
    let flush_block = |words: &mut Vec<WordSpan<'_>>, out: &mut Vec<(usize, usize)>| {
        if words.len() >= 12 && validate_mnemonic_tokens(words) {
            if let (Some(first), Some(last)) = (words.first(), words.last()) {
                let (cs, ce) = (first.start, last.end);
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
            if let Some(line_words) = extract_pure_bip39_line(text, line_start, line_end) {
                if !is_valid_mnemonic_length(line_words.len()) {
                    block_words.extend(line_words);
                } else {
                    flush_block(&mut block_words, &mut matches);
                }
            } else {
                flush_block(&mut block_words, &mut matches);
            }
            line_start = idx + 1;
        }
    }
    if line_start <= text.len() {
        if let Some(line_words) = extract_pure_bip39_line(text, line_start, text.len()) {
            if !is_valid_mnemonic_length(line_words.len()) {
                block_words.extend(line_words);
            }
        }
        flush_block(&mut block_words, &mut matches);
    }

    matches
}
