//! `clipaegis-guard` — Zero-cloud Secret Firewall, OS password-manager exclusion
//! filter, Smart Paste redactor, URL tracking cleaner, and Arabic-aware fuzzy
//! search engine for ClipAegis.

mod bip39;
mod detectors;
mod sanitize;
mod search;

use serde::{Deserialize, Serialize};

/// Win32 / OS clipboard format names indicating sensitive or excluded content
/// that must never be persisted to disk.
pub const EXCLUDED_CLIPBOARD_FORMATS: &[&str] = &[
    "ExcludeClipboardContentFromMonitorProcessing",
    "CanIncludeInClipboardHistory",
    "CanUploadToCloudClipboard",
    "Clipboard Viewer Ignore",
];

/// Password-manager and OS credential broker process stems excluded from capture
/// (matched case-insensitively with or without `.exe` or directory path).
pub const EXCLUDED_PROCESS_NAMES: &[&str] = &[
    "bitwarden",
    "1password",
    "keepassxc",
    "keepass",
    "protonpass",
    "dashlane",
    "lastpass",
    "credentialuibroker",
    "enpass",
    "nordpass",
    "roboform",
];

/// Static metadata describing a secret detector rule in [`detector_catalog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorInfo {
    pub id: &'static str,
    pub category: &'static str,
    pub description: &'static str,
}

/// A validated secret span found inside clipboard or prompt text.
///
/// `byte_range` is guaranteed to lie on valid UTF-8 character boundaries,
/// non-overlapping, and sorted in ascending byte order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMatch {
    pub rule_id: String,
    pub category: String,
    pub byte_range: (usize, usize),
    pub masked_preview: String,
}

/// Firewall verdict returned by [`inspect_clipboard_text`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallDecision {
    Allow {
        detected_kind_hint: &'static str,
    },
    BlockSecret {
        matches: Vec<SecretMatch>,
        auto_clear_clipboard: bool,
    },
    BlockExcludedSource {
        reason: String,
    },
}

fn extract_process_basename(process_name_or_path: &str) -> &str {
    let trimmed = process_name_or_path.trim().trim_matches('"');
    trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed).trim()
}

/// Returns `true` if `process_name_or_path` belongs to an excluded password
/// manager or OS credential broker (case-insensitive stem match with or without
/// `.exe` or full executable path).
pub fn is_excluded_process(process_name_or_path: &str) -> bool {
    let base = extract_process_basename(process_name_or_path);
    if base.is_empty() {
        return false;
    }

    let lower = base.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    if EXCLUDED_PROCESS_NAMES.contains(&stem) {
        return true;
    }

    let compact: String = stem
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '_'))
        .collect();
    EXCLUDED_PROCESS_NAMES.contains(&compact.as_str())
}

/// Returns `true` when OS clipboard privacy flags forbid monitoring, history
/// persistence, or cloud sync.
pub fn should_ignore_os_flags(
    exclude_monitor_present: bool,
    can_include_history: Option<bool>,
    can_upload_cloud: Option<bool>,
) -> bool {
    exclude_monitor_present || can_include_history == Some(false) || can_upload_cloud == Some(false)
}

/// Returns the catalog of all built-in validated secret detector rules (65 rules).
pub fn detector_catalog() -> &'static [DetectorInfo] {
    detectors::DETECTOR_CATALOG
}

/// Scans `text` across all built-in secret detectors, returning non-overlapping
/// matches sorted ascending on guaranteed UTF-8 character boundaries.
pub fn scan_secrets(text: &str) -> Vec<SecretMatch> {
    detectors::scan_secrets_impl(text)
}

/// Evaluates OS clipboard privacy flags, source process exclusions, and the
/// 65-rule Secret Firewall before allowing any text into the encrypted vault.
pub fn inspect_clipboard_text(
    text: &str,
    source_process: Option<&str>,
    exclude_monitor_flag: bool,
    can_include_history: Option<bool>,
    can_upload_cloud: Option<bool>,
) -> FirewallDecision {
    if should_ignore_os_flags(exclude_monitor_flag, can_include_history, can_upload_cloud) {
        let mut flags = Vec::new();
        if exclude_monitor_flag {
            flags.push("ExcludeClipboardContentFromMonitorProcessing");
        }
        if can_include_history == Some(false) {
            flags.push("CanIncludeInClipboardHistory=false");
        }
        if can_upload_cloud == Some(false) {
            flags.push("CanUploadToCloudClipboard=false");
        }
        return FirewallDecision::BlockExcludedSource {
            reason: format!("OS clipboard exclusion flag active ({})", flags.join(", ")),
        };
    }

    if let Some(proc_raw) = source_process {
        if is_excluded_process(proc_raw) {
            let base = extract_process_basename(proc_raw);
            return FirewallDecision::BlockExcludedSource {
                reason: format!("Excluded password-manager process: {base}"),
            };
        }
    }

    let matches = scan_secrets(text);
    if !matches.is_empty() {
        return FirewallDecision::BlockSecret {
            matches,
            auto_clear_clipboard: true,
        };
    }

    FirewallDecision::Allow {
        detected_kind_hint: classify_text_kind(text),
    }
}

/// Redacts all detected secret spans (`[REDACTED:<RULE_ID>]` /
/// `:[REDACTED:DB_URI_PASSWORD]@`), scrubs local user directory paths to
/// `[USER]`, strips Trojan-Source BiDi overrides and invisible zero-width
/// markers, and cleans embedded tracking URLs.
pub fn sanitize_and_redact(text: &str) -> String {
    sanitize::sanitize_and_redact_impl(text)
}

/// Cleans HTTP(S) URLs embedded inside `text` by stripping tracking query
/// parameters (`utm_*`, `fbclid`, `gclid`, etc.) and zero-width URL homograph
/// characters while preserving functional query parameters and `#fragment`s.
pub fn clean_tracking_urls(text: &str) -> String {
    sanitize::clean_tracking_urls_impl(text)
}

/// Sanitizes untrusted text for safe multiline UI/CLI display in a single bounded pass,
/// stripping BiDi override/isolate controls (`U+202A..=U+202E`, `U+2066..=U+2069`,
/// `U+200E..=U+200F`, `U+061C`), NUL, C0/C1 controls, and ANSI escape sequences while
/// capping output at `max_chars` characters on valid UTF-8 boundaries.
///
/// Returns `(sanitized_text, was_truncated)`.
pub fn sanitize_for_display(text: &str, max_chars: usize) -> (String, bool) {
    sanitize::sanitize_for_display_impl(text, max_chars)
}

/// Sanitizes untrusted text into a single-line UI preview, source-app label, or badge
/// bounded strictly to `max_chars` characters (`+ "..."` if truncated), stripping BiDi
/// spoofing controls, NUL, C0/C1 control codes, and ANSI escape sequences.
pub fn sanitize_single_line_display(text: &str, max_chars: usize) -> String {
    sanitize::sanitize_single_line_display_impl(text, max_chars)
}

/// Classifies clipboard text into `"link"`, `"code"`, or `"text"`.
pub fn classify_text_kind(text: &str) -> &'static str {
    search::classify_text_kind_impl(text)
}

/// Normalizes Latin and Arabic text for search (Unicode lowercase, unifies
/// Arabic Alef/Teh-Marbuta/Yeh/Hamza variants, converts Arabic-Indic and
/// Extended Arabic-Indic digits to ASCII `0..9`, strips tatweel and tashkeel,
/// and collapses whitespace).
pub fn normalize_for_search(input: &str) -> String {
    search::normalize_for_search_impl(input)
}

/// Computes a search relevance score for `query` against `candidate`, returning
/// `Some(1000)` for empty queries, ranking exact/prefix/substring > word-prefix
/// > all-tokens-present > compact character-subsequence fuzzy match, or `None`.
pub fn search_score(query: &str, candidate: &str) -> Option<i64> {
    search::search_score_impl(query, candidate)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn join_parts(parts: &[&str]) -> String {
        parts.concat()
    }

    fn build_all_positive_vectors() -> Vec<(&'static str, String)> {
        let b64_hdr = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
        let b64_pay = "eyJzdWIiOiJ1c2VyXzQyIiwicm9sZSI6ImFkbWluIn0";
        let b64_sig = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

        vec![
            // 1-12: AI & LLM
            (
                "OPENAI_PROJECT_KEY",
                join_parts(&["sk", "-proj-", "A9xK2mP7qR4tV8wZ1b", "N5cM3jH6gF0dS2L8pQ"]),
            ),
            (
                "OPENAI_API_KEY",
                join_parts(&[
                    "sk",
                    "-",
                    "aBcDeFgHiJkLmNoPqRsT",
                    "T3BlbkFJ",
                    "uVwXyZ0123456789abcd",
                ]),
            ),
            (
                "ANTHROPIC_API_KEY",
                join_parts(&[
                    "sk",
                    "-ant-api03-",
                    "K8mP2vX9qL4nR7tY1w",
                    "Z5bC3jF6hG0dS8aE2u",
                ]),
            ),
            (
                "GOOGLE_GEMINI_API_KEY",
                join_parts(&["AIza", "SyD9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L"]),
            ),
            (
                "HUGGINGFACE_TOKEN",
                join_parts(&["hf_", "AbCdEfGhIjKlMnOpQrStUvWxYz01234567"]),
            ),
            (
                "OPENROUTER_API_KEY",
                join_parts(&["sk-or-v1-", "9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e"]),
            ),
            (
                "GROQ_API_KEY",
                join_parts(&["gsk_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0"]),
            ),
            (
                "PERPLEXITY_API_KEY",
                join_parts(&["pplx-", "z9Y8x7W6v5U4t3S2r1Q0p9O8n7M6l5K4j3I2"]),
            ),
            (
                "REPLICATE_API_TOKEN",
                join_parts(&["r8_", "MnOpQrStUvWxYz0123456789AbCdEfGhIj"]),
            ),
            (
                "FIREWORKS_API_KEY",
                join_parts(&["fw_", "3Km9Pq2Rt7Vw4Xz8Bn1Cm5Jh6Gf0Ds"]),
            ),
            (
                "TOGETHER_API_KEY",
                join_parts(&["tgp_v1_", "Lm9Pq2Rt7Vw4Xz8Bn1Cm5Jh6Gf0Ds2Kp"]),
            ),
            (
                "MISTRAL_API_KEY",
                join_parts(&[
                    "MISTRAL",
                    "_API_KEY=",
                    "ms7X9kP2mQ4rT8vW",
                    "1zB5nC3jH6gF0dS2",
                ]),
            ),
            // 13-24: Git & Package Registries
            (
                "GITHUB_PAT_CLASSIC",
                join_parts(&["ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"]),
            ),
            (
                "GITHUB_PAT_FINE_GRAINED",
                join_parts(&[
                    "github_pat_",
                    "11ABCDEFG0123456789abc_Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2H1g",
                ]),
            ),
            (
                "GITHUB_OAUTH_TOKEN",
                join_parts(&["gho_", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"]),
            ),
            (
                "GITHUB_USER_TO_SERVER_TOKEN",
                join_parts(&["ghu_", "Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6J7k8"]),
            ),
            (
                "GITHUB_APP_INSTALLATION_TOKEN",
                join_parts(&["ghs_", "L0k9J8h7G6f5D4s3A2p1O0i9U8y7T6r5E4w3"]),
            ),
            (
                "GITHUB_REFRESH_TOKEN",
                join_parts(&["ghr_", "M1n2B3v4C5x6Z7a8S9d0F1g2H3j4K5l6P7o8I9u0Y1t2"]),
            ),
            (
                "GITLAB_PAT",
                join_parts(&["glpat-", "xK9mP2qR7tV4wZ8bN1cM5jH6"]),
            ),
            (
                "NPM_ACCESS_TOKEN",
                join_parts(&["npm_", "0123456789abcdefABCDEF0123456789abcd"]),
            ),
            (
                "PYPI_API_TOKEN",
                join_parts(&["pypi-", "AgEIcHlwaS5vcmcCJGNhYmMxMjM0LTU2NzgtOTBhYi1jZGVm"]),
            ),
            (
                "CRATES_IO_TOKEN",
                join_parts(&["cio", "AbCdEfGhIjKlMnOpQrStUvWxYz01234567"]),
            ),
            (
                "DOCKER_HUB_PAT",
                join_parts(&["dckr_pat_", "A9xK2mP7qR4tV8wZ1bN5cM3jH6gF"]),
            ),
            (
                "NUGET_API_KEY",
                join_parts(&["oy2", "abcdef0123456789abcdef0123456789abcdef01234"]),
            ),
            // 25-39: Cloud & Infra
            (
                "AWS_ACCESS_KEY_ID",
                join_parts(&["AKIA", "IOSFODNN7REALKEY"]),
            ),
            (
                "AWS_TEMP_SESSION_KEY",
                join_parts(&["ASIA", "J2K3L4M5N6P7Q8R9"]),
            ),
            (
                "AWS_SECRET_ACCESS_KEY",
                join_parts(&[
                    "aws_secret",
                    "_access_key = \"",
                    "wJalrXUtnFEMI/K7MDENG/",
                    "bPxRfiCYz9KmN2pQ4R",
                    "\"",
                ]),
            ),
            (
                "GCP_OAUTH_TOKEN",
                join_parts(&["ya29.", "a0AfH6SMBx9K2mP7qR4tV8wZ1bN5cM3jH6gF0dS2"]),
            ),
            (
                "GCP_SERVICE_ACCOUNT_KEY",
                join_parts(&[
                    "{\"type\":\"service_account\",\"private_key\":\"-----BEGIN ",
                    "PRIVATE KEY-----\\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgw\\n-----END ",
                    "PRIVATE KEY-----\\n\"}",
                ]),
            ),
            (
                "AZURE_SAS_TOKEN",
                join_parts(&[
                    "sv=2024-11-04&ss=bfqt&srt=sco&sp=rwdlacupiytfx&sig=",
                    "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789%2B%3D",
                ]),
            ),
            (
                "AZURE_CONNECTION_STRING",
                join_parts(&[
                    "DefaultEndpointsProtocol=https;AccountName=prodstore;AccountKey=",
                    "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrSt==",
                ]),
            ),
            (
                "CLOUDFLARE_API_TOKEN",
                join_parts(&[
                    "CLOUDFLARE",
                    "_API_TOKEN=",
                    "Cf9xK2mP7qR4tV8wZ1bN",
                    "5cM3jH6gF0dS2L8pQ4rT",
                ]),
            ),
            (
                "DIGITALOCEAN_PAT",
                join_parts(&[
                    "dop_v1_",
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                ]),
            ),
            (
                "DIGITALOCEAN_OAUTH_TOKEN",
                join_parts(&[
                    "doo_v1_",
                    "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                ]),
            ),
            (
                "SUPABASE_ACCESS_TOKEN",
                join_parts(&["sbp_", "0123456789abcdef0123456789abcdef01234567"]),
            ),
            (
                "HASHICORP_VAULT_TOKEN",
                join_parts(&["hvs.", "CAESIJ9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8p"]),
            ),
            (
                "DATABRICKS_PAT",
                join_parts(&["dapi", "0123456789abcdef0123456789abcdef-2"]),
            ),
            (
                "GRAFANA_SERVICE_ACCOUNT_TOKEN",
                join_parts(&["glsa_", "A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2_9a8b"]),
            ),
            (
                "VERCEL_NETLIFY_TOKEN",
                join_parts(&["nfp_", "A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"]),
            ),
            // 40-56: Payments & SaaS
            (
                "STRIPE_LIVE_SECRET_KEY",
                join_parts(&["sk", "_live_", "51H9xK2mP7qR4tV8", "wZ1bN5cM3jH6gF0dS2"]),
            ),
            (
                "STRIPE_RESTRICTED_KEY",
                join_parts(&["rk", "_live_", "51H9xK2mP7qR4tV8", "wZ1bN5cM3jH6gF0dS2"]),
            ),
            (
                "STRIPE_WEBHOOK_SECRET",
                join_parts(&["whsec_", "0123456789abcdefABCDEF0123456789abcdef"]),
            ),
            (
                "SHOPIFY_ACCESS_TOKEN",
                join_parts(&["shpat_", "0123456789abcdef0123456789abcdef"]),
            ),
            (
                "SLACK_BOT_TOKEN",
                join_parts(&["xoxb-", "123456789012-987654321098-AbCdEfGhIjKlMnOpQrStUvWx"]),
            ),
            (
                "SLACK_USER_TOKEN",
                join_parts(&["xoxp-", "123456789012-987654321098-112233445566-abcdef0123456789"]),
            ),
            (
                "SLACK_APP_TOKEN",
                join_parts(&["xapp-", "1-A0123456789-1234567890123-abcdef0123456789abcdef0123456789"]),
            ),
            (
                "SLACK_WEBHOOK_URL",
                join_parts(&[
                    "https://hooks.slack.com/services/",
                    "T12345678/B87654321/aBcDeFgHiJkLmNoPqRsTuVwX",
                ]),
            ),
            (
                "DISCORD_BOT_TOKEN",
                join_parts(&["MTIzNDU2Nzg5MDEyMzQ1Njc4OQ", ".G1a2B3.", "c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0"]),
            ),
            (
                "DISCORD_WEBHOOK_URL",
                join_parts(&[
                    "https://discord.com/api/webhooks/",
                    "123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdEfGhIjKlMn",
                ]),
            ),
            (
                "TELEGRAM_BOT_TOKEN",
                join_parts(&["1234567890:AA", "H9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L"]),
            ),
            (
                "SENDGRID_API_KEY",
                join_parts(&[
                    "SG.",
                    "A9xK2mP7qR4tV8wZ1bN5cM.",
                    "3jH6gF0dS2L8pQ4rT7vW1zB5nC9mK2pQ6rT8vW0",
                ]),
            ),
            (
                "TWILIO_API_KEY",
                join_parts(&["SK", "0123456789abcdef0123456789abcdef"]),
            ),
            (
                "MAILGUN_API_KEY",
                join_parts(&["key-", "0123456789abcdef0123456789abcdef"]),
            ),
            (
                "POSTMAN_API_KEY",
                join_parts(&[
                    "PMAK-",
                    "0123456789abcdef01234567-0123456789abcdef0123456789abcdef01",
                ]),
            ),
            (
                "LINEAR_API_KEY",
                join_parts(&["lin_api_", "A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"]),
            ),
            (
                "NOTION_API_TOKEN",
                join_parts(&["ntn_", "0123456789012345678901234567890123456789abcd"]),
            ),
            // 57-64: Crypto, Auth & PII
            (
                "JWT_TOKEN",
                format!("{b64_hdr}.{b64_pay}.{b64_sig}"),
            ),
            (
                "PEM_PRIVATE_KEY",
                join_parts(&[
                    "-----BEGIN EC ",
                    "PRIVATE KEY-----\nMHcCAQEEIJKLMN0123456789abcdefABCDEF==\n-----END EC ",
                    "PRIVATE KEY-----",
                ]),
            ),
            (
                "SSH_PUTTY_PRIVATE_KEY",
                join_parts(&[
                    "-----BEGIN OPENSSH ",
                    "PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAA=\n-----END OPENSSH ",
                    "PRIVATE KEY-----",
                ]),
            ),
            (
                "DB_URI_CREDENTIALS",
                join_parts(&["postgres://dbadmin:", "Sup3rS3cr3tP4ss!", "@db.internal:5432/core"]),
            ),
            (
                "URL_BASIC_AUTH_CREDENTIALS",
                join_parts(&[
                    "https://deploy:",
                    "Hunter2-Prod99",
                    "@registry.internal/v2/app/manifests/latest",
                ]),
            ),
            (
                "AUTH_BEARER_BASIC_HEADER",
                join_parts(&["Authorization: Bearer ", "opaqueSessionCred_9876543210abcdef"]),
            ),
            (
                "BIP39_SEED_PHRASE",
                "abandon ability able about above absent absorb abstract absurd abuse access accident"
                    .to_string(),
            ),
            (
                "CREDIT_CARD_LUHN",
                join_parts(&["4532-0151-", "1283-0366"]),
            ),
            ("OTP_6DIGIT", "482-910".to_string()),
        ]
    }

    #[test]
    fn catalog_exposes_65_distinct_rules() {
        let catalog = detector_catalog();
        assert!(
            catalog.len() >= 42,
            "expected >= 42 rules, got {}",
            catalog.len()
        );
        assert_eq!(catalog.len(), 65);

        let ids: BTreeSet<&str> = catalog.iter().map(|d| d.id).collect();
        assert_eq!(ids.len(), catalog.len(), "duplicate rule IDs in catalog");
        for item in catalog {
            assert!(!item.id.is_empty());
            assert!(!item.category.is_empty());
            assert!(!item.description.is_empty());
        }
    }

    #[test]
    fn all_65_positive_secret_rules_match_and_redact_to_fixpoint() {
        let vectors = build_all_positive_vectors();
        assert_eq!(vectors.len(), 65);

        for (expected_rule, sample) in &vectors {
            let hits = scan_secrets(sample);
            assert!(
                !hits.is_empty(),
                "expected rule {expected_rule} to match sample, got 0 matches"
            );
            assert!(
                hits.iter().any(|m| m.rule_id == *expected_rule),
                "expected rule {expected_rule}, got {:?}",
                hits
            );
            for m in &hits {
                assert!(sample.is_char_boundary(m.byte_range.0));
                assert!(sample.is_char_boundary(m.byte_range.1));
                assert!(m.byte_range.0 < m.byte_range.1);
                assert!(
                    scan_secrets(&m.masked_preview).is_empty(),
                    "masked preview {} leaked secret for {}",
                    m.masked_preview,
                    expected_rule
                );
            }

            let redacted = sanitize_and_redact(sample);
            assert!(
                scan_secrets(&redacted).is_empty(),
                "post-redaction residual secret on {expected_rule}: {redacted}"
            );
            assert_eq!(
                sanitize_and_redact(&redacted),
                redacted,
                "sanitize_and_redact must be idempotent for {expected_rule}"
            );
        }
    }

    #[test]
    fn benign_developer_inputs_produce_zero_false_positives() {
        let benign_samples: Vec<String> = vec![
            "fn encrypt_payload(data: &[u8]) -> Result<Vec<u8>, VaultError> { Ok(data.to_vec()) }"
                .to_string(),
            "SELECT id, created_at FROM audit_logs WHERE status = 'ok' ORDER BY id DESC;"
                .to_string(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            "550e8400-e29b-41d4-a716-446655440000".to_string(),
            "The quick brown fox jumps over the lazy dog every single morning".to_string(),
            "Please remember to update the Rust compiler toolchain before running unit tests"
                .to_string(),
            "you can just make this work good when you have time now".to_string(),
            "4532-0151-1283-0367".to_string(), // Bad Luhn digit!
            "1766303238000123".to_string(),    // 16-digit timestamp, invalid IIN/Luhn
            "postgres://localhost:5432/clipaegis_dev".to_string(),
            "postgres://devuser:password@localhost:5432/clipaegis_dev".to_string(),
            "postgres://admin:[REDACTED:DB_URI_PASSWORD]@db.internal:5432/prod".to_string(),
            "https://registry.internal:8080/@org/package".to_string(),
            "https://user:password@example.com/demo".to_string(),
            "https://deploy:[REDACTED:URL_PASSWORD]@registry.internal/v2/app".to_string(),
            join_parts(&["pk", "_test_", "51H9xK2mP7qR4tV8", "wZ1bN5cM3jH6gF0dS2"]),
            join_parts(&["sk", "_test_", "51H9xK2mP7qR4tV8", "wZ1bN5cM3jH6gF0dS2"]),
            join_parts(&["AKIA", "IOSFODNN7", "EXAMPLE"]),
            join_parts(&[
                "aws_secret",
                "_access_key = ",
                "wJalrXUtnFEMI/K7MDENG/",
                "bPxRfiCYEXAMPLEKEY",
            ]),
            "eyJnotValidJsonHeader.payloadSegment12345.signatureSegment67890".to_string(),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl dev@box"
                .to_string(),
            "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----"
                .to_string(),
            "let error_code = 100200; let bg_color = \"#111927\"; let date = \"2026-12-21\";"
                .to_string(),
            "OPENAI_API_KEY=your_api_key_here\nAuthorization: Bearer <token>".to_string(),
            "إعدادات الأمان والمحفظة المشفرة محلياً عبر DPAPI و AES-256-GCM بدون سحابة"
                .to_string(),
        ];

        for sample in &benign_samples {
            let hits = scan_secrets(sample);
            assert!(
                hits.is_empty(),
                "false positive {:?} on benign input: {sample}",
                hits
            );
        }
    }

    #[test]
    fn bip39_24_word_and_multiline_mnemonics_detected() {
        let seed_24 = [
            "abandon abandon abandon abandon abandon abandon",
            "abandon abandon abandon abandon abandon abandon",
            "abandon abandon abandon abandon abandon abandon",
            "abandon abandon abandon abandon abandon art",
        ]
        .join("\n");
        let hits = scan_secrets(&seed_24);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "BIP39_SEED_PHRASE");
    }

    #[test]
    fn contextual_otp_english_and_arabic() {
        let en = "Your 2FA verification code is 839 201. Do not share it.";
        let hits_en = scan_secrets(en);
        assert_eq!(hits_en.len(), 1);
        assert_eq!(hits_en[0].rule_id, "OTP_6DIGIT");
        assert_eq!(
            &en[hits_en[0].byte_range.0..hits_en[0].byte_range.1],
            "839 201"
        );

        let ar = "رمز التحقق هو 739-104 للدخول إلى الحساب";
        let hits_ar = scan_secrets(ar);
        assert_eq!(hits_ar.len(), 1);
        assert_eq!(hits_ar[0].rule_id, "OTP_6DIGIT");
        assert_eq!(
            &ar[hits_ar[0].byte_range.0..hits_ar[0].byte_range.1],
            "739-104"
        );
    }

    #[test]
    fn os_flags_and_password_manager_process_exclusions() {
        assert_eq!(EXCLUDED_CLIPBOARD_FORMATS.len(), 4);
        assert!(should_ignore_os_flags(true, None, None));
        assert!(should_ignore_os_flags(false, Some(false), Some(true)));
        assert!(should_ignore_os_flags(false, Some(true), Some(false)));
        assert!(!should_ignore_os_flags(false, Some(true), Some(true)));
        assert!(!should_ignore_os_flags(false, None, None));

        for excluded in [
            "Bitwarden.exe",
            r"C:\Program Files\1Password\app\8\1Password.exe",
            "/usr/bin/keepassxc",
            "KeePass.exe",
            "ProtonPass.exe",
            "Proton Pass.exe",
            "Dashlane.exe",
            "LastPass",
            r"C:\Windows\System32\CredentialUIBroker.exe",
            "Enpass.exe",
            "NordPass.exe",
            "RoboForm.exe",
        ] {
            assert!(is_excluded_process(excluded), "must exclude {excluded}");
        }

        for allowed in [
            "Code.exe",
            "WindowsTerminal.exe",
            "notepad.exe",
            "chrome.exe",
            "",
        ] {
            assert!(!is_excluded_process(allowed), "must allow {allowed}");
        }

        let verdict_proc = inspect_clipboard_text(
            "ordinary text",
            Some(r"C:\Program Files\Bitwarden\Bitwarden.exe"),
            false,
            None,
            None,
        );
        assert!(matches!(
            verdict_proc,
            FirewallDecision::BlockExcludedSource { .. }
        ));

        let verdict_flag =
            inspect_clipboard_text("ordinary text", Some("Code.exe"), false, Some(false), None);
        assert!(matches!(
            verdict_flag,
            FirewallDecision::BlockExcludedSource { .. }
        ));
    }

    #[test]
    fn utf8_arabic_emoji_slicing_and_trojan_bidi_sanitization() {
        let key = join_parts(&["sk", "-proj-", "A9xK2mP7qR4tV8wZ1b", "N5cM3jH6gF0dS2L8pQ"]);
        let mixed = format!(
            "مرحباً 👨‍👩‍👧‍👦 مفتاح الاختبار: \u{202E}{key}\u{202C}\u{200B} في المسار C:\\Users\\alice\\مشروع\\ملف.rs 🚀"
        );

        let matches = scan_secrets(&mixed);
        assert_eq!(matches.len(), 1);
        assert!(mixed.is_char_boundary(matches[0].byte_range.0));
        assert!(mixed.is_char_boundary(matches[0].byte_range.1));

        let scrubbed = sanitize_and_redact(&mixed);
        assert!(scrubbed.contains("[REDACTED:OPENAI_PROJECT_KEY]"));
        assert!(scrubbed.contains(r"C:\Users\[USER]\مشروع\ملف.rs"));
        assert!(!scrubbed.contains("alice"));
        assert!(!scrubbed.contains('\u{202E}'));
        assert!(!scrubbed.contains('\u{202C}'));
        assert!(!scrubbed.contains('\u{200B}'));
        // Family ZWJ emoji in surrounding prose remains intact.
        assert!(scrubbed.contains("👨‍👩‍👧‍👦"));
        assert!(scan_secrets(&scrubbed).is_empty());

        // Zero-width / BiDi smuggling inside a token must still be caught by scan_secrets.
        let smuggled = join_parts(&[
            "Token: sk",
            "-proj-\u{200B}A9xK2m\u{202E}",
            "P7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ end",
        ]);
        let smuggled_hits = scan_secrets(&smuggled);
        assert_eq!(smuggled_hits.len(), 1);
        assert_eq!(smuggled_hits[0].rule_id, "OPENAI_PROJECT_KEY");
        assert!(smuggled.is_char_boundary(smuggled_hits[0].byte_range.0));
        assert!(smuggled.is_char_boundary(smuggled_hits[0].byte_range.1));
    }

    #[test]
    fn url_tracking_and_homograph_cleaner() {
        let dirty = "Check https://ex\u{200B}ample.com/docs?utm_source=twitter&id=42&fbclid=IwAR99&gclid=abc#install.";
        let cleaned = clean_tracking_urls(dirty);
        assert_eq!(cleaned, "Check https://example.com/docs?id=42#install.");

        let all_stripped = "https://clipaegis.dev/launch?utm_medium=social&mc_eid=123&mkt_tok=xyz";
        assert_eq!(
            clean_tracking_urls(all_stripped),
            "https://clipaegis.dev/launch"
        );
    }

    #[test]
    fn user_directory_path_anonymization_across_platforms_spaces_wsl_and_json() {
        let input = [
            r"Win: C:\Users\alice\projects\api",
            r"WinSpace: C:\Users\John Smith\Documents\spec.md",
            r"UNC: \\?\C:\Users\bob\vault\data",
            r"UNCSpace: \\?\C:\Users\Jane Doe\AppData\Local\cache",
            "Fwd: C:/Users/charlie/Desktop/notes.md",
            "FwdSpace: C:/Users/John Smith/Desktop/notes.md",
            "Mac: /Users/dana/.config/app.toml",
            "MacSpace: /Users/Mary Jane/.ssh/config",
            "Linux: /home/devuser/.ssh/known_hosts",
            "LinuxSpace: /home/John Smith/workspace/build.sh",
            "WSL: /mnt/c/Users/John Smith/projects/clipaegis",
            "WSLSingle: /mnt/d/Users/kareem/notes.txt",
            r#"Json: {"path":"C:\\Users\\alex\\repo\\main.rs","spaced":"C:\\Users\\John Smith\\Documents\\a.rs","url":"https://site.com/home/news"}"#,
        ]
        .join("\n");

        let scrubbed = sanitize_and_redact(&input);
        assert!(scrubbed.contains(r"Win: C:\Users\[USER]\projects\api"));
        assert!(scrubbed.contains(r"WinSpace: C:\Users\[USER]\Documents\spec.md"));
        assert!(scrubbed.contains(r"UNC: \\?\C:\Users\[USER]\vault\data"));
        assert!(scrubbed.contains(r"UNCSpace: \\?\C:\Users\[USER]\AppData\Local\cache"));
        assert!(scrubbed.contains("Fwd: C:/Users/[USER]/Desktop/notes.md"));
        assert!(scrubbed.contains("FwdSpace: C:/Users/[USER]/Desktop/notes.md"));
        assert!(scrubbed.contains("Mac: /Users/[USER]/.config/app.toml"));
        assert!(scrubbed.contains("MacSpace: /Users/[USER]/.ssh/config"));
        assert!(scrubbed.contains("Linux: /home/[USER]/.ssh/known_hosts"));
        assert!(scrubbed.contains("LinuxSpace: /home/[USER]/workspace/build.sh"));
        assert!(scrubbed.contains("WSL: /mnt/c/Users/[USER]/projects/clipaegis"));
        assert!(scrubbed.contains("WSLSingle: /mnt/d/Users/[USER]/notes.txt"));
        assert!(scrubbed.contains(r#""path":"C:\\Users\\[USER]\\repo\\main.rs""#));
        assert!(scrubbed.contains(r#""spaced":"C:\\Users\\[USER]\\Documents\\a.rs""#));
        // Must NOT corrupt `/home/` inside an HTTP URL!
        assert!(scrubbed.contains("https://site.com/home/news"));
        for leaked in [
            "alice", "bob", "charlie", "dana", "devuser", "alex", "John", "Smith", "Jane", "Doe",
            "Mary", "kareem",
        ] {
            assert!(
                !scrubbed.contains(leaked),
                "leaked username {leaked}: {scrubbed}"
            );
        }
    }

    #[test]
    fn spaced_usernames_without_trailing_separator_and_long_single_tokens_scrubbed() {
        // R2-1: Spaced profile paths without trailing slash (EOL, CRLF, EOF, JSON quotes, delimiters).
        assert_eq!(
            sanitize_and_redact(r"USERPROFILE=C:\Users\John Smith"),
            r"USERPROFILE=C:\Users\[USER]"
        );
        assert_eq!(
            sanitize_and_redact(r"Access denied: C:\Users\John Smith"),
            r"Access denied: C:\Users\[USER]"
        );
        assert_eq!(
            sanitize_and_redact(r#""C:\\Users\\John Smith""#),
            r#""C:\\Users\\[USER]""#
        );
        assert_eq!(
            sanitize_and_redact("home=/home/John Smith\r\nfwd=\"C:/Users/Jane Doe\"; (mac='/Users/Mary Jane'), wsl=/mnt/c/Users/John Smith"),
            "home=/home/[USER]\r\nfwd=\"C:/Users/[USER]\"; (mac='/Users/[USER]'), wsl=/mnt/c/Users/[USER]"
        );
        assert_eq!(
            sanitize_and_redact("/home/John Smith,/home/Jane Doe;/mnt/c/Users/Mary Jane"),
            "/home/[USER],/home/[USER];/mnt/c/Users/[USER]"
        );
        // Prose conjunction guard must keep trailing prose intact while scrubbing username.
        assert_eq!(
            sanitize_and_redact(r"Saved in C:\Users\alex for backup"),
            r"Saved in C:\Users\[USER] for backup"
        );

        // R2-2: Single-token username longer than 64 chars must still fail closed (scrubbed).
        let long_user = "u".repeat(80);
        let long_path = format!(r"C:\Users\{long_user}\secrets.txt and /home/{long_user}");
        let scrubbed_long = sanitize_and_redact(&long_path);
        assert_eq!(
            scrubbed_long,
            r"C:\Users\[USER]\secrets.txt and /home/[USER]"
        );
        assert!(!scrubbed_long.contains(&long_user));
    }

    #[test]
    fn url_basic_auth_and_db_uri_password_masking_preserves_host_and_passes_rescan() {
        let raw_db = join_parts(&[
            "DB_URL=postgres://service_user:",
            "MyProdDbPass99!",
            "@db.prod.local:5432/orders",
        ]);
        let scrubbed_db = sanitize_and_redact(&raw_db);
        assert_eq!(
            scrubbed_db,
            "DB_URL=postgres://service_user:[REDACTED:DB_URI_PASSWORD]@db.prod.local:5432/orders"
        );
        assert!(scan_secrets(&scrubbed_db).is_empty());

        let raw_url = join_parts(&[
            "REG=https://deploy:",
            "Hunter2-Prod",
            "@registry.internal/v2/pkg?utm_source=ci&tag=v1",
        ]);
        let scrubbed_url = sanitize_and_redact(&raw_url);
        assert_eq!(
            scrubbed_url,
            "REG=https://deploy:[REDACTED:URL_PASSWORD]@registry.internal/v2/pkg?tag=v1"
        );
        assert!(scan_secrets(&scrubbed_url).is_empty());

        let ftp_and_ssh = join_parts(&[
            "ftp://u:",
            "FtpPass987!",
            "@files.internal/a.zip and ssh://gitadmin:",
            "SshPass654!",
            "@git.internal:2222/repo.git",
        ]);
        let scrubbed_both = sanitize_and_redact(&ftp_and_ssh);
        assert_eq!(
            scrubbed_both,
            "ftp://u:[REDACTED:URL_PASSWORD]@files.internal/a.zip and ssh://gitadmin:[REDACTED:URL_PASSWORD]@git.internal:2222/repo.git"
        );
        assert!(scan_secrets(&scrubbed_both).is_empty());
    }

    #[test]
    fn arabic_normalization_and_search_ranking() {
        let norm_a = normalize_for_search("إِعْدَادَاتُ   الْأَمَانِ   وَالْمَحْفَظَةُ");
        let norm_b = normalize_for_search("اعدادات الامان والمحفظه");
        assert_eq!(norm_a, norm_b);

        assert_eq!(
            normalize_for_search("مَسْؤُولٌ عَلَى البِيئَةِ ـ آمن"),
            "مسوول علي البييه امن"
        );

        assert_eq!(search_score("   ", "anything"), Some(1000));

        let s_exact = search_score("اعدادات الامان", "إعدادات الأمان").unwrap();
        let s_prefix = search_score("اعدادات الامان", "إعدادات الأمان المتقدمة").unwrap();
        let s_sub = search_score("اعدادات الامان", "لوحة إعدادات الأمان المتقدمة").unwrap();
        let s_wprefix = search_score("sec fire", "the secret firewall engine").unwrap();
        let s_tokens = search_score("firewall secret", "the secret firewall engine").unwrap();
        let s_fuzzy = search_score("cagrd", "clipaegis-guard").unwrap();

        assert!(s_exact > s_prefix);
        assert!(s_prefix > s_sub);
        assert!(s_sub > s_wprefix);
        assert!(s_wprefix > s_tokens);
        assert!(s_tokens > s_fuzzy);

        // Scattered noise in long text must NOT fuzzy-match.
        let long_noise = "Remember to check all documentation files before packaging any release artifacts for distribution";
        assert_eq!(search_score("zqxw", long_noise), None);
        assert_eq!(search_score("rdfd", long_noise), None);
    }

    #[test]
    fn text_kind_classification() {
        assert_eq!(
            classify_text_kind("  https://github.com/byahmadammar/clipaegis  "),
            "link"
        );
        assert_eq!(
            classify_text_kind("pub fn open_vault() -> Result<(), Error> {\n    Ok(())\n}"),
            "code"
        );
        assert_eq!(
            classify_text_kind("{\"id\": 1, \"status\": \"encrypted\"}"),
            "code"
        );
        assert_eq!(
            classify_text_kind("Meeting notes for Monday release review with the design team."),
            "text"
        );
    }

    #[test]
    fn sorted_binary_search_tables_invariant() {
        assert!(
            sanitize::TRACKING_PARAM_NAMES
                .windows(2)
                .all(|w| w[0] < w[1]),
            "TRACKING_PARAM_NAMES must stay strictly sorted for binary_search"
        );
        assert!(
            bip39::PROSE_GRAMMAR_WORDS.windows(2).all(|w| w[0] < w[1]),
            "PROSE_GRAMMAR_WORDS must stay strictly sorted for binary_search"
        );
        assert!(
            bip39::CONTEXT_PREFIX_WORDS.windows(2).all(|w| w[0] < w[1]),
            "CONTEXT_PREFIX_WORDS must stay strictly sorted for binary_search"
        );
        assert!(
            bip39::wordlist().windows(2).all(|w| w[0] < w[1]),
            "bip39 wordlist must stay strictly sorted for binary_search"
        );
    }

    #[test]
    fn closes_truncation_leaks_and_format_bypasses_in_secret_firewall() {
        // 1. Long AWS STS session token (>300 chars) must NOT leak tail bytes
        let long_sts = "IQoJb3JpZ2luX2VjE".repeat(25);
        let aws_sess = format!("AWS_SESSION_TOKEN=\"{long_sts}\"");
        let aws_redacted = sanitize_and_redact(&aws_sess);
        assert!(
            !aws_redacted.contains(&long_sts[120..160]),
            "AWS session token tail leaked: {aws_redacted}"
        );
        assert!(scan_secrets(&aws_redacted).is_empty());

        // 2. Long GCP OAuth (>250 chars), PyPI (>230 chars), Vault batch (>220 chars), Grafana Cloud (>200 chars)
        let long_gcp = format!("ya29.{}", "a0AfH6SMBx9K2mP7qR4tV8wZ1".repeat(12));
        let long_pypi = format!("pypi-{}", "AgEIcHlwaS5vcmcCJGNhYmMx".repeat(11));
        let long_vault = format!("hvb.{}", "AAAAAQK9xK2mP7qR4tV8wZ1bN".repeat(10));
        let long_grafana = format!("glc_{}", "eyJvIjoiMTIzNDUiLCJuIjoia".repeat(10));
        for (name, sample) in [
            ("gcp", long_gcp),
            ("pypi", long_pypi),
            ("vault", long_vault),
            ("grafana", long_grafana),
        ] {
            let hits = scan_secrets(&sample);
            assert!(!hits.is_empty(), "long {name} token bypassed firewall");
            let redacted = sanitize_and_redact(&sample);
            assert!(
                scan_secrets(&redacted).is_empty()
                    && !redacted.contains(&sample[sample.len() - 16..]),
                "long {name} token leaked tail: {redacted}"
            );
        }

        // 3. Trailing hyphen on base64url tokens (glpat, sk-proj, JWT, Discord bot)
        let trailing_dash_glpat = format!(
            "token {} end",
            join_parts(&["glpat-", "1234567890123456789-"])
        );
        assert_eq!(scan_secrets(&trailing_dash_glpat).len(), 1);
        let trailing_dash_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQyIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5-";
        let jwt_hits = scan_secrets(trailing_dash_jwt);
        assert_eq!(jwt_hits.len(), 1);
        assert_eq!(jwt_hits[0].byte_range, (0, trailing_dash_jwt.len()));

        // 4. 5-segment JWE (header.encrypted_key.iv.ciphertext.tag) must redact ALL 5 segments
        let jwe = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..Z0hJSkxNTk9Q.U2VjcmV0UGF5bG9hZENpcGhlcnRleHQ.VGFnMTIzNDU2Nzg5MA";
        let jwe_hits = scan_secrets(jwe);
        assert_eq!(jwe_hits.len(), 1);
        assert_eq!(jwe_hits[0].rule_id, "JWT_TOKEN");
        assert_eq!(jwe_hits[0].byte_range, (0, jwe.len()));
        assert!(!sanitize_and_redact(jwe).contains("U2VjcmV0UGF5bG9hZENpcGhlcnRleHQ"));

        // 5. GPG/PGP `PRIVATE KEY BLOCK` with `Comment: example.com`
        let pgp_key = [
            ["-----BEGIN ", "PGP PRIVATE KEY BLOCK-----"].concat(),
            "Comment: release-signing@example.com".to_string(),
            "lQOYBGX9exampleBodyData0123456789ABCDEF==".to_string(),
            ["-----END ", "PGP PRIVATE KEY BLOCK-----"].concat(),
        ]
        .join("\n");
        let pgp_hits = scan_secrets(&pgp_key);
        assert_eq!(pgp_hits.len(), 1);
        assert_eq!(pgp_hits[0].rule_id, "PEM_PRIVATE_KEY");
        assert!(scan_secrets(&sanitize_and_redact(&pgp_key)).is_empty());

        // 6. Full 46-line RSA-4096 PuTTY `.ppk` with `Comment: example-prod`
        let mut ppk_lines = vec![
            "PuTTY-User-Key-File-3: ssh-rsa".to_string(),
            "Encryption: none".to_string(),
            "Comment: prod-example-server".to_string(),
            "Public-Lines: 6".to_string(),
        ];
        for i in 0..6 {
            ppk_lines.push(format!(
                "AAAAB3NzaC1yc2EAAAADAQABAAACAQC{i:02}abcdef0123456789"
            ));
        }
        ppk_lines.push("Private-Lines: 32".to_string());
        for i in 0..32 {
            ppk_lines.push(format!(
                "PRIVATEKEYLINE{i:02}ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
            ));
        }
        ppk_lines.push(
            "Private-MAC: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_string(),
        );
        let ppk = ppk_lines.join("\n");
        let ppk_redacted = sanitize_and_redact(&ppk);
        assert!(
            !ppk_redacted.contains("PRIVATEKEYLINE31"),
            "PuTTY bottom half leaked: {ppk_redacted}"
        );
        assert!(
            !ppk_redacted.contains("Private-MAC"),
            "PuTTY MAC leaked: {ppk_redacted}"
        );

        // 7. JSON-quoted contextual API keys & Authorization headers
        let json_creds = join_parts(&[
            r#"{"MISTRAL_API_KEY": ""#,
            "ms7X9kP2mQ4rT8vW1zB5nC3jH6gF0dS2",
            r#"", "CLOUDFLARE_API_TOKEN": ""#,
            "Cf9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ",
            r#"", "Authorization": "Bearer "#,
            "opaqueJsonSessionToken_9876543210",
            r#""}"#,
        ]);
        let json_redacted = sanitize_and_redact(&json_creds);
        assert!(!json_redacted.contains("ms7X9kP2mQ4rT8vW1zB5nC3jH6gF0dS2"));
        assert!(!json_redacted.contains("Cf9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"));
        assert!(!json_redacted.contains("opaqueJsonSessionToken_9876543210"));
        assert!(scan_secrets(&json_redacted).is_empty());

        // 8. Azure email-username DB URI, password with `@`, empty-username basic auth, uppercase scheme, Discord v10 webhook
        let azure_db = join_parts(&[
            "POSTGRES://admin@myserver:",
            "P@ssw0rd99!",
            "@myserver.postgres.database.azure.com:5432/prod",
        ]);
        let azure_redacted = sanitize_and_redact(&azure_db);
        assert!(!azure_redacted.contains("P@ssw0rd99!"));
        assert!(azure_redacted.contains("[REDACTED:DB_URI_PASSWORD]"));
        assert!(scan_secrets(&azure_redacted).is_empty());

        let empty_user_url = join_parts(&["HTTPS://:", "Tok3nPass99x!", "@api.internal/v2"]);
        let empty_user_redacted = sanitize_and_redact(&empty_user_url);
        assert!(!empty_user_redacted.contains("Tok3nPass99x!"));
        assert!(scan_secrets(&empty_user_redacted).is_empty());

        let discord_v10 = join_parts(&[
            "HTTPS://discord.com/api/v10/webhooks/123456789012345678/",
            "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdEfGhIjKlMn",
        ]);
        assert!(scan_secrets(&discord_v10)
            .iter()
            .any(|m| m.rule_id == "DISCORD_WEBHOOK_URL"));

        // Benign URL with port + query/fragment `@` must NOT false-positive
        assert!(scan_secrets("https://example.com:8080?email=foo@bar.com").is_empty());
        assert!(scan_secrets("https://example.com:8080#section@foo").is_empty());
    }

    #[test]
    fn closes_stealth_unicode_bip39_and_path_scrubbing_bypasses() {
        // Soft hyphen (U+00AD), Arabic Letter Mark (U+061C), Word Joiner (U+2060), Variation Selector (U+FE0F)
        let key_body = "A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ";
        for stealth in [
            '\u{00AD}', '\u{034F}', '\u{061C}', '\u{2060}', '\u{2061}', '\u{FE0F}',
        ] {
            let smuggled = format!("sk-proj-{stealth}{key_body}");
            let hits = scan_secrets(&smuggled);
            assert!(
                !hits.is_empty(),
                "stealth U+{:04X} bypassed scan_secrets",
                stealth as u32
            );
            let redacted = sanitize_and_redact(&smuggled);
            assert!(
                !redacted.contains(key_body) && scan_secrets(&redacted).is_empty(),
                "stealth U+{:04X} leaked through sanitize_and_redact: {redacted}",
                stealth as u32
            );
        }

        // BIP-39 UPPERCASE, Title-Case, wallet prefix, odd-token numbered inline, 3x4 numbered grid
        let upper_seed =
            "ABANDON ABILITY ABLE ABOUT ABOVE ABSENT ABSORB ABSTRACT ABSURD ABUSE ACCESS ACCIDENT";
        let title_seed =
            "Abandon Ability Able About Above Absent Absorb Abstract Absurd Abuse Access Accident";
        let wallet_prefix = "wallet abandon ability able about above absent absorb abstract absurd abuse access accident";
        let odd_numbered = "seed 1. abandon 2. ability 3. able 4. about 5. above 6. absent 7. absorb 8. abstract 9. absurd 10. abuse 11. access 12. accident";
        let grid_numbered = [
            "1. abandon  2. ability  3. able",
            "4. about    5. above    6. absent",
            "7. absorb   8. abstract 9. absurd",
            "10. abuse   11. access  12. accident",
        ]
        .join("\n");
        for (label, sample) in [
            ("upper", upper_seed),
            ("title", title_seed),
            ("wallet_prefix", wallet_prefix),
            ("odd_numbered", odd_numbered),
            ("grid_numbered", grid_numbered.as_str()),
        ] {
            let hits = scan_secrets(sample);
            assert!(
                hits.iter().any(|m| m.rule_id == "BIP39_SEED_PHRASE"),
                "BIP-39 variant '{label}' bypassed firewall"
            );
            assert!(scan_secrets(&sanitize_and_redact(sample)).is_empty());
        }

        // Quad-backslash JSON path, SMB admin share, macOS lowercase /users/, prose-conjunction dir before `\`
        let tricky_paths = concat!(
            r#"quad="C:\\\\Users\\\\John Smith\\\\secret.env" | "#,
            r#"smb=\\FILESRV01\C$\Users\Jane Doe\Desktop\a.txt | "#,
            r#"mac=/users/alice/.ssh/id_ed25519 | "#,
            r#"conj=C:\Users\Alex is Admin\Documents\plan.md | "#,
            r#"url=HTTPS://Example.com/docs?utm_source=x&gbraid=abc&id=9#top"#
        );
        let scrubbed = sanitize_and_redact(tricky_paths);
        for leaked in [
            "John",
            "Smith",
            "Jane",
            "Doe",
            "alice",
            "Alex",
            "Admin",
            "utm_source",
            "gbraid",
        ] {
            assert!(
                !scrubbed.contains(leaked),
                "leaked '{leaked}' in: {scrubbed}"
            );
        }
        assert!(scrubbed.contains("HTTPS://Example.com/docs?id=9#top"));
    }

    #[test]
    fn stage2_audit_closes_escaped_json_db_uri_bip39_card_otp_and_unc_bypasses() {
        // 1. JSON-escaped contextual secrets & escaped forward slash in AWS secret key
        let escaped_json = join_parts(&[
            r#"{\"MISTRAL_API_KEY\": \""#,
            "ms7X9kP2mQ4rT8vW1zB5nC3jH6gF0dS2",
            r#"\", \"AWS_SECRET_ACCESS_KEY\": \""#,
            r"wJalrXUtnFEMI\/K7MDENG\/bPxRfiCYz9KmN2pQ4R",
            r#"\", \"Authorization\": \"Bearer "#,
            "opaqueEscapedBearerToken_9876543210",
            r#"\", \"CLOUDFLARE_API_TOKEN\": \""#,
            "Cf9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ",
            r#"\"}"#,
        ]);
        let esc_hits = scan_secrets(&escaped_json);
        let esc_ids: BTreeSet<&str> = esc_hits.iter().map(|m| m.rule_id.as_str()).collect();
        assert!(
            esc_ids.contains("MISTRAL_API_KEY"),
            "missed escaped MISTRAL: {esc_hits:?}"
        );
        assert!(
            esc_ids.contains("AWS_SECRET_ACCESS_KEY"),
            "missed escaped AWS: {esc_hits:?}"
        );
        assert!(
            esc_ids.contains("AUTH_BEARER_BASIC_HEADER"),
            "missed escaped Bearer: {esc_hits:?}"
        );
        assert!(
            esc_ids.contains("CLOUDFLARE_API_TOKEN"),
            "missed escaped Cloudflare: {esc_hits:?}"
        );
        let esc_redacted = sanitize_and_redact(&escaped_json);
        for leaked in [
            "ms7X9kP2mQ4rT8vW1zB5nC3jH6gF0dS2",
            "bPxRfiCYz9KmN2pQ4R",
            "opaqueEscapedBearerToken_9876543210",
            "Cf9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ",
        ] {
            assert!(
                !esc_redacted.contains(leaked),
                "leaked '{leaked}': {esc_redacted}"
            );
        }
        assert!(scan_secrets(&esc_redacted).is_empty());

        // 2. SQLAlchemy +driver DB URIs, `$`-prefixed real password vs `$DB_PASS` template,
        //    IPv6 authority, comma-separated URIs, and basic-auth URL with query API key
        let sqlalchemy = join_parts(&[
            "postgresql+asyncpg://admin:",
            "$uperS3cr3t!",
            "@[::1]:5432/prod,mysql+pymysql://svc:",
            "Pr0dPass88!",
            "@db2.internal:3306/app",
        ]);
        let sa_redacted = sanitize_and_redact(&sqlalchemy);
        assert_eq!(
            sa_redacted,
            "postgresql+asyncpg://admin:[REDACTED:DB_URI_PASSWORD]@[::1]:5432/prod,mysql+pymysql://svc:[REDACTED:DB_URI_PASSWORD]@db2.internal:3306/app"
        );
        assert!(scan_secrets("postgres://admin:$DB_PASS@db.internal:5432/app").is_empty());

        let url_with_query_key = join_parts(&[
            "https://deploy:",
            "Hunt3r2Prod!",
            "@api.internal/v1?api_key=AIza",
            "SyD9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L",
        ]);
        let combo_hits = scan_secrets(&url_with_query_key);
        assert!(
            combo_hits.iter().any(|m| m.rule_id == "URL_BASIC_AUTH_CREDENTIALS")
                && combo_hits.iter().any(|m| m.rule_id == "GOOGLE_GEMINI_API_KEY"),
            "both URL basic auth and query API key must be reported without swallowing: {combo_hits:?}"
        );
        assert!(scan_secrets(&sanitize_and_redact(&url_with_query_key)).is_empty());

        // 3. Modern `O`-prefixed Discord bot token, Azure SAS with `example` in non-sig param,
        //    truncated encrypted PEM, JSON-escaped PuTTY `.ppk`, short-ct 5-segment JWE
        let discord_o = join_parts(&[
            "ODk1MjM0NTY3ODkwMTIzNDU2",
            ".G1a2B3.",
            "c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0",
        ]);
        assert!(scan_secrets(&discord_o)
            .iter()
            .any(|m| m.rule_id == "DISCORD_BOT_TOKEN"));

        let sas_with_example_param = join_parts(&[
            "sv=2024-11-04&rsct=example&sp=r&sig=",
            "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789%2B%3D",
        ]);
        assert!(scan_secrets(&sas_with_example_param)
            .iter()
            .any(|m| m.rule_id == "AZURE_SAS_TOKEN"));

        let trunc_enc_pem = join_parts(&[
            "-----BEGIN RSA ",
            "PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\nMIIEpAIBAAKCAQEAtailSecretMaterial99",
        ]);
        let pem_redacted = sanitize_and_redact(&trunc_enc_pem);
        assert!(
            !pem_redacted.contains("tailSecretMaterial99"),
            "truncated encrypted PEM leaked: {pem_redacted}"
        );

        let json_ppk = r#"PuTTY-User-Key-File-3: ssh-rsa\nEncryption: none\nPrivate-Lines: 2\nSECRETKEYDATA0123456789\nPrivate-MAC: deadbeef0123456789abcdef"#;
        let json_ppk_redacted = sanitize_and_redact(json_ppk);
        assert!(
            !json_ppk_redacted.contains("SECRETKEYDATA0123456789"),
            "JSON-escaped PuTTY key leaked: {json_ppk_redacted}"
        );

        let short_jwe =
            "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..Z0hJSkxNTk9Q.b2s.VGFnMTIzNDU2Nzg5MA";
        assert!(scan_secrets(short_jwe)
            .iter()
            .any(|m| m.rule_id == "JWT_TOKEN"));

        // 4. NBSP / Arabic-Indic credit cards & Arabic SMS OTP phrasing
        let nbsp_card = "4532\u{00A0}0151\u{00A0}1283\u{00A0}0366";
        assert!(scan_secrets(nbsp_card)
            .iter()
            .any(|m| m.rule_id == "CREDIT_CARD_LUHN"));
        let ar_card = "٤٥٣٢-٠١٥١-١٢٨٣-٠٣٦٦";
        assert!(scan_secrets(ar_card)
            .iter()
            .any(|m| m.rule_id == "CREDIT_CARD_LUHN"));
        assert!(scan_secrets(&sanitize_and_redact(ar_card)).is_empty());

        let ar_sms_otp = "رمز التحقق الخاص بك هو 839201 للدخول";
        let ar_sms_hits = scan_secrets(ar_sms_otp);
        assert_eq!(ar_sms_hits.len(), 1);
        assert_eq!(ar_sms_hits[0].rule_id, "OTP_6DIGIT");
        assert_eq!(
            &ar_sms_otp[ar_sms_hits[0].byte_range.0..ar_sms_hits[0].byte_range.1],
            "839201"
        );
        let ar_indic_otp = "كود التفعيل الخاص بك: ٤٨٢٩١٠";
        assert!(scan_secrets(ar_indic_otp)
            .iter()
            .any(|m| m.rule_id == "OTP_6DIGIT"));

        // 5. BIP-39 inline `1)`, `1:`, `1.word`, comma-separated, JSON array, and multi-line trailing comma
        let bip39_variants = [
            "1) abandon 2) ability 3) able 4) about 5) above 6) absent 7) absorb 8) abstract 9) absurd 10) abuse 11) access 12) accident",
            "1: abandon 2: ability 3: able 4: about 5: above 6: absent 7: absorb 8: abstract 9: absurd 10: abuse 11: access 12: accident",
            "1.abandon 2.ability 3.able 4.about 5.above 6.absent 7.absorb 8.abstract 9.absurd 10.abuse 11.access 12.accident",
            "abandon, ability, able, about, above, absent, absorb, abstract, absurd, abuse, access, accident",
            r#"["abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd", "abuse", "access", "accident"]"#,
            "1. abandon,\n2. ability,\n3. able,\n4. about,\n5. above,\n6. absent,\n7. absorb,\n8. abstract,\n9. absurd,\n10. abuse,\n11. access,\n12. accident",
        ];
        for sample in bip39_variants {
            assert!(
                scan_secrets(sample)
                    .iter()
                    .any(|m| m.rule_id == "BIP39_SEED_PHRASE"),
                "BIP-39 variant bypassed firewall: {sample}"
            );
            assert!(scan_secrets(&sanitize_and_redact(sample)).is_empty());
        }

        // 6. Extended UNC (`\\?\UNC\`), device (`\\.\`), quad-SMB, mixed slash, `file://localhost/`, and BiDi URLs
        let paths = concat!(
            r"ext_unc=\\?\UNC\SRV01\C$\Users\Jane Doe\Desktop\a.txt | ",
            r"dev=\\.\C:\Users\alice\file.txt | ",
            r#"quad_smb="\\\\\\\\SRV01\\\\C$\\\\Users\\\\Bob Ray\\\\k.env" | "#,
            r"mixed=C:/Users/John Smith\Desktop\plan.md | ",
            "file_lh=file://localhost/Users/charlie/doc.pdf"
        );
        let scrubbed_paths = sanitize_and_redact(paths);
        for leaked in [
            "Jane", "Doe", "alice", "Bob", "Ray", "John", "Smith", "charlie",
        ] {
            assert!(
                !scrubbed_paths.contains(leaked),
                "username '{leaked}' leaked in: {scrubbed_paths}"
            );
        }

        let bidi_url = "https://evil.example/\u{202E}txt.exe?utm_source=x&id=1";
        let cleaned_bidi = clean_tracking_urls(bidi_url);
        assert!(!cleaned_bidi.contains('\u{202E}'));
        assert_eq!(cleaned_bidi, "https://evil.example/txt.exe?id=1");
    }

    #[test]
    fn deterministic_fuzz_guard_never_panics_and_reaches_fixpoint() {
        let mut seed: u64 = 0x5EED_CAFE_1234_ABCD;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let fragments = [
            "sk-proj-A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ",
            "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD",
            "C:\\Users\\John Smith\\AppData\\file.txt",
            "C:\\\\Users\\\\Jane Doe\\\\.env",
            "/mnt/c/Users/Mary Jane/repo",
            "HTTPS://deploy:Pass99!@host.local/a?utm_source=1&k=2#f",
            "postgres://admin@srv:P@ss99@db.local:5432/app",
            "ملاحظة 🔐👨‍👩‍👧‍👦 ",
            "\u{200B}",
            "\u{202E}",
            "\u{00AD}",
            "\u{061C}",
            "\u{2060}",
            " ",
            "\n",
            "\"",
            "\\",
            "/",
            ":",
            "@",
            "4532-0151-1283-0366",
            "abandon ability able about above absent absorb abstract absurd abuse access accident",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5-",
        ];

        for _ in 0..300 {
            let count = (next_u64() as usize % 8) + 1;
            let mut input = String::new();
            for _ in 0..count {
                let idx = (next_u64() as usize) % fragments.len();
                input.push_str(fragments[idx]);
            }

            let matches = scan_secrets(&input);
            let mut prev_end = 0usize;
            for m in &matches {
                assert!(input.is_char_boundary(m.byte_range.0));
                assert!(input.is_char_boundary(m.byte_range.1));
                assert!(m.byte_range.0 >= prev_end && m.byte_range.0 < m.byte_range.1);
                prev_end = m.byte_range.1;
            }

            let scrubbed = sanitize_and_redact(&input);
            assert!(
                scan_secrets(&scrubbed).is_empty(),
                "fuzz input left residual secret:\nIN:  {input:?}\nOUT: {scrubbed:?}"
            );
            assert_eq!(
                sanitize_and_redact(&scrubbed),
                scrubbed,
                "sanitize_and_redact not idempotent on:\n{input:?}"
            );

            let _ = clean_tracking_urls(&input);
            let _ = classify_text_kind(&input);
            let norm = normalize_for_search(&input);
            let _ = search_score(&norm, &input);
        }
    }

    #[test]
    fn stack_card_scanner_large_json_and_bounded_fuzzy_regression() {
        // 1. Over-long digit run (>20 digits) must not match or panic, while adjacent valid
        // ASCII and Arabic-Indic credit cards are still detected at exact UTF-8 boundaries.
        let text = concat!(
            "trace=123456789012345678901234567890 ",
            "card1: 4532-0151-1283-0366 ",
            "بطاقة: ٤٥٣٢\u{00A0}٠١٥١\u{00A0}١٢٨٣\u{00A0}٠٣٦٦ ",
            "id=abc-4532-0151-1283-0366 ",
            "ver=4532-0151-1283-0366.1"
        );
        let hits = scan_secrets(text);
        let card_hits: Vec<&SecretMatch> = hits
            .iter()
            .filter(|m| m.rule_id == "CREDIT_CARD_LUHN")
            .collect();
        assert_eq!(
            card_hits.len(),
            2,
            "expected exact ASCII + Arabic card hits: {card_hits:?}"
        );
        assert_eq!(
            &text[card_hits[0].byte_range.0..card_hits[0].byte_range.1],
            "4532-0151-1283-0366"
        );
        assert_eq!(
            &text[card_hits[1].byte_range.0..card_hits[1].byte_range.1],
            "٤٥٣٢\u{00A0}٠١٥١\u{00A0}١٢٨٣\u{00A0}٠٣٦٦"
        );

        // 2. Large valid JSON payload classifies as code without DOM allocation; invalid JSON does not.
        let mut large_json = String::from("{\"entries\":[");
        for i in 0..500 {
            if i > 0 {
                large_json.push(',');
            }
            large_json.push_str(&format!("{{\"id\":{i},\"label\":\"item_{i}\"}}"));
        }
        large_json.push_str("]}");
        assert_eq!(classify_text_kind(&large_json), "code");
        assert_eq!(classify_text_kind("{not valid json: ]"), "text");

        // 3. Large candidate (>2048 chars) fuzzy search matches prefix region and rejects beyond cap.
        let long_candidate = format!("alpha_beta_gamma {}", "z".repeat(4000));
        assert!(search_score("abg", &long_candidate).is_some());
        assert!(search_score("xyz", &long_candidate).is_none());

        // 4. Repeated identical BIP-39 word (12x) is rejected while 2+ distinct words are accepted.
        let repeated = "abandon ".repeat(12);
        assert!(scan_secrets(repeated.trim()).is_empty());
    }

    #[test]
    #[ignore = "micro-benchmark; run with `cargo test -p clipaegis-guard --release perf_benchmark_guard_pipeline -- --ignored --nocapture`"]
    fn perf_benchmark_guard_pipeline() {
        use std::time::Instant;

        let benign_corpus: Vec<String> = (0..200)
            .map(|i| {
                format!(
                    "Entry #{i}: pub fn handle_request(id: u64) -> Result<(), Error> {{ // ClipAegis local encrypted vault note إعدادات الأمان {i} }}"
                )
            })
            .collect();
        let mixed_secret = join_parts(&[
            "Log from C:\\Users\\John Smith\\app\\.env: key=sk",
            "-proj-A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ and https://docs.example.com/guide?utm_source=x&id=42",
        ]);
        let large_benign =
            "Normal developer log line without secrets or profile paths. ".repeat(1024);

        // Warmup OnceLock regexes
        let _ = scan_secrets(&mixed_secret);
        let _ = sanitize_and_redact(&mixed_secret);

        let rounds = 5;
        let mut scan_benign_ms = Vec::with_capacity(rounds);
        let mut redact_benign_ms = Vec::with_capacity(rounds);
        let mut redact_secret_ms = Vec::with_capacity(rounds);
        let mut scan_large_ms = Vec::with_capacity(rounds);

        for _ in 0..rounds {
            let t0 = Instant::now();
            let mut hits = 0usize;
            for item in &benign_corpus {
                hits += scan_secrets(item).len();
            }
            assert_eq!(hits, 0);
            scan_benign_ms.push(t0.elapsed().as_secs_f64() * 1000.0);

            let t1 = Instant::now();
            let mut changed = 0usize;
            for item in &benign_corpus {
                if sanitize_and_redact(item) != *item {
                    changed += 1;
                }
            }
            assert_eq!(changed, 0);
            redact_benign_ms.push(t1.elapsed().as_secs_f64() * 1000.0);

            let t2 = Instant::now();
            for _ in 0..200 {
                let r = sanitize_and_redact(&mixed_secret);
                assert!(r.contains("[USER]"));
            }
            redact_secret_ms.push(t2.elapsed().as_secs_f64() * 1000.0);

            let t3 = Instant::now();
            for _ in 0..20 {
                assert!(scan_secrets(&large_benign).is_empty());
            }
            scan_large_ms.push(t3.elapsed().as_secs_f64() * 1000.0);
        }

        let median = |mut v: Vec<f64>| {
            v.sort_by(|a, b| a.total_cmp(b));
            v[v.len() / 2]
        };
        println!(
            "BENCH scan_benign_200={:.3}ms redact_benign_200={:.3}ms redact_secret_200={:.3}ms scan_60kb_x20={:.3}ms",
            median(scan_benign_ms),
            median(redact_benign_ms),
            median(redact_secret_ms),
            median(scan_large_ms),
        );
    }

    #[test]
    fn masked_preview_never_discloses_bip39_words_or_secret_entropy() {
        // 1. BIP-39 mnemonic: first 4 characters uniquely identify word #1, so preview must be [REDACTED].
        let mnemonic =
            "abandon ability able about above absent absorb abstract absurd abuse access accident";
        let bip_hits = scan_secrets(mnemonic);
        assert!(bip_hits.iter().any(|h| h.rule_id == "BIP39_SEED_PHRASE"));
        for hit in &bip_hits {
            assert_eq!(hit.masked_preview, "[REDACTED]");
            assert!(!hit.masked_preview.contains("aban"));
        }

        // 2. Payment card: preview must not reveal leading PAN digits.
        let card_hits = scan_secrets("card: 4532-0151-1283-0366");
        assert!(card_hits.iter().any(|h| h.rule_id == "CREDIT_CARD_LUHN"));
        for hit in &card_hits {
            assert_eq!(hit.masked_preview, "[REDACTED]");
            assert!(!hit.masked_preview.contains("4532"));
        }

        // 3. Prefixless AWS secret key & Basic auth header: zero raw secret bytes in preview.
        let aws_secret = join_parts(&[
            "aws_secret_access_key = ",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYSynthKey99",
        ]);
        let aws_hits = scan_secrets(&aws_secret);
        assert!(!aws_hits.is_empty());
        for hit in &aws_hits {
            assert_eq!(hit.masked_preview, "[REDACTED]");
            assert!(!hit.masked_preview.contains("wJal"));
        }

        let auth_hdr = "Authorization: Basic dXNlcjpzeW50aGV0aWNfcGFzc3dvcmQ=";
        let auth_hits = scan_secrets(auth_hdr);
        assert!(!auth_hits.is_empty());
        for hit in &auth_hits {
            assert_eq!(hit.masked_preview, "[REDACTED]");
            assert!(!hit.masked_preview.contains("dXNl"));
        }

        // 4. Vendor-prefixed key preserves ONLY the static public prefix (zero secret entropy chars).
        let openai_key = join_parts(&["sk", "-proj-", "A9xK2mP7qR4tV8wZ1b", "N5cM3jH6gF0dS2L8pQ"]);
        let oai_hits = scan_secrets(&openai_key);
        assert_eq!(oai_hits.len(), 1);
        assert_eq!(oai_hits[0].masked_preview, "sk-proj-***");
        assert!(!oai_hits[0].masked_preview.contains("A9xK"));

        // 5. DB URI shows scheme only.
        let db_hits = scan_secrets("postgres://synth_user:SynthPass99@db.example:5432/app");
        assert!(!db_hits.is_empty());
        assert_eq!(db_hits[0].masked_preview, "postgres://***");
        assert!(!db_hits[0].masked_preview.contains("synth_user"));

        // 6. OTP_6DIGIT returns [REDACTED] without disclosing digits.
        let otp_hits = scan_secrets("Your 2FA code is 482-910");
        assert_eq!(otp_hits.len(), 1);
        assert_eq!(otp_hits[0].rule_id, "OTP_6DIGIT");
        assert_eq!(otp_hits[0].masked_preview, "[REDACTED]");
    }

    #[test]
    fn audit_sf1_placeholder_substring_bypasses_are_closed() {
        let sf1_pocs = [
            (
                "OPENAI_PROJECT_KEY",
                join_parts(&[
                    "sk",
                    "-proj-",
                    "A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ",
                    "_example",
                ]),
            ),
            (
                "ANTHROPIC_API_KEY",
                join_parts(&[
                    "sk",
                    "-ant-api03-",
                    "K8mP2vX9qL4nR7tY1wZ5bC3jF6hG0dS8aE2u",
                    "-redacted",
                ]),
            ),
            (
                "AUTH_BEARER_BASIC_HEADER",
                join_parts(&[
                    "Authorization: Bearer ",
                    "opaqueRealProdToken9876543210example",
                ]),
            ),
            (
                "DB_URI_CREDENTIALS",
                join_parts(&[
                    "postgres://admin:",
                    "S3cr3tP@ssExample99",
                    "@prod.db.internal:5432/app",
                ]),
            ),
            (
                "DB_URI_CREDENTIALS",
                join_parts(&[
                    "postgres://admin:",
                    "{S3cr3tP4ss!99",
                    "@prod.db.internal:5432/app",
                ]),
            ),
            (
                "DB_URI_CREDENTIALS",
                join_parts(&[
                    "postgres://admin:",
                    "$P4SSW0RD_2026",
                    "@prod.db.internal:5432/app",
                ]),
            ),
        ];

        for (expected_rule, sample) in &sf1_pocs {
            let hits = scan_secrets(sample);
            assert!(
                hits.iter().any(|h| h.rule_id == *expected_rule),
                "SF-1 PoC bypassed {expected_rule}: sample={sample:?}, hits={hits:?}"
            );
            let scrubbed = sanitize_and_redact(sample);
            assert!(
                scan_secrets(&scrubbed).is_empty(),
                "SF-1 PoC left residual secret after redact: {scrubbed:?}"
            );
        }

        // Canonical AWS fixtures & exact balanced templates must still remain 0-FP benign.
        for benign in [
            join_parts(&["AKIA", "IOSFODNN7", "EXAMPLE"]),
            join_parts(&[
                "aws_secret_access_key = ",
                "wJalrXUtnFEMI/K7MDENG/",
                "bPxRfiCYEXAMPLEKEY",
            ]),
            "postgres://admin:${DB_PASS}@prod.db.internal:5432/app".to_string(),
            "postgres://admin:{password}@prod.db.internal:5432/app".to_string(),
            "postgres://admin:<password>@prod.db.internal:5432/app".to_string(),
            "postgres://admin:$DB_PASS@prod.db.internal:5432/app".to_string(),
            "Authorization: Bearer <token>".to_string(),
        ] {
            assert!(
                scan_secrets(&benign).is_empty(),
                "false positive on benign template/fixture: {benign:?}"
            );
        }
    }

    #[test]
    fn audit_sf2_private_key_redacted_poisoning_bypasses_are_closed() {
        let rsa_hdr = ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat();
        let rsa_ftr = ["-----END ", "RSA PRIVATE KEY-----"].concat();
        let rsa_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";

        // 1. Unclosed RSA BEGIN + [REDACTED:x] before a real RSA private key
        let pem_poison = format!("{rsa_hdr}\n[REDACTED:x]\n{rsa_hdr}\n{rsa_body}\n{rsa_ftr}");
        let pem_hits = scan_secrets(&pem_poison);
        assert!(
            pem_hits.iter().any(|h| h.rule_id == "PEM_PRIVATE_KEY"),
            "SF-2 PEM poisoning bypassed firewall: {pem_hits:?}"
        );
        let pem_redacted = sanitize_and_redact(&pem_poison);
        assert!(
            !pem_redacted.contains(rsa_body),
            "RSA key leaked: {pem_redacted}"
        );
        assert!(scan_secrets(&pem_redacted).is_empty());

        // 2. [REDACTED:x] injected inside a single PEM block alongside real key bytes
        let inline_poison = format!("{rsa_hdr}\n[REDACTED:x]\n{rsa_body}\n{rsa_ftr}");
        assert!(!scan_secrets(&inline_poison).is_empty());
        assert!(!sanitize_and_redact(&inline_poison).contains(rsa_body));

        // 3. Unclosed OpenSSH BEGIN + [REDACTED:x] before real OpenSSH key
        let ssh_hdr = ["-----BEGIN ", "OPENSSH PRIVATE KEY-----"].concat();
        let ssh_ftr = ["-----END ", "OPENSSH PRIVATE KEY-----"].concat();
        let ssh_body = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB";
        let ssh_poison = format!("{ssh_hdr}\n[REDACTED:x]\n{ssh_hdr}\n{ssh_body}\n{ssh_ftr}");
        assert!(scan_secrets(&ssh_poison)
            .iter()
            .any(|h| h.rule_id == "SSH_PUTTY_PRIVATE_KEY"));
        assert!(!sanitize_and_redact(&ssh_poison).contains(ssh_body));

        // 4. Unclosed PuTTY header + [REDACTED:x] before real PuTTY key
        let putty_poison = [
            "PuTTY-User-Key-File-3: ssh-rsa",
            "[REDACTED:x]",
            "PuTTY-User-Key-File-3: ssh-rsa",
            "Encryption: none",
            "Private-Lines: 1",
            "SECRET_PUTTY_PRIVATE_MATERIAL_0123456789ABCDEF",
            "Private-MAC: deadbeef0123456789abcdef0123456789abcdef",
        ]
        .join("\n");
        assert!(scan_secrets(&putty_poison)
            .iter()
            .any(|h| h.rule_id == "SSH_PUTTY_PRIVATE_KEY"));
        let putty_redacted = sanitize_and_redact(&putty_poison);
        assert!(!putty_redacted.contains("SECRET_PUTTY_PRIVATE_MATERIAL"));
        assert!(scan_secrets(&putty_redacted).is_empty());

        // 5. GCP service account JSON private_key with [REDACTED:x] injected before key material
        let gcp_poison = format!(
            "{{\"type\":\"service_account\",\"private_key\":\"{}\\n[REDACTED:x]\\n{}\\n{}\\n\"}}",
            ["-----BEGIN ", "PRIVATE KEY-----"].concat(),
            rsa_body,
            ["-----END ", "PRIVATE KEY-----"].concat()
        );
        assert!(scan_secrets(&gcp_poison)
            .iter()
            .any(|h| h.rule_id == "GCP_SERVICE_ACCOUNT_KEY"));
        let gcp_redacted = sanitize_and_redact(&gcp_poison);
        assert!(!gcp_redacted.contains(rsa_body));
        assert!(scan_secrets(&gcp_redacted).is_empty());

        // 6. Pure placeholder block with zero key material must remain benign (0 FP)
        let pure_placeholder = format!("{rsa_hdr}\n[REDACTED:PEM_PRIVATE_KEY]\n{rsa_ftr}");
        assert!(
            scan_secrets(&pure_placeholder).is_empty(),
            "pure redacted PEM placeholder should not trigger"
        );

        // 7. GCP JSON private_key with trailing key material AFTER first -----END PRIVATE KEY-----
        let gcp_trailing = format!(
            "{{\"private_key\": \"{}\\n[REDACTED:X]\\n{}\\n{}\"}}",
            ["-----BEGIN ", "PRIVATE KEY-----"].concat(),
            ["-----END ", "PRIVATE KEY-----"].concat(),
            rsa_body
        );
        let gcp_trailing_hits = scan_secrets(&gcp_trailing);
        assert!(
            gcp_trailing_hits
                .iter()
                .any(|h| h.rule_id == "GCP_SERVICE_ACCOUNT_KEY"),
            "SF-2 GCP trailing-material bypass missed: {gcp_trailing_hits:?}"
        );
        let gcp_trailing_redacted = sanitize_and_redact(&gcp_trailing);
        assert!(
            !gcp_trailing_redacted.contains(rsa_body),
            "GCP trailing key leaked: {gcp_trailing_redacted}"
        );
        assert!(scan_secrets(&gcp_trailing_redacted).is_empty());

        // 8. PGP / PEM private key containing a 5-hyphen armor comment (`----- prod backup -----`)
        let pgp_dashed_comment = format!(
            "{}\nComment: ----- prod backup -----\n\nlQdGBGZ1{rsa_body}\n{}",
            ["-----BEGIN ", "PGP PRIVATE KEY BLOCK-----"].concat(),
            ["-----END ", "PGP PRIVATE KEY BLOCK-----"].concat()
        );
        let pgp_hits = scan_secrets(&pgp_dashed_comment);
        assert!(
            pgp_hits.iter().any(|h| h.rule_id == "PEM_PRIVATE_KEY"),
            "SF-2 5-hyphen armor comment bypassed PEM_PRIVATE_KEY: {pgp_hits:?}"
        );
        let pgp_redacted = sanitize_and_redact(&pgp_dashed_comment);
        assert!(!pgp_redacted.contains(rsa_body));
        assert!(scan_secrets(&pgp_redacted).is_empty());
    }

    #[test]
    fn audit_sf5_sf6_sf7_sf8_bypasses_and_sanitizer_hardening() {
        let key_body = "A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ";

        // 1. Base64-encoded OpenAI key (Kubernetes Secret YAML)
        // Base64("sk-proj-A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ")
        let k8s_yaml =
            "OPENAI_API_KEY: c2stcHJvai1BOXhLMm1QN3FSNHRWOHdaMWJONWNNM2pINmdGMGRTMkw4cFE=";
        let b64_hits = scan_secrets(k8s_yaml);
        assert!(
            b64_hits.iter().any(|h| h.rule_id == "OPENAI_PROJECT_KEY"),
            "Base64 K8s secret bypassed firewall: {b64_hits:?}"
        );
        let b64_scrubbed = sanitize_and_redact(k8s_yaml);
        assert!(!b64_scrubbed.contains("c2stcHJvai1"));
        assert!(scan_secrets(&b64_scrubbed).is_empty());

        // 2. PowerShell backtick line continuation
        let ps_split = format!("$k = \"sk-proj-`\n{key_body}\"");
        assert!(
            scan_secrets(&ps_split)
                .iter()
                .any(|h| h.rule_id == "OPENAI_PROJECT_KEY"),
            "PowerShell backtick split bypassed firewall"
        );
        assert!(!sanitize_and_redact(&ps_split).contains(key_body));

        // 3. URL percent-encoding (%2D -> '-')
        let url_enc = format!("https://api.internal/?key=sk%2Dproj%2D{key_body}");
        assert!(
            scan_secrets(&url_enc)
                .iter()
                .any(|h| h.rule_id == "OPENAI_PROJECT_KEY"),
            "URL percent-encoded secret bypassed firewall"
        );
        assert!(!sanitize_and_redact(&url_enc).contains(key_body));

        // 4. Cyrillic U+04BB ('һ') and Mathematical Bold ("𝐬𝐤-proj-...")
        let cyr_h = "\u{04BB}f_AbCdEfGhIjKlMnOpQrStUvWxYz01234567";
        assert!(
            scan_secrets(cyr_h)
                .iter()
                .any(|h| h.rule_id == "HUGGINGFACE_TOKEN"),
            "Cyrillic U+04BB bypassed HUGGINGFACE_TOKEN"
        );
        let math_bold = format!("\u{1D42C}\u{1D424}-proj-{key_body}");
        assert!(
            scan_secrets(&math_bold)
                .iter()
                .any(|h| h.rule_id == "OPENAI_PROJECT_KEY"),
            "Mathematical Bold bypassed OPENAI_PROJECT_KEY"
        );
        assert!(!sanitize_and_redact(&math_bold).contains(key_body));

        // 5. AWS key followed by lowercase suffix + >64-char ghp_ token
        let aws_suffix = ["AKIA", "IOSFODNN7REALKEY", "prod"].concat();
        assert!(
            scan_secrets(&aws_suffix)
                .iter()
                .any(|h| h.rule_id == "AWS_ACCESS_KEY_ID"),
            "AKIA+lowercase suffix bypassed AWS_ACCESS_KEY_ID"
        );
        let long_ghp = format!("ghp_{}", "A1b2C3d4E5".repeat(7));
        assert!(
            scan_secrets(&long_ghp)
                .iter()
                .any(|h| h.rule_id == "GITHUB_PAT_CLASSIC"),
            "70-char ghp_ token bypassed GITHUB_PAT_CLASSIC"
        );

        // 6. BIP-39 SHA-256 checksum sliding window, master prefix, multi-line JSON array,
        //    pipe-delimited, and quoted numbered grids (exact span coverage without trailing char leak)
        let valid_cs_with_arbitrary_prefix =
            "zebra abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about hotel";
        assert!(
            scan_secrets(valid_cs_with_arbitrary_prefix)
                .iter()
                .any(|h| h.rule_id == "BIP39_SEED_PHRASE"),
            "Checksum-valid BIP-39 inside arbitrary BIP-39 run bypassed firewall"
        );
        let master_prefix = "master abandon ability able about above absent absorb abstract absurd abuse access accident";
        let multiline_json_array = "[\"abandon\",\n\"ability\",\n\"able\",\n\"about\",\n\"above\",\n\"absent\",\n\"absorb\",\n\"abstract\",\n\"absurd\",\n\"abuse\",\n\"access\",\n\"accident\"]";
        let pipe_delimited =
            "abandon|ability|able|about|above|absent|absorb|abstract|absurd|abuse|access|accident";
        let quoted_numbered_multiline = [
            "1.\"abandon\"",
            "2.\"ability\"",
            "3.\"able\"",
            "4.\"about\"",
            "5.\"above\"",
            "6.\"absent\"",
            "7.\"absorb\"",
            "8.\"abstract\"",
            "9.\"absurd\"",
            "10.\"abuse\"",
            "11.\"access\"",
            "12.\"accident\"",
        ]
        .join("\n");
        for sample in [
            master_prefix,
            multiline_json_array,
            pipe_delimited,
            quoted_numbered_multiline.as_str(),
        ] {
            assert!(
                scan_secrets(sample)
                    .iter()
                    .any(|h| h.rule_id == "BIP39_SEED_PHRASE"),
                "BIP-39 bypass missed: {sample:?}"
            );
            assert!(scan_secrets(&sanitize_and_redact(sample)).is_empty());
        }
        let quoted_redacted = sanitize_and_redact(&quoted_numbered_multiline);
        assert_eq!(
            quoted_redacted, "1.\"[REDACTED:BIP39_SEED_PHRASE]\"",
            "quoted numbered BIP-39 left trailing character unredacted: {quoted_redacted:?}"
        );

        // 7. SF-6: ASCII NUL & ANSI CSI/OSC escape stripping in BOTH sanitize_and_redact AND scan_secrets
        assert_eq!(sanitize_and_redact("hello\0world"), "helloworld");
        assert_eq!(sanitize_and_redact("\x1b[31mALERT\x1b[0m"), "ALERT");
        assert_eq!(sanitize_and_redact("\x1b]52;c;ZXZpbA==\x07safe"), "safe");

        let ansi_csi_secret = format!("sk-proj-\x1b[31m{key_body}\x1b[0m");
        assert!(
            scan_secrets(&ansi_csi_secret)
                .iter()
                .any(|h| h.rule_id == "OPENAI_PROJECT_KEY"),
            "ANSI CSI-split secret bypassed scan_secrets"
        );
        assert!(matches!(
            inspect_clipboard_text(&ansi_csi_secret, Some("wt.exe"), false, None, None),
            FirewallDecision::BlockSecret { .. }
        ));
        let ansi_osc_secret =
            format!("sk-proj-\x1b]8;;https://example.invalid\x07{key_body}\x1b]8;;\x07");
        assert!(
            scan_secrets(&ansi_osc_secret)
                .iter()
                .any(|h| h.rule_id == "OPENAI_PROJECT_KEY"),
            "ANSI OSC-split secret bypassed scan_secrets"
        );
        let unclosed_osc_secret = format!("\x1b]sk-proj-{key_body}");
        assert!(
            scan_secrets(&unclosed_osc_secret)
                .iter()
                .any(|h| h.rule_id == "OPENAI_PROJECT_KEY"),
            "Unclosed OSC prefix hid secret from scan_secrets"
        );

        // 8. SF-7: 3-word spaced username on homoglyph path
        let three_word_homoglyph = "C:\\Us\u{0435}rs\\Ahmed Ben Ammar\\notes.txt";
        let scrubbed_3w = sanitize_and_redact(three_word_homoglyph);
        assert!(
            !scrubbed_3w.contains("Ahmed")
                && !scrubbed_3w.contains("Ben")
                && !scrubbed_3w.contains("Ammar"),
            "3-word spaced username leaked: {scrubbed_3w:?}"
        );
        assert!(scrubbed_3w.contains("[USER]\\notes.txt"));

        // 9. SF-8: Benign commerce/programming codes must not trigger OTP_6DIGIT
        for benign_code in [
            "product code 123456",
            "coupon code 123456",
            "postal_code 123456",
            "postal-code 123456",
        ] {
            assert!(
                scan_secrets(benign_code).is_empty(),
                "false positive OTP on benign input: {benign_code:?}"
            );
        }
    }
}
