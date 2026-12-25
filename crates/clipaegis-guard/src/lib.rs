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
}
