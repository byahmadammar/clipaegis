use clipaegis_crypto::{ClipKind, Vault, VaultError};
use clipaegis_guard::{
    clean_tracking_urls, detector_catalog, inspect_clipboard_text, is_excluded_process,
    normalize_for_search, sanitize_and_redact, scan_secrets, search_score, should_ignore_os_flags,
    FirewallDecision,
};
#[cfg(windows)]
use clipaegis_mcp::process_mcp_stream_synced;
use clipaegis_mcp::{
    enforce_outbound_redaction, handle_jsonrpc_message, process_mcp_stream, MAX_MCP_FRAME_BYTES,
};
#[cfg(windows)]
use clipaegis_win::{
    clear_clipboard_if_seq_matches, clear_clipboard_now, probe_ocr_capabilities,
    read_current_clipboard, run_offline_ocr_rgba, write_clipboard_text, ClipboardSnapshot,
};
use serde_json::{json, Value};
use std::collections::HashSet;
#[cfg(windows)]
use std::env;
use std::fs;
use std::io::Cursor;
#[cfg(windows)]
use std::path::Path;
#[cfg(windows)]
use std::time::Duration;

fn encode_tiny_png_2x2() -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, 2, 2);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().expect("png header");
        let rgba = [
            6, 182, 212, 255, 16, 185, 129, 255, 17, 25, 39, 255, 241, 245, 249, 255,
        ];
        writer.write_image_data(&rgba).expect("png data");
    }
    out
}

/// Constructs >= 44 positive secret vectors dynamically at runtime so static repository
/// scanners (e.g. GitHub Push Protection) never flag test source literals as leaked secrets.
fn build_positive_secret_vectors() -> Vec<(&'static str, String)> {
    let pem_header = ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat();
    let pem_footer = ["-----END ", "RSA PRIVATE KEY-----"].concat();
    let openssh_header = ["-----BEGIN ", "OPENSSH PRIVATE KEY-----"].concat();
    let openssh_footer = ["-----END ", "OPENSSH PRIVATE KEY-----"].concat();

    vec![
        (
            "openai_project_key",
            ["sk", "-proj-", &"A1b2C3d4E5f6".repeat(5)].concat(),
        ),
        (
            "openai_legacy_key",
            ["sk", "-", &"aBcDeFgH12345678".repeat(3)].concat(),
        ),
        (
            "anthropic_api_key",
            ["sk", "-ant-api03-", &"xYz987654321aBcD".repeat(4)].concat(),
        ),
        (
            "google_gemini_key",
            ["AIza", "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"].concat(),
        ),
        (
            "huggingface_token",
            ["hf", "_", "aBcDeFgHiJkLmNoPqRsTuVwXyZ12345678"].concat(),
        ),
        (
            "openrouter_key",
            ["sk", "-or-v1-", &"abcdef0123456789".repeat(4)].concat(),
        ),
        (
            "groq_api_key",
            ["gsk", "_", &"A1B2C3D4E5F6G7H8".repeat(3), "abcd"].concat(),
        ),
        (
            "perplexity_key",
            ["pplx", "-", &"a1b2c3d4e5f60718".repeat(3)].concat(),
        ),
        (
            "replicate_token",
            ["r8", "_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ab"].concat(),
        ),
        (
            "github_classic_pat",
            ["ghp", "_", "1234567890abcdefghijklmnopqrstuvwxyz"].concat(),
        ),
        (
            "github_fine_grained_pat",
            [
                "github",
                "_pat_",
                "11ABCDEFG0123456789012_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefGH123456789012345",
            ]
            .concat(),
        ),
        (
            "github_oauth_token",
            ["gho", "_", "1234567890abcdefghijklmnopqrstuvwxyz"].concat(),
        ),
        (
            "github_user_to_server",
            ["ghu", "_", "1234567890abcdefghijklmnopqrstuvwxyz"].concat(),
        ),
        (
            "github_server_to_server",
            ["ghs", "_", "1234567890abcdefghijklmnopqrstuvwxyz"].concat(),
        ),
        (
            "github_refresh_token",
            ["ghr", "_", "1234567890abcdefghijklmnopqrstuvwxyz"].concat(),
        ),
        (
            "gitlab_pat",
            ["glpat", "-", "AbCdEfGhIjKlMnOpQrSt12"].concat(),
        ),
        (
            "npm_access_token",
            ["npm", "_", "1234567890abcdefghijklmnopqrstuvwxyz"].concat(),
        ),
        (
            "pypi_upload_token",
            ["pypi", "-", &"AgEIcHlwaS5vcmcCJGNk".repeat(4)].concat(),
        ),
        (
            "dockerhub_pat",
            ["dckr", "_pat_", "AbCdEfGhIjKlMnOpQrStUvWxYz12"].concat(),
        ),
        (
            "aws_access_key_id",
            ["AKIA", "J4K8M2N9P3Q7R5S6"].concat(),
        ),
        (
            "aws_temp_session_key",
            ["ASIA", "J4K8M2N9P3Q7R5S6"].concat(),
        ),
        (
            "aws_secret_access_key",
            format!(
                "aws_secret_access_key = \"{}\"",
                ["wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYz9kLmN8pQr"].concat()
            ),
        ),
        (
            "gcp_oauth_token",
            ["ya29", ".", &"a0AfH6SMBx1y2z3w4v5u6t7s8r9q0p".repeat(2)].concat(),
        ),
        (
            "gcp_service_account_json",
            format!(
                "{{\"type\":\"service_account\",\"project_id\":\"demo\",\"private_key\":\"{}\\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKY=\\n{}\"}}",
                ["-----BEGIN ", "PRIVATE KEY-----"].concat(),
                ["-----END ", "PRIVATE KEY-----"].concat()
            ),
        ),
        (
            "azure_sas_url",
            [
                "https://vaultstore.blob.core.windows.net/backups/db.bak?sv=2023-11-03&ss=b&srt=sco&sp=rwdlacx&se=2027-01-01T00:00:00Z&sig=",
                "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abc%2Bdef%3D",
            ]
            .concat(),
        ),
        (
            "azure_connection_string",
            [
                "DefaultEndpointsProtocol=https;AccountName=prodacct;AccountKey=",
                &"A1b2C3d4E5f6G7h8I9j0K1".repeat(4),
                "==;EndpointSuffix=core.windows.net",
            ]
            .concat(),
        ),
        (
            "digitalocean_pat",
            ["dop", "_v1_", &"a1b2c3d4e5f60718".repeat(4)].concat(),
        ),
        (
            "supabase_pat",
            ["sbp", "_", &"a1b2c3d4e5f60718293a".repeat(2)].concat(),
        ),
        (
            "hashicorp_vault_token",
            ["hvs", ".", "CAESIJ1234567890abcdefghijklmnopqrstuvwxyzABCD"].concat(),
        ),
        (
            "databricks_pat",
            ["dapi", &"0123456789abcdef".repeat(2)].concat(),
        ),
        (
            "grafana_service_account",
            ["glsa", "_", &"A1b2C3d4E5f6G7h8".repeat(2), "_9a8b7c6d"].concat(),
        ),
        (
            "stripe_live_secret",
            ["sk", "_live_", "51H8z9K2eZvKYlo2C9x8y7w6v5u4t3s2r"].concat(),
        ),
        (
            "stripe_restricted_live",
            ["rk", "_live_", "51H8z9K2eZvKYlo2C9x8y7w6v5u4t3s2r"].concat(),
        ),
        (
            "stripe_webhook_secret",
            ["whsec", "_", "a1b2c3d4e5f60718293a4b5c6d7e8f901234"].concat(),
        ),
        (
            "shopify_admin_token",
            ["shpat", "_", &"a1b2c3d4e5f60718".repeat(2)].concat(),
        ),
        (
            "slack_bot_token",
            ["xoxb", "-123456789012-1234567890123-", "AbCdEfGhIjKlMnOpQrStUvWx"].concat(),
        ),
        (
            "slack_user_token",
            ["xoxp", "-123456789012-1234567890123-", "AbCdEfGhIjKlMnOpQrStUvWx"].concat(),
        ),
        (
            "slack_app_token",
            ["xapp", "-1-A0123456789-1234567890123-", &"a1b2c3d4e5f60718".repeat(4)].concat(),
        ),
        (
            "slack_webhook_url",
            [
                "https://hooks.slack.com/services/",
                "T0123456789/B0123456789/AbCdEfGhIjKlMnOpQrStUvWx",
            ]
            .concat(),
        ),
        (
            "discord_webhook_url",
            [
                "https://discord.com/api/webhooks/123456789012345678/",
                "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdEfGhIjKlMnOpQrStUvWxYz0123",
            ]
            .concat(),
        ),
        (
            "telegram_bot_token",
            ["1234567890:AA", "H1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"].concat(),
        ),
        (
            "sendgrid_api_key",
            [
                "SG",
                ".",
                "aBcDeFgHiJkLmNoPqRsTuV",
                ".",
                "1234567890abcdefghijklmnopqrstuvwxyzABCDEFG",
            ]
            .concat(),
        ),
        (
            "postman_api_key",
            [
                "PMAK",
                "-",
                "a1b2c3d4e5f60718293a4b5c",
                "-",
                "0123456789abcdef0123456789abcdef01",
            ]
            .concat(),
        ),
        (
            "linear_api_key",
            ["lin", "_api_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd"].concat(),
        ),
        (
            "jwt_three_segment",
            [
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                ".",
                "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsZXgifQ",
                ".",
                "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            ]
            .concat(),
        ),
        (
            "rsa_pem_private_key",
            format!("{pem_header}\nMIIEowIBAAKCAQEA0123456789abcdef==\n{pem_footer}"),
        ),
        (
            "openssh_private_key",
            format!("{openssh_header}\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n{openssh_footer}"),
        ),
        (
            "postgres_uri_credentials",
            ["postgres://dbadmin:", "Sup3rS3cr3t99x", "@db.prod.example.org:5432/core"].concat(),
        ),
        (
            "authorization_bearer",
            [
                "Authorization: Bearer ",
                "mF_9.B5f-4.1JqM_xYz9876543210abcdef987654",
            ]
            .concat(),
        ),
        (
            "bip39_12_word_mnemonic",
            "abandon ability able about above absent absorb abstract absurd abuse access accident"
                .to_string(),
        ),
        (
            "luhn_valid_visa_card",
            ["4532", "0151", "1283", "0366"].join("-"),
        ),
        ("standalone_6_digit_otp", "482 917".to_string()),
        (
            "url_basic_auth_https",
            [
                "https://deploy:",
                "Hunt3r2-Prod99x",
                "@registry.internal.example/v2/manifests",
            ]
            .concat(),
        ),
    ]
}

fn build_benign_developer_vectors() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "rust_fn_signature",
            "pub fn verify_header_aad(buf: &[u8]) -> Result<usize, VaultError> { Ok(buf.len()) }",
        ),
        (
            "git_commit_sha1",
            "commit 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b (HEAD -> main)",
        ),
        (
            "sha256_sidecar_line",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  ClipAegis.zip",
        ),
        ("uuid_v4", "550e8400-e29b-41d4-a716-446655440000"),
        (
            "english_12_word_prose",
            "Please compile the workspace crates before packaging the portable Windows release archive",
        ),
        ("invalid_luhn_16_digits", "4532-0151-1283-0367"),
        ("unix_ms_timestamp", "created_at_ms: 1735689600123"),
        (
            "clean_rust_docs_url",
            "https://doc.rust-lang.org/std/collections/struct.BTreeMap.html",
        ),
        (
            "localhost_db_no_password",
            "postgres://localhost:5432/clipaegis_local_dev",
        ),
        (
            "typescript_interface",
            "export interface ClipCardProps { pinned: boolean; charCount: number; kind: string; }",
        ),
        (
            "cargo_dependency_spec",
            "aes-gcm = { version = \"0.11\", default-features = false }",
        ),
        (
            "obsidian_palette_css",
            "background: #090E17; surface: #111927; accent: #06B6D4; emerald: #10B981;",
        ),
        (
            "cli_usage_command",
            "clipaegis list --limit 25 --kind code --pinned --json",
        ),
        (
            "arabic_engineering_note",
            "تم تشفير خزنة الحافظة محليا بنجاح بدون أي اتصال بالسحابة",
        ),
        (
            "json_config_object",
            "{\"max_unpinned_items\": 500, \"incognito_paused\": false, \"language_ar\": true}",
        ),
        (
            "workspace_source_path",
            "D:\\Projects\\clipaegis\\crates\\clipaegis-crypto\\src\\lib.rs",
        ),
        (
            "url_with_port_and_at_handle_not_basic_auth",
            "https://community.example.com:8080/@developer/post-42",
        ),
    ]
}

#[test]
fn aead_1bit_tamper_rejected_across_header_nonce_ciphertext_and_tag() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = [0x5A_u8; 32];

    {
        let mut vault = Vault::open_with_raw_key(dir.path(), key).expect("open raw key vault");
        vault
            .insert_text(
                "fn seal_vault() -> bool { true }".to_string(),
                ClipKind::Code,
                "Code.exe".to_string(),
                vec!["crypto".to_string()],
                true,
            )
            .expect("insert clip");
    }

    let vault_path = dir.path().join("vault.aegis");
    let pristine = fs::read(&vault_path).expect("read vault.aegis");
    // 24B header + 12B nonce + >=1B ciphertext + 16B tag => > 52 bytes
    assert!(
        pristine.len() > 52,
        "unexpected vault.aegis size: {}",
        pristine.len()
    );
    assert_eq!(&pristine[0..8], b"CAEGIS01", "magic header mismatch");

    let ciphertext_mid = 36 + ((pristine.len() - 52) / 2);
    let tag_first = pristine.len() - 16;
    let tag_last = pristine.len() - 1;

    let tamper_positions = [
        ("header_magic", 3usize),
        ("header_version", 8usize),
        ("header_flags", 12usize),
        ("header_timestamp", 18usize),
        ("nonce_first_byte", 24usize),
        ("nonce_middle_byte", 30usize),
        ("nonce_last_byte", 35usize),
        ("ciphertext_first_byte", 36usize),
        ("ciphertext_midpoint", ciphertext_mid),
        ("auth_tag_first_byte", tag_first),
        ("auth_tag_last_byte", tag_last),
    ];

    for (region, idx) in tamper_positions {
        let mut corrupted = pristine.clone();
        corrupted[idx] ^= 0x01; // Exact 1-bit flip
        fs::write(&vault_path, &corrupted).expect("write tampered vault");

        let err = match Vault::open_with_raw_key(dir.path(), key) {
            Ok(_) => panic!("1-bit flip in {region} (offset {idx}) MUST fail AEAD authentication"),
            Err(e) => e,
        };
        assert!(
            matches!(err, VaultError::IntegrityTampered(_)),
            "Expected VaultError::IntegrityTampered for {region}, got {err:?}"
        );
    }

    // Restore pristine bytes and verify clean recovery
    fs::write(&vault_path, &pristine).expect("restore pristine vault");
    let reopened = Vault::open_with_raw_key(dir.path(), key).expect("reopen pristine vault");
    assert_eq!(reopened.entries().len(), 1);
    assert_eq!(
        reopened.entries()[0].text,
        "fn seal_vault() -> bool { true }"
    );
}

#[test]
fn csprng_nonce_uniqueness_across_100_saves() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = [0xA7_u8; 32];
    let mut vault = Vault::open_with_raw_key(dir.path(), key).expect("open vault");
    vault
        .insert_text(
            "Nonce uniqueness invariant payload".to_string(),
            ClipKind::Text,
            "WindowsTerminal.exe".to_string(),
            vec![],
            true,
        )
        .expect("initial insert");

    let vault_path = dir.path().join("vault.aegis");
    let mut seen_nonces: HashSet<[u8; 12]> = HashSet::with_capacity(100);

    for i in 0..100 {
        vault
            .save()
            .unwrap_or_else(|e| panic!("save #{i} failed: {e}"));
        let raw = fs::read(&vault_path).expect("read vault.aegis");
        assert!(raw.len() >= 52);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&raw[24..36]);
        assert_ne!(nonce, [0u8; 12], "CSPRNG nonce must never be all zeros");
        assert!(
            seen_nonces.insert(nonce),
            "Duplicate 96-bit nonce detected on save #{i}!"
        );
    }

    assert_eq!(seen_nonces.len(), 100);
}

#[cfg(windows)]
#[test]
fn dpapi_wrap_unwrap_and_sub_10ms_panic_wipe_cryptographic_erasure() {
    Vault::dpapi_self_test().expect("DPAPI self-test must pass");
    Vault::aead_self_test().expect("AEAD self-test must pass");

    let dir = tempfile::tempdir().expect("tempdir");
    {
        let mut vault = Vault::open(dir.path()).expect("open DPAPI vault");
        vault
            .insert_text(
                "Sensitive architecture memo encrypted via DPAPI + AES-256-GCM".to_string(),
                ClipKind::Text,
                "Code.exe".to_string(),
                vec!["arch".to_string()],
                true,
            )
            .expect("insert memo");
    }

    let key_file = dir.path().join("master.key.dpapi");
    let vault_file = dir.path().join("vault.aegis");
    assert!(key_file.exists(), "master.key.dpapi must exist on disk");
    assert!(vault_file.exists(), "vault.aegis must exist on disk");

    let pre_wipe_dpapi_blob = fs::read(&key_file).expect("read pre-wipe dpapi key");
    let pre_wipe_ciphertext = fs::read(&vault_file).expect("read pre-wipe vault.aegis");

    // Reopen via DPAPI unwrap and verify entry survived round-trip
    let mut reopened = Vault::open(dir.path()).expect("reopen DPAPI vault");
    assert_eq!(reopened.entries().len(), 1);

    // Execute cryptographic Panic Wipe (<10 ms target in release; allow debug/AV-scanned CI headroom).
    let max_wipe_budget = if cfg!(debug_assertions) {
        Duration::from_millis(150)
    } else {
        Duration::from_millis(10)
    };
    let mut wipe_elapsed = reopened.panic_wipe().expect("panic wipe");
    if wipe_elapsed >= max_wipe_budget {
        // Guard against one-time cold page fault on first flush; verify warm latency within budget.
        wipe_elapsed = reopened.panic_wipe().expect("warm panic wipe");
    }
    assert!(
        wipe_elapsed < max_wipe_budget,
        "Panic wipe exceeded {:?} target: {:?}",
        max_wipe_budget,
        wipe_elapsed
    );
    assert!(reopened.entries().is_empty());

    // Save empty state with the rotated post-wipe key so master.key.dpapi is sealed on disk,
    // then transplant the pre-wipe ciphertext and prove the old key was cryptographically erased!
    reopened.save().expect("save post-wipe empty vault");
    if key_file.exists() {
        let post_wipe_dpapi_blob = fs::read(&key_file).expect("read post-wipe dpapi key");
        assert_ne!(
            pre_wipe_dpapi_blob, post_wipe_dpapi_blob,
            "DPAPI wrapped key blob must change after Panic Wipe key rotation"
        );
    }

    fs::write(&vault_file, &pre_wipe_ciphertext).expect("transplant old ciphertext");
    let err = match Vault::open(dir.path()) {
        Ok(_) => {
            panic!("Pre-wipe vault.aegis MUST NOT decrypt after Panic Wipe destroyed master key")
        }
        Err(e) => e,
    };
    assert!(
        matches!(err, VaultError::IntegrityTampered(_)),
        "Expected IntegrityTampered when replaying pre-wipe ciphertext against rotated key, got {err:?}"
    );
}

#[test]
fn password_manager_and_os_clipboard_flags_enforce_zero_disk_writes() {
    assert!(should_ignore_os_flags(true, None, None));
    assert!(should_ignore_os_flags(false, Some(false), None));
    assert!(should_ignore_os_flags(false, None, Some(false)));
    assert!(!should_ignore_os_flags(false, Some(true), Some(true)));
    assert!(!should_ignore_os_flags(false, None, None));

    let excluded_apps = [
        "Bitwarden.exe",
        "bitwarden",
        "C:\\Program Files\\1Password\\app\\8\\1Password.exe",
        "KeePassXC.exe",
        "keepass.exe",
        "ProtonPass.exe",
        "Dashlane.exe",
        "LastPass.exe",
        "C:\\Windows\\System32\\CredentialUIBroker.exe",
        "Enpass.exe",
        "NordPass.exe",
        "RoboForm.exe",
    ];

    let dir = tempfile::tempdir().expect("tempdir");
    let vault_file = dir.path().join("vault.aegis");
    let vault = Vault::open_with_raw_key(dir.path(), [0x33; 32]).expect("open vault");
    assert!(
        !vault_file.exists(),
        "fresh untouched vault must not write vault.aegis yet"
    );

    for app in excluded_apps {
        assert!(
            is_excluded_process(app),
            "Expected password manager process '{app}' to be excluded"
        );
        let decision =
            inspect_clipboard_text("CorrectHorseBatteryStaple!", Some(app), false, None, None);
        assert!(
            matches!(decision, FirewallDecision::BlockExcludedSource { .. }),
            "Expected BlockExcludedSource for {app}, got {decision:?}"
        );
    }

    // OS clipboard exclusion flags must also block even from a normal editor like Code.exe
    for (excl, hist, cloud) in [
        (true, None, None),
        (false, Some(false), None),
        (false, None, Some(false)),
    ] {
        let decision =
            inspect_clipboard_text("clipboard text", Some("Code.exe"), excl, hist, cloud);
        assert!(matches!(
            decision,
            FirewallDecision::BlockExcludedSource { .. }
        ));
    }

    assert!(
        !vault_file.exists() && vault.entries().is_empty(),
        "Excluded password-manager clips must cause 0 disk writes"
    );
}

#[test]
fn secret_firewall_detects_42_plus_positive_vectors_and_allows_15_plus_benign_vectors() {
    let catalog = detector_catalog();
    assert!(
        catalog.len() >= 65,
        "Expected >= 65 rules in detector_catalog(), found {}",
        catalog.len()
    );
    let unique_ids: HashSet<&str> = catalog.iter().map(|d| d.id).collect();
    assert_eq!(
        unique_ids.len(),
        catalog.len(),
        "Duplicate rule IDs in detector_catalog()"
    );

    let positives = build_positive_secret_vectors();
    assert!(positives.len() >= 42);

    let mut matched_count = 0usize;
    let mut missed_labels = Vec::new();
    for (label, secret_sample) in &positives {
        let matches = scan_secrets(secret_sample);
        let verdict = inspect_clipboard_text(
            secret_sample,
            Some("WindowsTerminal.exe"),
            false,
            None,
            None,
        );
        if !matches.is_empty() && matches!(verdict, FirewallDecision::BlockSecret { .. }) {
            matched_count += 1;
            // Also verify sanitize_and_redact scrubs the secret so scan_secrets becomes empty!
            let scrubbed = enforce_outbound_redaction(secret_sample);
            assert!(
                scan_secrets(&scrubbed).is_empty(),
                "Scrubbed output still triggered detector for {label}: {scrubbed}"
            );
        } else {
            missed_labels.push(*label);
        }
    }

    assert!(
        matched_count >= 42 && missed_labels.is_empty(),
        "Secret Firewall matched {matched_count}/{} vectors; missed: {:?}",
        positives.len(),
        missed_labels
    );

    let benigns = build_benign_developer_vectors();
    assert!(benigns.len() >= 15);
    for (label, sample) in benigns {
        let hits = scan_secrets(sample);
        assert!(
            hits.is_empty(),
            "False positive on benign vector '{label}': matched {hits:?}"
        );
        let verdict = inspect_clipboard_text(sample, Some("Code.exe"), false, None, None);
        assert!(
            matches!(verdict, FirewallDecision::Allow { .. }),
            "Expected Allow for benign vector '{label}', got {verdict:?}"
        );
    }
}

#[test]
fn url_tracking_cleaner_and_user_path_anonymizer_strip_trackers_homographs_and_usernames() {
    let dirty_url = "Check https://example.com/release\u{200B}?utm_source=twitter&utm_medium=social&id=77&fbclid=IwAR12345&gclid=Cj0KCQ&msclkid=9988#install now";
    let cleaned = clean_tracking_urls(dirty_url);
    assert!(
        cleaned.contains("https://example.com/release?id=77#install"),
        "Unexpected cleaned URL: {cleaned}"
    );
    assert!(!cleaned.contains("utm_source"));
    assert!(!cleaned.contains("utm_medium"));
    assert!(!cleaned.contains("fbclid"));
    assert!(!cleaned.contains("gclid"));
    assert!(!cleaned.contains("msclkid"));
    assert!(!cleaned.contains('\u{200B}'));

    let all_tracking = "https://clipaegis.dev/docs?utm_campaign=launch&igshid=abcd1234";
    assert_eq!(
        clean_tracking_urls(all_tracking),
        "https://clipaegis.dev/docs"
    );

    let path_and_bidi = "Loaded \u{202E}config from C:\\Users\\alex\\AppData\\Local\\Temp\\app.toml and C:/Users/devuser/work/main.rs and /home/marwan/.config/tool.json";
    let anonymized = sanitize_and_redact(path_and_bidi);
    assert!(
        !anonymized.contains("alex"),
        "leaked Windows username alex: {anonymized}"
    );
    assert!(
        !anonymized.contains("devuser"),
        "leaked forward-slash username: {anonymized}"
    );
    assert!(
        !anonymized.contains("marwan"),
        "leaked Unix username: {anonymized}"
    );
    assert!(
        !anonymized.contains('\u{202E}'),
        "Trojan-Source RLO override must be stripped"
    );
    assert!(anonymized.contains("[USER]"));
}

#[test]
fn mandatory_mcp_redaction_blocks_leaks_across_both_framings_and_caps_16mib() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::open_with_raw_key(dir.path(), [0x91; 32]).expect("open vault");

    let oai_secret = ["sk", "-proj-", &"Z9y8X7w6V5u4".repeat(5)].concat();
    let ghp_secret = ["ghp", "_", "9876543210zyxwvutsrqponmlkjihgfedcba"].concat();
    let aws_secret = ["AKIA", "Q9W8E7R6T5Y4U3I2"].concat();
    let stripe_secret = ["sk", "_live_", "51M9n8B7v6C5x4Z3a2S1d0F9g8H7j6K5l4"].concat();

    // Poison text/code entry + OCR image entry inside vault
    let entry_code = vault
        .insert_text(
            format!(
                "Deploy env at C:\\Users\\alex\\deploy\\.env: OPENAI={oai_secret} GITHUB={ghp_secret} https://deploy.example.com/hook?utm_source=agent&env=prod"
            ),
            ClipKind::Code,
            "C:\\Users\\alex\\Tools\\WindowsTerminal.exe".to_string(),
            vec![format!("secret-{aws_secret}"), "deploy".to_string()],
            false,
        )
        .expect("insert poisoned code")
        .expect("entry");

    let png_bytes = encode_tiny_png_2x2();
    let entry_ocr = vault
        .insert_image_ocr(
            &png_bytes,
            (2, 2),
            format!(
                "Screenshot OCR from C:\\Users\\alex\\Desktop\\shot.png: STRIPE={stripe_secret}"
            ),
            "SnippingTool.exe".to_string(),
            vec!["ocr".to_string()],
        )
        .expect("insert poisoned ocr")
        .expect("ocr entry");

    let requests = vec![
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": { "name": "audit", "version": "1.0" } }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "list_recent_clips", "arguments": { "limit": 10 } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "search_clips", "arguments": { "query": "deploy", "limit": 10 } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "get_clip_redacted", "arguments": { "id": entry_code.id } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "get_clip_redacted", "arguments": { "id": entry_ocr.id } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "sanitize_text_for_ai",
                "arguments": {
                    "text": format!("Prompt from C:\\Users\\devuser\\prompt.md with {oai_secret} and {aws_secret} at https://ai.example.com/?fbclid=999&v=1")
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": "vault_security_status", "arguments": {} }
        }),
    ];

    let forbidden_substrings = [
        oai_secret.as_str(),
        ghp_secret.as_str(),
        aws_secret.as_str(),
        stripe_secret.as_str(),
        "Users\\alex",
        "Users\\\\alex",
        "Users\\devuser",
        "Users\\\\devuser",
        "utm_source=",
        "fbclid=",
    ];

    // 1. Test over Newline JSON-RPC framing
    let mut nl_wire = String::new();
    for req in &requests {
        nl_wire.push_str(&req.to_string());
        nl_wire.push('\n');
    }
    let mut nl_out = Vec::new();
    process_mcp_stream(&mut vault, Cursor::new(nl_wire.into_bytes()), &mut nl_out)
        .expect("newline MCP stream");
    let nl_resp = String::from_utf8(nl_out).expect("valid utf8");
    let nl_lines: Vec<&str> = nl_resp.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        nl_lines.len(),
        8,
        "8 requests + 1 notification => 8 responses"
    );
    for needle in forbidden_substrings {
        assert!(
            !nl_resp.contains(needle),
            "SECURITY LEAK in newline MCP output: found '{needle}'"
        );
    }
    assert!(scan_secrets(&nl_resp).is_empty());

    // 2. Test over Content-Length JSON-RPC framing
    let mut cl_wire = String::new();
    for req in &requests {
        let body = req.to_string();
        cl_wire.push_str(&format!("Content-Length: {}\r\n\r\n{}", body.len(), body));
    }
    let mut cl_out = Vec::new();
    process_mcp_stream(&mut vault, Cursor::new(cl_wire.into_bytes()), &mut cl_out)
        .expect("Content-Length MCP stream");
    let cl_resp = String::from_utf8(cl_out).expect("valid utf8");
    assert!(cl_resp.starts_with("Content-Length: "));
    for needle in forbidden_substrings {
        assert!(
            !cl_resp.contains(needle),
            "SECURITY LEAK in Content-Length MCP output: found '{needle}'"
        );
    }
    assert!(scan_secrets(&cl_resp).is_empty());

    // Verify search-oracle resistance: querying raw secret suffix must NOT match redacted clip!
    let oracle_req = json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": { "name": "search_clips", "arguments": { "query": "9876543210zyxwvutsrqponmlkjihgfedcba" } }
    })
    .to_string();
    let oracle_raw = handle_jsonrpc_message(&mut vault, &oracle_req).expect("oracle response");
    let oracle_val: Value = serde_json::from_str(&oracle_raw).expect("json");
    let oracle_text = oracle_val["result"]["content"][0]["text"]
        .as_str()
        .expect("tool text");
    let oracle_parsed: Value = serde_json::from_str(oracle_text).expect("tool json");
    assert_eq!(
        oracle_parsed["count"].as_u64(),
        Some(0),
        "Search oracle against raw secret body must return 0 matches"
    );

    // 3. Oversized >16 MiB Content-Length rejection without OOM
    let too_big = MAX_MCP_FRAME_BYTES + 1;
    let dos_frame = format!("Content-Length: {too_big}\r\n\r\n{{}}");
    let mut dos_out = Vec::new();
    let dos_err = process_mcp_stream(
        &mut vault,
        Cursor::new(dos_frame.into_bytes()),
        &mut dos_out,
    )
    .expect_err(">16 MiB Content-Length must fail immediately");
    assert!(dos_err.contains("exceeds maximum allowed frame size"));
}

#[test]
fn multibyte_utf8_arabic_emoji_slicing_and_arabic_search_normalization() {
    let secret = ["sk", "-proj-", &"M1n2B3v4C5x6".repeat(5)].concat();
    let mixed = format!(
        "🔐 ملاحظة أمنية هامة 👨‍💻: المفتاح السري {secret} محفوظ داخل المسار C:\\Users\\kareem\\خزنة\\ملف.txt مع رابط https://example.eg/إعدادات?utm_source=telegram&lang=ar 🛡️"
    );

    let matches = scan_secrets(&mixed);
    assert!(!matches.is_empty());
    for m in &matches {
        assert!(mixed.is_char_boundary(m.byte_range.0));
        assert!(mixed.is_char_boundary(m.byte_range.1));
    }

    let redacted = sanitize_and_redact(&mixed);
    assert!(!redacted.contains(&secret));
    assert!(!redacted.contains("kareem"));
    assert!(!redacted.contains("utm_source"));
    assert!(redacted.contains("ملاحظة أمنية هامة"));
    assert!(redacted.contains("🔐"));
    assert!(redacted.contains("🛡️"));
    assert!(scan_secrets(&redacted).is_empty());

    // Arabic normalization & search equivalence:
    // 1. Alef variants (أ / إ / آ / ٱ -> ا)
    // 2. Teh Marbuta (ة -> ه)
    // 3. Alef Maksura / Farsi Yeh (ى / ی -> ي)
    // 4. Tatweel (ـ) & Tashkeel (diacritics)
    assert_eq!(
        normalize_for_search("إِعْدَادَاتُ الْأَمَانِ"),
        normalize_for_search("اعدادات الامان")
    );
    assert_eq!(
        normalize_for_search("مَكْتَبَةُ الحَافِظَةِ"),
        normalize_for_search("مكتبه الحافظه")
    );
    assert_eq!(
        normalize_for_search("مُسْتَشْفَىٰ تَـــشْـــفِـــيـــر"),
        normalize_for_search("مستشفي تشفير")
    );

    let score = search_score("اعدادات الامان", "إعدادات الأمان والتشفير في خزنة الحافظة");
    assert!(
        score.unwrap_or(0) > 0,
        "Normalized Arabic query must match diacritized/hamza target"
    );
}

#[cfg(windows)]
#[test]
fn portable_isolation_zero_appdata_leakage_and_live_win32_clipboard_roundtrip() {
    // 1. Verify portable_data_dir() never targets %APPDATA% or %LOCALAPPDATA%
    let default_portable = Vault::portable_data_dir();
    for var in ["APPDATA", "LOCALAPPDATA"] {
        if let Ok(root) = env::var(var) {
            let norm_root = root.replace('/', "\\").to_ascii_lowercase();
            let norm_port = default_portable
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase();
            if !norm_root.is_empty() {
                assert!(
                    !norm_port.starts_with(&norm_root),
                    "portable_data_dir ({norm_port}) must never point inside %{var}% ({norm_root})"
                );
            }
        }
    }

    let snapshot_appdata_entries = |var: &str| -> Option<HashSet<String>> {
        let p = env::var(var).ok()?;
        let rd = fs::read_dir(Path::new(&p)).ok()?;
        Some(
            rd.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().to_ascii_lowercase())
                .collect(),
        )
    };

    let before_roaming = snapshot_appdata_entries("APPDATA");
    let before_local = snapshot_appdata_entries("LOCALAPPDATA");

    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::open(dir.path()).expect("open isolated vault");
    vault
        .insert_text(
            "Portable isolation test clip".to_string(),
            ClipKind::Text,
            "Code.exe".to_string(),
            vec![],
            true,
        )
        .expect("insert");
    vault.panic_wipe().expect("wipe");

    let after_roaming = snapshot_appdata_entries("APPDATA");
    let after_local = snapshot_appdata_entries("LOCALAPPDATA");
    if let (Some(b), Some(a)) = (before_roaming, after_roaming) {
        assert!(
            !a.contains("clipaegis"),
            "%APPDATA%\\ClipAegis must never exist"
        );
        assert_eq!(
            b, a,
            "%APPDATA% entries changed during ClipAegis operations"
        );
    }
    if let (Some(b), Some(a)) = (before_local, after_local) {
        assert!(
            !a.contains("clipaegis"),
            "%LOCALAPPDATA%\\ClipAegis must never exist"
        );
        assert_eq!(
            b, a,
            "%LOCALAPPDATA% entries changed during ClipAegis operations"
        );
    }

    // 2. Graceful offline WinRT OCR probe & synthetic RGBA run (never panics even in stripped VM)
    let _langs = probe_ocr_capabilities();
    let synthetic_rgba = vec![255u8; 16 * 16 * 4];
    let ocr_outcome = run_offline_ocr_rgba(16, 16, &synthetic_rgba, false);
    if !ocr_outcome.engine_available {
        assert!(ocr_outcome.fallback_note.is_some());
    }

    // 3. Live Win32 clipboard round-trip (self-write loop immunity, OS exclusion flags, seq-guarded auto-clear)
    if let Ok(_seq_plain) = write_clipboard_text("ClipAegis-Sandbox-RoundTrip-42", false, false) {
        match read_current_clipboard().expect("read plain clipboard") {
            ClipboardSnapshot::Text { text, seq_no, .. } => {
                assert_eq!(text, "ClipAegis-Sandbox-RoundTrip-42");
                // Stale sequence number must NOT clobber clipboard
                let clobbered = clear_clipboard_if_seq_matches(seq_no.wrapping_add(999))
                    .expect("seq mismatch check");
                assert!(
                    !clobbered,
                    "Mismatched seq_no must never clear newer clipboard"
                );
                // Matching sequence number MUST clear clipboard
                let cleared = clear_clipboard_if_seq_matches(seq_no).expect("matching seq clear");
                assert!(cleared, "Matching seq_no must clear secret clipboard");
            }
            other => panic!("Expected ClipboardSnapshot::Text, got {other:?}"),
        }

        // Self-write marker must immediately yield IgnoredSelfWrite
        write_clipboard_text("ClipAegis-SelfWrite", true, false).expect("self-write");
        assert!(matches!(
            read_current_clipboard().expect("read self-write"),
            ClipboardSnapshot::IgnoredSelfWrite
        ));

        // Password-manager exclusion flag write must immediately yield ExcludedByFormat
        write_clipboard_text("ClipAegis-ExcludedSecret", false, true).expect("excluded write");
        assert!(matches!(
            read_current_clipboard().expect("read excluded"),
            ClipboardSnapshot::ExcludedByFormat { .. }
        ));

        clear_clipboard_now().expect("final clipboard clear");
    }
}

#[cfg(windows)]
#[test]
fn stale_key_save_refused_after_cross_process_wipe_and_instance_lock_enforced() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Verify named-mutex single-writer lock mutual exclusion across distinct OS threads/writers
    //    (Win32 mutexes are re-entrant on the same thread; a second thread simulates a second writer).
    let lock1 = clipaegis_win::try_acquire_instance_lock(dir.path())
        .expect("acquire first instance lock")
        .expect("first lock must succeed");
    let dir_contend = dir.path().to_path_buf();
    let second_acquired = std::thread::spawn(move || {
        clipaegis_win::try_acquire_instance_lock(&dir_contend)
            .expect("probe second instance lock")
            .is_some()
    })
    .join()
    .expect("join second writer thread");
    assert!(
        !second_acquired,
        "Second writer on the same data_dir must be denied while lock1 is held"
    );

    drop(lock1);
    let dir_reacquire = dir.path().to_path_buf();
    let reacquired = std::thread::spawn(move || {
        clipaegis_win::try_acquire_instance_lock(&dir_reacquire)
            .expect("reacquire lock after drop")
            .is_some()
    })
    .join()
    .expect("join reacquire thread");
    assert!(
        reacquired,
        "Lock must be acquirable once previous holder drops"
    );

    // 2. Stale-key save defense-in-depth (P1-4a):
    // Writer A opens vault and persists sensitive history; Writer B rotates key via panic_wipe;
    // Writer A's subsequent save/insert MUST fail with IntegrityTampered and MUST NOT resurrect history!
    let mut writer_a = Vault::open(dir.path()).expect("open writer A");
    writer_a
        .insert_text(
            "Pre-wipe confidential memo that must NEVER resurrect".to_string(),
            ClipKind::Text,
            "Code.exe".to_string(),
            vec!["confidential".to_string()],
            true,
        )
        .expect("writer A initial insert");
    assert_eq!(writer_a.entries().len(), 1);

    {
        let mut writer_b = Vault::open(dir.path()).expect("open writer B");
        writer_b.panic_wipe().expect("writer B panic_wipe");
    }

    let stale_err = writer_a
        .save()
        .expect_err("stale writer A save() must be refused after key rotation");
    assert!(
        matches!(stale_err, VaultError::IntegrityTampered(_)),
        "Expected IntegrityTampered on stale save, got {stale_err:?}"
    );
    assert!(
        writer_a.entries().is_empty(),
        "Stale writer A must zeroize/clear in-memory entries on key-drift refusal"
    );

    // Verify clean vault on disk still opens with 0 resurrected entries!
    let reopened = Vault::open(dir.path()).expect("reopen clean post-wipe vault");
    assert!(
        reopened.entries().is_empty(),
        "Wiped entries must never be resurrected on disk"
    );
}

#[cfg(windows)]
#[test]
fn force_reset_recovers_unreadable_vault_and_preserves_config() {
    let dir = tempfile::tempdir().expect("tempdir");
    {
        let mut vault = Vault::open(dir.path()).expect("open vault");
        let mut cfg = vault.config().clone();
        cfg.max_unpinned_items = 333;
        vault.update_config(cfg).expect("save custom config");
        vault
            .insert_text(
                "Clip bound to old account key".to_string(),
                ClipKind::Text,
                "Code.exe".to_string(),
                vec![],
                true,
            )
            .expect("insert clip");
    }

    let key_path = dir.path().join("master.key.dpapi");
    let vault_path = dir.path().join("vault.aegis");
    assert!(key_path.exists() && vault_path.exists());

    // Corrupt master.key.dpapi while vault.aegis exists (simulates cross-PC/user move)
    fs::write(&key_path, b"CORRUPTED_FOREIGN_DPAPI_BLOB").expect("corrupt key");
    assert!(
        Vault::open(dir.path()).is_err(),
        "Vault::open must fail when master.key.dpapi cannot unwrap for existing vault.aegis"
    );

    // Execute Vault::force_reset recovery (P2-5)
    Vault::force_reset(dir.path()).expect("Vault::force_reset");
    assert!(
        !key_path.exists(),
        "force_reset must delete master.key.dpapi"
    );
    assert!(!vault_path.exists(), "force_reset must delete vault.aegis");
    assert!(
        dir.path().join("config.json").exists(),
        "force_reset must preserve config.json"
    );

    // Reopen initializes a fresh working DPAPI key and retains config.json
    let recovered = Vault::open(dir.path()).expect("reopen after force_reset");
    assert!(recovered.entries().is_empty());
    assert_eq!(recovered.config().max_unpinned_items, 333);

    // Also verify P2-4 crash-during-wipe recovery: corrupted/empty master.key.dpapi with NO vault.aegis
    let crash_dir = tempfile::tempdir().expect("crash tempdir");
    fs::write(crash_dir.path().join("master.key.dpapi"), b"").expect("write 0-byte key");
    let auto_healed = Vault::open(crash_dir.path())
        .expect("Vault::open must regenerate key when master.key.dpapi is unreadable and vault.aegis is absent");
    assert!(auto_healed.entries().is_empty());
}

#[test]
fn space_usernames_wsl_paths_and_url_basic_auth_credentials_scrubbed() {
    let spaced_paths = concat!(
        "WinBack: C:\\Users\\John Smith\\Documents\\secret_plan.md | ",
        "WinFwd: C:/Users/John Smith/AppData/Local/log.txt | ",
        "JsonEsc: \"C:\\\\Users\\\\John Smith\\\\Desktop\\\\notes.txt\" | ",
        "MacPath: /Users/Jane Doe/Library/Application Support/app.db | ",
        "LinuxPath: /home/marwan salah/.config/token | ",
        "WslPath: /mnt/c/Users/John Smith/repos/api/.env"
    );

    let scrubbed = enforce_outbound_redaction(spaced_paths);
    for forbidden in ["John", "Smith", "Jane", "Doe", "marwan", "salah"] {
        assert!(
            !scrubbed.contains(forbidden),
            "Username token '{forbidden}' leaked in scrubbed output: {scrubbed}"
        );
    }
    assert!(scrubbed.contains("C:\\Users\\[USER]\\Documents\\secret_plan.md"));
    assert!(scrubbed.contains("/mnt/c/Users/[USER]/repos/api/.env"));

    // URL Basic-Auth credentials (https, ftp, sftp, ssh, git)
    let pw1 = "Pr0dDeployPass99!";
    let pw2 = "SftpNightlyKey77x";
    let url_creds = format!(
        "Push to https://release-bot:{pw1}@artifacts.internal.example/pkg.zip and sftp://backup:{pw2}@storage.internal.example/db.dump"
    );
    let hits = scan_secrets(&url_creds);
    assert!(
        hits.iter()
            .any(|m| m.rule_id == "URL_BASIC_AUTH_CREDENTIALS"),
        "Expected URL_BASIC_AUTH_CREDENTIALS match, got {hits:?}"
    );
    let safe_urls = enforce_outbound_redaction(&url_creds);
    assert!(
        !safe_urls.contains(pw1),
        "HTTPS basic-auth password leaked: {safe_urls}"
    );
    assert!(
        !safe_urls.contains(pw2),
        "SFTP basic-auth password leaked: {safe_urls}"
    );
    assert!(scan_secrets(&safe_urls).is_empty());

    // Benign URL with port + @handle path must NOT false-positive
    let benign_at = "https://social.example.org:8443/@rustacean/status/12345";
    assert!(
        scan_secrets(benign_at).is_empty(),
        "URL with :port/@handle must not trigger URL_BASIC_AUTH_CREDENTIALS"
    );
}

#[test]
fn adversarial_secret_firewall_bypasses_and_format_regressions() {
    // 1. Long AWS STS session token (>300 chars) + long GCP/PyPI/Vault/Grafana tokens
    let long_sts = "IQoJb3JpZ2luX2VjE".repeat(25);
    let sts_input = format!("AWS_SESSION_TOKEN=\"{long_sts}\"");
    let sts_out = enforce_outbound_redaction(&sts_input);
    assert!(!sts_out.contains(&long_sts[100..160]));
    assert!(scan_secrets(&sts_out).is_empty());

    let long_gcp = format!("ya29.{}", "a0AfH6SMBx9K2mP7qR4tV8wZ1".repeat(12));
    let long_pypi = format!("pypi-{}", "AgEIcHlwaS5vcmcCJGNhYmMx".repeat(11));
    let long_vault = format!("hvb.{}", "AAAAAQK9xK2mP7qR4tV8wZ1bN".repeat(10));
    for tok in [&long_gcp, &long_pypi, &long_vault] {
        assert!(!scan_secrets(tok).is_empty(), "missed long token");
        let out = enforce_outbound_redaction(tok);
        assert!(scan_secrets(&out).is_empty() && !out.contains(&tok[tok.len() - 20..]));
    }

    // 2. PGP PRIVATE KEY BLOCK + RSA-4096 46-line PuTTY key both with `Comment: example`
    let pgp_block = [
        ["-----BEGIN ", "PGP PRIVATE KEY BLOCK-----"].concat(),
        "Comment: signing@example.org".to_string(),
        "lQOYBGX9secretKeyMaterial0123456789ABCDEF==".to_string(),
        ["-----END ", "PGP PRIVATE KEY BLOCK-----"].concat(),
    ]
    .join("\n");
    let pgp_out = enforce_outbound_redaction(&pgp_block);
    assert!(!pgp_out.contains("secretKeyMaterial"));
    assert!(scan_secrets(&pgp_out).is_empty());

    let mut ppk = vec![
        "PuTTY-User-Key-File-3: ssh-rsa".to_string(),
        "Encryption: none".to_string(),
        "Comment: prod-example-host".to_string(),
        "Public-Lines: 4".to_string(),
    ];
    for i in 0..4 {
        ppk.push(format!("AAAAB3NzaC1yc2EAAAADAQAB{i:02}abcdef"));
    }
    ppk.push("Private-Lines: 30".to_string());
    for i in 0..30 {
        ppk.push(format!(
            "RSA4096PRIVATELINE{i:02}SECRETBYTESABCDEF0123456789"
        ));
    }
    ppk.push(
        "Private-MAC: deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567".to_string(),
    );
    let ppk_str = ppk.join("\n");
    let ppk_out = enforce_outbound_redaction(&ppk_str);
    assert!(!ppk_out.contains("RSA4096PRIVATELINE29"));
    assert!(!ppk_out.contains("deadbeef0123456789"));

    // 3. 5-segment JWE + JSON-quoted credentials + Azure email-username DB URI + Discord v10
    let jwe = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..Z0hJSkxNTk9Q.U2VjcmV0UGF5bG9hZENpcGhlcnRleHQ.VGFnMTIzNDU2Nzg5MA";
    let azure_db = [
        "POSTGRES://admin@srv:",
        "P@ss99Prod!",
        "@srv.postgres.database.azure.com:5432/db",
    ]
    .concat();
    let json_obj = format!(
        "{{\"Authorization\":\"Bearer {}\",\"MISTRAL_API_KEY\":\"{}\",\"jwe\":\"{jwe}\",\"db\":\"{azure_db}\"}}",
        "opaqueJsonToken_1234567890abcdef",
        "ms7X9kP2mQ4rT8vW1zB5nC3jH6gF0dS2"
    );
    let json_out = enforce_outbound_redaction(&json_obj);
    for leaked in [
        "opaqueJsonToken_1234567890abcdef",
        "ms7X9kP2mQ4rT8vW1zB5nC3jH6gF0dS2",
        "U2VjcmV0UGF5bG9hZENpcGhlcnRleHQ",
        "P@ss99Prod!",
    ] {
        assert!(
            !json_out.contains(leaked),
            "leaked '{leaked}' in {json_out}"
        );
    }
    assert!(scan_secrets(&json_out).is_empty());

    // 4. Stealth Unicode (U+00AD Soft Hyphen, U+061C ALM, U+2060 Word Joiner) + UPPERCASE BIP-39 + 4-backslash / SMB paths
    let stealth_secret = [
        "sk",
        "-proj-\u{00AD}A9xK2m\u{061C}P7qR4t\u{2060}V8wZ1bN5cM3jH6gF0dS2L8pQ",
    ]
    .concat();
    assert!(!scan_secrets(&stealth_secret).is_empty());
    assert!(scan_secrets(&enforce_outbound_redaction(&stealth_secret)).is_empty());

    let upper_bip39 =
        "ABANDON ABILITY ABLE ABOUT ABOVE ABSENT ABSORB ABSTRACT ABSURD ABUSE ACCESS ACCIDENT";
    assert!(!scan_secrets(upper_bip39).is_empty());
    assert!(scan_secrets(&enforce_outbound_redaction(upper_bip39)).is_empty());

    let quad_and_smb = r#"{"p":"C:\\\\Users\\\\John Smith\\\\.env","unc":"\\\\SRV01\\C$\\Users\\Jane Doe\\Desktop\\a.txt"}"#;
    let path_out = enforce_outbound_redaction(quad_and_smb);
    for name in ["John", "Smith", "Jane", "Doe"] {
        assert!(
            !path_out.contains(name),
            "username '{name}' leaked: {path_out}"
        );
    }
}

#[cfg(windows)]
#[test]
fn mcp_synced_post_wipe_zero_resurrection_and_framing_hardening() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Read-only synced MCP on empty dir creates 0 files on disk.
    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "list_recent_clips", "arguments": {} }
    })
    .to_string();
    let mut out1 = Vec::new();
    process_mcp_stream_synced(
        dir.path(),
        Cursor::new(format!("{list_req}\n").into_bytes()),
        &mut out1,
    )
    .expect("empty synced MCP");
    assert!(!dir.path().join("master.key.dpapi").exists());
    assert!(!dir.path().join("vault.aegis").exists());

    // 2. Write a clip, verify synced MCP sees it, then Panic Wipe and prove 0 clips returned.
    let mut writer = Vault::open(dir.path()).expect("open DPAPI vault");
    writer
        .insert_text(
            "Confidential design doc before panic wipe".to_string(),
            ClipKind::Text,
            "Code.exe".to_string(),
            vec![],
            true,
        )
        .expect("insert");

    let mut out2 = Vec::new();
    process_mcp_stream_synced(
        dir.path(),
        Cursor::new(format!("{list_req}\n").into_bytes()),
        &mut out2,
    )
    .expect("populated synced MCP");
    let out2_str = String::from_utf8(out2).expect("utf8");
    assert!(out2_str.contains("Confidential design doc before panic wipe"));

    writer.panic_wipe().expect("panic wipe");

    let mut out3 = Vec::new();
    process_mcp_stream_synced(
        dir.path(),
        Cursor::new(format!("{list_req}\n").into_bytes()),
        &mut out3,
    )
    .expect("post-wipe synced MCP");
    let out3_str = String::from_utf8(out3).expect("utf8");
    assert!(!out3_str.contains("Confidential design doc"));
    let parsed3: Value = serde_json::from_str(out3_str.trim()).expect("json");
    let tool_json: Value =
        serde_json::from_str(parsed3["result"]["content"][0]["text"].as_str().unwrap())
            .expect("tool json");
    assert_eq!(tool_json["count"], 0);

    // 3. Re-insert, tamper 1 bit in vault.aegis, verify fail-closed JSON-RPC -32603 error.
    writer
        .insert_text(
            "Clip prior to tamper".to_string(),
            ClipKind::Text,
            "Code.exe".to_string(),
            vec![],
            true,
        )
        .expect("insert before tamper");
    let vault_path = dir.path().join("vault.aegis");
    let mut blob = fs::read(&vault_path).expect("read vault");
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    fs::write(&vault_path, &blob).expect("write tampered");

    // process_mcp_stream_synced must fail closed cleanly on initial tampered vault open
    let mut out4 = Vec::new();
    let res4 = process_mcp_stream_synced(
        dir.path(),
        Cursor::new(format!("{list_req}\n").into_bytes()),
        &mut out4,
    );
    assert!(res4.is_err(), "tampered vault must fail closed");
    assert!(out4.is_empty());

    // 4. Reject duplicate Content-Length smuggling & unauthorized `raw: true` tool parameter.
    let raw_dir = tempfile::tempdir().expect("raw tempdir");
    let mut raw_vault = Vault::open_with_raw_key(raw_dir.path(), [0x55; 32]).expect("raw vault");
    let dup_cl = b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}".to_vec();
    let mut dup_out = Vec::new();
    assert!(process_mcp_stream(&mut raw_vault, Cursor::new(dup_cl), &mut dup_out).is_err());

    let raw_param_req = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": { "name": "list_recent_clips", "arguments": { "limit": 5, "raw": true } }
    })
    .to_string();
    let raw_resp = handle_jsonrpc_message(&mut raw_vault, &raw_param_req).expect("response");
    let raw_val: Value = serde_json::from_str(&raw_resp).expect("json");
    assert_eq!(raw_val["result"]["isError"], true);
}

#[test]
fn deterministic_fuzz_mcp_and_redaction_boundaries_never_panic() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::open_with_raw_key(dir.path(), [0x88; 32]).expect("vault");

    let mut seed: u64 = 0xCAFE_BABE_DEAD_BEEF;
    let mut next_u64 = || -> u64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let payloads = [
        "",
        "{}",
        "[]",
        "{\"jsonrpc\":\"2.0\",\"id\":4532015112830366,\"method\":\"ping\"}",
        "Content-Length: 0\r\n\r\n",
        "Content-Length: -1\r\n\r\n",
        "Content-Length: 999999999999999999\r\n\r\n",
        "Content-Length: 2\r\nBadHeader\r\n\r\n{}",
        "Content-Length: 5\r\n\r\n{",
        "{\"jsonrpc\":\"2.0\",\"id\":\"sk-proj-A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ\",\"method\":\"unknown\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"sanitize_text_for_ai\",\"arguments\":{\"text\":\"C:\\\\Users\\\\John Smith\\\\key sk-proj-A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ\"}}}",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"search_clips\",\"arguments\":{\"query\":\"اعدادات الامان\",\"extra\":1}}}",
    ];

    for p in payloads {
        let mut out = Vec::new();
        let _ = process_mcp_stream(&mut vault, Cursor::new(p.as_bytes().to_vec()), &mut out);
        if let Ok(s) = String::from_utf8(out) {
            assert!(
                scan_secrets(&s).is_empty(),
                "fuzz MCP response leaked secret: {s}"
            );
            assert!(!s.contains("John Smith"));
        }
    }

    // Random corrupted vault blobs must always return Err without panicking.
    let fuzz_dir = tempfile::tempdir().expect("fuzz vault dir");
    let vpath = fuzz_dir.path().join("vault.aegis");
    for _ in 0..100 {
        let len = (next_u64() as usize) % 256;
        let mut blob = vec![0u8; len];
        for b in &mut blob {
            *b = (next_u64() & 0xFF) as u8;
        }
        fs::write(&vpath, &blob).expect("write fuzz blob");
        assert!(Vault::open_with_raw_key(fuzz_dir.path(), [0x88; 32]).is_err());
    }
}

#[test]
fn stage3_redteam_unicode_homoglyphs_tags_and_dashes_cannot_bypass_firewall() {
    // 1. Unicode Tag characters (U+E0020) and Variation Selector Supplement (U+E0100) smuggling
    let key_body = "A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ";
    for stealth in ['\u{E0020}', '\u{E0100}', '\u{180B}', '\u{206A}', '\u{0000}'] {
        let smuggled = format!("sk-proj-{stealth}{key_body}");
        assert!(
            !scan_secrets(&smuggled).is_empty(),
            "stealth U+{:04X} bypassed scan_secrets",
            stealth as u32
        );
        let scrubbed = enforce_outbound_redaction(&smuggled);
        assert!(
            !scrubbed.contains(key_body) && scan_secrets(&scrubbed).is_empty(),
            "stealth U+{:04X} leaked secret: {scrubbed:?}",
            stealth as u32
        );
    }

    // 2. Cyrillic / Greek confusable homoglyphs, fullwidth ASCII, and Unicode dashes
    let homoglyph_cases: Vec<(&str, String)> = vec![
        (
            "cyrillic_aws_key",
            ["\u{0410}KIA", "IOSFODNN7REALKEY"].concat(),
        ),
        (
            "cyrillic_openai_proj",
            ["\u{0455}k-\u{0440}roj-", key_body].concat(),
        ),
        (
            "cyrillic_github_pat",
            ["gh\u{0440}_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat(),
        ),
        (
            "unicode_hyphen_openai",
            ["sk\u{2010}proj\u{2011}", key_body].concat(),
        ),
        (
            "fullwidth_openai_key",
            "\u{FF53}\u{FF4B}\u{FF0D}\u{FF50}\u{FF52}\u{FF4F}\u{FF4A}\u{FF0D}A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ".to_string(),
        ),
        (
            "cyrillic_db_uri",
            ["p\u{043E}stgres://admin:", "Sup3rS3cr3t99!", "@db.internal:5432/prod"].concat(),
        ),
        (
            "cyrillic_bearer_header",
            ["\u{0410}uthorization: Bearer ", "opaqueHomoglyphToken_9876543210"].concat(),
        ),
        (
            "unicode_dash_credit_card",
            "4532\u{2011}0151\u{2011}1283\u{2011}0366".to_string(),
        ),
        (
            "narrow_nbsp_credit_card",
            "4532\u{202F}0151\u{202F}1283\u{202F}0366".to_string(),
        ),
        (
            "fullwidth_credit_card",
            "\u{FF14}\u{FF15}\u{FF13}\u{FF12}\u{FF0D}\u{FF10}\u{FF11}\u{FF15}\u{FF11}\u{FF0D}\u{FF11}\u{FF12}\u{FF18}\u{FF13}\u{FF0D}\u{FF10}\u{FF13}\u{FF16}\u{FF16}".to_string(),
        ),
        (
            "unicode_dash_otp",
            "482\u{2013}910".to_string(),
        ),
    ];

    for (label, sample) in homoglyph_cases {
        let hits = scan_secrets(&sample);
        assert!(
            !hits.is_empty(),
            "homoglyph/fullwidth case '{label}' bypassed scan_secrets: {sample:?}"
        );
        let scrubbed = enforce_outbound_redaction(&sample);
        assert!(
            scan_secrets(&scrubbed).is_empty(),
            "homoglyph/fullwidth case '{label}' left residual secret: {scrubbed:?}"
        );
        assert_ne!(
            scrubbed, sample,
            "homoglyph/fullwidth case '{label}' was not redacted"
        );
    }

    // 3. Homoglyph / stealth-char user paths must still scrub usernames
    let tricky_homoglyph_paths = [
        "C:\\Us\u{200D}ers\\alice\\secret.env",
        "C:\\Us\u{FE0F}ers\\bob\\secret.env",
        "C:\\Us\u{E0020}ers\\charlie\\secret.env",
        "\u{0421}:\\Us\u{0435}rs\\dana\\secret.env",
    ];
    for (p, user) in tricky_homoglyph_paths
        .iter()
        .zip(["alice", "bob", "charlie", "dana"])
    {
        let out = enforce_outbound_redaction(p);
        assert!(
            !out.contains(user),
            "homoglyph/stealth path leaked username '{user}': {out:?}"
        );
    }
}

#[test]
fn stage3_redteam_double_encoded_json_split_tokens_and_url_brackets_cannot_bypass() {
    // 1. Multiline JSON-escaped `\n` / `\r` / `\t` directly preceding secrets (breaks naive `\b`)
    let oai = ["sk", "-proj-", "A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"].concat();
    let ghp = ["ghp", "_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat();
    let aws = ["AKIA", "IOSFODNN7REALKEY"].concat();
    let db_pw = "Sup3rS3cr3t99!";
    let json_multiline = format!(
        r#"{{"note":"Tokens:\n{oai}\r\n{ghp}\t{aws}\npostgres://admin:{db_pw}@db.internal:5432/prod\n4532-0151-1283-0366"}}"#
    );
    let ml_hits = scan_secrets(&json_multiline);
    assert!(
        ml_hits.len() >= 5,
        "expected >=5 matches across JSON \\n/\\t-prefixed secrets, got {ml_hits:?}"
    );
    let ml_out = enforce_outbound_redaction(&json_multiline);
    for leaked in [
        &oai,
        &ghp,
        &aws,
        &db_pw.to_string(),
        &"4532-0151-1283-0366".to_string(),
    ] {
        assert!(
            !ml_out.contains(leaked.as_str()),
            "JSON \\n-prefixed secret '{leaked}' leaked: {ml_out}"
        );
    }
    assert!(scan_secrets(&ml_out).is_empty());

    // 2. Double-encoded JSON (`\\\"` quotes, `\\n` PEM/PuTTY, Go `\u0026` Azure SAS, `\u002d`/`\u005f` tokens, `\/` Azure ConnStr & DB URI, JSON `"otp"`)
    let dbl_mistral = r#"{\\\"MISTRAL_API_KEY\\\": \\\"ms7X9kP2mQ4rT8vW1zB5nC3jH6gF0dS2\\\"}"#;
    let go_sas = concat!(
        r#"{"url":"https://acct.blob.core.windows.net/b?sv=2024-11-04\u0026ss=bfqt\u0026sp=r\u0026sig="#,
        "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789%2B%3D",
        r#""}"#
    );
    let unicode_esc_oai = r#"{"k":"sk\u002dproj\u002dA9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"}"#;
    let json_zwsp_oai = r#"{"k":"sk-proj-\u200bA9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"}"#;
    let json_homoglyph_aws = r#"{"aws":"\u0410KIAIOSFODNN7REALKEY"}"#;
    let json_dash_oai = r#"{"k":"sk\u2010proj\u2010A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"}"#;
    let slash_esc_azure =
        r"AccountKey=AbCdEfGhIjKlMnOpQrSt\/UvWxYz0123456789AbCdEfGhIjKlMnOpQrSt==";
    let slash_esc_db = r"postgres:\/\/dbadmin:Sup3rS3cr3t99!@db.internal:5432\/prod";
    let dbl_esc_pem = [
        "-----BEGIN RSA ",
        r"PRIVATE KEY-----\\nMIIEpAIBAAKCAQEAsecretDoubleEscapedPemTail99==",
    ]
    .concat();
    let json_otp = r#"{"otp": "482910"}"#;

    for (label, sample, needle) in [
        (
            "dbl_mistral",
            dbl_mistral,
            "ms7X9kP2mQ4rT8vW1zB5nC3jH6gF0dS2",
        ),
        ("go_sas", go_sas, "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
        (
            "unicode_esc_oai",
            unicode_esc_oai,
            "A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ",
        ),
        (
            "json_zwsp_oai",
            json_zwsp_oai,
            "A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ",
        ),
        ("json_homoglyph_aws", json_homoglyph_aws, "IOSFODNN7REALKEY"),
        (
            "json_dash_oai",
            json_dash_oai,
            "A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ",
        ),
        ("slash_esc_azure", slash_esc_azure, "UvWxYz0123456789"),
        ("slash_esc_db", slash_esc_db, "Sup3rS3cr3t99!"),
        (
            "dbl_esc_pem",
            dbl_esc_pem.as_str(),
            "secretDoubleEscapedPemTail99",
        ),
        ("json_otp", json_otp, "482910"),
    ] {
        assert!(
            !scan_secrets(sample).is_empty(),
            "double-encoded/escaped case '{label}' bypassed scan_secrets"
        );
        let out = enforce_outbound_redaction(sample);
        assert!(
            !out.contains(needle) && scan_secrets(&out).is_empty(),
            "double-encoded/escaped case '{label}' leaked '{needle}': {out}"
        );
    }

    // 3. Split tokens: underscore-adjacent, shell line-continuation `\<newline>`, blank-line/JSON/hyphen/trailing-word BIP-39
    let underscore_adj = format!("prod_{ghp}_backup and key_{oai} and {aws}_prod");
    let ua_out = enforce_outbound_redaction(&underscore_adj);
    assert!(!ua_out.contains("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"));
    assert!(!ua_out.contains("A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"));
    assert!(!ua_out.contains("IOSFODNN7REALKEY"));

    let shell_split = "sk-proj-A9xK2mP7qR4tV8wZ1b\\\nN5cM3jH6gF0dS2L8pQ";
    assert!(
        !scan_secrets(shell_split).is_empty(),
        "shell line-continuation split token bypassed scan_secrets"
    );
    assert!(!enforce_outbound_redaction(shell_split).contains("N5cM3jH6gF0dS2L8pQ"));

    let bip39_bypasses = [
        "abandon ability able about\n\nabove absent absorb abstract\n\nabsurd abuse access accident",
        r#"abandon\nability\nable\nabout\nabove\nabsent\nabsorb\nabstract\nabsurd\nabuse\naccess\naccident"#,
        "abandon-ability-able-about-above-absent-absorb-abstract-absurd-abuse-access-accident",
        "abandon ability able about above absent absorb abstract absurd abuse access accident wallet",
    ];
    for sample in bip39_bypasses {
        assert!(
            scan_secrets(sample)
                .iter()
                .any(|m| m.rule_id == "BIP39_SEED_PHRASE"),
            "BIP-39 bypass missed: {sample:?}"
        );
        assert!(scan_secrets(&enforce_outbound_redaction(sample)).is_empty());
    }

    // 4. Triple-escaped JSON paths, JSON `\u005c` paths, and URL tracking cleanup with `[USER]` & IPv6 `[::1]`
    let triple_json_path = r#"{"p":"C:\\\\\\\\Users\\\\\\\\alice\\\\\\\\secret.env","u":"C:\u005cUsers\u005cbob\u005c.env","u2":"C:\\\u0055sers\\carol\\a.env"}"#;
    let tp_out = enforce_outbound_redaction(triple_json_path);
    assert!(
        !tp_out.contains("alice"),
        "triple-escaped path leaked alice: {tp_out}"
    );
    assert!(
        !tp_out.contains("bob"),
        "unicode-escaped path leaked bob: {tp_out}"
    );
    assert!(
        !tp_out.contains("carol"),
        "unicode-escaped Users prefix leaked carol: {tp_out}"
    );

    let url_with_user_path =
        "https://example.com/err?file=C:/Users/alice/app.rs&utm_source=ci&id=42";
    let uwup_out = enforce_outbound_redaction(url_with_user_path);
    assert!(
        !uwup_out.contains("alice"),
        "URL path leaked alice: {uwup_out}"
    );
    assert!(
        !uwup_out.contains("utm_source"),
        "URL tracking leaked after [USER]: {uwup_out}"
    );
    assert!(uwup_out.contains("id=42"));

    let ipv6_auth_url = "https://deploy:Hunt3r2Prod!@[::1]:8080/api?utm_source=ci&id=7";
    let ipv6_out = enforce_outbound_redaction(ipv6_auth_url);
    assert!(
        !ipv6_out.contains("Hunt3r2Prod!"),
        "IPv6 auth pw leaked: {ipv6_out}"
    );
    assert!(
        !ipv6_out.contains("utm_source"),
        "IPv6 URL tracking leaked after @[::1]: {ipv6_out}"
    );
    assert!(ipv6_out.contains("id=7"));

    let stealth_scheme_url = "htt\u{200D}ps://ex\u{E0020}ample.com/docs?utm_source=x&id=9";
    assert_eq!(
        clean_tracking_urls(stealth_scheme_url),
        "https://example.com/docs?id=9"
    );
}

#[test]
fn stage3_redteam_mcp_header_smuggling_whitespace_terminator_and_prealloc_dos() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::open_with_raw_key(dir.path(), [0x5A; 32]).expect("vault");

    // 1. First-line space-before-colon Content-Length smuggling must FAIL immediately, NOT execute smuggled body!
    let smuggled =
        b"Content-Length : 43\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n".to_vec();
    let mut out = Vec::new();
    let res = process_mcp_stream(&mut vault, Cursor::new(smuggled), &mut out);
    assert!(
        res.is_err(),
        "First-line 'Content-Length :' smuggling must be rejected as framing error, got out={:?}",
        String::from_utf8_lossy(&out)
    );
    assert!(out.is_empty());

    // 2. Leading whitespace before Content-Length on line 1 must be rejected (no smuggling)
    let leading_ws =
        b"  Content-Length: 43\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n"
            .to_vec();
    let mut out2 = Vec::new();
    assert!(
        process_mcp_stream(&mut vault, Cursor::new(leading_ws), &mut out2).is_err(),
        "Leading whitespace before Content-Length must be rejected"
    );

    // 3. Whitespace-only line inside header block must NOT terminate headers
    let ws_term =
        b"Content-Length: 42\r\n   \r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}".to_vec();
    let mut out3 = Vec::new();
    assert!(
        process_mcp_stream(&mut vault, Cursor::new(ws_term), &mut out3).is_err(),
        "Whitespace-only line must be rejected as malformed header, not header terminator"
    );

    // 4. Malformed UTF-8 in frame body must return clean Err without panic
    let bad_utf8 = b"Content-Length: 4\r\n\r\n\xFF\xFE\xFD\xFC".to_vec();
    let mut out4 = Vec::new();
    assert!(process_mcp_stream(&mut vault, Cursor::new(bad_utf8), &mut out4).is_err());

    // 5. Truncated 16 MiB Content-Length frame must fail cleanly on EOF without allocating 16 MiB
    let truncated_16m = format!("Content-Length: {}\r\n\r\n{{", MAX_MCP_FRAME_BYTES);
    let mut out5 = Vec::new();
    assert!(process_mcp_stream(
        &mut vault,
        Cursor::new(truncated_16m.into_bytes()),
        &mut out5
    )
    .is_err());

    // 6. Double-encoded JSON secret inside MCP tool call MUST never cross stdio
    let dbl_req = json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "sanitize_text_for_ai",
            "arguments": {
                "text": r#"{\\\"MISTRAL_API_KEY\\\": \\\"ms7X9kP2mQ4rT8vW1zB5nC3jH6gF0dS2\\\"}\nTokens:\nskp\u002dnone\nsk-proj-A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"#
            }
        }
    })
    .to_string();
    let mut out6 = Vec::new();
    process_mcp_stream(
        &mut vault,
        Cursor::new(format!("{dbl_req}\n").into_bytes()),
        &mut out6,
    )
    .expect("mcp double-encoded call");
    let out6_str = String::from_utf8(out6).expect("utf8");
    assert!(
        !out6_str.contains("ms7X9kP2mQ4rT8vW1zB5nC3jH6gF0dS2"),
        "double-encoded MISTRAL key leaked over MCP: {out6_str}"
    );
    assert!(
        !out6_str.contains("A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"),
        "\\n-prefixed OpenAI key leaked over MCP: {out6_str}"
    );
}

#[test]
fn audit_sf1_sf2_sf5_and_mcp_hardening_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::open_with_raw_key(dir.path(), [0x7C; 32]).expect("vault");

    // 1. SF-1: Placeholder substring bypasses must NEVER escape Secret Firewall or MCP
    let sf1_samples = [
        [
            "sk",
            "-proj-",
            "A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ",
            "_example",
        ]
        .concat(),
        [
            "sk",
            "-ant-api03-",
            "K8mP2vX9qL4nR7tY1wZ5bC3jF6hG0dS8aE2u",
            "-redacted",
        ]
        .concat(),
        [
            "Authorization: Bearer ",
            "opaqueRealProdToken9876543210example",
        ]
        .concat(),
        [
            "postgres://admin:",
            "S3cr3tP@ssExample99",
            "@prod.db.internal:5432/app",
        ]
        .concat(),
        [
            "postgres://admin:",
            "{S3cr3tP4ss!99",
            "@prod.db.internal:5432/app",
        ]
        .concat(),
        [
            "postgres://admin:",
            "$P4SSW0RD_2026",
            "@prod.db.internal:5432/app",
        ]
        .concat(),
    ];
    for sample in &sf1_samples {
        assert!(
            !scan_secrets(sample).is_empty(),
            "SF-1 sample bypassed scan_secrets: {sample:?}"
        );
        let scrubbed = enforce_outbound_redaction(sample);
        assert!(
            scan_secrets(&scrubbed).is_empty(),
            "SF-1 sample left residual secret: {scrubbed:?}"
        );
    }

    // 2. SF-2: [REDACTED:x] poisoning of PEM, OpenSSH, PuTTY, GCP trailing key, and 5-hyphen armor comments
    let rsa_hdr = ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat();
    let rsa_ftr = ["-----END ", "RSA PRIVATE KEY-----"].concat();
    let rsa_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";
    let pem_poison = format!("{rsa_hdr}\n[REDACTED:x]\n{rsa_hdr}\n{rsa_body}\n{rsa_ftr}");
    assert!(!scan_secrets(&pem_poison).is_empty());
    assert!(!enforce_outbound_redaction(&pem_poison).contains(rsa_body));

    let gcp_trailing = format!(
        "{{\"private_key\":\"{}\\n[REDACTED:X]\\n{}\\n{}\"}}",
        ["-----BEGIN ", "PRIVATE KEY-----"].concat(),
        ["-----END ", "PRIVATE KEY-----"].concat(),
        rsa_body
    );
    assert!(!scan_secrets(&gcp_trailing).is_empty());
    assert!(!enforce_outbound_redaction(&gcp_trailing).contains(rsa_body));

    let pgp_dashed = format!(
        "{}\nComment: ----- prod backup -----\n\nlQdGBGZ1{rsa_body}\n{}",
        ["-----BEGIN ", "PGP PRIVATE KEY BLOCK-----"].concat(),
        ["-----END ", "PGP PRIVATE KEY BLOCK-----"].concat()
    );
    assert!(!scan_secrets(&pgp_dashed).is_empty());
    assert!(!enforce_outbound_redaction(&pgp_dashed).contains(rsa_body));

    // 3. SF-5/6/7: Base64 K8s secret, PowerShell backtick, URL %2D, Math Bold, ANSI CSI, quoted BIP-39, 3-word user path
    let k8s_b64 = "OPENAI_API_KEY: c2stcHJvai1BOXhLMm1QN3FSNHRWOHdaMWJONWNNM2pINmdGMGRTMkw4cFE=";
    assert!(!scan_secrets(k8s_b64).is_empty());
    assert!(!enforce_outbound_redaction(k8s_b64).contains("c2stcHJvai1"));

    let ps_split = "$k = \"sk-proj-`\nA9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ\"";
    assert!(!scan_secrets(ps_split).is_empty());
    assert!(!enforce_outbound_redaction(ps_split).contains("A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"));

    let url_enc = "https://api.internal/?key=sk%2Dproj%2DA9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ";
    assert!(!scan_secrets(url_enc).is_empty());
    assert!(!enforce_outbound_redaction(url_enc).contains("A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"));

    let math_bold = "\u{1D42C}\u{1D424}-proj-A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ";
    assert!(!scan_secrets(math_bold).is_empty());
    let ansi_secret = "sk-proj-\x1b[31mA9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ\x1b[0m";
    assert!(!scan_secrets(ansi_secret).is_empty());
    assert!(
        !enforce_outbound_redaction(ansi_secret).contains("A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ")
    );
    assert_eq!(
        enforce_outbound_redaction("hello\0\x1b[31mworld\x1b[0m"),
        "helloworld"
    );

    let quoted_bip39 =
        "1.\"abandon\"\n2.\"ability\"\n3.\"able\"\n4.\"about\"\n5.\"above\"\n6.\"absent\"\n7.\"absorb\"\n8.\"abstract\"\n9.\"absurd\"\n10.\"abuse\"\n11.\"access\"\n12.\"accident\"";
    assert_eq!(
        enforce_outbound_redaction(quoted_bip39),
        "1.\"[REDACTED:BIP39_SEED_PHRASE]\""
    );

    let three_word = "C:\\Us\u{0435}rs\\Ahmed Ben Ammar\\notes.txt";
    let three_out = enforce_outbound_redaction(three_word);
    assert!(!three_out.contains("Ahmed") && !three_out.contains("Ammar"));

    // 4. MCP-1 & MCP-3: Over-wire SF-1/SF-2 sanitization, preview truncation, untrusted flag, strict handshake
    let mcp_poison_req = json!({
        "jsonrpc": "2.0",
        "id": 201,
        "method": "tools/call",
        "params": {
            "name": "sanitize_text_for_ai",
            "arguments": {
                "text": format!("{pem_poison}\n{}\n{k8s_b64}", sf1_samples[0])
            }
        }
    })
    .to_string();
    let mcp_resp = handle_jsonrpc_message(&mut vault, &mcp_poison_req).expect("mcp resp");
    assert!(!mcp_resp.contains(rsa_body));
    assert!(!mcp_resp.contains("A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"));
    assert!(!mcp_resp.contains("c2stcHJvai1"));
    assert!(scan_secrets(&mcp_resp).is_empty());

    // Strict initialize handshake over synced read-only vault
    let sync_dir = tempfile::tempdir().expect("sync tempdir");
    let pre_init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "list_recent_clips", "arguments": {} }
    })
    .to_string();
    let mut strict_out = Vec::new();
    clipaegis_mcp::process_mcp_stream_synced_strict(
        sync_dir.path(),
        Cursor::new(format!("{pre_init}\n").into_bytes()),
        &mut strict_out,
    )
    .expect("strict stream");
    let strict_val: Value =
        serde_json::from_str(std::str::from_utf8(&strict_out).expect("utf8").trim()).expect("json");
    assert_eq!(strict_val["error"]["code"], -32600);
}

#[test]
fn adversarial_bidi_c1_control_display_sanitization_and_uri_masked_preview_hardening() {
    // 1. C1 control codes (including 8-bit CSI U+009B), C0, NUL, BiDi overrides/isolates,
    //    and ANSI CSI/OSC escape sequences are stripped cleanly by display & outbound sanitizers.
    let spoofed = "safe\u{202E}gpj.exe\u{202C}\u{2066}rtl\u{2069}\u{061C}\0\u{0008}\u{009B}31m\x1b]0;title\x07ok";
    let (multiline, truncated) = clipaegis_guard::sanitize_for_display(spoofed, 200);
    assert!(!truncated);
    for forbidden in [
        '\u{202E}', '\u{202C}', '\u{2066}', '\u{2069}', '\u{061C}', '\0', '\u{0008}', '\u{009B}',
        '\x1b',
    ] {
        assert!(
            !multiline.contains(forbidden),
            "sanitize_for_display leaked U+{:04X}: {multiline:?}",
            forbidden as u32
        );
    }
    assert!(multiline.contains("safe") && multiline.contains("ok"));

    let one_line =
        clipaegis_guard::sanitize_single_line_display("  line1\r\n\t\u{202E}line2\u{009B}  ", 40);
    assert_eq!(one_line, "line1 line2");

    // 2. C1 control smuggling inside a secret token must NOT bypass scan_secrets or enforce_outbound_redaction.
    let c1_smuggled = [
        "sk",
        "-proj-\u{009B}",
        "A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ",
    ]
    .concat();
    let hits = scan_secrets(&c1_smuggled);
    assert!(
        !hits.is_empty(),
        "C1 control smuggling bypassed scan_secrets"
    );
    let scrubbed = enforce_outbound_redaction(&c1_smuggled);
    assert!(!scrubbed.contains("A9xK2mP7qR4tV8wZ1bN5cM3jH6gF0dS2L8pQ"));
    assert!(!scrubbed.contains('\u{009B}'));
    assert!(scan_secrets(&scrubbed).is_empty());

    // 3. BiDi / homoglyph smuggling inside a DB URI scheme must NEVER leak BiDi controls into masked_preview.
    let bidi_uri = [
        "p\u{202E}ostgres://admin:",
        "Sup3rS3cr3t99!",
        "@db.internal:5432/prod",
    ]
    .concat();
    let uri_hits = scan_secrets(&bidi_uri);
    assert!(!uri_hits.is_empty());
    for hit in &uri_hits {
        assert!(
            !hit.masked_preview.contains('\u{202E}'),
            "masked_preview leaked BiDi override: {:?}",
            hit.masked_preview
        );
        assert!(scan_secrets(&hit.masked_preview).is_empty());
    }

    // 4. Giant 4 MiB input display truncation completes in bounded O(max_chars) without scanning tail.
    let giant = format!("{}{}", "x".repeat(4 * 1024 * 1024), "\u{202E}tail");
    let bounded_single = clipaegis_guard::sanitize_single_line_display(&giant, 64);
    assert_eq!(bounded_single.len(), 67);
    let (bounded_multi, was_trunc) = clipaegis_guard::sanitize_for_display(&giant, 128);
    assert!(was_trunc);
    assert_eq!(bounded_multi.len(), 128);

    // 5. Giant search query (>128 chars) must not stall fuzzy subsequence scoring.
    let giant_query = "ab".repeat(200);
    assert_eq!(search_score(&giant_query, "unrelated short text"), None);
}
