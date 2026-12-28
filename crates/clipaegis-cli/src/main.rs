use clap::{Parser, Subcommand};
use clipaegis_crypto::{ClipEntry, ClipKind, Vault};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;
use zeroize::{Zeroize, Zeroizing};

const MAX_STDIN_REDACT_BYTES: usize = 16 * 1024 * 1024;
const MIN_EXPECTED_DETECTORS: usize = 65;

#[derive(Debug, Parser)]
#[command(
    name = "clipaegis",
    version,
    about = "ClipAegis — Zero-cloud DPAPI + AES-256-GCM clipboard vault, 65-rule Secret Firewall, offline WinRT OCR, and mandatory-redacted MCP server."
)]
struct Cli {
    /// Override portable vault directory (defaults to CLIPAEGIS_DATA_DIR or <exe_dir>/data).
    #[arg(long, global = true, value_name = "DIR")]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Launch the Obsidian Aegis native GPU vault UI (or capture deterministic demo screenshots).
    Gui {
        /// Open in streamlined single-column Quick-Paste HUD mode (Alt+V style).
        #[arg(long)]
        popup: bool,

        /// Render the 5 deterministic showcase scenes to PNGs in OUT_DIR and exit.
        #[arg(long, value_name = "OUT_DIR")]
        capture_screenshots: Option<PathBuf>,
    },

    /// List recent encrypted clipboard vault entries (redacted by default unless --raw is passed).
    List {
        /// Maximum number of entries to display.
        #[arg(long, default_value_t = 20, value_name = "N")]
        limit: usize,

        /// Show only pinned entries.
        #[arg(long)]
        pinned: bool,

        /// Filter by clip kind (all, text, code, link, image_ocr).
        #[arg(long, value_name = "KIND")]
        kind: Option<String>,

        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,

        /// Display unredacted local vault text (disabled by default for shoulder-surf & pipe safety).
        #[arg(long)]
        raw: bool,
    },

    /// Fuzzy and Arabic-normalized search across encrypted vault clips.
    Search {
        /// Search query (supports fuzzy English and normalized Arabic matching).
        query: String,

        /// Maximum number of matching clips to return.
        #[arg(long, default_value_t = 20, value_name = "N")]
        limit: usize,

        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,

        /// Display unredacted local vault text.
        #[arg(long)]
        raw: bool,
    },

    /// Scrub secrets, user profile paths, BiDi overrides, and tracking URLs from text.
    Redact {
        /// Input text string to scrub.
        #[arg(long, value_name = "TEXT")]
        input: Option<String>,

        /// Read input text from standard input (capped at 16 MiB).
        #[arg(long)]
        stdin: bool,

        /// Strip tracking URL parameters and zero-width URL homographs only.
        #[arg(long)]
        clean_urls_only: bool,

        /// Emit structured JSON report (never includes raw secrets).
        #[arg(long)]
        json: bool,
    },

    /// Execute <10 ms cryptographic Panic Wipe (or force_reset recovery when vault key is unreadable).
    Wipe {
        /// Required confirmation switch for irreversible cryptographic erasure.
        #[arg(long)]
        confirm: bool,

        /// Emit structured JSON output including measured wipe latency and mode.
        #[arg(long)]
        json: bool,
    },

    /// Run cryptographic DPAPI + AES-256-GCM self-tests, detector audit, portable path verification, and WinRT OCR probe.
    Doctor {
        /// Emit structured JSON diagnostics report.
        #[arg(long)]
        json: bool,
    },

    /// Run the mandatory-redacted dual-framing JSON-RPC 2.0 MCP server over stdio.
    Mcp,
}

#[cfg(windows)]
fn detach_console_if_launched_directly() {
    // When double-clicked in Windows Explorer, Windows allocates a transient console
    // attached only to this PID (count == 1). Detach it so only the GPU window appears.
    let mut pids = [0u32; 2];
    // SAFETY: `pids` is a valid writable buffer with capacity for 2 `u32` process IDs.
    unsafe {
        let count =
            windows_sys::Win32::System::Console::GetConsoleProcessList(pids.as_mut_ptr(), 2);
        if count == 1 {
            let _ = windows_sys::Win32::System::Console::FreeConsole();
        }
    }
}

fn resolve_data_dir(override_dir: Option<PathBuf>) -> (PathBuf, bool) {
    match override_dir {
        Some(dir) => (dir, true),
        None => {
            let env_explicit = env::var_os("CLIPAEGIS_DATA_DIR")
                .is_some_and(|v| !v.to_string_lossy().trim().is_empty());
            (Vault::portable_data_dir(), env_explicit)
        }
    }
}

fn main() {
    if env::args_os().len() == 1 {
        #[cfg(windows)]
        detach_console_if_launched_directly();

        let data_dir = Vault::portable_data_dir();
        if let Err(err) = clipaegis_gui::run_gui(data_dir, false) {
            eprintln!(
                "clipaegis error: {}",
                clipaegis_mcp::enforce_outbound_redaction(&err)
            );
            std::process::exit(1);
        }
        return;
    }

    let cli = Cli::parse();
    if let Err(err) = dispatch(cli) {
        eprintln!(
            "clipaegis error: {}",
            clipaegis_mcp::enforce_outbound_redaction(&err)
        );
        std::process::exit(1);
    }
}

fn dispatch(cli: Cli) -> Result<(), String> {
    let (data_dir, explicit_override) = resolve_data_dir(cli.data_dir);

    match cli.command {
        None => clipaegis_gui::run_gui(data_dir, false),
        Some(Commands::Gui {
            popup,
            capture_screenshots,
        }) => {
            if let Some(out_dir) = capture_screenshots {
                fs::create_dir_all(&out_dir)
                    .map_err(|e| format!("Failed to create screenshot output directory: {e}"))?;
                let saved = clipaegis_gui::capture_demo_screenshots(&out_dir)?;
                for path in &saved {
                    println!(
                        "{}",
                        clipaegis_guard::sanitize_and_redact(&path.to_string_lossy())
                    );
                }
                Ok(())
            } else {
                clipaegis_gui::run_gui(data_dir, popup)
            }
        }
        Some(Commands::List {
            limit,
            pinned,
            kind,
            json,
            raw,
        }) => cmd_list(&data_dir, limit, pinned, kind.as_deref(), json, raw),
        Some(Commands::Search {
            query,
            limit,
            json,
            raw,
        }) => cmd_search(&data_dir, &query, limit, json, raw),
        Some(Commands::Redact {
            input,
            stdin,
            clean_urls_only,
            json,
        }) => cmd_redact(input, stdin, clean_urls_only, json),
        Some(Commands::Wipe { confirm, json }) => cmd_wipe(&data_dir, confirm, json),
        Some(Commands::Doctor { json }) => cmd_doctor(&data_dir, explicit_override, json),
        Some(Commands::Mcp) => clipaegis_mcp::run_stdio_server(&data_dir),
    }
}

fn parse_kind_opt(kind: Option<&str>) -> Result<Option<ClipKind>, String> {
    match kind {
        None => Ok(None),
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "" | "all" => Ok(None),
            "text" => Ok(Some(ClipKind::Text)),
            "code" => Ok(Some(ClipKind::Code)),
            "link" => Ok(Some(ClipKind::Link)),
            "image" | "image_ocr" | "ocr" => Ok(Some(ClipKind::ImageOcr)),
            other => Err(clipaegis_mcp::enforce_outbound_redaction(&format!(
                "Invalid --kind '{other}': expected all, text, code, link, or image_ocr"
            ))),
        },
    }
}

struct PreparedEntryFields {
    id: String,
    text: String,
    ocr_text: Option<String>,
    source_app: String,
    tags: Vec<String>,
}

fn prepare_entry_fields(entry: &ClipEntry, raw: bool) -> PreparedEntryFields {
    if raw {
        PreparedEntryFields {
            id: entry.id.clone(),
            text: entry.text.clone(),
            ocr_text: entry.ocr_text.clone(),
            source_app: entry.source_app.clone(),
            tags: entry.tags.clone(),
        }
    } else {
        PreparedEntryFields {
            id: clipaegis_mcp::enforce_outbound_redaction(&entry.id),
            text: clipaegis_mcp::enforce_outbound_redaction(&entry.text),
            ocr_text: entry
                .ocr_text
                .as_deref()
                .map(clipaegis_mcp::enforce_outbound_redaction),
            source_app: clipaegis_mcp::enforce_outbound_redaction(&entry.source_app),
            tags: entry
                .tags
                .iter()
                .map(|t| clipaegis_mcp::enforce_outbound_redaction(t))
                .collect(),
        }
    }
}

fn entry_fields_to_value(
    entry: &ClipEntry,
    fields: PreparedEntryFields,
    raw: bool,
    score: Option<i64>,
) -> Value {
    let char_count = if raw {
        entry.char_count
    } else {
        fields.text.chars().count()
    };

    let mut val = json!({
        "id": fields.id,
        "kind": entry.kind.as_str(),
        "text": fields.text,
        "ocr_text": fields.ocr_text,
        "has_image": entry.image_png_b64.is_some(),
        "image_dims": entry.image_dims,
        "source_app": fields.source_app,
        "created_at_ms": entry.created_at_ms,
        "updated_at_ms": entry.updated_at_ms,
        "pinned": entry.pinned,
        "tags": fields.tags,
        "char_count": char_count,
        "redacted": !raw
    });

    if let (Some(sc), Some(obj)) = (score, val.as_object_mut()) {
        obj.insert("score".to_string(), json!(sc));
    }
    val
}

fn format_entry_value(entry: &ClipEntry, raw: bool, score: Option<i64>) -> Value {
    let fields = prepare_entry_fields(entry, raw);
    entry_fields_to_value(entry, fields, raw, score)
}

fn single_line_preview(s: &str, max_chars: usize) -> String {
    let collapsed: String = s
        .chars()
        .map(|c| {
            if c == '\r' || c == '\n' || c == '\t' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let trimmed = collapsed.trim();
    let total = trimmed.chars().count();
    if total <= max_chars {
        trimmed.to_string()
    } else {
        let head: String = trimmed.chars().take(max_chars).collect();
        format!("{head}...")
    }
}

fn print_human_entries(entries: &[(Value, Option<i64>)], raw: bool) {
    if entries.is_empty() {
        println!("No matching clips in vault.");
        return;
    }

    let mode_label = if raw { "RAW" } else { "REDACTED" };
    println!(
        "ClipAegis Vault ({} clip(s), mode: {mode_label})",
        entries.len()
    );
    for (idx, (item, score)) in entries.iter().enumerate() {
        let id = item.get("id").and_then(Value::as_str).unwrap_or("-");
        let kind = item
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("text")
            .to_ascii_uppercase();
        let pinned = item.get("pinned").and_then(Value::as_bool).unwrap_or(false);
        let pin_tag = if pinned { " [PIN]" } else { "" };
        let src = item
            .get("source_app")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let text = item.get("text").and_then(Value::as_str).unwrap_or("");
        let preview = single_line_preview(text, 96);
        match score {
            Some(sc) => println!(
                "  {}. [{kind}]{pin_tag} id={id} src={src} score={sc} | {preview}",
                idx + 1
            ),
            None => println!(
                "  {}. [{kind}]{pin_tag} id={id} src={src} | {preview}",
                idx + 1
            ),
        }
    }
}

fn cmd_list(
    data_dir: &Path,
    limit: usize,
    pinned_only: bool,
    kind: Option<&str>,
    as_json: bool,
    raw: bool,
) -> Result<(), String> {
    let kind_filter = parse_kind_opt(kind)?;
    let vault = Vault::open_readonly(data_dir).map_err(|e| format!("Failed to open vault: {e}"))?;
    let cap = limit.max(1);

    let items: Vec<(Value, Option<i64>)> = vault
        .entries()
        .iter()
        .filter(|e| !pinned_only || e.pinned)
        .filter(|e| kind_filter.map(|k| e.kind == k).unwrap_or(true))
        .take(cap)
        .map(|e| (format_entry_value(e, raw, None), None))
        .collect();

    if as_json {
        let clips: Vec<Value> = items.into_iter().map(|(v, _)| v).collect();
        let payload = json!({
            "count": clips.len(),
            "total_vault_entries": vault.entries().len(),
            "redacted": !raw,
            "clips": clips
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
    } else {
        print_human_entries(&items, raw);
    }
    Ok(())
}

fn cmd_search(
    data_dir: &Path,
    query: &str,
    limit: usize,
    as_json: bool,
    raw: bool,
) -> Result<(), String> {
    let vault = Vault::open_readonly(data_dir).map_err(|e| format!("Failed to open vault: {e}"))?;
    let cap = limit.max(1);

    let mut matched: Vec<(i64, i64, Value)> = Vec::new();
    for entry in vault.entries() {
        let fields = prepare_entry_fields(entry, raw);
        let candidate_text = format!(
            "{} {} {} {}",
            fields.text,
            fields.ocr_text.as_deref().unwrap_or(""),
            fields.tags.join(" "),
            fields.source_app
        );

        if let Some(score) = clipaegis_guard::search_score(query, &candidate_text) {
            matched.push((
                score,
                entry.updated_at_ms,
                entry_fields_to_value(entry, fields, raw, Some(score)),
            ));
        }
    }

    matched.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let selected: Vec<(Value, Option<i64>)> = matched
        .into_iter()
        .take(cap)
        .map(|(sc, _, v)| (v, Some(sc)))
        .collect();

    if as_json {
        let safe_query = if raw {
            query.to_string()
        } else {
            clipaegis_mcp::enforce_outbound_redaction(query)
        };
        let clips: Vec<Value> = selected.into_iter().map(|(v, _)| v).collect();
        let payload = json!({
            "query": safe_query,
            "count": clips.len(),
            "redacted": !raw,
            "clips": clips
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
    } else {
        print_human_entries(&selected, raw);
    }
    Ok(())
}

fn cmd_redact(
    input: Option<String>,
    use_stdin: bool,
    clean_urls_only: bool,
    as_json: bool,
) -> Result<(), String> {
    let raw = Zeroizing::new(match (input, use_stdin) {
        (Some(text), _) => text,
        (None, true) => {
            let stdin = io::stdin();
            let mut buf = Zeroizing::new(Vec::new());
            stdin
                .lock()
                .take((MAX_STDIN_REDACT_BYTES as u64) + 1)
                .read_to_end(&mut buf)
                .map_err(|e| format!("Failed reading stdin: {e}"))?;
            if buf.len() > MAX_STDIN_REDACT_BYTES {
                return Err(format!(
                    "stdin input exceeds maximum allowed size of {MAX_STDIN_REDACT_BYTES} bytes"
                ));
            }
            String::from_utf8(std::mem::take(&mut *buf)).map_err(|e| {
                let mut invalid = e.into_bytes();
                invalid.zeroize();
                "stdin input is not valid UTF-8".to_string()
            })?
        }
        (None, false) => {
            return Err("Provide either --input <TEXT> or --stdin".to_string());
        }
    });

    if clean_urls_only {
        let cleaned = clipaegis_guard::clean_tracking_urls(&raw);
        let modified = cleaned != *raw;
        if as_json {
            let payload = json!({
                "output": cleaned,
                "clean_urls_only": true,
                "modified": modified
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
            );
        } else {
            print!("{cleaned}");
            if !cleaned.ends_with('\n') {
                println!();
            }
        }
        return Ok(());
    }

    let matches = clipaegis_guard::scan_secrets(&raw);
    let mut rule_ids = BTreeSet::new();
    for m in &matches {
        rule_ids.insert(m.rule_id.clone());
    }
    let scrubbed = clipaegis_mcp::enforce_outbound_redaction(&raw);
    let modified = scrubbed != *raw;

    if as_json {
        let rules: Vec<String> = rule_ids.into_iter().collect();
        let payload = json!({
            "output": scrubbed,
            "clean_urls_only": false,
            "secrets_redacted_count": matches.len(),
            "redacted_rule_ids": rules,
            "modified": modified
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
    } else {
        print!("{scrubbed}");
        if !scrubbed.ends_with('\n') {
            println!();
        }
    }

    Ok(())
}

fn cmd_wipe(data_dir: &Path, confirm: bool, as_json: bool) -> Result<(), String> {
    if !confirm {
        return Err(
            "Refusing to execute cryptographic Panic Wipe without explicit --confirm flag."
                .to_string(),
        );
    }

    // P1-4d: Refuse CLI wipe while a running ClipAegis GUI instance holds the single-writer mutex
    // for this data_dir so an active GUI cannot overwrite or diverge from the wiped vault.
    let _instance_lock = match clipaegis_win::try_acquire_instance_lock(data_dir) {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            return Err(
                "ClipAegis GUI is currently running on this vault directory. Close ClipAegis (or double-press Ctrl+Alt+Backspace within 2s inside the app) before running `clipaegis wipe --confirm`."
                    .to_string(),
            );
        }
        Err(e) => {
            return Err(format!("Failed checking ClipAegis single-writer lock: {e}"));
        }
    };

    // P2-5: Try opening normally for fast key rotation; if the vault cannot be opened
    // (e.g. moved across PCs/Windows accounts or corrupted DPAPI blob), fall back to `Vault::force_reset`.
    let total_started = Instant::now();
    let (mode, remaining_entries) = match Vault::open(data_dir) {
        Ok(mut vault) => {
            if let Err(e) = vault.panic_wipe() {
                let _ = clipaegis_win::clear_clipboard_now();
                return Err(format!("Panic wipe failed: {e}"));
            }
            ("rotate", vault.entries().len())
        }
        Err(_open_err) => {
            if let Err(e) = Vault::force_reset(data_dir) {
                let _ = clipaegis_win::clear_clipboard_now();
                return Err(format!("Vault force_reset recovery failed: {e}"));
            }
            ("force_reset", 0usize)
        }
    };

    clipaegis_win::clear_clipboard_now()
        .map_err(|e| format!("OS clipboard clear failed after vault wipe: {e}"))?;
    let elapsed = total_started.elapsed();

    let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
    let under_10ms = elapsed_ms < 10.0;

    if as_json {
        let payload = json!({
            "wiped": true,
            "mode": mode,
            "clipboard_cleared": true,
            "panic_wipe_ms": (elapsed_ms * 1000.0).round() / 1000.0,
            "under_10ms_target": under_10ms,
            "remaining_entries": remaining_entries
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
    } else {
        let target_note = if under_10ms {
            " (<10 ms target)"
        } else {
            " (exceeded 10 ms target)"
        };
        println!(
            "PANIC WIPE COMPLETE ({mode}) in {elapsed_ms:.2} ms{target_note}: DPAPI master key & encrypted vault erased, OS clipboard & history cleared."
        );
    }

    Ok(())
}

fn normalize_win_path_key(p: &Path) -> String {
    let raw = p.to_string_lossy().replace('/', "\\");
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped.trim_end_matches('\\').to_ascii_lowercase()
}

fn path_is_inside_dir(candidate: &Path, parent: &Path) -> bool {
    let c = normalize_win_path_key(candidate);
    let p = normalize_win_path_key(parent);
    if p.is_empty() {
        return false;
    }
    c == p || c.starts_with(&format!("{p}\\"))
}

fn evaluate_portable_isolation(
    data_dir: &Path,
    explicit_override: bool,
    exe_dir: Option<&Path>,
    appdata: Option<&Path>,
    localappdata: Option<&Path>,
) -> (bool, Option<String>, Option<String>) {
    let is_exe_adjacent = exe_dir.is_some_and(|ed| {
        normalize_win_path_key(data_dir) == normalize_win_path_key(&ed.join("data"))
    });

    for (var_name, maybe_root) in [("APPDATA", appdata), ("LOCALAPPDATA", localappdata)] {
        if let Some(root) = maybe_root {
            if !root.as_os_str().is_empty() && path_is_inside_dir(data_dir, root) {
                if is_exe_adjacent {
                    return (
                        true,
                        Some(format!(
                            "Install root resides under %{var_name}% (e.g. WinGet portable package directory); vault remains strictly exe-adjacent (<exe_dir>\\data)."
                        )),
                        None,
                    );
                }
                if explicit_override {
                    return (
                        true,
                        Some(format!(
                            "Vault data_dir inside %{var_name}% was explicitly selected via --data-dir or CLIPAEGIS_DATA_DIR."
                        )),
                        None,
                    );
                }
                return (
                    false,
                    None,
                    Some(format!(
                        "Portable isolation violation: data_dir unexpectedly resolved inside %{var_name}% without exe-adjacency or explicit override"
                    )),
                );
            }
        }
    }

    (true, None, None)
}

fn verify_portable_isolation(
    data_dir: &Path,
    explicit_override: bool,
) -> (bool, Option<String>, Option<String>) {
    let exe_path = env::current_exe().ok();
    let exe_dir = exe_path.as_deref().and_then(Path::parent);
    let appdata = env::var("APPDATA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let localappdata = env::var("LOCALAPPDATA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);

    evaluate_portable_isolation(
        data_dir,
        explicit_override,
        exe_dir,
        appdata.as_deref(),
        localappdata.as_deref(),
    )
}

fn cmd_doctor(data_dir: &Path, explicit_override: bool, as_json: bool) -> Result<(), String> {
    let dpapi_res = Vault::dpapi_self_test();
    let aead_res = Vault::aead_self_test();
    let detector_count = clipaegis_guard::detector_catalog().len();
    let detectors_ok = detector_count >= MIN_EXPECTED_DETECTORS;
    let (portable_ok, portable_note, portable_err) =
        verify_portable_isolation(data_dir, explicit_override);
    let ocr_languages = clipaegis_win::probe_ocr_capabilities();

    let healthy = dpapi_res.is_ok() && aead_res.is_ok() && detectors_ok && portable_ok;
    let safe_data_dir = clipaegis_mcp::enforce_outbound_redaction(&data_dir.to_string_lossy());

    if as_json {
        let payload = json!({
            "healthy": healthy,
            "version": env!("CARGO_PKG_VERSION"),
            "dpapi_self_test": {
                "ok": dpapi_res.is_ok(),
                "error": dpapi_res.as_ref().err().map(|e| clipaegis_mcp::enforce_outbound_redaction(&e.to_string()))
            },
            "aead_self_test": {
                "ok": aead_res.is_ok(),
                "cipher": "AES-256-GCM",
                "error": aead_res.as_ref().err().map(|e| clipaegis_mcp::enforce_outbound_redaction(&e.to_string()))
            },
            "secret_firewall": {
                "ok": detectors_ok,
                "detector_count": detector_count,
                "minimum_required": MIN_EXPECTED_DETECTORS
            },
            "portable_isolation": {
                "ok": portable_ok,
                "zero_appdata_leak": portable_ok,
                "data_dir": safe_data_dir,
                "note": portable_note,
                "error": portable_err
            },
            "winrt_ocr": {
                "engine_available": !ocr_languages.is_empty(),
                "languages": ocr_languages,
                "note": if ocr_languages.is_empty() {
                    Some("No Windows.Media.Ocr recognizer pack installed in this OS/VM; graceful image-vault fallback active.")
                } else {
                    None
                }
            },
            "mcp_transport": {
                "mandatory_redaction": true,
                "fail_closed": true,
                "dual_framing": ["Content-Length", "newline-jsonrpc"],
                "max_frame_bytes": clipaegis_mcp::MAX_MCP_FRAME_BYTES
            }
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "ClipAegis v{} Security & Runtime Doctor",
            env!("CARGO_PKG_VERSION")
        );
        println!(
            "  [{}] Windows DPAPI Master Key Wrap/Unwrap Self-Test",
            if dpapi_res.is_ok() { "PASS" } else { "FAIL" }
        );
        println!(
            "  [{}] AES-256-GCM Authenticated Vault Self-Test (Header AAD)",
            if aead_res.is_ok() { "PASS" } else { "FAIL" }
        );
        println!(
            "  [{}] Secret Firewall Catalog ({detector_count} rules loaded, >= {MIN_EXPECTED_DETECTORS} required)",
            if detectors_ok { "PASS" } else { "FAIL" }
        );
        println!(
            "  [{}] Portable Isolation (data_dir: {safe_data_dir})",
            if portable_ok { "PASS" } else { "FAIL" }
        );
        if let Some(note) = &portable_note {
            println!("  [INFO] Portable Path Note: {note}");
        }
        if ocr_languages.is_empty() {
            println!(
                "  [INFO] Offline WinRT OCR: 0 language packs installed (graceful VM image fallback active)"
            );
        } else {
            println!(
                "  [PASS] Offline WinRT OCR Languages: {}",
                ocr_languages.join(", ")
            );
        }
    }

    if healthy {
        Ok(())
    } else {
        Err("One or more ClipAegis security self-tests failed.".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn winget_exe_adjacent_data_dir_passes_doctor_portable_check() {
        let local_appdata = Path::new(r"C:\Users\alex\AppData\Local");
        let roaming_appdata = Path::new(r"C:\Users\alex\AppData\Roaming");
        let winget_exe_dir = Path::new(
            r"C:\Users\alex\AppData\Local\Microsoft\WinGet\Packages\byahmadammar.ClipAegis_1.1.0\ClipAegis-v1.1.0-Portable",
        );
        let winget_data_dir = winget_exe_dir.join("data");

        let (ok, note, err) = evaluate_portable_isolation(
            &winget_data_dir,
            false,
            Some(winget_exe_dir),
            Some(roaming_appdata),
            Some(local_appdata),
        );
        assert!(ok, "WinGet exe-adjacent data dir must pass doctor");
        assert!(note.is_some());
        assert!(err.is_none());

        // Rogue non-exe-adjacent implicit %APPDATA% path must still fail!
        let rogue_dir = Path::new(r"C:\Users\alex\AppData\Roaming\ClipAegis");
        let (ok_rogue, _, err_rogue) = evaluate_portable_isolation(
            rogue_dir,
            false,
            Some(Path::new(r"D:\PortableApps\ClipAegis")),
            Some(roaming_appdata),
            Some(local_appdata),
        );
        assert!(!ok_rogue);
        assert!(err_rogue.is_some());
    }

    #[test]
    fn cli_version_and_detector_baseline_match_workspace_package() {
        use clap::CommandFactory;

        let mut cmd = Cli::command();
        assert_eq!(cmd.get_version(), Some(env!("CARGO_PKG_VERSION")));
        assert_eq!(env!("CARGO_PKG_VERSION"), "1.1.0");

        let help_text = cmd.render_help().to_string();
        assert!(
            help_text.contains("65-rule"),
            "CLI help must advertise 65-rule Secret Firewall"
        );
        assert_eq!(MIN_EXPECTED_DETECTORS, 65);
        assert_eq!(clipaegis_guard::detector_catalog().len(), 65);
    }
}
