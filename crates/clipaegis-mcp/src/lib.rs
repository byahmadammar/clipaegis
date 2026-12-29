use clipaegis_crypto::{ClipEntry, ClipKind, Vault};
use serde_json::{json, Map, Value};
#[cfg(all(test, windows))]
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
#[cfg(all(test, windows))]
use std::fs::File;
use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

/// Hard 16 MiB maximum frame size enforced strictly BEFORE body allocation.
pub const MAX_MCP_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Default per-clip preview character limit returned by `list_recent_clips` and `search_clips`.
pub const DEFAULT_MCP_PREVIEW_CHARS: usize = 2_000;
/// Maximum allowed `max_chars` override for `list_recent_clips` and `search_clips`.
pub const MAX_MCP_PREVIEW_CHARS: usize = 16_000;
/// Maximum allowed `max_chars` override for `get_clip_redacted`.
pub const MAX_MCP_GET_CLIP_CHARS: usize = 65_536;
/// Hard 1 MiB ceiling on total serialized payload bytes returned by multi-clip MCP responses.
pub const MAX_MCP_RESPONSE_BYTES: usize = 1024 * 1024;

const MAX_MCP_HEADER_LINE_BYTES: usize = 16 * 1024;
const MAX_MCP_HEADERS: usize = 64;

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
const LATEST_PROTOCOL_VERSION: &str = "2025-11-25";
const SERVER_NAME: &str = "clipaegis";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

const ERR_PARSE_ERROR: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;
const ERR_INTERNAL_ERROR: i64 = -32603;

#[cfg(all(test, windows))]
const MAX_SYNC_HASH_BYTES: u64 = 128 * 1024 * 1024;

#[cfg(all(test, windows))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileDigestStamp {
    exists: bool,
    len: u64,
    sha256: [u8; 32],
}

#[cfg(all(test, windows))]
impl FileDigestStamp {
    fn probe(path: &Path) -> Result<Self, String> {
        match File::open(path) {
            Ok(mut file) => {
                let len = file.metadata().map(|m| m.len()).unwrap_or(0);
                if len > MAX_SYNC_HASH_BYTES {
                    return Err(format!(
                        "Vault file exceeds maximum allowed sync size ({MAX_SYNC_HASH_BYTES} bytes)"
                    ));
                }
                let mut hasher = Sha256::new();
                let mut buf = [0u8; 64 * 1024];
                let mut total = 0u64;
                loop {
                    let n = file.read(&mut buf).map_err(|e| {
                        enforce_outbound_redaction(&format!("Failed reading vault file: {e}"))
                    })?;
                    if n == 0 {
                        break;
                    }
                    total = total.saturating_add(n as u64);
                    if total > MAX_SYNC_HASH_BYTES {
                        return Err(format!(
                            "Vault file exceeds maximum allowed sync size ({MAX_SYNC_HASH_BYTES} bytes)"
                        ));
                    }
                    hasher.update(&buf[..n]);
                }
                Ok(Self {
                    exists: true,
                    len: total,
                    sha256: hasher.finalize().into(),
                })
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self {
                exists: false,
                len: 0,
                sha256: [0u8; 32],
            }),
            Err(e) => Err(enforce_outbound_redaction(&format!(
                "Failed probing vault file: {e}"
            ))),
        }
    }
}

#[cfg(all(test, windows))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct VaultDiskStamp {
    vault: FileDigestStamp,
    key: FileDigestStamp,
    config: FileDigestStamp,
}

#[cfg(all(test, windows))]
impl VaultDiskStamp {
    fn probe(data_dir: &Path) -> Result<Self, String> {
        Ok(Self {
            vault: FileDigestStamp::probe(&data_dir.join("vault.aegis"))?,
            key: FileDigestStamp::probe(&data_dir.join("master.key.dpapi"))?,
            config: FileDigestStamp::probe(&data_dir.join("config.json"))?,
        })
    }
}

#[cfg(all(test, windows))]
fn sync_vault_from_disk(
    data_dir: &Path,
    vault: &mut Vault,
    last_stamp: &mut Option<VaultDiskStamp>,
) -> Result<(), String> {
    let stamp_before = match VaultDiskStamp::probe(data_dir) {
        Ok(s) => s,
        Err(err) => {
            vault.clear_entries_in_memory();
            *last_stamp = None;
            return Err(err);
        }
    };

    if last_stamp.as_ref() == Some(&stamp_before) {
        return Ok(());
    }

    match Vault::open_readonly(data_dir) {
        Ok(fresh) => {
            let stamp_after = VaultDiskStamp::probe(data_dir).ok();
            *vault = fresh;
            *last_stamp = if stamp_after.as_ref() == Some(&stamp_before) {
                Some(stamp_before)
            } else {
                None
            };
            Ok(())
        }
        Err(err) => {
            vault.clear_entries_in_memory();
            *last_stamp = None;
            Err(enforce_outbound_redaction(&format!(
                "Vault synchronization failed: {err}"
            )))
        }
    }
}

fn zeroize_json_value(val: &mut Value) {
    match val {
        Value::String(s) => s.zeroize(),
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                zeroize_json_value(item);
            }
            arr.clear();
        }
        Value::Object(map) => {
            for (mut k, mut v) in std::mem::take(map) {
                k.zeroize();
                zeroize_json_value(&mut v);
            }
        }
        _ => {}
    }
}

/// RAII wrapper that recursively zeroizes all strings and keys inside a parsed incoming
/// JSON-RPC `serde_json::Value` on drop so raw secrets sent to tools like
/// `sanitize_text_for_ai` never linger unzeroized on the heap.
struct ZeroizingJsonValue(Value);

impl Drop for ZeroizingJsonValue {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}

fn parsed_expects_response(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return true;
    };
    let is_notif = obj
        .get("method")
        .and_then(Value::as_str)
        .is_some_and(|m| m == "notifications/initialized" || m.starts_with("notifications/"));
    !is_notif && obj.contains_key("id")
}

fn parsed_reads_vault(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    if obj.get("method").and_then(Value::as_str) != Some("tools/call") {
        return false;
    }
    matches!(
        obj.get("params")
            .and_then(Value::as_object)
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str),
        Some("list_recent_clips" | "search_clips" | "get_clip_redacted" | "vault_security_status")
    )
}

#[cfg(all(test, windows))]
fn request_expects_response(raw_json: &str) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(raw_json.trim()) else {
        return true;
    };
    let wrapped = ZeroizingJsonValue(val);
    parsed_expects_response(&wrapped.0)
}

fn extract_sanitized_id_from_value(val: &Value) -> Value {
    val.as_object()
        .and_then(|o| o.get("id").cloned())
        .and_then(|id| sanitize_jsonrpc_id(Some(id)))
        .unwrap_or(Value::Null)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportFraming {
    Newline,
    ContentLength,
}

/// Runs the mandatory-redacted ClipAegis MCP server over `stdin` / `stdout`.
///
/// Opens the encrypted vault strictly on-demand per vault-reading request (0 plaintext
/// entries held in RAM while idle on `stdin`, 0 disk writes) and enforces the MCP
/// `initialize` handshake before serving tool calls.
pub fn run_stdio_server(data_dir: &Path) -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    process_mcp_stream_synced_impl(data_dir, stdin.lock(), stdout.lock(), true)
}

/// Processes a stream of MCP JSON-RPC 2.0 messages backed by `data_dir` in read-only
/// mode with strict `initialize` handshake enforcement and zero idle plaintext retention.
pub fn process_mcp_stream_synced_strict<R: BufRead, W: Write>(
    data_dir: &Path,
    reader: R,
    writer: W,
) -> Result<(), String> {
    process_mcp_stream_synced_impl(data_dir, reader, writer, true)
}

/// Processes a stream of MCP JSON-RPC 2.0 messages backed by `data_dir` in read-only
/// mode, opening an ephemeral read-only [`Vault`] per vault-reading tool call and
/// immediately dropping/zeroizing it before reading the next frame.
///
/// - When `vault.aegis` is removed (e.g. after Panic Wipe), zero stale entries exist in RAM.
/// - When `vault.aegis` or `master.key.dpapi` is tampered or unreadable, fails closed with
///   a redacted JSON-RPC `-32603` error.
pub fn process_mcp_stream_synced<R: BufRead, W: Write>(
    data_dir: &Path,
    reader: R,
    writer: W,
) -> Result<(), String> {
    process_mcp_stream_synced_impl(data_dir, reader, writer, false)
}

fn process_mcp_stream_synced_impl<R: BufRead, W: Write>(
    data_dir: &Path,
    mut reader: R,
    mut writer: W,
    require_initialize: bool,
) -> Result<(), String> {
    // Validate initial vault readability/integrity at session start, then immediately drop
    // and zeroize so ZERO plaintext clips ever linger in RAM while blocked on `stdin`.
    {
        let _startup_probe = Vault::open_readonly(data_dir).map_err(|e| {
            enforce_outbound_redaction(&format!("Failed to open ClipAegis vault: {e}"))
        })?;
    }

    let mut initialized = !require_initialize;

    while let Some((framing, raw_payload)) = read_next_frame(&mut reader)? {
        let payload = Zeroizing::new(raw_payload);
        let trimmed = payload.trim();
        if trimmed.is_empty() {
            let resp = finalize_outbound_envelope(jsonrpc_error(
                Value::Null,
                ERR_PARSE_ERROR,
                "Empty JSON-RPC payload",
            ));
            write_frame(&mut writer, framing, &resp)?;
            continue;
        }

        let parsed = match serde_json::from_str::<Value>(trimmed) {
            Ok(v) => ZeroizingJsonValue(v),
            Err(e) => {
                let safe_err = enforce_outbound_redaction(&format!("Parse error: {e}"));
                let resp = finalize_outbound_envelope(jsonrpc_error(
                    Value::Null,
                    ERR_PARSE_ERROR,
                    &safe_err,
                ));
                write_frame(&mut writer, framing, &resp)?;
                continue;
            }
        };

        let method_name = parsed
            .0
            .as_object()
            .and_then(|o| o.get("method"))
            .and_then(Value::as_str);

        if require_initialize
            && !initialized
            && !matches!(method_name, Some("initialize" | "ping") | None)
            && !method_name.is_some_and(|m| m.starts_with("notifications/"))
        {
            if parsed_expects_response(&parsed.0) {
                let req_id = extract_sanitized_id_from_value(&parsed.0);
                let err_env = finalize_outbound_envelope(jsonrpc_error(
                    req_id,
                    ERR_INVALID_REQUEST,
                    "Server not initialized: call 'initialize' first",
                ));
                write_frame(&mut writer, framing, &err_env)?;
            }
            continue;
        }

        if method_name == Some("initialize") {
            initialized = true;
        }

        let response = if parsed_reads_vault(&parsed.0) {
            match Vault::open_readonly(data_dir) {
                Ok(mut ephemeral_vault) => {
                    // Vault lives strictly for this single request and zeroizes on drop immediately.
                    handle_parsed_jsonrpc_value(Some(&mut ephemeral_vault), &parsed.0)
                }
                Err(err) => {
                    if parsed_expects_response(&parsed.0) {
                        let req_id = extract_sanitized_id_from_value(&parsed.0);
                        let safe_err = enforce_outbound_redaction(&format!(
                            "Vault synchronization failed: {err}"
                        ));
                        Some(finalize_outbound_envelope(jsonrpc_error(
                            req_id,
                            ERR_INTERNAL_ERROR,
                            &safe_err,
                        )))
                    } else {
                        None
                    }
                }
            }
        } else {
            handle_parsed_jsonrpc_value(None, &parsed.0)
        };

        if let Some(resp) = response {
            write_frame(&mut writer, framing, &resp)?;
        }
    }

    Ok(())
}

/// Processes a stream of MCP JSON-RPC 2.0 messages against `vault`, auto-detecting
/// `Content-Length: <N>\r\n\r\n` vs. newline-delimited JSON-RPC per message and
/// replying in the exact matching framing.
pub fn process_mcp_stream<R: BufRead, W: Write>(
    vault: &mut Vault,
    mut reader: R,
    mut writer: W,
) -> Result<(), String> {
    while let Some((framing, raw_payload)) = read_next_frame(&mut reader)? {
        let payload = Zeroizing::new(raw_payload);
        if let Some(response) = handle_jsonrpc_message(vault, &payload) {
            write_frame(&mut writer, framing, &response)?;
        }
    }
    Ok(())
}

/// Handles a single raw JSON-RPC 2.0 message against `vault`.
///
/// Returns `None` for JSON-RPC notifications (such as `notifications/initialized`)
/// and `Some(redacted_json_response)` for requests and protocol errors.
///
/// Every outbound string passes through the mandatory security gate so raw secrets
/// and raw `C:\Users\<user>\` paths can never cross `stdio`.
pub fn handle_jsonrpc_message(vault: &mut Vault, raw_json: &str) -> Option<String> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Some(finalize_outbound_envelope(jsonrpc_error(
            Value::Null,
            ERR_PARSE_ERROR,
            "Empty JSON-RPC payload",
        )));
    }

    let parsed = match serde_json::from_str::<Value>(trimmed) {
        Ok(v) => ZeroizingJsonValue(v),
        Err(e) => {
            let safe_err = enforce_outbound_redaction(&format!("Parse error: {e}"));
            return Some(finalize_outbound_envelope(jsonrpc_error(
                Value::Null,
                ERR_PARSE_ERROR,
                &safe_err,
            )));
        }
    };

    handle_parsed_jsonrpc_value(Some(vault), &parsed.0)
}

fn handle_parsed_jsonrpc_value(vault: Option<&mut Vault>, parsed: &Value) -> Option<String> {
    let obj = match parsed.as_object() {
        Some(o) => o,
        None => {
            return Some(finalize_outbound_envelope(jsonrpc_error(
                Value::Null,
                ERR_INVALID_REQUEST,
                "Invalid Request: expected JSON object",
            )));
        }
    };

    let raw_id = obj.get("id").cloned();
    let safe_id = sanitize_jsonrpc_id(raw_id.clone());

    let jsonrpc_ok = obj
        .get("jsonrpc")
        .and_then(Value::as_str)
        .map(|s| s == "2.0")
        .unwrap_or(false);

    let method = match obj.get("method").and_then(Value::as_str) {
        Some(m) if !m.is_empty() && jsonrpc_ok => m,
        _ => {
            return Some(finalize_outbound_envelope(jsonrpc_error(
                safe_id.unwrap_or(Value::Null),
                ERR_INVALID_REQUEST,
                "Invalid Request: requires jsonrpc=\"2.0\" and non-empty string method",
            )));
        }
    };

    // JSON-RPC notifications (no `id` or `notifications/*`) emit no response.
    if method == "notifications/initialized"
        || method.starts_with("notifications/")
        || raw_id.is_none()
    {
        return None;
    }

    let req_id = safe_id.unwrap_or(Value::Null);
    let params = obj.get("params");

    let response = match method {
        "initialize" => {
            let negotiated_version = negotiate_protocol_version(params);
            jsonrpc_result(
                req_id,
                json!({
                    "protocolVersion": negotiated_version,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION
                    }
                }),
            )
        }
        "ping" => jsonrpc_result(req_id, json!({})),
        "tools/list" => jsonrpc_result(req_id, tools_list_payload()),
        "tools/call" => handle_tools_call(vault, req_id, params),
        "resources/list" => jsonrpc_result(req_id, json!({ "resources": [] })),
        "prompts/list" => jsonrpc_result(req_id, json!({ "prompts": [] })),
        _ => {
            let safe_msg = enforce_outbound_redaction(&format!("Method not found: {method}"));
            jsonrpc_error(req_id, ERR_METHOD_NOT_FOUND, &safe_msg)
        }
    };

    Some(finalize_outbound_envelope(response))
}

fn negotiate_protocol_version(params: Option<&Value>) -> &'static str {
    params
        .and_then(Value::as_object)
        .and_then(|o| o.get("protocolVersion"))
        .and_then(Value::as_str)
        .and_then(|ver| {
            SUPPORTED_PROTOCOL_VERSIONS
                .iter()
                .copied()
                .find(|&supported| supported == ver)
        })
        .unwrap_or(LATEST_PROTOCOL_VERSION)
}

/// Mandatory outbound security gate (fail-closed; never panics or aborts under `panic = "abort"`):
/// 1. Scrubs secrets, Windows/Unix/WSL user profile paths (including usernames with spaces), and
///    Trojan-Source BiDi overrides via `clipaegis_guard::sanitize_and_redact`.
/// 2. Scrubs tracking query parameters and zero-width URL homographs via
///    `clipaegis_guard::clean_tracking_urls`.
/// 3. Scrubs JSON-escaped Windows user profile paths (`C:\\Users\\<name>\\`).
/// 4. Iteratively replaces any residual `scan_secrets` span if ever present, and fails closed
///    to `"[REDACTED:UNSANITIZABLE_CONTENT]"` if any detector still fires after bounded passes.
pub fn enforce_outbound_redaction(input: &str) -> String {
    let pre_unescaped = scrub_json_escaped_user_paths(input);
    let redacted = clipaegis_guard::sanitize_and_redact(&pre_unescaped);
    let mut outbound =
        scrub_json_escaped_user_paths(&clipaegis_guard::clean_tracking_urls(&redacted));

    for _ in 0..8 {
        let residual = clipaegis_guard::scan_secrets(&outbound);
        if residual.is_empty() {
            return outbound;
        }
        let next = clipaegis_guard::sanitize_and_redact(&outbound);
        if next != outbound {
            outbound = scrub_json_escaped_user_paths(&clipaegis_guard::clean_tracking_urls(&next));
            continue;
        }
        // Fallback deterministic span replacement on valid UTF-8 boundaries (reverse order).
        let mut manual = outbound.clone();
        let mut spans = residual;
        spans.sort_by_key(|a| std::cmp::Reverse(a.byte_range.0));
        for m in spans {
            let (start, end) = m.byte_range;
            if start < end
                && end <= manual.len()
                && manual.is_char_boundary(start)
                && manual.is_char_boundary(end)
            {
                let tag = format!("[REDACTED:{}]", m.rule_id);
                manual.replace_range(start..end, &tag);
            }
        }
        if manual == outbound {
            break;
        }
        outbound = manual;
    }

    if !clipaegis_guard::scan_secrets(&outbound).is_empty() {
        return "[REDACTED:UNSANITIZABLE_CONTENT]".to_string();
    }
    outbound
}

fn is_system_profile_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("[USER]")
        || name.eq_ignore_ascii_case("Public")
        || name.eq_ignore_ascii_case("Default")
        || name.eq_ignore_ascii_case("Default User")
        || name.eq_ignore_ascii_case("All Users")
        || name.eq_ignore_ascii_case("Shared")
}

fn scrub_json_escaped_user_paths(input: &str) -> String {
    // Handles double-escaped (`C:\\Users\\John Smith\\...`), quadruple-escaped
    // (`C:\\\\Users\\\\John Smith\\\\...`), and arbitrary N-level escaped (`C:\\\\\\\\Users\\\\\\\\...`)
    // Windows paths inside serialized JSON, including `"`-terminated JSON string paths without
    // trailing slashes.
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if i + 11 <= bytes.len() && bytes[i].is_ascii_alphabetic() && bytes[i + 1] == b':' {
            let sep_start = i + 2;
            let mut sep_end = sep_start;
            while sep_end < bytes.len() && bytes[sep_end] == b'\\' {
                sep_end += 1;
            }
            let sep_len = sep_end - sep_start;
            if sep_len >= 2
                && sep_end + 5 + sep_len <= bytes.len()
                && bytes[sep_end..sep_end + 5].eq_ignore_ascii_case(b"users")
                && bytes[sep_end + 5..sep_end + 5 + sep_len]
                    .iter()
                    .all(|&b| b == b'\\')
            {
                let drive = bytes[i] as char;
                let sep = &input[sep_start..sep_end];
                let user_start = sep_end + 5 + sep_len;
                let rest = &input[user_start..];

                let next_sep = rest.find(sep);
                let next_stop = rest.find(['\\', '"', '\'', '\n', '\r', '\t', '/']);
                let (rel_end, emit_sep) = match (next_sep, next_stop) {
                    (Some(s), Some(stop)) if s <= stop => (Some(s), Some(sep)),
                    (Some(s), None) => (Some(s), Some(sep)),
                    (_, Some(stop)) => (Some(stop), None),
                    (None, None) => (None, None),
                };

                if let Some(rel_end) = rel_end {
                    let username = &rest[..rel_end];
                    let valid_user = !username.is_empty()
                        && !is_system_profile_name(username)
                        && !username.contains('\\')
                        && !username.contains('/')
                        && !username.contains('"')
                        && !username.contains('\n')
                        && !username.contains('\r')
                        && (!username.contains(' ') || username.chars().count() <= 64);
                    if valid_user {
                        out.push(drive);
                        out.push(':');
                        out.push_str(sep);
                        out.push_str("Users");
                        out.push_str(sep);
                        out.push_str("[USER]");
                        if let Some(trailing) = emit_sep {
                            out.push_str(trailing);
                            i = user_start + rel_end + trailing.len();
                        } else {
                            i = user_start + rel_end;
                        }
                        continue;
                    }
                }
            }
        }

        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn sanitize_jsonrpc_id(id: Option<Value>) -> Option<Value> {
    match id {
        None => None,
        Some(Value::Null) => Some(Value::Null),
        Some(Value::Number(n)) => {
            let repr = n.to_string();
            if repr.len() >= 13 && !clipaegis_guard::scan_secrets(&repr).is_empty() {
                Some(Value::Null)
            } else {
                Some(Value::Number(n))
            }
        }
        Some(Value::Bool(b)) => Some(Value::Bool(b)),
        Some(Value::String(s)) => Some(Value::String(enforce_outbound_redaction(&s))),
        // JSON-RPC 2.0 `id` SHOULD be String, Number, or Null; coerce unexpected containers safely.
        Some(_) => Some(Value::Null),
    }
}

const FAIL_CLOSED_JSONRPC_ERROR: &str = r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"[REDACTED:UNSANITIZABLE_CONTENT]"}}"#;

fn finalize_outbound_envelope(envelope: String) -> String {
    let scrubbed = scrub_json_escaped_user_paths(&envelope);
    if clipaegis_guard::scan_secrets(&scrubbed).is_empty() {
        return scrubbed;
    }

    let safe = enforce_outbound_redaction(&scrubbed);
    if clipaegis_guard::scan_secrets(&safe).is_empty()
        && serde_json::from_str::<Value>(&safe).is_ok()
    {
        return safe;
    }

    FAIL_CLOSED_JSONRPC_ERROR.to_string()
}

fn read_bounded_line_bytes<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, String> {
    buf.clear();
    let cap = (max_bytes as u64).saturating_add(1);
    let mut total_read = 0usize;
    loop {
        let remaining = cap.saturating_sub(total_read as u64);
        if remaining == 0 {
            break;
        }
        match reader.by_ref().take(remaining).read_until(b'\n', buf) {
            Ok(0) => break,
            Ok(n) => {
                total_read = total_read.saturating_add(n);
                if buf.ends_with(b"\n") || total_read > max_bytes {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(enforce_outbound_redaction(&format!(
                    "MCP stream read error: {e}"
                )));
            }
        }
    }

    if total_read > max_bytes {
        return Err(format!(
            "MCP frame line exceeds maximum allowed size of {max_bytes} bytes"
        ));
    }
    Ok(total_read)
}

fn parse_content_length_value(raw: &str) -> Result<usize, String> {
    let digits = raw.trim();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Invalid Content-Length header: expected positive integer".to_string());
    }
    // Prevent arbitrarily long digit strings and overflow on 32/64-bit targets before allocation.
    if digits.len() > 12 {
        return Err(format!(
            "Content-Length exceeds maximum allowed frame size of {MAX_MCP_FRAME_BYTES} bytes"
        ));
    }
    let parsed: u64 = digits
        .parse()
        .map_err(|_| "Invalid Content-Length header: integer overflow".to_string())?;
    if parsed == 0 {
        return Err("Invalid Content-Length header: must be greater than 0".to_string());
    }
    if parsed > MAX_MCP_FRAME_BYTES as u64 {
        return Err(format!(
            "Content-Length {parsed} exceeds maximum allowed frame size of {MAX_MCP_FRAME_BYTES} bytes"
        ));
    }
    Ok(parsed as usize)
}

fn strip_ascii_prefix_ignore_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() < prefix.len() {
        return None;
    }
    let head = input.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        input.get(prefix.len()..)
    } else {
        None
    }
}

fn strip_line_ending(line: &str) -> &str {
    let without_lf = line.strip_suffix('\n').unwrap_or(line);
    without_lf.strip_suffix('\r').unwrap_or(without_lf)
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn looks_like_mcp_header_line(line: &str) -> bool {
    let trimmed_start = line.trim_start();
    if trimmed_start.starts_with('{') || trimmed_start.starts_with('[') {
        return false;
    }
    strip_ascii_prefix_ignore_case(trimmed_start, "content-length").is_some()
        || strip_ascii_prefix_ignore_case(trimmed_start, "content-type").is_some()
}

fn read_next_frame<R: BufRead>(
    reader: &mut R,
) -> Result<Option<(TransportFraming, String)>, String> {
    let mut line_bytes = Zeroizing::new(Vec::with_capacity(256));

    loop {
        let bytes_read = read_bounded_line_bytes(reader, &mut line_bytes, MAX_MCP_FRAME_BYTES)?;
        if bytes_read == 0 {
            return Ok(None);
        }

        let line_str = std::str::from_utf8(&line_bytes)
            .map_err(|_| "MCP stream error: frame is not valid UTF-8".to_string())?;
        let line_no_eol = strip_line_ending(line_str);
        if line_no_eol.trim().is_empty() {
            continue;
        }

        if looks_like_mcp_header_line(line_no_eol) {
            if line_no_eol.len() > MAX_MCP_HEADER_LINE_BYTES {
                return Err(format!(
                    "MCP header line exceeds maximum allowed size of {MAX_MCP_HEADER_LINE_BYTES} bytes"
                ));
            }
            if line_no_eol.as_bytes()[0].is_ascii_whitespace() {
                return Err(
                    "Malformed MCP header: leading whitespace before header name".to_string(),
                );
            }
            let Some((first_name, first_val)) = line_no_eol.split_once(':') else {
                return Err("Malformed MCP header line: missing ':' separator".to_string());
            };
            if !is_valid_header_name(first_name) {
                return Err("Malformed MCP header name".to_string());
            }

            let mut content_len: Option<usize> =
                if first_name.eq_ignore_ascii_case("content-length") {
                    Some(parse_content_length_value(first_val)?)
                } else {
                    None
                };

            let mut header_count = 1usize;
            loop {
                header_count += 1;
                if header_count > MAX_MCP_HEADERS {
                    return Err(format!(
                        "MCP header block exceeded maximum header count ({MAX_MCP_HEADERS})"
                    ));
                }
                let hdr_read =
                    read_bounded_line_bytes(reader, &mut line_bytes, MAX_MCP_HEADER_LINE_BYTES)?;
                if hdr_read == 0 {
                    return Err("Unexpected EOF while reading MCP headers".to_string());
                }
                let hdr_str = std::str::from_utf8(&line_bytes)
                    .map_err(|_| "MCP header is not valid UTF-8".to_string())?;
                // Strictly require an empty CRLF/LF line to terminate headers; whitespace-only
                // lines like `"   \r\n"` must be rejected as malformed headers.
                let hdr_no_eol = strip_line_ending(hdr_str);
                if hdr_no_eol.is_empty() {
                    break;
                }
                if hdr_no_eol.as_bytes()[0].is_ascii_whitespace() {
                    return Err(
                        "Malformed MCP header: leading whitespace before header name".to_string(),
                    );
                }
                let Some((hdr_name, hdr_val)) = hdr_no_eol.split_once(':') else {
                    return Err("Malformed MCP header line: missing ':' separator".to_string());
                };
                if !is_valid_header_name(hdr_name) {
                    return Err("Malformed MCP header name".to_string());
                }
                if hdr_name.eq_ignore_ascii_case("content-length") {
                    if content_len.is_some() {
                        return Err(
                            "Duplicate Content-Length header rejected (framing ambiguity)"
                                .to_string(),
                        );
                    }
                    content_len = Some(parse_content_length_value(hdr_val)?);
                }
            }

            let validated_len = content_len
                .ok_or_else(|| "Missing Content-Length header in MCP header block".to_string())?;

            // Progressive bounded read prevents pre-allocation amplification DoS (e.g. a 26-byte
            // truncated `Content-Length: 16777216` header + EOF cannot force a 16 MiB allocation).
            let mut body = Zeroizing::new(Vec::with_capacity(validated_len.min(64 * 1024)));
            let mut chunk = Zeroizing::new([0u8; 16 * 1024]);
            let mut remaining = validated_len;
            while remaining > 0 {
                let want = remaining.min(chunk.len());
                let n = match reader.read(&mut chunk[..want]) {
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        return Err(enforce_outbound_redaction(&format!(
                            "MCP body read error: {e}"
                        )));
                    }
                };
                if n == 0 {
                    return Err(
                        "MCP body read error: unexpected EOF before Content-Length bytes"
                            .to_string(),
                    );
                }
                body.extend_from_slice(&chunk[..n]);
                remaining -= n;
            }
            let raw_body = std::mem::take(&mut *body);
            let payload = String::from_utf8(raw_body).map_err(|e| {
                let mut invalid = e.into_bytes();
                invalid.zeroize();
                "MCP frame body is not valid UTF-8".to_string()
            })?;
            return Ok(Some((TransportFraming::ContentLength, payload)));
        }

        return Ok(Some((
            TransportFraming::Newline,
            line_no_eol.trim().to_string(),
        )));
    }
}

fn write_frame<W: Write>(
    writer: &mut W,
    framing: TransportFraming,
    payload: &str,
) -> Result<(), String> {
    let outbound = if clipaegis_guard::scan_secrets(payload).is_empty() {
        payload
    } else {
        FAIL_CLOSED_JSONRPC_ERROR
    };

    match framing {
        TransportFraming::ContentLength => {
            write!(
                writer,
                "Content-Length: {}\r\n\r\n{}",
                outbound.len(),
                outbound
            )
            .map_err(|e| enforce_outbound_redaction(&format!("MCP stdout write error: {e}")))?;
        }
        TransportFraming::Newline => {
            writeln!(writer, "{outbound}")
                .map_err(|e| enforce_outbound_redaction(&format!("MCP stdout write error: {e}")))?;
        }
    }

    writer
        .flush()
        .map_err(|e| enforce_outbound_redaction(&format!("MCP stdout flush error: {e}")))
}

fn jsonrpc_result(id: Value, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
    .to_string()
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> String {
    let safe_message = enforce_outbound_redaction(message);
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": safe_message
        }
    })
    .to_string()
}

fn tool_text_result(text: &str, is_error: bool) -> Value {
    let safe_text = enforce_outbound_redaction(text);
    json!({
        "content": [
            {
                "type": "text",
                "text": safe_text
            }
        ],
        "isError": is_error
    })
}

fn tool_json_result(value: &Value, is_error: bool) -> Value {
    let serialized = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
    tool_text_result(&serialized, is_error)
}

fn tools_list_payload() -> Value {
    let readonly_annotations = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });

    json!({
        "tools": [
            {
                "name": "list_recent_clips",
                "description": "List recent encrypted clipboard vault entries with mandatory AI-safe secret redaction, tracking-URL cleaning, local user-path anonymization, and bounded preview sizing.",
                "annotations": readonly_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 200,
                            "default": 20,
                            "description": "Maximum number of clips to return (1..=200)."
                        },
                        "kind": {
                            "type": "string",
                            "enum": ["all", "text", "code", "link", "image_ocr"],
                            "default": "all",
                            "description": "Optional clip category filter."
                        },
                        "pinned_only": {
                            "type": "boolean",
                            "default": false,
                            "description": "When true, return only pinned clips."
                        },
                        "max_chars": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": MAX_MCP_PREVIEW_CHARS,
                            "default": DEFAULT_MCP_PREVIEW_CHARS,
                            "description": "Maximum characters returned per clip preview (1..=16000, default 2000)."
                        }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "search_clips",
                "description": "Fuzzy and Arabic-normalized search across redacted clipboard vault entries using clipaegis_guard::search_score. Raw secrets are scrubbed prior to scoring and output.",
                "annotations": readonly_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Search query (supports English fuzzy matching and normalized Arabic search)."
                        },
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 200,
                            "default": 20,
                            "description": "Maximum number of matching clips to return (1..=200)."
                        },
                        "max_chars": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": MAX_MCP_PREVIEW_CHARS,
                            "default": DEFAULT_MCP_PREVIEW_CHARS,
                            "description": "Maximum characters returned per clip preview (1..=16000, default 2000)."
                        }
                    },
                    "required": ["query"],
                    "additionalProperties": false
                }
            },
            {
                "name": "get_clip_redacted",
                "description": "Fetch a single clipboard vault entry by ID with mandatory secret redaction, URL tracking parameter removal, and user-path scrubbing.",
                "annotations": readonly_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id": {
                            "type": "string",
                            "description": "Unique clip entry identifier."
                        },
                        "max_chars": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": MAX_MCP_GET_CLIP_CHARS,
                            "default": MAX_MCP_GET_CLIP_CHARS,
                            "description": "Maximum characters returned for clip text (1..=65536)."
                        }
                    },
                    "required": ["id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "sanitize_text_for_ai",
                "description": "Scrub arbitrary text through ClipAegis's 65-rule Secret Firewall, tracking-URL cleaner, BiDi override stripper, and user-path anonymizer without ever echoing raw secrets.",
                "annotations": readonly_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": {
                            "type": "string",
                            "description": "Raw text to sanitize for AI prompts or external sharing."
                        }
                    },
                    "required": ["text"],
                    "additionalProperties": false
                }
            },
            {
                "name": "vault_security_status",
                "description": "Report encrypted vault posture: entry counts, blocked_secrets_count, incognito_paused status, DPAPI + AES-256-GCM encryption status, and active Secret Firewall detector count.",
                "annotations": readonly_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            }
        ]
    })
}

fn handle_tools_call(vault: Option<&mut Vault>, req_id: Value, params: Option<&Value>) -> String {
    let params_obj = match params.and_then(Value::as_object) {
        Some(o) => o,
        None => {
            return jsonrpc_error(
                req_id,
                ERR_INVALID_PARAMS,
                "Invalid params: tools/call requires an object with 'name'",
            );
        }
    };

    let tool_name = match params_obj.get("name").and_then(Value::as_str) {
        Some(n) if !n.is_empty() => n,
        _ => {
            return jsonrpc_error(
                req_id,
                ERR_INVALID_PARAMS,
                "Invalid params: missing or empty tool 'name'",
            );
        }
    };

    let empty_args = Map::new();
    let args = match params_obj.get("arguments") {
        None | Some(Value::Null) => &empty_args,
        Some(Value::Object(map)) => map,
        Some(_) => {
            return jsonrpc_error(
                req_id,
                ERR_INVALID_PARAMS,
                "Invalid params: 'arguments' must be a JSON object",
            );
        }
    };

    let result = match tool_name {
        "sanitize_text_for_ai" => tool_sanitize_text_for_ai(args),
        "list_recent_clips" => match vault {
            Some(v) => tool_list_recent_clips(v, args),
            None => {
                return jsonrpc_error(
                    req_id,
                    ERR_INTERNAL_ERROR,
                    "Vault handle unavailable for list_recent_clips",
                );
            }
        },
        "search_clips" => match vault {
            Some(v) => tool_search_clips(v, args),
            None => {
                return jsonrpc_error(
                    req_id,
                    ERR_INTERNAL_ERROR,
                    "Vault handle unavailable for search_clips",
                );
            }
        },
        "get_clip_redacted" => match vault {
            Some(v) => tool_get_clip_redacted(v, args),
            None => {
                return jsonrpc_error(
                    req_id,
                    ERR_INTERNAL_ERROR,
                    "Vault handle unavailable for get_clip_redacted",
                );
            }
        },
        "vault_security_status" => match vault {
            Some(v) => tool_vault_security_status(v, args),
            None => {
                return jsonrpc_error(
                    req_id,
                    ERR_INTERNAL_ERROR,
                    "Vault handle unavailable for vault_security_status",
                );
            }
        },
        _ => {
            let safe_err = enforce_outbound_redaction(&format!("Unknown tool: {tool_name}"));
            return jsonrpc_error(req_id, ERR_INVALID_PARAMS, &safe_err);
        }
    };

    jsonrpc_result(req_id, result)
}

fn reject_unknown_args(args: &Map<String, Value>, allowed: &[&str]) -> Result<(), String> {
    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            let safe_key = enforce_outbound_redaction(key);
            return Err(format!(
                "unexpected parameter '{safe_key}' is not permitted by tool schema"
            ));
        }
    }
    Ok(())
}

fn parse_limit(args: &Map<String, Value>, default: usize) -> Result<usize, String> {
    match args.get("limit") {
        None => Ok(default),
        Some(Value::Number(n)) => {
            let val = n
                .as_u64()
                .ok_or_else(|| "parameter 'limit' must be a positive integer".to_string())?;
            if val == 0 || val > 200 {
                return Err("parameter 'limit' must be between 1 and 200".to_string());
            }
            Ok(val as usize)
        }
        Some(_) => Err("parameter 'limit' must be an integer between 1 and 200".to_string()),
    }
}

fn parse_max_chars(
    args: &Map<String, Value>,
    default: usize,
    max_allowed: usize,
) -> Result<usize, String> {
    match args.get("max_chars") {
        None => Ok(default),
        Some(Value::Number(n)) => {
            let val = n
                .as_u64()
                .ok_or_else(|| "parameter 'max_chars' must be a positive integer".to_string())?;
            if val == 0 || val > max_allowed as u64 {
                return Err(format!(
                    "parameter 'max_chars' must be between 1 and {max_allowed}"
                ));
            }
            Ok(val as usize)
        }
        Some(_) => Err(format!(
            "parameter 'max_chars' must be an integer between 1 and {max_allowed}"
        )),
    }
}

fn truncate_to_chars(input: &str, max_chars: usize) -> (String, bool) {
    let mut chars = input.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        (taken, true)
    } else {
        (taken, false)
    }
}

fn parse_kind_filter(args: &Map<String, Value>) -> Result<Option<ClipKind>, String> {
    match args.get("kind") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let norm = s.trim().to_ascii_lowercase();
            match norm.as_str() {
                "" | "all" => Ok(None),
                "text" => Ok(Some(ClipKind::Text)),
                "code" => Ok(Some(ClipKind::Code)),
                "link" => Ok(Some(ClipKind::Link)),
                "image" | "image_ocr" | "ocr" => Ok(Some(ClipKind::ImageOcr)),
                other => Err(enforce_outbound_redaction(&format!(
                    "invalid 'kind' filter '{other}': expected all, text, code, link, or image_ocr"
                ))),
            }
        }
        Some(_) => Err("parameter 'kind' must be a string".to_string()),
    }
}

struct RedactedEntryFields {
    safe_id: String,
    safe_text: String,
    safe_ocr: Option<String>,
    safe_source_app: String,
    safe_tags: Vec<String>,
    redacted_rules: Vec<String>,
}

fn build_redacted_entry_fields(entry: &ClipEntry) -> RedactedEntryFields {
    let mut rule_ids = BTreeSet::new();
    for m in clipaegis_guard::scan_secrets(&entry.text) {
        rule_ids.insert(enforce_outbound_redaction(&m.rule_id));
    }
    if let Some(ocr) = entry.ocr_text.as_deref() {
        for m in clipaegis_guard::scan_secrets(ocr) {
            rule_ids.insert(enforce_outbound_redaction(&m.rule_id));
        }
    }

    RedactedEntryFields {
        safe_id: enforce_outbound_redaction(&entry.id),
        safe_text: enforce_outbound_redaction(&entry.text),
        safe_ocr: entry.ocr_text.as_deref().map(enforce_outbound_redaction),
        safe_source_app: enforce_outbound_redaction(&entry.source_app),
        safe_tags: entry
            .tags
            .iter()
            .map(|t| enforce_outbound_redaction(t))
            .collect(),
        redacted_rules: rule_ids.into_iter().collect(),
    }
}

fn redacted_fields_to_json(
    entry: &ClipEntry,
    fields: RedactedEntryFields,
    score: Option<i64>,
    max_chars: usize,
) -> Value {
    let redacted_char_count = fields.safe_text.chars().count();
    let (preview_text, text_truncated) = truncate_to_chars(&fields.safe_text, max_chars);

    // Omit duplicate `ocr_text` when it is identical to `text` to avoid doubling payload bytes.
    let (preview_ocr, ocr_truncated) = match fields.safe_ocr.as_deref() {
        Some(ocr) if ocr != fields.safe_text => {
            let (t, was_trunc) = truncate_to_chars(ocr, max_chars);
            (Some(t), was_trunc)
        }
        _ => (None, false),
    };

    let mut obj = json!({
        "id": fields.safe_id,
        "kind": entry.kind.as_str(),
        "text": preview_text,
        "ocr_text": preview_ocr,
        "has_image": entry.image_png_b64.is_some(),
        "image_dims": entry.image_dims,
        "source_app": fields.safe_source_app,
        "created_at_ms": entry.created_at_ms,
        "updated_at_ms": entry.updated_at_ms,
        "pinned": entry.pinned,
        "tags": fields.safe_tags,
        "char_count": redacted_char_count,
        "truncated": text_truncated || ocr_truncated,
        "sanitized": true,
        "redacted_rule_ids": fields.redacted_rules
    });

    if let (Some(sc), Some(map)) = (score, obj.as_object_mut()) {
        map.insert("score".to_string(), json!(sc));
    }

    obj
}

fn redact_entry_to_json(entry: &ClipEntry, score: Option<i64>, max_chars: usize) -> Value {
    let fields = build_redacted_entry_fields(entry);
    redacted_fields_to_json(entry, fields, score, max_chars)
}

fn cap_clips_to_response_budget(candidates: Vec<Value>) -> (Vec<Value>, bool) {
    let mut clips = Vec::with_capacity(candidates.len());
    let mut used_bytes = 512usize; // Envelope overhead headroom
    let mut response_truncated = false;

    for item in candidates {
        let item_bytes = serde_json::to_string(&item)
            .map(|s| s.len().saturating_add(64))
            .unwrap_or(1024);
        if !clips.is_empty() && used_bytes.saturating_add(item_bytes) > MAX_MCP_RESPONSE_BYTES {
            response_truncated = true;
            break;
        }
        used_bytes = used_bytes.saturating_add(item_bytes);
        clips.push(item);
    }

    (clips, response_truncated)
}

fn tool_list_recent_clips(vault: &Vault, args: &Map<String, Value>) -> Value {
    if let Err(e) = reject_unknown_args(args, &["limit", "kind", "pinned_only", "max_chars"]) {
        return tool_text_result(&e, true);
    }
    let limit = match parse_limit(args, 20) {
        Ok(l) => l,
        Err(e) => return tool_text_result(&e, true),
    };
    let max_chars = match parse_max_chars(args, DEFAULT_MCP_PREVIEW_CHARS, MAX_MCP_PREVIEW_CHARS) {
        Ok(m) => m,
        Err(e) => return tool_text_result(&e, true),
    };
    let kind_filter = match parse_kind_filter(args) {
        Ok(k) => k,
        Err(e) => return tool_text_result(&e, true),
    };
    let pinned_only = match args.get("pinned_only") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return tool_text_result("parameter 'pinned_only' must be a boolean", true),
    };

    let raw_clips: Vec<Value> = vault
        .entries()
        .iter()
        .filter(|e| !pinned_only || e.pinned)
        .filter(|e| kind_filter.map(|k| e.kind == k).unwrap_or(true))
        .take(limit)
        .map(|e| redact_entry_to_json(e, None, max_chars))
        .collect();
    let (clips, response_truncated) = cap_clips_to_response_budget(raw_clips);

    let payload = json!({
        "count": clips.len(),
        "total_vault_entries": vault.entries().len(),
        "mandatory_redaction": true,
        "untrusted_clipboard_data": true,
        "response_truncated": response_truncated,
        "clips": clips
    });
    tool_json_result(&payload, false)
}

fn tool_search_clips(vault: &Vault, args: &Map<String, Value>) -> Value {
    if let Err(e) = reject_unknown_args(args, &["query", "limit", "max_chars"]) {
        return tool_text_result(&e, true);
    }
    let raw_query = match args.get("query").and_then(Value::as_str) {
        Some(q) => q,
        None => {
            return tool_text_result("parameter 'query' is required and must be a string", true)
        }
    };
    let limit = match parse_limit(args, 20) {
        Ok(l) => l,
        Err(e) => return tool_text_result(&e, true),
    };
    let max_chars = match parse_max_chars(args, DEFAULT_MCP_PREVIEW_CHARS, MAX_MCP_PREVIEW_CHARS) {
        Ok(m) => m,
        Err(e) => return tool_text_result(&e, true),
    };

    // Score strictly against ALREADY-REDACTED representations so search cannot be abused
    // as a character-by-character oracle against any secret in a poisoned vault, reusing
    // the redacted fields once for both scoring and JSON output.
    let safe_query = enforce_outbound_redaction(raw_query);

    let mut scored: Vec<(i64, i64, Value)> = Vec::new();
    for entry in vault.entries() {
        let fields = build_redacted_entry_fields(entry);
        let searchable = format!(
            "{} {} {} {}",
            fields.safe_text,
            fields.safe_ocr.as_deref().unwrap_or(""),
            fields.safe_tags.join(" "),
            fields.safe_source_app
        );

        if let Some(score) = clipaegis_guard::search_score(&safe_query, &searchable) {
            scored.push((
                score,
                entry.updated_at_ms,
                redacted_fields_to_json(entry, fields, Some(score), max_chars),
            ));
        }
    }

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let raw_clips: Vec<Value> = scored
        .into_iter()
        .take(limit)
        .map(|(_, _, item)| item)
        .collect();
    let (clips, response_truncated) = cap_clips_to_response_budget(raw_clips);

    let payload = json!({
        "query": safe_query,
        "count": clips.len(),
        "mandatory_redaction": true,
        "untrusted_clipboard_data": true,
        "response_truncated": response_truncated,
        "clips": clips
    });
    tool_json_result(&payload, false)
}

fn tool_get_clip_redacted(vault: &Vault, args: &Map<String, Value>) -> Value {
    if let Err(e) = reject_unknown_args(args, &["id", "max_chars"]) {
        return tool_text_result(&e, true);
    }
    let id = match args.get("id").and_then(Value::as_str) {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => {
            return tool_text_result(
                "parameter 'id' is required and must be a non-empty string",
                true,
            )
        }
    };
    let max_chars = match parse_max_chars(args, MAX_MCP_GET_CLIP_CHARS, MAX_MCP_GET_CLIP_CHARS) {
        Ok(m) => m,
        Err(e) => return tool_text_result(&e, true),
    };

    match vault.get_by_id(id) {
        Some(entry) => {
            let payload = json!({
                "mandatory_redaction": true,
                "untrusted_clipboard_data": true,
                "clip": redact_entry_to_json(entry, None, max_chars)
            });
            tool_json_result(&payload, false)
        }
        None => {
            let safe_id = enforce_outbound_redaction(id);
            tool_text_result(&format!("Clip entry not found: {safe_id}"), true)
        }
    }
}

fn tool_sanitize_text_for_ai(args: &Map<String, Value>) -> Value {
    if let Err(e) = reject_unknown_args(args, &["text"]) {
        return tool_text_result(&e, true);
    }
    let raw_text = match args.get("text").and_then(Value::as_str) {
        Some(t) => Zeroizing::new(t.to_string()),
        None => return tool_text_result("parameter 'text' is required and must be a string", true),
    };

    let matches = clipaegis_guard::scan_secrets(&raw_text);
    let mut rule_ids = BTreeSet::new();
    let mut categories = BTreeSet::new();
    for m in &matches {
        rule_ids.insert(enforce_outbound_redaction(&m.rule_id));
        categories.insert(enforce_outbound_redaction(&m.category));
    }

    let cleaned_urls_only = Zeroizing::new(clipaegis_guard::clean_tracking_urls(&raw_text));
    let urls_cleaned = *cleaned_urls_only != *raw_text;
    let sanitized_text = enforce_outbound_redaction(&raw_text);
    let modified = sanitized_text != *raw_text;

    let rule_vec: Vec<String> = rule_ids.into_iter().collect();
    let cat_vec: Vec<String> = categories.into_iter().collect();

    let payload = json!({
        "sanitized_text": sanitized_text,
        "secrets_redacted_count": matches.len(),
        "redacted_rule_ids": rule_vec,
        "redacted_categories": cat_vec,
        "urls_cleaned": urls_cleaned,
        "modified": modified,
        "mandatory_redaction": true
    });
    tool_json_result(&payload, false)
}

fn tool_vault_security_status(vault: &Vault, args: &Map<String, Value>) -> Value {
    if let Err(e) = reject_unknown_args(args, &[]) {
        return tool_text_result(&e, true);
    }
    let entries = vault.entries();
    let pinned_count = entries.iter().filter(|e| e.pinned).count();
    let unpinned_count = entries.len().saturating_sub(pinned_count);

    let mut text_count = 0usize;
    let mut code_count = 0usize;
    let mut link_count = 0usize;
    let mut ocr_count = 0usize;
    for e in entries {
        match e.kind {
            ClipKind::Text => text_count += 1,
            ClipKind::Code => code_count += 1,
            ClipKind::Link => link_count += 1,
            ClipKind::ImageOcr => ocr_count += 1,
        }
    }

    let cfg = vault.config();
    let detector_count = clipaegis_guard::detector_catalog().len();
    let dpapi_active = vault.is_dpapi_backed();

    let payload = json!({
        "total_entries": entries.len(),
        "pinned_entries": pinned_count,
        "unpinned_entries": unpinned_count,
        "entries_by_kind": {
            "text": text_count,
            "code": code_count,
            "link": link_count,
            "image_ocr": ocr_count
        },
        "max_unpinned_items": cfg.max_unpinned_items,
        "auto_clear_secrets_secs": cfg.auto_clear_secrets_secs,
        "blocked_secrets_count": cfg.blocked_secrets_count,
        "incognito_paused": vault.is_incognito(),
        "dpapi_key_wrapping_active": dpapi_active,
        "aead_cipher": "AES-256-GCM",
        "dpapi_aead_active": dpapi_active,
        "mandatory_mcp_redaction": true,
        "detector_rule_count": detector_count,
        "max_mcp_frame_bytes": MAX_MCP_FRAME_BYTES
    });
    tool_json_result(&payload, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn synthetic_openai_key() -> String {
        let prefix = "sk-proj-";
        let body = "A9b8C7d6E5f4G3h2I1j0K9l8M7n6O5p4Q3r2S1t0U9v8W7x6";
        format!("{prefix}{body}")
    }

    fn synthetic_github_token() -> String {
        let prefix = "ghp_";
        let body = "1234567890abcdefghijklmnopqrstuvwxyzABCD";
        format!("{prefix}{body}")
    }

    #[test]
    fn rejects_oversized_content_length_before_allocation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut vault = Vault::open_with_raw_key(dir.path(), [0x42; 32]).expect("vault");

        let oversized = MAX_MCP_FRAME_BYTES + 1;
        let stream = format!("Content-Length: {oversized}\r\n\r\n{{}}");
        let mut out = Vec::new();
        let err = process_mcp_stream(&mut vault, Cursor::new(stream.into_bytes()), &mut out)
            .expect_err("must reject >16 MiB Content-Length");
        assert!(err.contains("exceeds maximum allowed frame size"));
        assert!(out.is_empty());

        // Huge 64-bit integer overflow attempt
        let overflow_stream = b"Content-Length: 999999999999999999999999999999\r\n\r\n{}".to_vec();
        let err2 = process_mcp_stream(&mut vault, Cursor::new(overflow_stream), &mut out)
            .expect_err("must reject huge integer Content-Length");
        assert!(err2.contains("Content-Length"));
    }

    #[test]
    fn poisoned_vault_never_leaks_secrets_across_both_framings() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut vault = Vault::open_with_raw_key(dir.path(), [0x77; 32]).expect("vault");

        let secret_oai = synthetic_openai_key();
        let secret_gh = synthetic_github_token();
        let poisoned_clip = format!(
            "Config at C:\\Users\\alex\\projects\\app\\.env has OPENAI_API_KEY={secret_oai} and GH={secret_gh} plus https://example.com/docs?utm_source=newsletter&id=42"
        );

        let inserted = vault
            .insert_text(
                poisoned_clip,
                ClipKind::Code,
                "WindowsTerminal.exe".to_string(),
                vec![
                    format!("tag-{secret_gh}"),
                    "C:\\Users\\alex\\notes".to_string(),
                ],
                false,
            )
            .expect("insert")
            .expect("entry");

        // 1. Newline-delimited JSON-RPC framing
        let req_list = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "list_recent_clips",
                "arguments": { "limit": 10 }
            }
        })
        .to_string();
        let req_get = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "get_clip_redacted",
                "arguments": { "id": inserted.id }
            }
        })
        .to_string();

        let newline_input = format!("{req_list}\n{req_get}\n");
        let mut newline_out = Vec::new();
        process_mcp_stream(
            &mut vault,
            Cursor::new(newline_input.into_bytes()),
            &mut newline_out,
        )
        .expect("newline stream ok");
        let newline_str = String::from_utf8(newline_out).expect("utf8");
        assert!(!newline_str.contains(&secret_oai));
        assert!(!newline_str.contains(&secret_gh));
        assert!(!newline_str.contains("Users\\alex"));
        assert!(!newline_str.contains("Users\\\\alex"));
        assert!(!newline_str.contains("utm_source="));
        assert!(newline_str.contains("[USER]"));

        // 2. Content-Length framing (including search oracle attempt & sanitize_text_for_ai)
        let req_search = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "search_clips",
                "arguments": { "query": "projects" }
            }
        })
        .to_string();
        let req_sanitize = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "sanitize_text_for_ai",
                "arguments": {
                    "text": format!(
                        "Leak test {secret_oai} in C:\\Users\\devuser\\key.pem https://example.com/docs?fbclid=12345&tab=api"
                    )
                }
            }
        })
        .to_string();

        let cl_input = format!(
            "Content-Length: {}\r\n\r\n{}Content-Length: {}\r\n\r\n{}",
            req_search.len(),
            req_search,
            req_sanitize.len(),
            req_sanitize
        );
        let mut cl_out = Vec::new();
        process_mcp_stream(&mut vault, Cursor::new(cl_input.into_bytes()), &mut cl_out)
            .expect("content-length stream ok");
        let cl_str = String::from_utf8(cl_out).expect("utf8");
        assert!(cl_str.starts_with("Content-Length: "));
        assert!(!cl_str.contains(&secret_oai));
        assert!(!cl_str.contains(&secret_gh));
        assert!(!cl_str.contains("devuser"));
        assert!(!cl_str.contains("fbclid="));
    }

    #[test]
    fn scrubs_space_containing_usernames_and_fails_closed_without_panicking() {
        let escaped = r#"{"note":"Path C:\\Users\\John Smith\\Documents\\secrets.txt"}"#;
        let out = enforce_outbound_redaction(escaped);
        assert!(!out.contains("John Smith"), "leaked spaced username: {out}");
        assert!(out.contains(r"C:\\Users\\[USER]\\Documents\\secrets.txt"));

        // Verify write_frame fails closed instead of panicking if handed raw unredacted text
        let raw_secret = synthetic_openai_key();
        let mut wire = Vec::new();
        write_frame(&mut wire, TransportFraming::Newline, &raw_secret)
            .expect("fail-closed write must succeed without abort");
        let written = String::from_utf8(wire).expect("utf8");
        assert!(!written.contains(&raw_secret));
        assert!(written.contains("[REDACTED:UNSANITIZABLE_CONTENT]"));
    }

    #[test]
    fn initialize_negotiates_all_supported_protocol_versions() {
        assert_eq!(
            SUPPORTED_PROTOCOL_VERSIONS,
            ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"].as_slice()
        );
        assert_eq!(LATEST_PROTOCOL_VERSION, "2025-11-25");

        let dir = tempfile::tempdir().expect("tempdir");
        let mut vault = Vault::open_with_raw_key(dir.path(), [0x55; 32]).expect("vault");

        for (idx, &version) in SUPPORTED_PROTOCOL_VERSIONS.iter().enumerate() {
            let req = json!({
                "jsonrpc": "2.0",
                "id": idx + 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": version,
                    "capabilities": {},
                    "clientInfo": { "name": "test-client", "version": "1.0.0" }
                }
            })
            .to_string();

            let raw_resp = handle_jsonrpc_message(&mut vault, &req).expect("initialize response");
            let parsed: Value = serde_json::from_str(&raw_resp).expect("valid json");
            assert_eq!(parsed["jsonrpc"], "2.0");
            assert_eq!(parsed["id"], idx + 1);
            assert_eq!(
                parsed["result"]["protocolVersion"].as_str(),
                Some(version),
                "expected server to echo supported protocolVersion {version}"
            );
            assert_eq!(parsed["result"]["serverInfo"]["name"], SERVER_NAME);
            assert_eq!(parsed["result"]["serverInfo"]["version"], SERVER_VERSION);
            assert!(parsed["result"]["capabilities"]["tools"].is_object());
        }
    }

    #[test]
    fn initialize_falls_back_to_latest_for_unknown_or_missing_protocol_version() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut vault = Vault::open_with_raw_key(dir.path(), [0x66; 32]).expect("vault");

        let poisoned_secret = synthetic_openai_key();
        let cases = vec![
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2023-01-01" }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": { "protocolVersion": "2099-12-31" }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "initialize",
                "params": { "protocolVersion": "" }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "initialize",
                "params": {}
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "initialize"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "initialize",
                "params": { "protocolVersion": 20251125 }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "initialize",
                "params": { "protocolVersion": Value::Null }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "initialize",
                "params": { "protocolVersion": poisoned_secret.as_str() }
            }),
        ];

        for req in cases {
            let raw_resp = handle_jsonrpc_message(&mut vault, &req.to_string())
                .expect("initialize fallback response");
            assert!(
                !raw_resp.contains(&poisoned_secret),
                "initialize must never echo untrusted or secret protocolVersion values"
            );
            assert!(clipaegis_guard::scan_secrets(&raw_resp).is_empty());

            let parsed: Value = serde_json::from_str(&raw_resp).expect("valid json");
            assert_eq!(
                parsed["result"]["protocolVersion"].as_str(),
                Some(LATEST_PROTOCOL_VERSION),
                "expected fallback to {LATEST_PROTOCOL_VERSION} for request {req}"
            );
            assert_eq!(parsed["result"]["serverInfo"]["name"], SERVER_NAME);
            assert_eq!(parsed["result"]["serverInfo"]["version"], SERVER_VERSION);
        }
    }

    #[test]
    fn rejects_duplicate_content_length_and_malformed_headers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut vault = Vault::open_with_raw_key(dir.path(), [0x42; 32]).expect("vault");

        let dup_cl = b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}".to_vec();
        let mut out = Vec::new();
        let err = process_mcp_stream(&mut vault, Cursor::new(dup_cl), &mut out)
            .expect_err("duplicate Content-Length must be rejected");
        assert!(err.contains("Duplicate Content-Length"));
        assert!(out.is_empty());

        let bad_hdr = b"Content-Length: 2\r\nNotAValidHeaderLine\r\n\r\n{}".to_vec();
        let err2 = process_mcp_stream(&mut vault, Cursor::new(bad_hdr), &mut out)
            .expect_err("header line without ':' must be rejected");
        assert!(err2.contains("missing ':'"));

        let space_before_colon = b"Content-Length: 2\r\nContent-Length : 2\r\n\r\n{}".to_vec();
        let err3 = process_mcp_stream(&mut vault, Cursor::new(space_before_colon), &mut out)
            .expect_err("whitespace before ':' in header name must be rejected");
        assert!(err3.contains("Malformed MCP header name"));

        // Verify JSON-escaped contextual secret in wire frame fails closed on write_frame
        let escaped_wire = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"text\":\"{{\\\"MISTRAL_API_KEY\\\":\\\"{}\\\"}}\"}}}}",
            "ms7X9kP2mQ4rT8vW1zB5nC3jH6gF0dS2"
        );
        let mut wire = Vec::new();
        write_frame(&mut wire, TransportFraming::Newline, &escaped_wire)
            .expect("fail-closed write_frame");
        let written = String::from_utf8(wire).expect("utf8");
        assert!(!written.contains("ms7X9kP2mQ4rT8vW1zB5nC3jH6gF0dS2"));
        assert!(written.contains("[REDACTED:UNSANITIZABLE_CONTENT]"));
    }

    #[test]
    fn enforces_additional_properties_false_and_sanitizes_numeric_card_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut vault = Vault::open_with_raw_key(dir.path(), [0x51; 32]).expect("vault");

        // Attempt to pass unauthorized `raw: true` parameter to list_recent_clips
        let raw_attempt = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "list_recent_clips",
                "arguments": { "limit": 5, "raw": true }
            }
        })
        .to_string();
        let resp = handle_jsonrpc_message(&mut vault, &raw_attempt).expect("response");
        let parsed: Value = serde_json::from_str(&resp).expect("valid json");
        assert_eq!(parsed["result"]["isError"], true);
        assert!(parsed["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("not permitted"));

        // Numeric JSON-RPC id holding a 16-digit Luhn-valid Visa number must be scrubbed to null
        let card_id_req = r#"{"jsonrpc":"2.0","id":4532015112830366,"method":"ping"}"#;
        let card_resp = handle_jsonrpc_message(&mut vault, card_id_req).expect("response");
        assert!(!card_resp.contains("4532015112830366"));
        let card_parsed: Value = serde_json::from_str(&card_resp).expect("valid json");
        assert!(card_parsed["id"].is_null());
    }

    #[cfg(windows)]
    #[test]
    fn synced_mcp_stream_zeroizes_after_panic_wipe_and_fails_closed_on_tamper() {
        let dir = tempfile::tempdir().expect("tempdir");

        // 1. Empty directory: synced stream opens read-only with 0 disk writes
        let empty_req = format!(
            "{}\n",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "list_recent_clips", "arguments": {} }
            })
        );
        let mut out_empty = Vec::new();
        process_mcp_stream_synced(
            dir.path(),
            Cursor::new(empty_req.into_bytes()),
            &mut out_empty,
        )
        .expect("empty synced stream");
        assert!(
            !dir.path().join("master.key.dpapi").exists(),
            "read-only synced MCP must not create master.key.dpapi on empty dir"
        );

        // 2. Populate DPAPI vault, open a synced session, then Panic Wipe disk state!
        let mut writer = Vault::open(dir.path()).expect("open DPAPI vault");
        writer
            .insert_text(
                "Pre-wipe note visible before wipe".to_string(),
                ClipKind::Text,
                "Code.exe".to_string(),
                vec![],
                false,
            )
            .expect("insert");

        let mut synced_vault = Vault::open_readonly(dir.path()).expect("open readonly");
        let mut stamp = VaultDiskStamp::probe(dir.path()).ok();
        assert_eq!(synced_vault.entries().len(), 1);

        // Execute Panic Wipe (deletes vault.aegis + rotates master.key.dpapi)
        writer.panic_wipe().expect("panic wipe");
        assert!(!dir.path().join("vault.aegis").exists());

        // Sync MUST clear previously loaded RAM clips immediately (0 resurrected clips)
        sync_vault_from_disk(dir.path(), &mut synced_vault, &mut stamp)
            .expect("post-wipe sync succeeds with empty vault");
        assert!(
            synced_vault.entries().is_empty(),
            "MCP server must never serve stale RAM clips after Panic Wipe"
        );

        // 3. Re-insert, sync, then flip 1 bit in vault.aegis -> sync MUST fail closed and clear RAM!
        writer
            .insert_text(
                "Fresh clip before tamper".to_string(),
                ClipKind::Text,
                "Code.exe".to_string(),
                vec![],
                false,
            )
            .expect("re-insert");
        sync_vault_from_disk(dir.path(), &mut synced_vault, &mut stamp).expect("resync ok");
        assert_eq!(synced_vault.entries().len(), 1);

        let vault_path = dir.path().join("vault.aegis");
        let mut tampered = std::fs::read(&vault_path).expect("read vault");
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        std::fs::write(&vault_path, &tampered).expect("write tampered");

        let err = sync_vault_from_disk(dir.path(), &mut synced_vault, &mut stamp)
            .expect_err("tampered vault must fail sync");
        assert!(!err.is_empty());
        assert!(
            synced_vault.entries().is_empty(),
            "stale RAM entries must be zeroized on tampered-vault sync failure"
        );

        // Notification (no `id`) targeting a vault-reading tool during tamper must NOT emit a response frame
        let notif_payload = json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": { "name": "list_recent_clips", "arguments": {} }
        })
        .to_string();
        assert!(!request_expects_response(&notif_payload));
    }

    #[test]
    fn audit_mcp_annotations_truncation_limits_handshake_and_escaped_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut vault = Vault::open_with_raw_key(dir.path(), [0x53; 32]).expect("vault");

        // 1. tools/list advertises read-only closed-world MCP annotations on all 5 tools.
        let list_tools_req =
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }).to_string();
        let tools_resp: Value = serde_json::from_str(
            &handle_jsonrpc_message(&mut vault, &list_tools_req).expect("tools/list resp"),
        )
        .expect("json");
        let tools = tools_resp["result"]["tools"]
            .as_array()
            .expect("tools array");
        assert_eq!(tools.len(), 5);
        for tool in tools {
            assert_eq!(tool["annotations"]["readOnlyHint"], true);
            assert_eq!(tool["annotations"]["destructiveHint"], false);
            assert_eq!(tool["annotations"]["idempotentHint"], true);
            assert_eq!(tool["annotations"]["openWorldHint"], false);
        }

        // 2. Preview truncation (`max_chars`), duplicate `ocr_text` omission, and untrusted framing.
        let long_text = "A".repeat(3500);
        vault
            .insert_text(
                long_text,
                ClipKind::Text,
                "Code.exe".to_string(),
                vec![],
                false,
            )
            .expect("insert long text");
        vault
            .insert_image_ocr(
                b"\x89PNG\r\n\x1a\ndummy",
                (16, 16),
                "Duplicate OCR content".to_string(),
                "SnippingTool.exe".to_string(),
                vec![],
            )
            .expect("insert ocr");

        let list_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "list_recent_clips", "arguments": { "limit": 10, "max_chars": 120 } }
        })
        .to_string();
        let list_resp: Value = serde_json::from_str(
            &handle_jsonrpc_message(&mut vault, &list_req).expect("list resp"),
        )
        .expect("json");
        let payload: Value = serde_json::from_str(
            list_resp["result"]["content"][0]["text"]
                .as_str()
                .expect("tool text"),
        )
        .expect("tool json");
        assert_eq!(payload["untrusted_clipboard_data"], true);
        let clips = payload["clips"].as_array().expect("clips");
        assert_eq!(clips.len(), 2);
        // OCR clip omits duplicate `ocr_text` when equal to `text`
        assert!(clips[0]["ocr_text"].is_null());
        // Long text clip is truncated to 120 chars and marked `truncated: true`
        assert_eq!(clips[1]["text"].as_str().unwrap().chars().count(), 120);
        assert_eq!(clips[1]["truncated"], true);

        // 3. Reject `limit > 200` and `limit: null`.
        for bad_args in [json!({ "limit": 201 }), json!({ "limit": Value::Null })] {
            let bad_req = json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "list_recent_clips", "arguments": bad_args }
            })
            .to_string();
            let bad_resp: Value = serde_json::from_str(
                &handle_jsonrpc_message(&mut vault, &bad_req).expect("bad limit resp"),
            )
            .expect("json");
            assert_eq!(bad_resp["result"]["isError"], true);
        }

        // 4. Strict `initialize` handshake rejects `tools/call` prior to `initialize`.
        let strict_dir = tempfile::tempdir().expect("strict tempdir");
        let pre_init = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "list_recent_clips", "arguments": {} }
        })
        .to_string();
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        })
        .to_string();
        let post_init = json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": { "name": "list_recent_clips", "arguments": {} }
        })
        .to_string();
        let stream = format!("{pre_init}\n{init_req}\n{post_init}\n");
        let mut out = Vec::new();
        process_mcp_stream_synced_strict(
            strict_dir.path(),
            Cursor::new(stream.into_bytes()),
            &mut out,
        )
        .expect("strict synced stream");
        let out_str = String::from_utf8(out).expect("utf8");
        let lines: Vec<Value> = out_str
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("json line"))
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["error"]["code"], ERR_INVALID_REQUEST);
        assert!(lines[1]["result"]["protocolVersion"].is_string());
        assert!(lines[2]["result"]["content"].is_array());

        // 5. Escaped JSON `\n` and `\"` after username are scrubbed cleanly.
        let esc_nl = r#"{"msg":"C:\\Users\\alice\nnext and C:\\Users\\bob\"end"}"#;
        let scrubbed = enforce_outbound_redaction(esc_nl);
        assert!(!scrubbed.contains("alice"), "leaked alice: {scrubbed}");
        assert!(!scrubbed.contains("bob"), "leaked bob: {scrubbed}");
    }
}
