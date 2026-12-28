# Contributing to ClipAegis

Thank you for helping harden ClipAegis. Because ClipAegis sits directly on the Windows clipboard credential boundary, every contribution is reviewed against strict offline, memory-safety, zero-secret-leak, and fail-closed security invariants.

> **Reporting a security vulnerability?** Do **not** open a public issue or pull request. Follow the private disclosure process in [`SECURITY.md`](SECURITY.md) via [GitHub Security Advisories](https://github.com/byahmadammar/clipaegis/security/advisories/new).

---

## Core Project Invariants

Before writing code, confirm your change upholds these non-negotiable rules:

1. **Zero cloud, zero telemetry, zero networking:** ClipAegis never links HTTP clients, telemetry SDKs, auto-updaters, or socket crates.
2. **Fail-closed secret boundaries:**
   - Secrets flagged by the Secret Firewall perform **`0` disk writes** and arm the sequence-guarded 30-second OS clipboard auto-clear.
   - `clipaegis mcp` enforces mandatory outbound redaction with no `--raw` override and fails closed if any residual secret remains.
3. **Portable static-CRT binary:** Release builds target `x86_64-pc-windows-msvc` with `+crt-static` (`0` `vcruntime140.dll` / `vcruntime140_1.dll` / `msvcp140.dll` dependencies) and `--remap-path-prefix` (`0` host usernames or local file paths in PE strings).
4. **Permissive licenses only:** Transitive dependencies must remain free of copyleft licenses (`GPL`, `LGPL`, `AGPL`, `SSPL`, `BUSL`), enforced by `scripts/build_release.ps1`.
5. **Clean text hygiene:** Commit all source and documentation files as UTF-8 without BOM and without host-specific paths or usernames.

---

## Windows Rust Development Setup

### Prerequisites

- **OS:** Windows 10 or Windows 11 (x64)
- **Rust:** Stable toolchain via [`rustup`](https://rustup.rs/) targeting `x86_64-pc-windows-msvc`
- **Git:** Git for Windows
- **Shell:** Windows PowerShell 5.1 or PowerShell 7+ (`pwsh`)

Install the required target and lint/format components:

```powershell
rustup target add x86_64-pc-windows-msvc
rustup component add rustfmt clippy
```

### Exposing `rust-lld.exe` on `PATH`

[`.cargo/config.toml`](.cargo/config.toml) configures `linker = "rust-lld.exe"` and `rustflags = ["-C", "target-feature=+crt-static"]` for `x86_64-pc-windows-msvc`. Add the toolchain's bundled `rust-lld.exe` directory to your PowerShell session `PATH` before invoking Cargo:

```powershell
$sysroot = (& rustc --print sysroot).Trim()
$env:PATH = "$(Join-Path $sysroot 'lib\rustlib\x86_64-pc-windows-msvc\bin');$env:PATH"
```

### Workspace Layout

| Path | Responsibility |
| --- | --- |
| `crates/clipaegis-crypto` | DPAPI key wrapping, AES-256-GCM vault with 24-byte header AAD, atomic commits, `<10 ms` Panic Wipe |
| `crates/clipaegis-guard` | Secret Firewall rules, password-manager exclusions, Smart Paste redactor, URL/path cleaner, Arabic-normalized fuzzy search |
| `crates/clipaegis-win` | Win32 clipboard listener, global hotkeys, `SendInput` auto-paste, named-mutex instance lock, offline WinRT OCR |
| `crates/clipaegis-mcp` | Dual-framing stdio MCP JSON-RPC 2.0 server with 16 MiB frame cap and mandatory outbound redaction gate |
| `crates/clipaegis-gui` | Native Obsidian Aegis `egui`/`wgpu` desktop vault (EN / Arabic RTL) and Quick-Paste HUD |
| `crates/clipaegis-cli` | Executable entry point (`clipaegis.exe`) and CLI subcommands (`gui`, `list`, `search`, `redact`, `wipe`, `doctor`, `mcp`) |
| `tests/adversarial_security.rs` | End-to-end adversarial cryptographic, firewall, sanitizer, OCR, and MCP redaction regression suite |

### Local Verification Commands

Run the exact gates enforced in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) before opening a PR:

```powershell
# 1. Formatting check
cargo fmt --all -- --check

# 2. Strict lint gate (warnings fail the build)
cargo clippy --workspace --all-targets --locked -- -D warnings

# 3. Full workspace unit + adversarial security tests
cargo test --workspace --locked

# 4. Static-CRT release build with path remapping
$repoRoot   = (Resolve-Path '.').Path
$cargoHome  = if ((Test-Path env:CARGO_HOME) -and -not [string]::IsNullOrWhiteSpace($env:CARGO_HOME)) { [System.IO.Path]::GetFullPath($env:CARGO_HOME) } else { Join-Path $env:USERPROFILE '.cargo' }
$rustupHome = if ((Test-Path env:RUSTUP_HOME) -and -not [string]::IsNullOrWhiteSpace($env:RUSTUP_HOME)) { [System.IO.Path]::GetFullPath($env:RUSTUP_HOME) } else { Join-Path $env:USERPROFILE '.rustup' }
$userHome   = $env:USERPROFILE

$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = @(
    '-C target-feature=+crt-static',
    "--remap-path-prefix=$repoRoot=/clipaegis",
    "--remap-path-prefix=\\?\$repoRoot=/clipaegis",
    "--remap-path-prefix=$cargoHome=/cargo",
    "--remap-path-prefix=\\?\$cargoHome=/cargo",
    "--remap-path-prefix=$rustupHome=/rustup",
    "--remap-path-prefix=\\?\$rustupHome=/rustup",
    "--remap-path-prefix=$userHome=/user",
    "--remap-path-prefix=\\?\$userHome=/user"
) -join ' '

cargo build --release --target x86_64-pc-windows-msvc --locked
```

For full air-gapped release verification (offline license audit, Windows Sandbox execution, portable ZIP sealing, PII byte scan, and Microsoft Defender scan), see `scripts/build_release.ps1`, `sandbox/run_sandbox_host.ps1`, and `scripts/package_portable.ps1`.

---

## Zero-Secret-Leak Policy for Tests & Fixtures

**Never commit real API keys, personal access tokens, cloud credentials, private keys, BIP-39 seed phrases, payment cards, or personal Windows usernames anywhere in the repository** — including unit tests, integration fixtures, screenshots, commit messages, issues, or PR descriptions.

Follow these rules when writing security and detector tests:

1. **Assemble positive test tokens dynamically at runtime:** Split prefixes and synthetic bodies across array slices and join them at runtime (matching `join_parts` in `crates/clipaegis-guard/src/lib.rs` and `build_positive_secret_vectors` in `tests/adversarial_security.rs`):
   ```rust
   // Good: synthetic and split so static secret scanners & GitHub Push Protection
   // never see a contiguous live-looking credential literal in source files.
   let synthetic = ["sk", "-proj-", &"A1b2C3d4E5f6".repeat(5)].concat();
   ```
2. **Use clearly synthetic usernames in path-scrubbing tests:** Use dummy names like `C:\Users\Alice\...`, `C:\Users\John Smith\...`, or `/home/devuser/...` — never your real Windows `%USERNAME%` or `%COMPUTERNAME%`.
3. **Keep GUI demo vault entries clean:** Every clip inserted into a demo vault fixture must pass `scan_secrets(text).is_empty()`. Blocked secrets should only appear in redaction/alert demonstrations, never stored inside encrypted vault fixtures.

---

## Adding a New Secret Firewall Rule

All built-in Secret Firewall detectors live in `crates/clipaegis-guard/src/detectors.rs`. To add a new detector cleanly and safely:

### 1. Register Rule Metadata in `DETECTOR_CATALOG`

Add a `DetectorInfo` entry to `DETECTOR_CATALOG` in `crates/clipaegis-guard/src/detectors.rs` with:
- A unique `UPPER_SNAKE_CASE` `id` (e.g., `"VENDOR_API_TOKEN"`).
- An existing `category` (`"ai_llm"`, `"git_registry"`, `"cloud_infra"`, `"payments_saas"`, or `"crypto_auth_pii"`).
- A concise `description` noting the recognizable token prefix or context.

### 2. Write a Linear-Time DFA Regex & Validator

Add a corresponding `RegexRuleSpec` entry in `REGEX_SPECS` (or a dedicated structural scanner called from `collect_raw_candidates` if checksum/dictionary validation is required):

- **Linear-time guarantee:** ClipAegis uses Rust's `regex` crate (finite-automata DFA/NFA engine, guaranteed `O(n)` worst-case runtime, immune to ReDoS). Do **not** add backtracking regex crates or unbounded repetition patterns.
- **Bounded lengths & anchors:** Constrain token lengths tightly (for example `[A-Za-z0-9_-]{24,80}`) and use word boundaries (`\b`) where appropriate.
- **Contextual assignments:** For tokens without a distinctive prefix, match an explicit assignment context and set `prefer_group_1: true` so only capture group 1 (the secret value itself) is marked and redacted.
- **Validator & false-positive suppression:**
  - `RuleValidator::Standard` automatically filters placeholder strings via `is_placeholder_secret` (such as `EXAMPLE`, `YOUR_API_KEY`, repeated characters).
  - Reuse `RuleValidator::JwtHeader` / `RuleValidator::DbUriPassword` or add a dedicated `RuleValidator` variant whenever structural parsing, base64 decoding, or checksum validation (like Luhn or BIP-39 word-list verification) prevents prose false positives.

### 3. Verify Redaction & Masked Preview Behavior

- Confirm `build_masked_preview_for_rule` in `crates/clipaegis-guard/src/detectors.rs` reveals only a well-known public vendor prefix (`prefix***`) or `[REDACTED]`, and never leaks secret entropy.
- If the rule should redact only a sub-span (such as the password component of a URI), update the targeted masking logic in `crates/clipaegis-guard/src/sanitize.rs` and confirm `scan_secrets` returns empty on the redacted output.

### 4. Add Tests & Update Catalog Assertions

1. Add a **dynamically constructed synthetic positive test vector** in `crates/clipaegis-guard/src/lib.rs` and `tests/adversarial_security.rs` proving:
   - `scan_secrets` matches the exact `rule_id` on valid UTF-8 boundaries.
   - `inspect_clipboard_text` returns `FirewallDecision::BlockSecret { auto_clear_clipboard: true, .. }`.
   - `sanitize_and_redact` removes all secret bytes and leaves zero residual matches.
   - Zero-width / BiDi character smuggling inside the token is still detected and redacted.
2. Add **negative / false-positive tests** (placeholders, documentation examples, short strings, normal prose, and near-miss identifiers).
3. Update the rule-count assertion in `crates/clipaegis-guard/src/lib.rs` (`catalog_exposes_*_distinct_rules`) and keep rule counts in docs consistent.

---

## Pull Request Process

1. Fork the repository and branch from `main` (e.g., `fix/ocr-bounds` or `feat/guard-vendor-token`).
2. Keep commits focused, readable, and scoped to one logical change.
3. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo test --workspace --locked` locally.
4. Fill out [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md) completely, including the Secret-Safety & Security Checklist.
5. Ensure the `Windows CI (x86_64-pc-windows-msvc)` GitHub Actions check passes cleanly.

---

## Security Disclosure

If you discover a cryptographic flaw, Secret Firewall bypass, Win32 memory-safety bug, or MCP redaction escape, **do not disclose it publicly**. Report it privately following [`SECURITY.md`](SECURITY.md):

- **Private Advisory URL:** `https://github.com/byahmadammar/clipaegis/security/advisories/new`
- **Include:** ClipAegis version, `clipaegis.exe` SHA-256, minimal **synthetic** reproduction steps (never real credentials), and expected vs. observed security boundary behavior.
