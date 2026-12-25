## Summary

<!-- Describe what this PR changes and why. Link any related issue, e.g., Closes #123. -->

## Affected Surfaces

- [ ] `clipaegis-crypto` (DPAPI, AES-256-GCM vault, atomic durability, Panic Wipe)
- [ ] `clipaegis-guard` (Secret Firewall, exclusions, Smart Paste sanitizer, URL/path cleaner, search)
- [ ] `clipaegis-win` (Win32 clipboard monitor, hotkeys, auto-paste, instance lock, offline WinRT OCR)
- [ ] `clipaegis-mcp` (stdio JSON-RPC 2.0 server & mandatory fail-closed redaction gate)
- [ ] `clipaegis-gui` (Obsidian Aegis GPU UI, Quick-Paste HUD, EN/Arabic RTL)
- [ ] `clipaegis-cli` (CLI subcommands & exit codes)
- [ ] CI, packaging, or documentation

## Secret-Safety & Security Checklist

> **Vulnerability disclosure:** Do **not** submit a public PR for an unpatched security vulnerability before coordinated disclosure via [GitHub Security Advisories](https://github.com/byahmadammar/clipaegis/security/advisories/new) — see [`SECURITY.md`](SECURITY.md).

- [ ] **Zero real secrets committed:** No live or real API keys, tokens, passwords, private keys, seed phrases, or payment cards appear anywhere in code, tests, fixtures, comments, or screenshots. Positive detector test vectors are strictly synthetic and assembled dynamically at runtime (for example `["sk", "-proj-", ...].concat()`).
- [ ] **Zero host PII:** No personal Windows usernames, machine names, or hardcoded `C:\Users\<name>\` paths appear in the diff or assets.
- [ ] **Zero network or telemetry additions:** No networking crates, HTTP clients, telemetry SDKs, or copyleft (`GPL`/`LGPL`/`AGPL`/`SSPL`/`BUSL`) transitive dependencies were introduced.
- [ ] **Fail-closed security invariants preserved:** Blocked secrets still perform `0` disk writes; `clipaegis mcp` exposes no `--raw` bypass and fails closed on residual matches; DPAPI/AES-256-GCM AAD and key-rotation continuity checks remain intact.
- [ ] **Linear-time regex & false-positive hygiene (if modifying `clipaegis-guard`):** New or modified detectors use Rust's linear-time DFA `regex` crate, include placeholder/checksum validation where appropriate, and ship with positive, negative, and smuggling tests.

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --locked`
- [ ] Static-CRT (`+crt-static`) + `--remap-path-prefix` release build verified (`0` `vcruntime140.dll` references) when code or dependencies changed
- [ ] GUI / Quick-Paste HUD / Arabic RTL changes visually checked (attach synthetic-data screenshots below if applicable)

### Verification Notes / Screenshots

<!-- Paste concise test results or synthetic-only screenshots here. -->
