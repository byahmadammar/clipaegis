# Changelog

All notable changes to **ClipAegis** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.2.0] - 2026-12-29

### Added

- **Aegis Native UI — Fluent Light & Neutral Graphite Dark Themes (`VaultConfig::dark_mode`):**
  - Replaced dark-only styling with crisp Windows 11 **Fluent Light** (default) and **Neutral Graphite Dark** themes, toggled live from the top bar and persisted cleanly in portable `data/config.json` (`VaultConfig::dark_mode`, zero `%APPDATA%` writes).
  - Streamlined top bar, unified inline "Secret Blocked!" alert strip, underline filter tabs, flat hairline list rows with leading selection indicator, compacted pinned-clip chips, toggleable Security Details drawer, bounded Exclusions modal, and improved Arabic (`العربية`) RTL layout and footer alignment.
- **Hardened Release Automation (`.github/workflows/release.yml`):**
  - Added SHA-pinned GitHub Actions release workflow triggered on `v*.*.*` tags and `workflow_dispatch`, compiling static-CRT (`+crt-static`) + `--remap-path-prefix` Windows x64 binaries, verifying `0` dynamic CRT dependencies (`vcruntime140.dll`, `vcruntime140_1.dll`, `msvcp140.dll`), packaging the Scoop-compatible `ClipAegis-v<version>-win-x64-Portable.zip` with `.sha256` sidecar and `SHA256SUMS.txt`, and publishing to GitHub Releases.

### Security

- **BiDi / C1 Scheme-Smuggling & Pre-Truncation Secret-Leak Hardening:**
  - Added centralized bounded display sanitizers (`clipaegis_guard::sanitize_for_display` and `sanitize_single_line_display`) stripping Trojan-Source BiDi overrides/isolates (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E..=U+200F`, `U+061C`), NUL, C0/C1 control codes (including 8-bit CSI `U+009B`), and ANSI CSI/OSC escape sequences across GUI, CLI, and MCP outputs while preserving Arabic shaping and emoji ZWJ sequences.
  - Extended `is_stealth_smuggling_char` to cover C1 controls (`U+007F..=U+009F`), enforced strict RFC-3986 ASCII scheme validation in `build_masked_preview_for_rule` to prevent BiDi/homoglyph scheme smuggling into alert previews, fixed pre-truncation and boundary-straddling secret leaks, redacted `SecretShieldBanner::Debug`, and bounded search haystacks/queries against multi-MB DoS.
- **Full UI Buffer Zeroization on Panic Wipe & `Drop`:**
  - `execute_panic_wipe`, `ClipAegisApp::Drop`, `ToastNotice::Drop`, and `CachedInspectorDiff::Drop` explicitly zeroize all in-memory UI plaintext caches, search/filter/exclusion buffers, toast notices, inspector diffs, and GPU preview/texture caches alongside the `<10 ms` DPAPI key rotation and disk wipe.

### Fixed

- Fixed keyboard shortcut loss when modifiers release on the same frame, bounded Exclusions modal overflow on narrow viewports, and aligned Arabic RTL footer and inspector layout.

---

## [1.1.0] - 2026-12-25

### Added

- **GitHub Actions CI & Repository Governance:**
  - Added read-only (`permissions: contents: read`) Windows CI workflow (`.github/workflows/ci.yml`) running `rustfmt`, `clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, and static-CRT (`+crt-static`) + `--remap-path-prefix` release verification (`0` `vcruntime140.dll` dependencies and SHA-256 printout).
  - Added structured GitHub issue forms (`.github/ISSUE_TEMPLATE/bug_report.yml`, `.github/ISSUE_TEMPLATE/feature_request.yml`), secret-safe PR template (`.github/PULL_REQUEST_TEMPLATE.md`), `CONTRIBUTING.md`, `CHANGELOG.md`, and `packaging/winget/SUBMISSION_CHECKLIST.md`.
- **"Secret Blocked!" Live Alert Toast with Quick-Sanitize Action:** Displays an immediate live toast when the 65-rule Secret Firewall blocks a copied credential (`0` disk writes), with a one-click Quick-Sanitize action to scrub and safely paste the redacted text.
- **Password-Manager Exclusion Manager UI:** Manage custom excluded process names directly from the desktop UI, persisted cleanly to portable `excluded_processes.json` alongside built-in password-manager immunity.
- **Enhanced `Alt+V` Keyboard-Only Quick-Paste HUD with Pinned Clips Strip:** Improved keyboard-only navigation in the Quick-Paste HUD with a dedicated Pinned Clips strip for instant access to pinned entries.
- **Live Demo GIF & 1280×640 Social Preview:** Added an animated workflow demo GIF and a 1280×640 repository Social Preview image highlighting the Obsidian Aegis vault, Secret Firewall, and Smart Paste sanitizer.

### Changed

- **MCP Protocol Version Negotiation (`2024-11-05` through `2025-11-25`):** Extended `clipaegis mcp` initialization handshake to negotiate MCP protocol versions from `2024-11-05` through `2025-11-25` while preserving dual-framing stdio auto-detection, the 16 MiB pre-allocation frame cap, and the unbypassable fail-closed outbound redaction gate.
- **Arabic RTL Full UI Translation & Search Normalization Hardening:** Completed Arabic (`العربية`) interface translation coverage across screens and dialogs, and hardened Arabic search normalization for diacritics, hamza/alef/taa-marbuta/yaa variants, and mixed-BiDi queries.

### Deferred

- **Encrypted Portable Export / Import:** Deferred from `v1.1.0` for a dedicated cryptographic security review (key derivation parameters, password-based AEAD envelope format, and tamper-resistance testing) prior to shipping in a future release.

---

## [1.0.0] - 2026-12-21

### Added

- **Initial Portable Windows x64 Release (`clipaegis.exe`):** Single static-CRT (`+crt-static`) pure-Rust executable with zero networking, zero telemetry, `--remap-path-prefix` build hygiene, and exe-adjacent portable `data/` storage.
- **DPAPI + AES-256-GCM Encrypted Portable Vault:** User-bound Windows `CryptProtectData` (`CRYPTPROTECT_UI_FORBIDDEN`) key wrapping, fresh 96-bit CSPRNG nonce per save, 24-byte header bound as AEAD AAD, `Zeroizing` key and cipher-schedule memory, named-mutex single-writer exclusivity, key-SHA continuity checks, and crash-safe `FlushFileBuffers` + `MoveFileExW(MOVEFILE_WRITE_THROUGH)` commits.
- **65-Rule Secret Firewall (`0` Disk Writes + 30s Auto-Clear):** Linear-time DFA regex and mathematical/dictionary validators covering AI/LLM keys, Git and package registry PATs, AWS/GCP/Azure cloud credentials, Stripe/Slack/SaaS tokens, validated JWTs, PEM/OpenSSH/PuTTY private keys, database and URL basic-auth credentials, BIP-39 12/15/18/21/24-word mnemonics, Luhn-verified payment cards, and 6-digit OTPs, paired with a sequence-guarded (`GetClipboardSequenceNumber`) 30-second OS clipboard auto-clear timer.
- **OS Password-Manager Immunity:** Honors `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0`, and `Clipboard Viewer Ignore` before reading clipboard contents, and excludes Bitwarden, 1Password, KeePassXC, KeePass, ProtonPass, Dashlane, LastPass, `CredentialUIBroker.exe`, Enpass, NordPass, and RoboForm.
- **Smart Paste Sanitizer (`Ctrl+Shift+R` Global · `Ctrl+R` / `Shift+Enter` In-Vault):** Live-clipboard secret scrubbing, local Windows/WSL/Unix user-path anonymization (including usernames with spaces), Trojan-Source BiDi override stripping, and removal of 18+ URL tracking parameters (`utm_*`, `fbclid`, `gclid`, `msclkid`, etc.).
- **Offline WinRT Screenshot OCR (`Windows.Media.Ocr`):** 100% local English and Arabic screenshot text extraction routed through the Secret Firewall before vault persistence, with pre-decode PNG dimension and allocation limits.
- **`<10 ms` Armed Cryptographic Panic Wipe (`Ctrl+Alt+Backspace` ×2 / `clipaegis wipe --confirm`):** Two-press accidental-trigger guard (preventing single-shot `AltGr+Backspace` erasure), key-first rotation, RAM zeroization, key/vault deletion, OS clipboard clearing, and `force_reset` recovery for unreadable DPAPI vaults.
- **Mandatory-Redacted, Fail-Closed MCP Server (`clipaegis mcp`):** Dual-framing (`Content-Length` and newline-delimited) JSON-RPC 2.0 stdio server with a 16 MiB frame cap, redacted-only search scoring, and an unbypassable fail-closed outbound redaction gate.
- **Obsidian Aegis Native GPU UI (`egui`/`wgpu`) in English & Arabic (`العربية`) RTL:** Custom vector iconography, native Arabic text shaping, bilingual fuzzy search, and `Alt+V` Quick-Paste HUD.

[1.2.0]: https://github.com/byahmadammar/clipaegis/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/byahmadammar/clipaegis/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/byahmadammar/clipaegis/releases/tag/v1.0.0
