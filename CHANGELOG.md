# Changelog

All notable changes to **ClipAegis** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

[1.1.0]: https://github.com/byahmadammar/clipaegis/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/byahmadammar/clipaegis/releases/tag/v1.0.0
