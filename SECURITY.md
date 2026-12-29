# Security Policy — ClipAegis

ClipAegis treats the OS clipboard as a high-risk credential boundary. Every component—cryptographic storage, Win32 clipboard monitoring, offline WinRT OCR, Smart Paste sanitization, and the stdio MCP server—is engineered around verifiable defense-in-depth invariants.

## Supported Versions

| Version | Security Support |
| --- | --- |
| `1.2.x` (`main`) | Supported |
| `1.1.x` | Supported |
| `1.0.x` | Unsupported — upgrade to `1.2.x` |

## Cryptographic & Runtime Threat Model

### 1. Zero Cloud, Zero Telemetry, Portable Data Isolation
- ClipAegis includes **zero** networking crates, HTTP clients, telemetry SDKs, or background auto-updaters.
- All persistent files (`vault.aegis`, `master.key.dpapi`, `config.json`, `excluded_processes.json`) live strictly inside the portable `data/` folder adjacent to `clipaegis.exe` (or `CLIPAEGIS_DATA_DIR` / `--data-dir` when explicitly configured).
- On standalone portable ZIP and Scoop (`persist: "data"`) installs, `0` files are ever written to `%APPDATA%`, `%LOCALAPPDATA%`, or the Windows Registry. (On **WinGet** portable installs, `winget` itself places `<exe_dir>` under `%LOCALAPPDATA%\Microsoft\WinGet\Packages\...`, so the exe-adjacent `<exe_dir>\data` folder resides inside that WinGet package directory unless overridden via `--data-dir` or `CLIPAEGIS_DATA_DIR`.)

### 2. DPAPI Key Wrapping + AES-256-GCM Authenticated Encryption
- **Master Key Generation**: 256-bit (32-byte) key drawn from the OS CSPRNG (`getrandom`), held in memory inside `zeroize::Zeroizing<[u8; 32]>` (with `aes-gcm`'s `zeroize` feature enabled so expanded cipher key schedules are also wiped on drop).
- **At-Rest Key Protection**: Wrapped to `<data_dir>/master.key.dpapi` via Win32 `CryptProtectData` (`CRYPTPROTECT_UI_FORBIDDEN`, current-user logon credential scope + domain entropy `ClipAegis-v1-DPAPI-Entropy`), with zeroize-before-`LocalFree` cleanup of Win32 `DATA_BLOB` buffers.
- **Authenticated Vault Format (`vault.aegis`)**:
  - 24-byte header (`magic = "CAEGIS01"` || `version = 1` || `flags = 0` || `saved_at_ms`) bound as **AEAD Associated Authenticated Data (AAD)**.
  - Fresh 96-bit (12-byte) CSPRNG nonce generated on **every** save.
  - AES-256-GCM ciphertext + 128-bit authentication tag.
  - Flipping any single bit across the header, nonce, ciphertext, or authentication tag fails decryption with `VaultError::IntegrityTampered`.
- **Crash-Safe Atomic Durability & Cross-Process Continuity**: Normal vault saves verify `master.key.dpapi` SHA-256 continuity on disk (refusing stale writes if another process rotated the key), write to `.tmp`, execute `sync_all()` (`FlushFileBuffers`), close the handle, and atomically commit via `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`. Running GUI instances also hold a per-`data_dir` Win32 named mutex (`Local\ClipAegis-Vault-<hash>`) to enforce single-writer exclusivity.

### 3. `<10 ms` Cryptographic Panic Wipe (`Ctrl+Alt+Backspace` ×2 / `clipaegis wipe --confirm`)
- **Two-Step Accidental-Trigger Guard**: Both the global `Ctrl+Alt+Backspace` hotkey and the in-window chord require **two presses within 2 seconds** (first press arms the wipe and displays a warning banner; second press executes it) so accidental `AltGr+Backspace` chords on international layouts cannot trigger single-shot erasure.
- **Safe Key-First Rotation & Full UI Buffer Zeroization**: Generates and DPAPI-wraps a brand-new 256-bit CSPRNG master key *before* any destructive step (preventing partial-failure zero-key states and poisoning the `Vault` against writes if an I/O fault occurs mid-wipe), zeroizes the old key, every clip buffer, and all GUI plaintext caches/search/filter/exclusion/toast/inspector buffers and GPU preview textures (enforced on both Panic Wipe and `Drop`), zero-overwrites and unlinks `master.key.dpapi`, deletes `vault.aegis` and `*.tmp` files, installs the new `master.key.dpapi` via fast atomic rename (intentionally omitting synchronous `FlushFileBuffers` / `MOVEFILE_WRITE_THROUGH` hardware barriers during wipe to stay well under `<10 ms`), and clears the Windows OS clipboard.

### 4. 65-Rule Secret Firewall, Smart Paste & Password-Manager Immunity (`0` Disk Writes)
- **OS Exclusion Formats (Inbound & Outbound)**: Honors `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0`, and `Clipboard Viewer Ignore` *before* reading `CF_UNICODETEXT` or `CF_DIB`, and stamps those same OS history/cloud-sync exclusion formats when auto-pasting decrypted vault clips or copying OCR text back onto the OS clipboard.
- **Password-Manager Process Shield**: Automatically ignores copies originating from Bitwarden, 1Password, KeePassXC, KeePass, ProtonPass, Dashlane, LastPass, Windows `CredentialUIBroker.exe`, Enpass, NordPass, and RoboForm, plus user-configured exclusions stored in `excluded_processes.json`.
- **65-Rule Secret Firewall**: Evaluates 65 linear-time DFA regex + checksum validators (AI/LLM keys, Git/package PATs, AWS/GCP/Azure credentials, Stripe/Slack/SaaS tokens, PEM/OpenSSH private keys, JWTs, DB URIs & HTTP/FTP/SSH/Git basic-auth URLs with credentials, BIP-39 12/15/18/21/24-word mnemonics with 2048-word validation, Luhn-verified payment cards, and 6-digit OTPs).
- **BiDi / C1 Smuggling & Pre-Truncation Hardening**: Centralized bounded display sanitizers (`sanitize_for_display` / `sanitize_single_line_display`) strip Trojan-Source BiDi overrides/isolates, NUL, C0/C1 controls (including 8-bit CSI `U+009B`), and ANSI CSI/OSC escapes across GUI/CLI/MCP views; stealth-smuggling detection covers C1 controls (`U+007F..=U+009F`); URI masked previews enforce strict RFC-3986 ASCII scheme validation; and pre-truncation / boundary-straddling redaction closes truncation bypasses.
- Detected secrets perform **`0` disk writes** (blocked counters stay strictly in RAM; neither `vault.aegis` nor `config.json` is written), display non-disclosing alert previews (public vendor prefixes only; `[REDACTED]` for BIP-39 phrases, cards, and prefixless secrets), and arm a sequence-guarded (`GetClipboardSequenceNumber`) 30-second OS clipboard auto-clear timer that never clobbers newer copies.
- **Global Paste-Redacted (`Ctrl+Shift+R`) vs In-Window (`Ctrl+R`)**: Pressing `Ctrl+Shift+R` globally reads and scrubs the **current live OS clipboard text** (even when that clip was blocked from vault persistence by the Secret Firewall or copied while Incognito Pause is active, while still honoring OS exclusion flags and password-manager exclusions) and auto-pastes it into the target window; pressing `Ctrl+R` inside the ClipAegis window pastes the selected vault entry in redacted form.

### 5. Mandatory-Redacted, Fail-Closed MCP Server (`clipaegis mcp`)
- External AI agents connected over `stdio` **cannot** request raw secrets: there is no `--raw` override on the MCP server.
- Every outbound string field and serialized tool response passes through `sanitize_and_redact` + `clean_tracking_urls` (scrubbing all 65 secret rules, `C:\Users\<name>\` / WSL `/mnt/c/Users/<name>/` / Unix user paths—including usernames containing spaces—to `[USER]`, Trojan-Source BiDi overrides, and `utm_*`/`fbclid`/`gclid` trackers). If any residual detector still matches after bounded redaction passes, the gate **fails closed** (`[REDACTED:UNSANITIZABLE_CONTENT]` / JSON-RPC `-32603` error) without ever leaking secret bytes or crashing the server.
- `search_clips` scores strictly against already-redacted entries to eliminate character-by-character search-oracle side channels.
- Both `Content-Length` and newline-delimited JSON-RPC 2.0 parsers enforce a strict **16 MiB** frame cap (`MAX_MCP_FRAME_BYTES`) *before* allocating body buffers.

### 6. Build & Supply-Chain Hygiene
- Compiled offline with static CRT (`+crt-static`, zero `vcruntime140.dll` dependency) and `--remap-path-prefix` (zero build-host usernames or file paths in PE strings).
- Verified inside an air-gapped **Windows Sandbox** (`<Networking>Disable</Networking>`, `<ClipboardRedirection>Disable</ClipboardRedirection>`) and scanned with Microsoft Defender (`MpCmdRun.exe`).

## Limitations, Storage Scope & Vault Recovery

1. **DPAPI User & Machine Binding**: Windows DPAPI ties `master.key.dpapi` to the Windows user credential profile that created it on that machine. Copying a portable `data\` folder to a different PC or Windows account—or performing an offline administrator password reset—makes `master.key.dpapi` undecryptable by design.
2. **Recovering an Unreadable Vault (`clipaegis wipe --confirm`)**: If `Vault::open` fails (for example after moving `data\` across machines/accounts, encountering tamper detection, or interrupting a key rotation), close ClipAegis and run `clipaegis wipe --confirm` (which falls back to `Vault::force_reset`, erasing `master.key.dpapi` and `vault.aegis` while keeping `config.json` so the next launch generates a fresh key). While ClipAegis GUI is running, `clipaegis wipe --confirm` safely refuses execution rather than racing the live GUI writer.
3. **Physical Storage Remnants**: User-mode file overwrites and unlinks cannot guarantee erasure of physical flash remnants caused by SSD/NVMe wear-leveling, NTFS MFT-resident small files, Volume Shadow Copies, or OS pagefile/hibernation files. Enable full-disk encryption (**Windows BitLocker**) on any machine handling sensitive secrets.
4. **Offline OCR Availability Caveat**: Screenshot secret scanning depends on installed Windows WinRT OCR language packs. If no WinRT OCR language pack is available on the host, copied screenshots are stored encrypted inside `vault.aegis` without OCR text secret inspection.

## Reporting a Vulnerability

Please **do not** file a public GitHub issue for security vulnerabilities (cryptographic flaws, secret-detector bypasses, Win32 memory-safety issues, or MCP redaction escapes).

Report privately via **GitHub Security Advisories**:
`https://github.com/byahmadammar/clipaegis/security/advisories/new`

Please include:
- ClipAegis version and executable `SHA-256`
- Minimal synthetic reproduction steps (never send real credentials!)
- Expected vs. observed security boundary behavior

We aim to acknowledge reports within **48 hours** and ship fixes with regression proofs in [`tests/adversarial_security.rs`](tests/adversarial_security.rs).

## Release Verification Procedure

Before extracting or executing a downloaded portable release:

1. **Verify the Archive Checksum (`.sha256` / `SHA256SUMS.txt`):**
   ```powershell
   $expected = (Get-Content .\ClipAegis-v1.2.0-win-x64-Portable.zip.sha256).Split(' ')[0].Trim().ToLowerInvariant()
   $actual = (Get-FileHash .\ClipAegis-v1.2.0-win-x64-Portable.zip -Algorithm SHA256).Hash.ToLowerInvariant()
   if ($actual -ne $expected) { throw "SHA-256 mismatch: $actual != $expected" }
   Write-Host "ZIP SHA-256 verified: $actual"
   ```
2. **Verify Internal Executable & SBOM Parity (`BUILD_MANIFEST.json` & `SBOM.cdx.json`):**
   ```powershell
   $manifest = Get-Content .\ClipAegis-v1.2.0-Portable\BUILD_MANIFEST.json -Raw | ConvertFrom-Json
   $exeSha = (Get-FileHash .\ClipAegis-v1.2.0-Portable\clipaegis.exe -Algorithm SHA256).Hash.ToLowerInvariant()
   if ($exeSha -ne $manifest.executable_sha256) { throw "Executable SHA-256 mismatch!" }
   $sbomSha = (Get-FileHash .\ClipAegis-v1.2.0-Portable\SBOM.cdx.json -Algorithm SHA256).Hash.ToLowerInvariant()
   if ($sbomSha -ne $manifest.sbom_sha256) { throw "SBOM SHA-256 mismatch!" }
   ```
3. **Inspect Dependencies:** Review `SBOM.cdx.json` (CycloneDX 1.5) and `THIRD_PARTY_LICENSES.txt` shipped inside the portable package (and the standalone `ClipAegis-v1.2.0-sbom.cdx.json` release asset), or compile from audited source using `cargo build --release --locked --offline`.
