<div align="center">

# ClipAegis

**Zero-Cloud DPAPI + AES-256-GCM Windows Clipboard Vault · 65-Rule Secret Firewall · Smart Paste Sanitizer · Offline WinRT OCR · Mandatory-Redacted MCP Server**

A single portable pure-Rust Windows executable (`clipaegis.exe`) engineered to stop API keys, seed phrases, tracking URLs, and local usernames from ever leaking to disk or external AI prompts.

[![Release](https://img.shields.io/badge/release-v1.0.0-06B6D4?style=for-the-badge)](https://github.com/byahmadammar/clipaegis/releases/latest)
[![Platform](https://img.shields.io/badge/Windows_11-x64_Portable-10B981?style=for-the-badge)](https://github.com/byahmadammar/clipaegis/releases/latest)
[![Built with Rust](https://img.shields.io/badge/Rust-Static_CRT-DEA584?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Encryption](https://img.shields.io/badge/Vault-DPAPI_%2B_AES--256--GCM-059669?style=for-the-badge)](SECURITY.md)
[![MCP Ready](https://img.shields.io/badge/MCP-Mandatory_Redaction-6366F1?style=for-the-badge)](#mcp-server-setup-1-line)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge)](LICENSE)

[**Download v1.0.0 Portable**](https://github.com/byahmadammar/clipaegis/releases/latest) · [**Threat Model**](SECURITY.md) · [**MCP Setup**](#mcp-server-setup-1-line) · [**Keyboard Shortcuts**](#keyboard-shortcuts) · [**Quick Start**](#30-second-quick-start)

</div>

---

## Why ClipAegis Exists

Traditional clipboard managers silently record **everything** you copy—OpenAI `sk-proj-` keys, GitHub PATs, AWS session keys, 12-word BIP-39 seed phrases, password-manager copies, and `C:\Users\<you>\` file paths—into unencrypted SQLite files under `%APPDATA%` or cloud sync queues. Worse, one careless `Ctrl+V` into an LLM chat leaks live production secrets.

**ClipAegis turns your Windows clipboard into an active cryptographic security boundary:**

- **Hardware/User-Bound `DPAPI + AES-256-GCM` Portable Vault** — 256-bit CSPRNG master key wrapped via Windows `CryptProtectData` (`CRYPTPROTECT_UI_FORBIDDEN`), fresh 96-bit CSPRNG nonce on every save, 24-byte header bound as AEAD AAD, `Zeroizing` key & cipher-schedule memory, single-writer named-mutex locking, and crash-safe `MoveFileExW(MOVEFILE_WRITE_THROUGH)` commits.
- **65-Rule Secret Firewall (`0` Disk Writes + 30s Auto-Clear)** — Intercepts API keys, cloud credentials, JWTs, PEM/OpenSSH private keys, DB & URL basic-auth credentials, Luhn-verified cards, BIP-39 mnemonics, and OTPs in RAM. Secrets **never** touch disk and trigger a sequence-guarded (`GetClipboardSequenceNumber`) 30-second OS clipboard auto-clear.
- **OS Password-Manager Immunity** — Respects `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory=false`, and `CanUploadToCloudClipboard=false` *before* reading text/images, and ignores Bitwarden, 1Password, KeePassXC, ProtonPass, Dashlane, LastPass, and `CredentialUIBroker.exe`.
- **Smart Paste Sanitizer (`Ctrl+Shift+R` Global · `Ctrl+R` / `Shift+Enter` In-Vault)** — Press `Ctrl+Shift+R` from any app to scrub the **current live clipboard** (even blocked secret logs!) and auto-paste AI-safe text with credentials redacted, `C:\Users\<name>\` (including spaced usernames & WSL `/mnt/c/Users/` paths) anonymized to `[USER]`, BiDi overrides stripped, and 18+ tracking URL params (`utm_*`, `fbclid`, `gclid`, `msclkid`) removed.
- **100% Offline WinRT Screenshot OCR (`Windows.Media.Ocr`)** — Extracts searchable English & Arabic text from copied screenshots locally with zero cloud calls—and runs the OCR text through the Secret Firewall so screenshotted API keys are blocked too.
- **`<10 ms` Cryptographic Panic Wipe (`Ctrl+Alt+Backspace` ×2 within 2s)** — Armed two-press chord (preventing accidental `AltGr+Backspace` triggers) generates and wraps a fresh 256-bit key first, zeroizes RAM, overwrites and unlinks `master.key.dpapi` + `vault.aegis`, installs the rotated key via fast non-fsync rename in under 10 milliseconds, and clears the OS clipboard.
- **Mandatory-Redacted, Fail-Closed MCP Server (`clipaegis mcp`)** — Give Claude Code, Cursor, Antigravity, or Codex safe access to your recent clips and fuzzy search—enforcing an unbypassable fail-closed outbound redaction gate (`0` raw secret bytes can ever cross `stdio`).
- **Native GPU "Obsidian Aegis" UI (`egui`/`wgpu`) with Live English / العربية RTL** — Crisp custom vector iconography (zero Unicode tofu), native `harfrust` Arabic shaping, mixed-BiDi token isolation, and normalized Arabic fuzzy search.

---

## Real Screenshots (Captured in Air-Gapped Windows Sandbox)

### 1. Obsidian Aegis Vault — Encrypted Feed & Live Smart Paste Inspector
![ClipAegis Obsidian Aegis Vault Overview](docs/screenshots/01-vault-overview-en.png)

### 2. 65-Rule Secret Firewall & Live Before/After AI-Safe Redactor (`Ctrl+R`)
![ClipAegis Secret Firewall and Smart Paste Redactor](docs/screenshots/02-secret-firewall-redactor.png)

### 3. 100% Offline WinRT Screenshot OCR Vault (`Windows.Media.Ocr`)
![ClipAegis Offline WinRT Image OCR Vault](docs/screenshots/03-offline-ocr-vault.png)

### 4. Live Arabic (`العربية`) RTL Interface & Normalized Search (`اعدادات الامان` -> `إعدادات الأمان`)
![ClipAegis Live Arabic RTL Interface](docs/screenshots/04-arabic-rtl-vault.png)

### 5. Streamlined Quick-Paste HUD (`Alt+V`) & Incognito / Security Posture
![ClipAegis Quick-Paste HUD and Incognito Mode](docs/screenshots/05-quick-popup-incognito.png)

---

## Security & Data-Flow Architecture

```mermaid
flowchart LR
    OS["Win32 Clipboard & Hotkeys (HWND_MESSAGE)"] --> Excl{"OS Flags & Password Mgr Check"}
    Excl -- "Bitwarden / 1Password / ExcludeFlag" --> Drop0["Ignore Immediately (0 Disk Writes)"]
    Excl -- "Text / Code / URL" --> FW{"65-Rule Secret Firewall"}
    Excl -- "Image (PNG / CF_DIB)" --> OCR["Offline WinRT OCR (Windows.Media.Ocr)"]
    OCR --> FW
    FW -- "Secret Detected" --> Shield["0 Disk Writes + 30s Seq-Guarded Auto-Clear"]
    FW -- "Clean Clip" --> Vault["Encrypted Portable Vault (DPAPI + AES-256-GCM)"]
    Vault --> GUI["Obsidian Aegis GPU UI (EN / Arabic RTL)"]
    Vault --> Gate["Mandatory Fail-Closed Outbound Gate"]
    Gate -- "scan_secrets == empty" --> MCP["Dual-Framing stdio MCP Server (16 MiB Cap)"]
```

---

## How ClipAegis Compares

| Capability | ClipAegis v1.0 | Windows `Win+V` | Ditto | CopyQ |
| --- | :---: | :---: | :---: | :---: |
| At-rest `DPAPI + AES-256-GCM` authenticated vault (`Header AAD`) | ✅ | ❌ | ❌ (SQLite) | Partial |
| 65-rule Secret Firewall (`0` disk writes + 30s sequence-guarded auto-clear) | ✅ | ❌ | ❌ | ❌ |
| Password-manager process + Win11 exclusion-format immunity | ✅ | Format only | Partial | Partial |
| Global Live-Clipboard AI Redactor (`Ctrl+Shift+R`) & URL Cleaner (`Shift+Enter`) | ✅ | ❌ | ❌ | Manual scripts |
| 100% offline WinRT screenshot OCR + OCR secret blocking | ✅ | ❌ | ❌ | Plugin |
| `<10 ms` armed cryptographic Panic Wipe (`Ctrl+Alt+Backspace` ×2) | ✅ | ❌ | ❌ | ❌ |
| Mandatory-redacted MCP server for Claude Code / Cursor / Codex | ✅ | ❌ | ❌ | ❌ |
| Bilingual English + العربية RTL with normalized Arabic search | ✅ | OS-bound | Partial | Partial |
| Single static-CRT `.exe`, exe-adjacent portable `data\`, `0` telemetry | ✅ | Cloud-linked | Installer/DB | Qt runtime |

---

## 65-Rule Secret Firewall Coverage

Every rule uses Rust's linear-time DFA `regex` engine (immune to catastrophic backtracking ReDoS) combined with structural and mathematical validators:

| Category | Protected Credentials & Validators |
| --- | --- |
| **AI & LLM Keys (12)** | OpenAI Project (`sk-proj-*`) & API (`sk-*`), Anthropic (`sk-ant-*`), Google/Gemini (`AIza*`), HuggingFace (`hf_*`), OpenRouter (`sk-or-v1-*`), Groq (`gsk_*`), Perplexity (`pplx-*`), Replicate (`r8_*`), Fireworks (`fw_*`), Together (`tgp_v1_*`), Mistral |
| **Git & Registries (12)** | GitHub Classic (`ghp_*`), Fine-Grained (`github_pat_*`), OAuth (`gho_*`), User-to-Server (`ghu_*`), App (`ghs_*`), Refresh (`ghr_*`), GitLab (`glpat-*`), npm (`npm_*`), PyPI (`pypi-*`), Crates.io (`cio*`), Docker Hub (`dckr_pat_*`), NuGet (`oy2*`) |
| **Cloud & Infra (15)** | AWS Access Key (`AKIA*`), AWS Session Key (`ASIA*`), AWS Secret Assignment, GCP OAuth (`ya29.*`), GCP Service Account JSON, Azure SAS (`sv=*&sig=*`), Azure Storage `AccountKey`, Cloudflare, DigitalOcean (`dop_v1_*` / `doo_v1_*`), Supabase (`sbp_*`), HashiCorp Vault (`hvs.*`), Databricks (`dapi*`), Grafana (`glsa_*`), Vercel/Netlify |
| **Payments & SaaS (17)** | Stripe Live (`sk_live_*`), Restricted (`rk_live_*`), Webhook (`whsec_*`), Shopify (`shpat_*`/`shpss_*`), Slack Bot/User/App (`xoxb-`/`xoxp-`/`xapp-`) & Webhooks, Discord Bot & Webhooks, Telegram Bot, SendGrid (`SG.*`), Twilio (`SK*`), Mailgun (`key-*`), Postman (`PMAK-*`), Linear (`lin_api_*`), Notion (`ntn_*`) |
| **Crypto, Auth & PII (9)** | Validated 3-segment JWT (`eyJ*`), RSA/EC/PKCS8 PEM & OpenSSH/PuTTY Private Keys, Database URIs (`postgres://`, `mysql://`, `mongodb+srv://`, `redis://`), **HTTP/FTP/SFTP/SSH/Git Basic-Auth URLs** (`https://user:pass@host`), `Authorization: Bearer/Basic`, **BIP-39 12/15/18/21/24-word Mnemonics** (2048-word verified; zero prose false positives), **Payment Cards** (IIN + strict **Luhn checksum**), and **6-digit 2FA OTPs** |

---

## 30-Second Quick Start

### Install

- **Scoop** (Official Bucket — automatic `SHA-256` verification & persistent `data\` across upgrades):
  ```powershell
  scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
  scoop install clipaegis
  ```
- **Portable ZIP** — Download `ClipAegis-v1.0.0-win-x64-Portable.zip` from [Releases](https://github.com/byahmadammar/clipaegis/releases/latest), verify `.sha256`, extract anywhere, and double-click `clipaegis.exe`.
- **WinGet** (local manifests in [`packaging/winget/`](packaging/winget/)):
  ```powershell
  winget install --manifest .\packaging\winget\
  ```

### CLI Commands

```powershell
# Launch the Obsidian Aegis GPU desktop vault (default when double-clicked)
clipaegis
clipaegis gui --popup

# List recent clips (REDACTED by default for terminal & pipe safety; pass --raw locally if needed)
clipaegis list --limit 15 --kind code
clipaegis list --pinned --json

# Fuzzy English + normalized Arabic search across encrypted clips
clipaegis search "aead" --limit 10
clipaegis search "اعدادات الامان" --json

# Pipe dirty clipboard/logs through the 65-rule Secret Firewall + URL cleaner + path anonymizer
Get-Clipboard | clipaegis redact --stdin | Set-Clipboard
clipaegis redact --input "https://example.com/docs?utm_source=x&fbclid=y&id=7" --clean-urls-only

# Cryptographic <10 ms Panic Wipe / Vault Recovery (requires ClipAegis GUI to be closed)
clipaegis wipe --confirm

# Run DPAPI + AES-256-GCM self-tests, 65-rule detector audit, portable path check, and WinRT OCR probe
clipaegis doctor --json
```

---

## Keyboard Shortcuts

| Shortcut | Scope | Action |
| --- | --- | --- |
| `Alt + V` | Global Win32 | Summon ClipAegis Quick-Paste HUD / Vault to foreground |
| `Ctrl + Shift + R` | Global Win32 | Scrub & auto-paste **current live OS clipboard text** (`<150 ms`; never falls back to stale selection) |
| `Ctrl + Alt + Backspace` (×2 in 2s) | Global & In-Window | **Armed `<10 ms` Cryptographic Panic Wipe** (1st press arms for 2s; 2nd press wipes key + vault + clipboard) |
| `1` .. `9` | Vault / HUD | Instant focus-restore & auto-paste clip `#1..#9` |
| `Enter` | Vault / HUD | Auto-paste selected vault entry into previous window |
| `Shift + Enter` | Vault / HUD | Paste selected vault entry with tracking URL params (`utm_*`, `fbclid`, `gclid`) stripped |
| `Ctrl + R` | Vault / HUD | Paste selected vault entry scrubbed through AI-Safe Secret & User-Path Redactor |
| `Ctrl + I` | Vault / HUD | Toggle **Incognito Pause** (suspends all clipboard capture) |
| `P` | Vault / HUD | Pin / unpin selected clip (immune to retention eviction) |
| `O` | Vault / HUD | Copy extracted offline OCR text from selected screenshot clip |
| `Delete` | Vault / HUD | Permanently delete selected clip and re-seal vault atomically |

---

## MCP Server Setup (1-Line)

`clipaegis mcp` speaks dual-framing **MCP JSON-RPC 2.0 over stdio** (auto-detecting `Content-Length: <N>\r\n\r\n` and newline-delimited JSON-RPC per frame, capped strictly at `16 MiB` prior to buffer allocation).

Every tool response passes through ClipAegis's **Mandatory Fail-Closed Outbound Security Gate** (`sanitize_and_redact` + `clean_tracking_urls` + residual span scrub / fail-closed fallback) so raw secrets and `C:\Users\<user>\` paths can **never** leak to an external LLM:

- `list_recent_clips` (`limit`, `kind`, `pinned_only`) — Redacted recent clips with category & pin filters.
- `search_clips` (`query`, `limit`) — Fuzzy & Arabic-normalized search scored strictly over redacted text (immune to search-oracle brute-forcing).
- `get_clip_redacted` (`id`) — Full redacted clip content, OCR text, tags, and rule IDs scrubbed.
- `sanitize_text_for_ai` (`text`) — Scrub arbitrary text/prompts before external sharing without echoing raw secrets.
- `vault_security_status` () — Inspect vault counts, `blocked_secrets_count`, `incognito_paused`, `DPAPI + AES-256-GCM` status, and active detector rule count (`65`).

### Claude Code
```bash
claude mcp add clipaegis -- clipaegis mcp
```

### Cursor / Antigravity / Claude Desktop (`mcp.json`)
```json
{
  "mcpServers": {
    "clipaegis": {
      "command": "clipaegis",
      "args": ["mcp"]
    }
  }
}
```

### OpenAI Codex CLI (`config.toml`)
```toml
[mcp_servers.clipaegis]
command = "clipaegis"
args = ["mcp"]
```

---

## Storage Scope, WinGet Path & Vault Recovery

- **DPAPI Binding & Recovery**: Windows DPAPI binds `master.key.dpapi` to your current Windows user profile on that PC. If you move a portable `data\` folder to a different PC/account (or after an offline admin password reset), close ClipAegis and run `clipaegis wipe --confirm` to reset the unreadable key (`force_reset` mode) while preserving `config.json`.
- **WinGet Portable Directory**: Standalone ZIP and Scoop installs keep `data\` completely outside `%APPDATA%`. Because `winget` installs portable archives under `%LOCALAPPDATA%\Microsoft\WinGet\Packages\...`, the default exe-adjacent `<exe_dir>\data` folder lives inside that WinGet package path unless overridden via `CLIPAEGIS_DATA_DIR` or `--data-dir <DIR>`.
- **Full-Disk Encryption**: To protect against physical SSD wear-leveling, NTFS MFT-resident extents, or OS pagefile/hibernation remnants outside user-mode control, run ClipAegis alongside **Windows BitLocker**. See [`SECURITY.md`](SECURITY.md) for the complete threat model.

---

## Build & Air-Gapped Sandbox Verification

Requires Rust stable (`x86_64-pc-windows-msvc`):

```powershell
# 1. Offline rustfmt, clippy (-D warnings), copyleft license gate, static-CRT release build, and --no-run test compile
.\scripts\build_release.ps1

# 2. Execute all unit + adversarial security tests, live clipboard/OCR/MCP tests, and 5-scene GPU capture inside air-gapped Windows Sandbox
.\sandbox\run_sandbox_host.ps1

# 3. Seal portable ZIP + .sha256 + BUILD_MANIFEST.json, sync Scoop/Winget hashes, verify 0 vcruntime140.dll & 0 host PII, and run Microsoft Defender scan
.\scripts\package_portable.ps1
```

---

## License

MIT © 2026 [Ahmed Ammar (`@byahmadammar`)](https://github.com/byahmadammar). See [`LICENSE`](LICENSE).
