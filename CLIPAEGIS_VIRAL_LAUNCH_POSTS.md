# ClipAegis v1.0.0 — Technical Launch Kit

All posts are written to be authentic, deeply technical, hype-free, and immediately useful to developers and security engineers. Attach the 5 verified air-gapped Windows Sandbox captures from `docs/screenshots/`:
1. `01-vault-overview-en.png`
2. `02-secret-firewall-redactor.png`
3. `03-offline-ocr-vault.png`
4. `04-arabic-rtl-vault.png`
5. `05-quick-popup-incognito.png`

---

## 1. `r/rust`

**Title:** I built ClipAegis v1.0 — a pure-Rust Windows clipboard vault (`DPAPI + AES-256-GCM`) with a 65-rule Secret Firewall (`0` disk writes), offline WinRT OCR, `<10 ms` Panic Wipe, `egui` EN/Arabic RTL UI, and a mandatory-redacted MCP server

**Body:**
Every developer eventually copies an `sk-proj-...` key, a GitHub PAT, an AWS session token, or a production `postgres://user:pass@...` URI—and most clipboard managers quietly persist it into an unencrypted SQLite file in `%APPDATA%` forever. Worse, when working with AI coding agents or LLM chats, one wrong paste leaks live secrets or local `C:\Users\<name>\` paths.

So I built **ClipAegis v1.0.0** in pure Rust (`x86_64-pc-windows-msvc`, static CRT `+crt-static`, single portable `.exe`, zero networking crates, zero telemetry, MIT).

Engineering details `r/rust` might enjoy:
- **DPAPI + AES-256-GCM with Header AAD (`clipaegis-crypto`):** 256-bit CSPRNG master key held in `zeroize::Zeroizing<[u8; 32]>` and wrapped via Win32 `CryptProtectData(CRYPTPROTECT_UI_FORBIDDEN)` with immediate `LocalFree` cleanup. Every save generates a fresh 96-bit CSPRNG nonce, binds the 24-byte `CAEGIS01` header as AEAD AAD (flipping 1 bit in header, nonce, ciphertext, or tag fails with `IntegrityTampered`), and commits crash-safely via `sync_all()` + `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`.
- **65-Rule Secret Firewall & Password-Manager Immunity (`clipaegis-guard`):** Linear-time `regex` DFA detectors + structural validators (Luhn checksum for payment cards, embedded BIP-39 wordlist verification so 12-word English prose never false-positives, 3-segment base64url JWT validation). Also checks `ExcludeClipboardContentFromMonitorProcessing` / `CanIncludeInClipboardHistory=0` *before* reading `CF_UNICODETEXT` and ignores Bitwarden, 1Password, KeePassXC, ProtonPass, etc. Blocked secrets perform **`0` disk writes** and arm a `GetClipboardSequenceNumber()`-guarded 30s OS clipboard auto-clear.
- **100% Offline WinRT Image OCR (`clipaegis-win`):** Converts `CF_DIB` / `PNG` clipboard images into BGRA `SoftwareBitmap` and runs local `Windows.Media.Ocr`—then feeds extracted OCR text through the Secret Firewall so screenshotted API keys are blocked from persistence too.
- **`<10 ms` Cryptographic Panic Wipe:** `Ctrl+Alt+Backspace` (or `clipaegis wipe --confirm`) zeroizes memory, overwrites and unlinks `master.key.dpapi` + `vault.aegis`, rotates to a fresh 256-bit key, and empties the OS clipboard in ~1–3 ms.
- **Mandatory-Redacted MCP Server (`clipaegis-mcp`):** Dual-framing (`Content-Length` + newline JSON-RPC 2.0, strict 16 MiB pre-allocation cap). Every outbound string passes through `sanitize_and_redact` + `clean_tracking_urls` + `assert!(scan_secrets(&outbound).is_empty())`, and `search_clips` scores strictly over already-redacted text so an external agent can't even use search hits as a character-by-character secret oracle.
- **Native `egui 0.38` + `wgpu` DX12 UI (`clipaegis-gui`):** Custom `Painter` vector icons (zero Unicode tofu), native `harfrust` Arabic shaping with mixed-BiDi ASCII badge isolation, and normalized Arabic fuzzy search (`أ/إ/آ -> ا`, `ة -> ه`, `ى -> ي`, tashkeel stripping).

All unit and adversarial tests compile with `--no-run` on host and execute inside an air-gapped Windows Sandbox (`Networking=Disable`, `ClipboardRedirection=Disable`).

1-line Scoop install (or grab the Defender-scanned portable ZIP):
```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install clipaegis
```

Repo & release (MIT): https://github.com/byahmadammar/clipaegis

---

## 2. `r/Windows11`

**Title:** I made an open-source, zero-cloud encrypted clipboard manager for Windows 11 (`ClipAegis`) that automatically blocks API keys/passwords from saving, strips tracking URLs, does offline screenshot OCR, and leaves 0 files in `%APPDATA%`

**Body:**
Windows `Win+V` is convenient, until you realize how easily copied passwords, 2FA codes, API keys, or sensitive screenshots linger in clipboard history.

I open-sourced **ClipAegis v1.0.0** (MIT, single portable `.exe`, no installer, no cloud sync, zero network access):
- **Encrypted at rest with your Windows login (`DPAPI + AES-256-GCM`)** inside a portable `data\` folder right next to `clipaegis.exe` (`0` `%APPDATA%` or Registry junk).
- **Automatic Secret Firewall:** Copies from Bitwarden, 1Password, KeePassXC, ProtonPass, Dashlane, LastPass—or 65+ secret types (API keys, credit cards, 12-word crypto seed phrases, 6-digit OTPs)—never write a single byte to disk and auto-clear from the Windows clipboard after 30 seconds.
- **Smart Paste (`Shift+Enter` / `Ctrl+R`):** Paste links without `utm_*`, `fbclid`, or `gclid` trackers, or paste logs with secrets and `C:\Users\<yourname>\` automatically redacted for ChatGPT/Claude.
- **Offline Screenshot OCR:** Copy any screenshot (`Win+Shift+S`) and search or copy its extracted English/Arabic text offline using Windows' built-in OCR engine.
- **`<10 ms` Panic Wipe (`Ctrl+Alt+Backspace`):** Cryptographically destroys the vault key and clears the clipboard instantly.

Defender-scanned portable ZIP & Scoop install:
https://github.com/byahmadammar/clipaegis

---

## 3. `r/ClaudeAI` & `r/cursor`

**Title:** Stop accidentally pasting `.env` keys into Claude Code & Cursor: `ClipAegis` gives your AI agent a mandatory-redacted clipboard MCP server (`0` raw secrets can ever cross `stdio`)

**Body:**
Sharing recent terminal errors, stack traces, or copied URLs with Claude Code or Cursor is super productive—until a copied `.env` token, Bearer header, database URI, or `C:\Users\<realname>\` path slips into the prompt context.

**ClipAegis v1.0.0** pairs a local `DPAPI + AES-256-GCM` Windows clipboard vault with a built-in `stdio` MCP server (`clipaegis mcp`) engineered around an unbypassable outbound security gate:
1. Raw secrets copied on your machine are blocked at the door (`0` disk writes across 65 detectors).
2. Even if a clip or raw snippet contains credentials, tracking URLs (`?utm_source=...&fbclid=...`), Trojan-Source BiDi overrides, or `C:\Users\<username>\` paths, **every** MCP tool (`list_recent_clips`, `search_clips`, `get_clip_redacted`, `sanitize_text_for_ai`) scrubs the output and enforces `assert!(scan_secrets(&outbound).is_empty())` before a single byte leaves `stdout`.
3. `search_clips` scores strictly against already-redacted text so an agent cannot probe secrets via search-oracle queries.

1-line Claude Code setup:
```bash
claude mcp add clipaegis -- clipaegis mcp
```

Or in Cursor `mcp.json`:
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

Pure Rust, single portable Windows `.exe`, MIT licensed:
https://github.com/byahmadammar/clipaegis

---

## 4. Hacker News (`Show HN`)

**Title:** Show HN: ClipAegis – Pure-Rust DPAPI+AES-GCM Windows clipboard vault & secret firewall

**Body:**
ClipAegis v1.0.0 is a single-binary portable clipboard vault and secret firewall for Windows 11 written in Rust (static CRT, zero network dependencies, MIT).

Most clipboard managers optimize for convenience at the expense of credential hygiene: copied API keys, Bearer tokens, seed phrases, and password-manager entries end up sitting in plaintext SQLite tables in `%APPDATA%`. ClipAegis treats the clipboard as an untrusted credential boundary:

- Vault encryption binds a 24-byte `CAEGIS01` header as AEAD AAD under AES-256-GCM with a fresh 96-bit CSPRNG nonce per save, wrapping the 256-bit master key via Win32 DPAPI (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN`) and committing atomically via `MoveFileExW(MOVEFILE_WRITE_THROUGH)`.
- Before reading `CF_UNICODETEXT` or `CF_DIB`, the Win32 listener checks `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory`, `CanUploadToCloudClipboard`, and foreground/owner process names (Bitwarden, 1Password, KeePassXC, ProtonPass, CredentialUIBroker).
- A 65-rule linear-time DFA firewall (with Luhn validation, BIP-39 wordlist checking, and JWT header validation) drops live secrets in RAM (`0` disk writes) and schedules a `GetClipboardSequenceNumber()`-checked 30s clipboard auto-clear.
- Copied screenshots run locally through WinRT `Windows.Media.Ocr`, and extracted OCR text is also inspected by the secret firewall before persistence.
- Includes `clipaegis mcp` over dual-framing stdio (`Content-Length` + JSONL, 16 MiB pre-allocation cap) with an outbound redaction gate (`sanitize_and_redact` + `clean_tracking_urls` + post-assertion + search-oracle immunity) so AI coding agents can query recent clips without ever seeing raw secrets or local user profile names.

All adversarial tests (1-bit AEAD flips across header/nonce/ciphertext/tag, 100-save nonce uniqueness, `<10 ms` cryptographic panic wipe, 65-rule secret firewall + benign developer vectors, Arabic UTF-8 boundary slicing) execute inside an air-gapped Windows Sandbox (`Networking=Disable`).

https://github.com/byahmadammar/clipaegis

---

## 5. X / Twitter Thread (6 Posts)

**1/6**
Every dev has copied an `sk-proj-` key, GitHub PAT, AWS token, or DB password—and most clipboard managers quietly dump it into plaintext `%APPDATA%` forever.

Meet **ClipAegis v1.0.0**: a zero-cloud `DPAPI + AES-256-GCM` Windows clipboard vault & Secret Firewall in a single portable Rust `.exe`. MIT.

[Attach `01-vault-overview-en.png`]

**2/6**
65 Secret Firewall rules run in RAM the millisecond you press `Ctrl+C`:
- OpenAI, Anthropic, Gemini, GitHub, AWS, Stripe, Slack, JWTs, PEM keys
- BIP-39 12/24-word mnemonics (wordlist-verified) & Luhn credit cards
- Bitwarden / 1Password / KeePassXC immunity

Secrets do **0 disk writes** + auto-clear from Windows clipboard in 30s.

[Attach `02-secret-firewall-redactor.png`]

**3/6**
Smart Paste for 2026 AI workflows:
- `Shift+Enter`: strips `utm_*`, `fbclid`, `gclid` & zero-width URL homographs
- `Ctrl+R`: pastes AI-safe text with API keys redacted & `C:\Users\<you>\` scrubbed to `C:\Users\[USER]\`
- `Ctrl+Alt+Backspace`: `<10 ms` cryptographic Panic Wipe (destroys DPAPI key + vault + clipboard)

**4/6**
Copy a screenshot (`Win+Shift+S`) -> ClipAegis runs 100% offline WinRT `Windows.Media.Ocr` locally (English + Arabic) -> checks extracted text through the Secret Firewall -> indexes clean screenshots for instant search.

Zero cloud calls. Zero telemetry.

[Attach `03-offline-ocr-vault.png`]

**5/6**
Built-in **Mandatory-Redacted MCP Server** for Claude Code, Cursor, Antigravity & Codex:
`claude mcp add clipaegis -- clipaegis mcp`

Every tool response passes an unbypassable redaction gate + post-scan assertion so raw secrets never cross `stdio`.

Full live English / العربية RTL GPU interface too:
[Attach `04-arabic-rtl-vault.png` + `05-quick-popup-incognito.png`]

**6/6**
Verified inside an air-gapped Windows Sandbox (`Networking=Disable`) and scanned clean with Microsoft Defender.

Install via Scoop or grab the portable ZIP:
```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install clipaegis
```
https://github.com/byahmadammar/clipaegis

---

## 6. LinkedIn Post

Clipboard managers haven't caught up to modern developer threat models—where one copied `.env` secret, cloud token, or terminal log can linger unencrypted on disk or leak straight into an AI prompt.

Today I'm open-sourcing **ClipAegis v1.0.0** (MIT) — a zero-cloud, single-binary Windows 11 clipboard vault and Secret Firewall written in pure Rust.

Key security & UX highlights:
• **Hardware/User-Bound Cryptography:** `DPAPI + AES-256-GCM` authenticated vault with 24-byte header AAD, fresh 96-bit CSPRNG nonces per save, `Zeroizing` memory lifecycle, and `<10 ms` cryptographic Panic Wipe.
• **65-Rule Secret Firewall & Password-Manager Shield:** Blocks live API keys, cloud tokens, private keys, BIP-39 seed phrases, and Luhn-validated payment cards in RAM (`0` disk writes + sequence-guarded 30s OS clipboard auto-clear), while honoring Windows 11 exclusion flags and Bitwarden/1Password/KeePassXC.
• **Smart Paste Sanitizer & Offline WinRT OCR:** One-keystroke URL tracker removal (`Shift+Enter`), AI-safe prompt redaction + `C:\Users\[USER]\` path anonymization (`Ctrl+R`), and 100% offline screenshot OCR (`Windows.Media.Ocr`).
• **Mandatory-Redacted MCP Server (`clipaegis mcp`):** Lets Claude Code, Cursor, and AI coding agents search recent clips without ever exposing raw credentials over `stdio`.
• **Native `egui`/`wgpu` GPU UI:** Crisp vector iconography and live bilingual **English / العربية (RTL)** interface with normalized Arabic fuzzy search.

Source code & Defender-scanned portable release: https://github.com/byahmadammar/clipaegis

#Rust #CyberSecurity #Windows11 #OpenSource #DeveloperTools #AppSec #MCP #Privacy
