<div align="center">

<p>
  <img src="assets/banner.svg" alt="ClipAegis - Encrypted Clipboard Vault and Zero-Leak MCP Firewall" width="100%" />
</p>


# ClipAegis

**Let AI agents read your clipboard via MCP without ever leaking an API key, password, or local username.**

A single portable pure-Rust Windows 11 executable (`clipaegis.exe`) combining a `DPAPI + AES-256-GCM` encrypted clipboard vault, a 65-rule Secret Firewall (`0` disk writes), Smart Paste Sanitizer, offline WinRT OCR, and a fail-closed redacted **MCP server**.

[![CI](https://github.com/byahmadammar/clipaegis/actions/workflows/ci.yml/badge.svg)](https://github.com/byahmadammar/clipaegis/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.1.0-06B6D4?style=for-the-badge)](https://github.com/byahmadammar/clipaegis/releases/latest)
[![Platform](https://img.shields.io/badge/Windows_11-x64_Portable-10B981?style=for-the-badge)](https://github.com/byahmadammar/clipaegis/releases/latest)
[![Built with Rust](https://img.shields.io/badge/Rust-Static_CRT-DEA584?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Encryption](https://img.shields.io/badge/Vault-DPAPI_%2B_AES--256--GCM-059669?style=for-the-badge)](SECURITY.md)
[![MCP Ready](https://img.shields.io/badge/MCP-0_Secret_Leaks-6366F1?style=for-the-badge)](#mcp-server-setup)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge)](LICENSE)

[**Download v1.1.0 Portable**](https://github.com/byahmadammar/clipaegis/releases/latest) · [**MCP Setup**](#mcp-server-setup) · [**Quick Start**](#quick-start) · [**Threat Model**](SECURITY.md) · [**النسخة العربية**](#النظرة-السريعة-بالعربية)

<br>

![ClipAegis v1.1.0 live demo showing real-time secret blocking, AI-safe redactor, offline OCR, Arabic RTL normalized search, and Quick-Paste HUD](docs/screenshots/clipaegis-demo.gif)

</div>

---

## Why ClipAegis Exists

Conventional clipboard managers record every OpenAI key, GitHub PAT, AWS key, JWT, BIP-39 mnemonic, and `C:\Users\<name>\` path into unencrypted SQLite files or cloud queues. Worse, one careless paste or unchecked MCP clipboard tool leaks live production credentials directly into an external LLM.

ClipAegis turns the Windows clipboard into a cryptographic security boundary:

- **Zero-Leak MCP Server (`clipaegis mcp`)** — Negotiates MCP `2024-11-05` through `2025-11-25` over dual-framing stdio (`16 MiB` hard cap) and routes every tool response through a mandatory fail-closed redaction gate so `0` raw secret bytes or local usernames cross `stdio`.
- **65-Rule Secret Firewall (`0` Disk Writes + 30s Auto-Clear)** — Linear-time Rust DFA detectors plus Luhn/BIP-39/URL-auth validators intercept API keys, cloud secrets, private keys, cards, mnemonics, and OTPs in RAM. Blocked secrets never write to disk, raise a live **"Secret Blocked!"** alert with a 1-click **`Paste Redacted (Ctrl+Shift+R)`** button, and trigger a sequence-guarded (`GetClipboardSequenceNumber`) 30-second OS clipboard clear.
- **`DPAPI + AES-256-GCM` Portable Vault** — 256-bit CSPRNG master key wrapped via Windows `CryptProtectData` (`CRYPTPROTECT_UI_FORBIDDEN`), fresh 96-bit CSPRNG nonce per save, 24-byte header bound as AEAD AAD, `Zeroizing` key/cipher schedules, single-writer named mutex, and atomic `MoveFileExW(MOVEFILE_WRITE_THROUGH)` commits.
- **Password-Manager Immunity & Exclusion Manager UI (v1.1.0)** — Honors Windows `ExcludeClipboardContentFromMonitorProcessing` / `CanIncludeInClipboardHistory=false` / `CanUploadToCloudClipboard=false` before reading clipboard bytes, ignores Bitwarden, 1Password, KeePassXC, ProtonPass, Dashlane, LastPass, and `CredentialUIBroker.exe`, and lets you manage custom exclusions directly from the GUI (`excluded_processes.json`).
- **Smart Paste Sanitizer (`Ctrl+Shift+R` Global · `Ctrl+R` / `Shift+Enter` In-Vault)** — Scrubs the live OS clipboard (even blocked secret logs) on demand, masking secrets, anonymizing `C:\Users\<name>\` (including spaced usernames and WSL `/mnt/<drive>/Users/` paths) to `[USER]`, stripping BiDi Trojan overrides, and removing 18+ URL tracking parameters (`utm_*`, `fbclid`, `gclid`, `msclkid`).
- **100% Offline WinRT Screenshot OCR (`Windows.Media.Ocr`)** — Extracts searchable English and Arabic text from copied screenshots locally with zero cloud calls, passing OCR output through the same 65-rule Secret Firewall.
- **Keyboard-First `Alt+V` Quick-Paste HUD & Pinned Strip (v1.1.0)** — Compact pinned-clips strip (`Ctrl+1..6`), `Up`/`Down`, `1..9` instant paste, `Tab`/`Ctrl+F` search focus, and layered `Esc` dismissal.
- **Armed `<10 ms` Cryptographic Panic Wipe (`Ctrl+Alt+Backspace` ×2 in 2s)** — Two-press chord (immune to `AltGr+Backspace` and key auto-repeat) wraps a fresh 256-bit key first, zeroizes RAM, wipes `master.key.dpapi` + `vault.aegis`, installs the rotated key, and clears the OS clipboard (`9.52 ms` measured live on the compiled `v1.1.0` release binary).
- **Full English + العربية RTL & Normalized Arabic Search** — Native `harfrust` Arabic shaping, localized chrome, and normalized search across Alef variants (`أ/إ/آ`), `ة/ه`, `ى/ي`, tatweel, diacritics, and Arabic-Indic digits (`٠..٩` ↔ `0..9`).

---

## Live Screenshots (Captured from Compiled `v1.1.0` Binary)

### 1. Encrypted Vault, Pinned Strip & Live "Secret Blocked!" Alert
![ClipAegis Obsidian Aegis Vault Overview](docs/screenshots/01-vault-overview-en.png)

### 2. Live OS Clipboard Interception (Fake OpenAI Key Blocked — `0 Disk Writes`)
![ClipAegis Live Secret Blocked Interception](docs/screenshots/06-live-secret-blocked.png)

### 3. Smart Paste Sanitizer (`Path -> [USER]` & Tracking URL Stripping)
![ClipAegis Secret Firewall and Smart Paste Redactor](docs/screenshots/02-secret-firewall-redactor.png)

### 4. 100% Offline WinRT Screenshot OCR Vault (`Windows.Media.Ocr`)
![ClipAegis Offline WinRT Image OCR Vault](docs/screenshots/03-offline-ocr-vault.png)

### 5. Full Arabic (`العربية`) RTL UI & Normalized Search (`اعدادات الامان` → `إعدادات الأمان`)
![ClipAegis Live Arabic RTL Interface](docs/screenshots/04-arabic-rtl-vault.png)

### 6. Streamlined `Alt+V` Quick-Paste HUD & Incognito Mode
![ClipAegis Quick-Paste HUD and Incognito Mode](docs/screenshots/05-quick-popup-incognito.png)

---

## Comparison

| Capability | ClipAegis `v1.1.0` | Windows `Win+V` | Ditto | CopyQ |
| --- | :---: | :---: | :---: | :---: |
| Authenticated `DPAPI + AES-256-GCM` vault (`Header AAD`) | ✅ Verified | ❌ | ❌ (SQLite) | Partial |
| 65-rule Secret Firewall (`0` disk writes + 30s auto-clear) | ✅ Verified | ❌ | ❌ | ❌ |
| Win11 exclusion flags + configurable Password-Manager Exclusion UI | ✅ Verified | OS flags only | Partial | Partial |
| Live-clipboard AI Redactor (`Ctrl+Shift+R`) & URL cleaner (`Shift+Enter`) | ✅ Verified | ❌ | ❌ | Manual scripts |
| 100% offline WinRT screenshot OCR + OCR secret blocking | ✅ Verified | ❌ | ❌ | Plugin |
| Armed `<10 ms` cryptographic Panic Wipe (`Ctrl+Alt+Backspace` ×2) | ✅ Verified (`9.52 ms` release) | ❌ | ❌ | ❌ |
| Fail-closed 0-leak MCP server for AI coding agents | ✅ Verified (`0` raw bytes) | ❌ | ❌ | ❌ |
| Full English + العربية RTL with normalized Arabic search | ✅ Verified | OS-bound | Partial | Partial |
| Single static-CRT `.exe`, portable `data\`, zero telemetry | ✅ Verified | Cloud-linked | Installer | Qt runtime |

---

## Quick Start

### Install on Windows 11 (x64)

**Scoop** (recommended — automatic SHA-256 verification and persistent `data\`):
```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install clipaegis
```

**Portable ZIP** — Download `ClipAegis-v1.1.0-win-x64-Portable.zip` from [Releases](https://github.com/byahmadammar/clipaegis/releases/latest), verify the `.sha256` sidecar, extract anywhere, and double-click `clipaegis.exe`.

**WinGet** (local manifests in [`packaging/winget/`](packaging/winget/); see [`SUBMISSION_CHECKLIST.md`](packaging/winget/SUBMISSION_CHECKLIST.md)):
```powershell
winget install --manifest .\packaging\winget\
```

### CLI Commands

```powershell
# Launch the Obsidian Aegis desktop vault (default on double-click)
clipaegis
clipaegis gui --popup

# List recent clips (redacted by default for terminal safety; pass --raw locally if needed)
clipaegis list --limit 15 --kind code
clipaegis list --pinned --json

# Fuzzy English + normalized Arabic search (matches digits ٠..٩ <-> 0..9 too)
clipaegis search "اعدادات الامان" --json

# Pipe clipboard or logs through the 65-rule Secret Firewall + URL cleaner + path anonymizer
Get-Clipboard | clipaegis redact --stdin | Set-Clipboard

# Armed cryptographic Panic Wipe / Vault Recovery (GUI must be closed)
clipaegis wipe --confirm

# Run DPAPI + AES-256-GCM self-tests, 65-rule audit, portable isolation check, and WinRT OCR probe
clipaegis doctor --json
```

---

## MCP Server Setup

`clipaegis mcp` speaks dual-framing **MCP JSON-RPC 2.0 over stdio** (`Content-Length` and newline-delimited, `16 MiB` hard cap, negotiating `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25`). Every outbound response passes through ClipAegis's mandatory fail-closed redaction gate:

1. `list_recent_clips` (`limit`, `kind`, `pinned_only`) — Redacted recent clips.
2. `search_clips` (`query`, `limit`) — Fuzzy and Arabic-normalized search scored strictly over redacted text.
3. `get_clip_redacted` (`id`) — Full redacted clip content, OCR text, and scrubbed metadata.
4. `sanitize_text_for_ai` (`text`) — Scrub arbitrary prompts/logs before external sharing without echoing raw secrets.
5. `vault_security_status` () — Inspect counts, `blocked_secrets_count`, `incognito_paused`, DPAPI + AEAD status, and active rule count (`65`).

### Claude Code
```bash
claude mcp add clipaegis -- clipaegis mcp
```

### Antigravity / Cursor / Claude Desktop (`mcp.json`)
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

---

## Storage Scope, DPAPI Binding & Security

- **DPAPI Binding & Recovery:** Windows DPAPI binds `master.key.dpapi` to your Windows user profile on that PC. Moving `data\` to another PC/account requires `clipaegis wipe --confirm` (`force_reset` mode preserves `config.json`). *(Portable passphrase-encrypted export/import is intentionally deferred pending dedicated cryptographic review.)*
- **Verification:** `78 / 78` automated workspace and adversarial security tests ([`tests/adversarial_security.rs`](tests/adversarial_security.rs)), `331` transitive crates (`0` copyleft), `0` dynamic CRT (`vcruntime140.dll`), `0` host PII bytes, and Microsoft Defender scan `ExitCode: 0`.
- **Full Threat Model:** See [`SECURITY.md`](SECURITY.md), [`CHANGELOG.md`](CHANGELOG.md), and [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## النظرة السريعة بالعربية

<div dir="rtl">

أداة **ClipAegis** هي خزنة حافظة (`Clipboard Vault`) محمولة ومشفّرة لنظام Windows 11 مكتوبة بلغة `Rust` بدون أي سحابة أو Telemetry (تتبع) — مصمّمة لتسمح لوكلاء الذكاء الاصطناعي بقراءة حافظتك عبر `MCP` دون تسريب أي مفتاح `API` أو كلمة مرور أو اسم مستخدم محلي.

### أبرز المزايا
- **جدار حماية أسرار بـ 65 قاعدة (`0` كتابة على القرص):** يلتقط مفاتيح `OpenAI` و`GitHub` و`AWS` و`Stripe` و`JWT` و`BIP-39` وبطاقات الدفع وكلمات مرور الروابط في الذاكرة فقط، ويظهر تنبيه **"تم حجب سر!"** مع زر **"لصق منقّح"** ومسح تلقائي للحافظة بعد 30 ثانية.
- **تشفير محلي `DPAPI + AES-256-GCM`:** مفتاح رئيسي محمي بـ Windows DPAPI وNonce عشوائي جديد لكل حفظ داخل مجلد `data\` المحمول فقط.
- **حماية مديري كلمات المرور مع واجهة إدارة الاستثناءات:** يحترم إشارات Windows للحماية ويدعم إضافة/إزالة البرامج المستبعدة مباشرة من الواجهة (`excluded_processes.json`).
- **خادم `MCP` منقّح إلزاميًا (`0` بايت سري متسرب):** يدعم `Claude Code` و`Cursor` و`Antigravity` مع تفاوض نسخ البروتوكول `2024-11-05` إلى `2025-11-25`.
- **قراءة النصوص من الصور محليًا (`Offline WinRT OCR`):** استخراج النص العربي والإنجليزي من لقطات الشاشة دون اتصال بالإنترنت.
- **واجهة عربية كاملة (`RTL`) وبحث عربي مُطبّع:** توحيد `أ/إ/آ` و`ة/ه` و`ى/ي` والأرقام الهندية `٠..٩` مع `0..9` وشريط عناصر مثبّتة (`Alt+V`).

### التثبيت والتشغيل السريع

</div>

```powershell
# التثبيت عبر Scoop
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install clipaegis

# تنقيح نص الحافظة الحالية من الأسرار والمسارات وروابط التتبع
Get-Clipboard | clipaegis redact --stdin | Set-Clipboard

# تشغيل فحص الحماية الشامل
clipaegis doctor --json
```

---

## License

MIT © 2026 [Ahmed Ammar (`@byahmadammar`)](https://github.com/byahmadammar). See [`LICENSE`](LICENSE).
