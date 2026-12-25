# ClipAegis v1.1.0 — Authentic Launch Drafts

Core 2026 positioning: **"Let AI agents read your clipboard via MCP without ever leaking an API key or password."**
All figures below come directly from verified `v1.1.0` runs (`78/78` tests passing, `65` linear-time Secret Firewall rules, `0` raw secret bytes leaked over stdio MCP, `9.52 ms` release Panic Wipe, `0` dynamic CRT dependencies).

Attach:
1. `docs/screenshots/clipaegis-demo.gif` (live demo GIF)
2. `docs/screenshots/06-live-secret-blocked.png` (live OS clipboard interception of fake OpenAI key)
3. `docs/screenshots/01-vault-overview-en.png`
4. `docs/screenshots/02-secret-firewall-redactor.png`
5. `docs/screenshots/03-offline-ocr-vault.png`
6. `docs/screenshots/04-arabic-rtl-vault.png`
7. `docs/screenshots/05-quick-popup-incognito.png`

---

## 1. `r/rust`

**Title:** ClipAegis v1.1 — pure-Rust Windows clipboard vault (`DPAPI + AES-256-GCM`) with a 65-rule Secret Firewall, offline WinRT OCR, and a fail-closed 0-leak MCP server

**Body:**
I built **ClipAegis** in pure Rust (`x86_64-pc-windows-msvc`, static CRT with `0` `vcruntime140.dll`, zero telemetry, MIT) because letting AI coding agents read your clipboard via MCP is super useful — until the clipboard holds an `sk-proj-`, `ghp_`, AWS key, JWT, or `C:\Users\<you>\` path.

Architecture & Rust choices `r/rust` may appreciate:

- **Authenticated portable vault (`DPAPI + AES-256-GCM`):** 256-bit `getrandom` master key wrapped with Windows `CryptProtectData(CRYPTPROTECT_UI_FORBIDDEN)`, fresh 96-bit nonce per save, 24-byte header bound as AEAD AAD, `aes-gcm` + `zeroize` wiping key schedules on drop, single-writer named mutex + on-disk key-SHA check before `save()`, and atomic `MoveFileExW(MOVEFILE_WRITE_THROUGH)` commits.
- **65-rule Secret Firewall (`0` disk writes + 30s sequence-guarded auto-clear):** Linear-time Rust `regex` DFA (no ReDoS) paired with Luhn payment-card validation, 2048-word BIP-39 mnemonic detection, URL basic-auth credential masking, and spaced Windows/WSL username path anonymization. Blocked secrets never touch disk and only clear the OS clipboard if `GetClipboardSequenceNumber` still matches.
- **Mandatory fail-closed MCP outbound gate (`clipaegis mcp`):** Dual-framing stdio JSON-RPC (`Content-Length` + newline, `16 MiB` cap enforced before allocation, negotiating `2024-11-05`..`2025-11-25`). Even if a vault file were tampered with externally, every outbound MCP field runs through `sanitize_and_redact` + rescan before serialization (0 raw secret bytes cross stdio, no `assert!` aborts).
- **What's new in v1.1.0:** GitHub Actions CI (`windows-latest`), MCP protocol version negotiation, **"Secret Blocked!"** live alert with 1-click **`Paste Redacted (Ctrl+Shift+R)`**, interactive **Password-Manager Exclusion Manager UI** (`excluded_processes.json`), enhanced `Alt+V` keyboard-only Quick-Paste HUD with Pinned Clips strip, full Arabic RTL localization + normalized Arabic/Arabic-Indic digit search, and `78/78` passing unit + adversarial tests.

Install via Scoop or portable ZIP:
```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install clipaegis
```

Repo (MIT): https://github.com/byahmadammar/clipaegis

---

## 2. `r/netsec`

**Title:** ClipAegis v1.1 (MIT, Rust): A zero-cloud DPAPI + AES-256-GCM Windows clipboard vault with 65-rule in-RAM secret blocking, password-manager immunity, and fail-closed redacted MCP

**Body:**
Clipboards on developer workstations are a classic silent credential leak vector: unencrypted history DBs, cloud clipboard sync, accidental pastes into AI chats, and password managers whose secrets linger in RAM.

**ClipAegis v1.1.0** is an open-source (MIT) static-CRT Rust portable binary for Windows 11 designed around explicit defensive invariants:

- **Zero disk writes on secret detection:** 65 linear-time regex + structural validators (cloud/AI/Git/SaaS tokens, PEM/OpenSSH private keys, DB/URL basic-auth credentials, Luhn-checked cards, BIP-39 mnemonics, OTPs) block secrets in RAM and schedule a sequence-guarded 30-second OS clipboard wipe.
- **OS exclusion format + process immunity:** Checks `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory=false`, and `CanUploadToCloudClipboard=false` *before* copying clipboard data, ignores password managers (`bitwarden.exe`, `1password.exe`, `keepassxc.exe`, `protonpass.exe`, etc.), and includes an in-app Exclusion Manager UI.
- **Authenticated vault & armed cryptographic wipe:** `DPAPI + AES-256-GCM` with header AAD, `zeroize` cipher schedules, PNG decompression-bomb IHDR pre-checks before allocation, and an armed double-press (`Ctrl+Alt+Backspace` ×2 in 2s, ignoring key auto-repeat) cryptographic key rotation & wipe (`9.52 ms` measured live in release).
- **Fail-closed MCP boundary:** `clipaegis mcp` enforces outbound redaction + search over redacted text only (eliminating secret search-oracle brute-forcing) with a `16 MiB` pre-allocation frame cap.
- **Honest threat-model boundaries:** `SECURITY.md` explicitly documents DPAPI single-PC/user binding, SSD wear-leveling/MFT/pagefile scope (recommending BitLocker), and defers portable encrypted export/import for dedicated cryptographic review.

`78/78` tests (including `12` adversarial security tests covering 1-bit AEAD tampering across header/nonce/ciphertext/tag, PNG bombs, and MCP leak attempts) pass in CI.

Repo & Threat Model: https://github.com/byahmadammar/clipaegis

---

## 3. `r/LocalLLaMA`

**Title:** Let AI agents read your Windows clipboard via MCP without ever leaking an API key, password, or `C:\Users\<name>` path — ClipAegis v1.1 (MIT, offline Rust)

**Body:**
When coding with Claude Code, Cursor, Antigravity, or local LLM tools, giving the agent access to your clipboard via MCP saves tons of manual copy-pasting — but one copied `.env`, API key, or local username path turns into an instant leak.

I open-sourced **ClipAegis v1.1.0** (MIT, single portable Rust binary for Windows 11, zero telemetry, 100% offline):

- **1-line MCP server (`clipaegis mcp`):** Exposes `list_recent_clips`, `search_clips`, `get_clip_redacted`, `sanitize_text_for_ai`, and `vault_security_status` — every response goes through a mandatory fail-closed redaction gate (`0` raw secret bytes leave stdio).
- **Live Secret Firewall (65 rules):** Copy a fake or real OpenAI/Anthropic/HF/GitHub/AWS key and ClipAegis blocks it from disk (`0 Disk Writes`), flashes **"Secret Blocked!"** with a 30s clipboard auto-clear, and offers a 1-click **`Paste Redacted (Ctrl+Shift+R)`** button to scrub logs before pasting.
- **100% Offline WinRT Screenshot OCR:** Copy an error screenshot or terminal window, extract English/Arabic text locally with `Windows.Media.Ocr`, and run the OCR text through the same Secret Firewall.
- **`Alt+V` Quick-Paste HUD** with a Pinned Clips strip and normalized English + Arabic search.

Repo & portable ZIP: https://github.com/byahmadammar/clipaegis

---

## 4. Hacker News (`Show HN`)

> **Launch Timing Note for Grok Bot:** Stagger 5–7 days after BuildReap launch and after `byahmedammar` builds initial HN comment karma past `showlim`.

**Title:** Show HN: ClipAegis – Zero-cloud DPAPI clipboard vault and 0-leak MCP server for Windows

**Body:**
ClipAegis is a single portable Rust binary for Windows 11 (static CRT, MIT, zero telemetry) that lets AI coding agents read your clipboard via MCP without ever receiving raw API keys, passwords, tracking parameters, or local user paths.

Key design invariants:
- Vault encryption uses a 256-bit `getrandom` key wrapped via Windows DPAPI (`CRYPTPROTECT_UI_FORBIDDEN`) and `AES-256-GCM` with fresh 96-bit nonces per save, full 24-byte header bound as AAD, `zeroize` key schedules, named-mutex single-writer lock, and atomic `MoveFileExW(MOVEFILE_WRITE_THROUGH)`.
- A 65-rule linear-time Rust DFA Secret Firewall (paired with Luhn card checks, 2048-word BIP-39 mnemonic validation, and URL basic-auth masking) intercepts secrets in RAM with 0 disk writes and schedules a `GetClipboardSequenceNumber`-guarded 30-second OS clipboard clear.
- Password managers are ignored via both Win11 clipboard exclusion formats (`ExcludeClipboardContentFromMonitorProcessing`) and a configurable process exclusion list (`excluded_processes.json`).
- `clipaegis mcp` (dual-framing stdio JSON-RPC, `16 MiB` pre-allocation cap, MCP `2024-11-05`..`2025-11-25`) runs every outbound field through a fail-closed redaction gate and scores `search_clips` strictly over redacted text to prevent search-oracle extraction.
- Includes offline WinRT screenshot OCR (`Windows.Media.Ocr` routed through the Secret Firewall), an armed double-press `<10 ms` cryptographic Panic Wipe (`Ctrl+Alt+Backspace` ×2), global `Ctrl+Shift+R` live-clipboard redactor, and bilingual English + Arabic RTL UI.

78 automated tests (including 12 adversarial security tests) run in GitHub Actions on `windows-latest`.

https://github.com/byahmadammar/clipaegis

---

## 5. X / Twitter Thread

**1/5**
Everyone wants AI agents to read their clipboard via MCP.
Nobody wants their `sk-proj-` key, AWS secret, or `C:\Users\<name>\` path leaking into an LLM prompt.

I built **ClipAegis v1.1.0** — a zero-cloud Rust clipboard vault + 0-leak MCP server for Windows 11. MIT.

[attach `docs/screenshots/clipaegis-demo.gif`]

**2/5**
Copy an API key, JWT, private key, or DB URI with credentials:
- 65-rule linear-time Secret Firewall intercepts it in RAM (`0 Disk Writes`)
- Live **"Secret Blocked!"** banner fires with a 30s sequence-guarded auto-clear
- Hit `Ctrl+Shift+R` to paste the scrubbed log safely right into your chat.

[attach `docs/screenshots/06-live-secret-blocked.png`]

**3/5**
At rest, clean clips are encrypted with **Windows DPAPI + AES-256-GCM** (24-byte header AAD, fresh 96-bit nonce per save, `zeroize` key schedules, single-writer lock).

Need an emergency wipe? `Ctrl+Alt+Backspace` ×2 rotates & destroys the key + vault in `<10 ms` (`9.52 ms` measured live).

[attach `docs/screenshots/02-secret-firewall-redactor.png`]

**4/5**
Also packed into the same single static-CRT `.exe`:
- 100% offline WinRT screenshot OCR (`Windows.Media.Ocr` — also scanned for secrets!)
- Interactive Password-Manager Exclusion Manager UI
- Keyboard-first `Alt+V` Quick-Paste HUD + Pinned Strip
- Full English & العربية RTL with normalized Arabic search (`٠..٩` ↔ `0..9`)

[attach `docs/screenshots/04-arabic-rtl-vault.png` + `docs/screenshots/03-offline-ocr-vault.png`]

**5/5**
1-line MCP setup (`claude mcp add clipaegis -- clipaegis mcp`) + 2-line Scoop install:

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install clipaegis
```

Code & threat model: https://github.com/byahmadammar/clipaegis

---

## 6. LinkedIn Post

Giving AI coding agents access to your clipboard over MCP is a huge productivity boost — unless a copied API key, database password, or local username leaks straight into an external model.

Today I'm releasing **ClipAegis v1.1.0** (MIT) — a single portable Windows 11 binary written in pure Rust (`0` telemetry, `0` cloud sync) that turns the OS clipboard into a cryptographic security boundary:

- **65-rule Secret Firewall (`0` disk writes):** Intercepts AI/cloud/Git/SaaS tokens, private keys, URL credentials, Luhn-checked cards, and BIP-39 mnemonics in RAM, with a live "Secret Blocked!" alert and 30-second sequence-guarded clipboard auto-clear.
- **Zero-leak MCP server (`clipaegis mcp`):** Negotiates MCP `2024-11-05` through `2025-11-25` with a mandatory fail-closed redaction gate (`0` raw secret bytes can cross stdio) for Claude Code, Cursor, and Antigravity.
- **Hardware/user-bound `DPAPI + AES-256-GCM` vault:** Header-authenticated encryption, `zeroize` cipher schedules, Password-Manager Exclusion Manager UI, and armed `<10 ms` cryptographic Panic Wipe.
- **Offline WinRT OCR + Full Arabic RTL:** Extract text from screenshots offline and search across English, Arabic, and Arabic-Indic numerals seamlessly.

Verified with `78 / 78` passing unit and adversarial security tests in Windows CI and Microsoft Defender clean scan.

Explore the repository and threat model: https://github.com/byahmadammar/clipaegis

#Rust #CyberSecurity #OpenSource #MCP #Windows11 #AI #AppSec

---

## 7. Arabic Developer Community Post (منشور لمجتمعات المطورين العرب)

أطلقت الإصدار **`v1.1.0`** من أداة **ClipAegis** — خزنة حافظة (`Clipboard Vault`) محمولة ومشفّرة لنظام Windows 11 بلغة `Rust` (مفتوحة المصدر `MIT`، بدون سحابة أو تتبع) تتيح لوكلاء الذكاء الاصطناعي قراءة حافظتك عبر `MCP` **دون أن يتسرّب مفتاح `API` أو كلمة مرور أبدًا**.

**كيف تحميك ClipAegis:**
- **جدار حماية أسرار بـ 65 قاعدة (`0` كتابة على القرص):** عند نسخ مفتاح `OpenAI` أو `GitHub` أو `AWS` أو رابط بكلمة مرور أو بطاقة دفع، يمنع حفظه على القرص نهائيًا، ويعرض تنبيه **"تم حجب سر!"** مع زر فوري لـ **"لصق منقّح (`Ctrl+Shift+R`)"** ومسح تلقائي للحافظة بعد 30 ثانية.
- **تشفير `DPAPI + AES-256-GCM` محلي:** كل المقاطع النظيفة تُحفظ مشفّرة داخل مجلد `data\` المحمول فقط.
- **خادم `MCP` منقّح إلزاميًا (`0` بايت سري متسرب):** ربط مباشر مع `Claude Code` و`Cursor` و`Antigravity` مع تفاوض نسخ `2024-11-05` إلى `2025-11-25`.
- **حماية مديري كلمات المرور + واجهة إدارة الاستثناءات:** تجاهل `Bitwarden` و`1Password` و`KeePassXC` وإمكانية إضافة برامجك المستبعدة من الواجهة مباشرة.
- **استخراج النصوص من الصور محليًا (`Offline WinRT OCR`)** بالعربية والإنجليزية بدون إنترنت، مع **واجهة عربية `RTL` كاملة** وبحث عربي مُطبّع (`أ/إ/آ`، `ة/ه`، `ى/ي`، `٠..٩` ↔ `0..9`) وشريط عناصر مثبّتة (`Alt+V`).

التثبيت عبر `Scoop`:
```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install clipaegis
```

المستودع والكود المفتوح:
https://github.com/byahmadammar/clipaegis
