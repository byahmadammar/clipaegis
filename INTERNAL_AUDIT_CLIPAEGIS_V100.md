# ClipAegis v1.0.0 — Internal Cold Adversarial Audit

Auditor: `@independent-auditor` (independent model family, zero-trust, static review only — no compiled binary executed on the host).
Scope: every crate (`crypto`, `guard`, `win`, `mcp`, `cli`, `gui`), `tests/`, build/sandbox/package/publish scripts, Scoop/Winget manifests, release ZIP + `clipaegis.exe` strings, 5 screenshots, git history.

## Round 1 — audited HEAD `fd3eb09` (tested_head `d221ff1`)

**Verdict: NO-GO — 4 × P1, 9 × P2, 6 × P3.**

### Verified clean (no action)

| Area | Evidence |
|---|---|
| DPAPI | `CryptProtectData`/`CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN`, user scope, entropy; `DpapiBlobGuard` zeroizes then `LocalFree`s exactly once and nulls the pointer; output length checked to be exactly 32 bytes. |
| AEAD | 32-byte key from `getrandom`; fresh 96-bit nonce from `getrandom` on every `seal`; full 24-byte header used as AAD; tag checked before any header field is trusted; truncated input rejected before slicing. |
| Atomic save | `.tmp` → `sync_all` → handle closed → `MoveFileExW(REPLACE_EXISTING \| WRITE_THROUGH)`, with a bounded retry on ERROR_ACCESS_DENIED / ERROR_SHARING_VIOLATION. |
| Clipboard RAII | `ClipboardGuard` is `!Send`, so `CloseClipboard` runs on every path. `GlobalLockGuard` checks for null and size 0, and reads are bounded with `min(size, cap)`. `SetClipboardData` failure frees the `HGLOBAL`, success hands it over. The DIB decoder uses checked arithmetic everywhere and caps dimensions and pixel count. |
| Auto-clear | `clear_clipboard_if_seq_matches` compares `GetClipboardSequenceNumber` while holding the clipboard open, so it never clobbers a newer copy. |
| SendInput | Releases any held Alt/Shift/Win, then sends Ctrl↓ V↓ V↑ Ctrl↑. The `AttachThreadInput` RAII guard detaches on drop. |
| Regex | Rust `regex` (finite automata, no backtracking), so there is no ReDoS. Candidate spans are filtered to char boundaries. Merged spans are non-overlapping. |
| MCP framing | `Content-Length` must be all digits, at most 12 of them, parsed as `u64` and capped at ≤16 MiB *before* `vec![0; n]`. Header lines are capped at 16 KiB and there are at most 64 headers. Newline frames are read through `take(cap)`. Every tool field is passed through `enforce_outbound_redaction` *before* serialization. Search scores only against redacted text. |
| Packaging | 5-way SHA-256 match (`3a93a35a…109f`): ZIP = `.sha256` = `BUILD_MANIFEST.json` = Scoop = Winget. The exe contains 0 occurrences of host username or `vcruntime140`/`api-ms-win-crt`. Cargo paths are remapped to `/user\.cargo\…`. The only dual-licensed crates (`r-efi`, `self_cell`) are taken under MIT/Apache, so nothing copyleft. The publish script has a UTF-8 BOM and parses in PS 5.1 with 0 errors. Every commit is by `byahmadammar <309700570+…noreply>`. `wsb list --raw` returns `[]`. |
| Screenshots | 5/5 are crisp 1360×823 with no tofu and no clipping. Arabic is connected and reads in logical order (RTL), and digits/ASCII are not reversed. |

### P1 — release blockers

| ID | Owner | Defect | Required fix |
|---|---|---|---|
| **P1-1** | `glass-gui` + `win-ocr-hotkey` | **The global Paste-Redacted hotkey (`Ctrl+Shift+R`) pastes the wrong content.** `handle_hotkey_paste_redacted` (`app.rs:390`) uses `self.selected_id` first. Clipboard text that contains a secret is *blocked*, so it never becomes an entry and `selected_id` still points at the previous, unrelated clip. In the main use case (copy a log that contains a key, then press the hotkey) the app auto-pastes a *different, older* clip into the target app or LLM. The same thing happens while Incognito is on. | Global hotkey must redact the **current clipboard text**, read with a new `clipaegis_win::read_clipboard_text_for_paste()`. That function honours OS exclusion flags and the password-manager list but ignores the self-write marker. If it returns no text, show a toast and do **not** fall back to the selected vault entry. In-window `Ctrl+R` keeps acting on the selected entry. |
| **P1-2** | `glass-gui` | **Global `Ctrl+Alt+Backspace` destroys the whole vault, pinned items included, on a single press.** Windows reports AltGr as Ctrl+Alt, so **AltGr+Backspace** on European/intl layouts fires `RegisterHotKey(MOD_CONTROL\|MOD_ALT, VK_BACK)` and erases everything irreversibly. The in-window chord (`app.rs:520`) is also single-shot. | First press arms the wipe (`panic_armed_until = now + 2 s`, with a crimson banner/toast "Press Ctrl+Alt+Backspace again within 2 s to WIPE"). Only a second press inside that window runs `execute_panic_wipe`. Applies to both the global hotkey and the in-window chord. The two-click button stays as it is. |
| **P1-3** | `crypto-vault` | **A failed `panic_wipe` leaves the vault running on an all-zero AES key.** `master_key.zeroize()` runs first. If any later step fails, the function returns `Err` with `master_key == [0; 32]`: for example `secure_zero_overwrite_and_delete` hitting an AV/indexer sharing violation, `dpapi_protect` failing, or `atomic_write_bytes_fast` failing. The `Vault` remains usable, so the next `insert_text` → `save()` writes `vault.aegis` encrypted under a **publicly known zero key**. | Generate *and* DPAPI-wrap the fresh key **before** destroying anything. Install it into `self.master_key` right after the zeroization. If any step after the first destructive one fails, mark the vault `poisoned` so that `save()` returns `Err` (never write). It must be impossible for `master_key` to be all-zero when `save()` runs. |
| **P1-4** | `crypto-vault` + `win-ocr-hotkey` + `glass-gui` + `mcp-cli-qa-launch` | **No single-writer lock between processes, so the documented `clipaegis wipe --confirm` path both un-wipes and bricks the vault.** With the GUI running, the CLI wipe rotates the key and deletes the vault. On the next capture the GUI calls `save()` with its **old in-memory key and full in-memory history**, which resurrects every "wiped" clip on disk. The next launch then fails with `IntegrityTampered` forever. Two GUI instances also silently overwrite each other's history (last writer wins). | (a) **crypto** defence-in-depth: on open, record a SHA-256 of the on-disk `master.key.dpapi` bytes. Before every `save()`, re-read the file and compare. On a mismatch or a missing file, zeroize the in-memory entries and return `Err(IntegrityTampered("master.key.dpapi rotated by another ClipAegis process…"))` without writing. (b) **win**: add a `try_acquire_instance_lock(data_dir)` named-mutex API. (c) **gui**: `run_gui` takes the lock; a second instance shows "already running" and exits. (d) **cli**: `wipe` refuses with a clear message while the GUI holds the lock. |

### P2 — must fix before stable

| ID | Owner | Defect | Required fix |
|---|---|---|---|
| P2-1 | `secret-firewall` | **The path scrubber leaks usernames that contain spaces.** `C:\Users\John Smith\Documents` becomes `C:\Users\[USER] Smith\Documents`, so the surname reaches LLMs via MCP, CLI `redact` and Paste-Redacted. The same applies to the JSON-escaped, forward-slash and `/Users/`/`/home/` variants. | When a path separator follows on the same line, treat the whole segment up to that separator (≤64 chars, single internal spaces allowed) as the username. Add tests for all 4 variants, plus the existing ones staying green. |
| P2-2 | `secret-firewall` | **Credentials embedded in URLs are not detected.** `https://deploy:Hunter2-Prod@registry.internal/…`, `ftp://u:p@…` and `ssh://…` pass straight through, even though DB URIs are covered. | Add rule `URL_BASIC_AUTH_CREDENTIALS` (`crypto_auth_pii`) with pattern `\b(?:https?\|ftps?\|sftp\|ssh\|smtps?\|ldaps?\|git)://([^/\s:@"'<>\\]+):([^/@\s"'<>\\]+)@[^\s"'<>\\]+` (the password class excludes `/`, so `https://host:8080/@user` cannot match). Reuse the `DbUriPassword` validator and the partial `:[REDACTED:URL_PASSWORD]@` masking. Catalog grows to 65. Update the `64` asserts in `lib.rs:534/548`. |
| P2-3 | `win-ocr-hotkey` | **PNG decompression bomb.** `decode_png_clipboard` calls `image::load_from_memory_with_format` and only checks dimensions *after* the full decode (default limit 512 MiB) plus `to_rgba8()` (a second copy). Any web page can put a crafted PNG on the clipboard, and with `panic = "abort"` an OOM kills the app. | Decode with `image::ImageReader` + `Limits { max_image_width: Some(8192), max_image_height: Some(8192), max_alloc: Some(256 MiB) }`, or pre-check the IHDR dimensions with the `png` crate, before allocating. |
| P2-4 | `crypto-vault` | **After a crash during a wipe the vault cannot be reopened.** Wipe key rotation is `flush()` (a no-op) + `MoveFileExW` without `WRITE_THROUGH`. A power loss can leave a zero-length or garbage `master.key.dpapi` with no `vault.aegis`, and `Vault::open` then fails permanently. | In `Vault::open`: if the key file is empty or DPAPI-unreadable **and** `vault.aegis` does not exist, regenerate a fresh key. No data can be lost in that case. Keep the hard error when `vault.aegis` exists. |
| P2-5 | `crypto-vault` + `mcp-cli-qa-launch` | **No recovery when the vault cannot be opened.** This happens when the folder is moved to another PC or Windows account, or after an admin password reset: DPAPI fails. `clipaegis wipe --confirm` itself calls `Vault::open` first, so the user is stuck. | crypto: add `pub fn Vault::force_reset(data_dir: &Path) -> Result<(), VaultError>`, which zero-overwrites and deletes `master.key.dpapi`, `vault.aegis` and `*.tmp` without needing the key, keeping `config.json`. cli: `wipe --confirm` falls back to `force_reset` when `open` fails (JSON `"mode": "rotate" \| "force_reset"`). |
| P2-6 | `glass-gui` + `win-ocr-hotkey` | **Startup failure is silent.** Launched from Explorer, the console is detached, so a `Vault::open` error (DPAPI or tamper) or a GPU init error exits with nothing on screen. | Add `clipaegis_win::show_error_dialog(title, msg)` (`MessageBoxW`, `MB_OK\|MB_ICONERROR\|MB_SETFOREGROUND`). `run_gui` shows the redacted error plus the hint "If this vault was created under another Windows account or PC, run `clipaegis wipe --confirm` to reset it." |
| P2-7 | `glass-gui` | **Screenshots 01/02/05 show something the product can never do.** Demo entry #3 stores a live-format `sk-proj-…` key in the vault and shows it under "Raw Encrypted Clip". The Secret Firewall would block that clip ("0 Disk Writes"), so the README hero images contradict the core promise. | No demo vault entry may contain text that `scan_secrets` flags. Keep the path and tracker URL and replace the key line with a benign header. The blocked key stays visible in the Secret Shield banner. Add a unit test asserting every `populate_demo_vault` entry scans clean, then re-capture all 5 PNGs. |
| P2-8 | `mcp-cli-qa-launch` | **`doctor` reports FAIL (exit 1) on every WinGet install.** WinGet portable installs go under `%LOCALAPPDATA%\Microsoft\WinGet\Packages\…`, so `<exe>\data` is inside `%LOCALAPPDATA%` and `verify_portable_isolation` fails "security self-tests". | Pass when `data_dir` is `<exe_dir>\data` or explicitly overridden (`--data-dir`/`CLIPAEGIS_DATA_DIR`). Report the install root as a note. Fail only when `data_dir` is in AppData without being exe-adjacent or explicit. |
| P2-9 | `mcp-cli-qa-launch` | **SECURITY.md/README describe the wipe and storage incorrectly.** §3 says the wipe "overwrites master.key.dpapi with zeros and flushes to disk", but after the `455b457` perf fix it no longer fsyncs. Nothing says that DPAPI ties the vault to one Windows user/PC, that physical remnants (SSD wear-levelling, NTFS MFT-resident small files) are out of scope, that WinGet places `data\` under `%LOCALAPPDATA%`, or that the panic hotkey now needs a double press. The global `Ctrl+Shift+R` is undocumented (the UI shows only `Ctrl+R`). | Correct these statements and add a short "Limitations & recovery" section that recommends BitLocker and documents `wipe --confirm` recovery and the WinGet data location. |

### P3 — polish (fix in the same pass; not release-blocking on its own)

| ID | Owner | Item |
|---|---|---|
| P3-1 | `crypto-vault` | Enable `aes-gcm` feature `zeroize` (available in 0.11.1: `aes?/zeroize`, `ghash/zeroize`) so cipher key schedules are wiped on drop. |
| P3-2 | `mcp-cli-qa-launch` | `assert!` in `enforce_outbound_redaction` / `finalize_outbound_envelope` / `write_frame` together with `panic = "abort"` means content can kill the MCP server. Fail closed instead: replace with `[REDACTED:UNSANITIZABLE_CONTENT]` or a JSON-RPC error, and never abort. |
| P3-3 | `secret-firewall` | Smuggling span map allocates 2×8 B per input byte (≈270 MB for a 16 MiB MCP frame that contains one ZWSP). Build the map only for stripped positions (a `Vec<usize>` of length `stripped.len()+1`). |
| P3-4 | `secret-firewall` | WSL paths `/mnt/<drive>/Users/<name>/` are not scrubbed. |
| P3-5 | `mcp-cli-qa-launch` | Rule count is inconsistent: "42+" in README, SECURITY, Scoop/Winget descriptions and clap `about`, while the catalog has 64 (65 after P2-2). Unify the count; manifest text edits do not change hashes. |
| P3-6 | `glass-gui` | (advisory) The global `Alt+V` takes the system-wide "View" menu accelerator; consider making it configurable in a later release. Not required for v1.0.0. |

### Cross-crate interface contract for Round 1 fixes (code exactly against these)

```rust
// clipaegis-win (win-ocr-hotkey)
pub fn read_clipboard_text_for_paste() -> Result<Option<String>, WinError>; // honours OS exclusion flags + password-manager list, IGNORES self-write marker
pub struct InstanceLock { /* owns mutex HANDLE; Drop closes it */ }
pub fn try_acquire_instance_lock(data_dir: &std::path::Path) -> Result<Option<InstanceLock>, WinError>;
//   CreateMutexW(null, FALSE, "Local\\ClipAegis-Vault-<16 hex FNV-1a-64 of lowercase data_dir>")
//   + WaitForSingleObject(h, 0): WAIT_OBJECT_0 | WAIT_ABANDONED => Some(lock); WAIT_TIMEOUT => close handle, Ok(None)
pub fn show_error_dialog(title: &str, message: &str); // MessageBoxW MB_OK|MB_ICONERROR|MB_SETFOREGROUND

// clipaegis-crypto (crypto-vault)
impl Vault { pub fn force_reset(data_dir: &std::path::Path) -> Result<(), VaultError>; }
```

## Round 2 — re-audit of HEAD `99935f7` (tested_head `7c5d647`)

**Verdict: NO-GO — 0 × P1, 1 × P2 (residual of P2-1), 3 × P3.**

### Round-1 fixes verified

| ID | Status | Evidence |
|---|---|---|
| P1-1 | ✅ Fixed | `handle_hotkey_paste_redacted` now calls only `read_clipboard_text_for_paste()`. On `Ok(None)` or an error it shows a toast and never falls back to `selected_id`. The new win API checks OS flags and the password-manager list, and ignores the self-write marker. |
| P1-2 | ✅ Fixed | `advance_panic_hotkey_arm` uses a 2 s window and is shared by the global hotkey and the in-window chord. A unit test covers arm → expire → re-arm → confirm. |
| P1-3 | ✅ Fixed | `panic_wipe` generates and wraps the new key before any destructive step. The vault is poisoned for the whole destructive section, and `master_key` is replaced by the fresh key right after zeroization. `save()` refuses when the vault is poisoned or the key is all-zero, and `open_with_raw_key` and `load_initialized` also reject a zero key. |
| P1-4 | ✅ Fixed | (a) `save()` checks the on-disk key SHA-256 before writing; on a mismatch it poisons the vault, zeroizes entries and writes nothing. (b) Named mutex `Local\ClipAegis-Vault-<fnv64>`; `WAIT_ABANDONED` counts as acquired; `!Send`. (c) `run_gui` takes the lock and shows a dialog if another instance holds it. (d) CLI `wipe` refuses while the lock is held. |
| P2-1 | ⚠️ Partially fixed | Spaced usernames followed by a separator are now scrubbed in all 4 variants plus WSL. Residual leak: see R2-1. |
| P2-2 | ✅ Fixed | `URL_BASIC_AUTH_CREDENTIALS` added with the exact pattern; the password class excludes `/`. Partial `:[REDACTED:URL_PASSWORD]@` masking works. Catalog = 65. |
| P2-3 | ✅ Fixed | IHDR `into_dimensions()` plus `Limits` (8192², 256 MiB) are checked before decode, and decoded dimensions are compared with IHDR. |
| P2-4 | ✅ Fixed | `open` regenerates the key only when the key file is empty or DPAPI-unreadable **and** `vault.aegis` is absent; it still errors when the vault exists. |
| P2-5 | ✅ Fixed | `Vault::force_reset` uses `sync_all` for durable zeroing, keeps `config.json`, and needs no key. CLI `wipe` falls back to it and reports `"mode"`. |
| P2-6 | ✅ Fixed | `show_error_dialog` (`MessageBoxW`) covers the already-running, vault-open and GPU-error paths; messages are redacted and include the recovery hint. |
| P2-7 | ✅ Fixed | The demo vault holds 0 `scan_secrets` hits (new unit test). Re-captured screenshot 02 shows only path and tracker scrubbing; the blocked key appears only in the banner. |
| P2-8 | ✅ Fixed | `evaluate_portable_isolation` passes for exe-adjacent and explicit-override data dirs and adds an install-root note. |
| P2-9 | ✅ Fixed | SECURITY.md §1/§3/§4/§5 corrected. New "Limitations, Storage Scope & Vault Recovery" section covers DPAPI binding, `wipe --confirm`, SSD/MFT/VSS remnants and BitLocker. |
| P3-1…P3-5 | ✅ Fixed | `aes-gcm/zeroize` enabled. The MCP gate fails closed with no `assert!`/`expect`. Sparse gap table for smuggling spans. WSL paths scrubbed. Count unified to 65. |

### Round-2 findings

| ID | Sev | Owner | Defect | Required fix |
|---|---|---|---|---|
| **R2-1** | **P2** | `secret-firewall` | **Residual surname leak.** A spaced profile path with **no trailing separator** still leaks: `USERPROFILE=C:\Users\John Smith`, `Access denied: C:\Users\John Smith`, or a JSON value `"C:\\Users\\John Smith"`. Each becomes `…\Users\[USER] Smith` because the spaced alternative requires `[\\/]` after the name. These are exactly the forms produced by `echo %USERPROFILE%` and by error messages. | In all 4 regexes (dbl / sgl / fwd / unix+WSL), the spaced alternative must also accept these terminators, captured and re-emitted as `sep`: end of line or end of text (`(?m:$)`), or a closing `"`, `'`, `` ` ``, `)`, `,` or `;`. Keep the prose-conjunction guard and the ≤64-char cap. Add tests for the 3 examples above plus `/home/John Smith` at end of line. |
| R2-2 | P3 | `secret-firewall` | `rewrite_user_segment` returns a single-token username **raw** when it is longer than 64 chars (fails open). | Always scrub single-token usernames. The cap is only meant to bound the spaced (prose-ambiguous) alternative. |
| R2-3 | P3 | `glass-gui` | The in-window `Ctrl+Alt+Backspace` uses `key_pressed`, which in egui includes OS key-repeat events. If the global hotkey failed to register, holding the chord for about 0.5 s arms and confirms the wipe. | Count only non-repeat presses, e.g. `i.events.iter().any(\|e\| matches!(e, egui::Event::Key { key: Key::Backspace, pressed: true, repeat: false, modifiers, .. } if modifiers.ctrl && modifiers.alt))`. |
| R2-4 | P3 | `crypto-vault` | `verify_save_preconditions` treats **any** `fs::read(master.key.dpapi)` error as an external key rotation, then poisons the vault and zeroizes the in-memory entries. A transient sharing violation from AV or an indexer is enough to blank the GUI until restart. | Only `io::ErrorKind::NotFound` (or a SHA mismatch) counts as rotation. Other I/O errors return `VaultError::Io` without poisoning, so the next save retries. |

## Round 3 — final re-audit of HEAD `622ddea` (tested_head `67fc470`)

**Verdict: `0 P0 / 0 P1 / 0 P2 — UNCONDITIONAL V1.0.0 STABLE GO`**

| ID | Status | Evidence |
|---|---|---|
| R2-1 | ✅ Fixed | In all 4 path regexes, the spaced-username alternative now accepts as terminator a separator, `\r`, a JSON escape (`\\n`/`\\r`/`\\t`/`\\"`), a closing `" ' ` ) , ; ] } >`, or `(?m:$)`, and re-emits it. `WIN_SGL` keeps the original separator (`/` becomes `\`; others are preserved). The prose-conjunction guard was extended (`to/for/is/was/are/by`). The Unix/WSL regex runs in two passes so that adjacent paths separated by `,`/`;` are both scrubbed. Test `spaced_usernames_without_trailing_separator_and_long_single_tokens_scrubbed` covers `USERPROFILE=C:\Users\John Smith`, `Access denied: …`, the JSON form, and `/home/John Smith` at LF and CRLF line ends. |
| R2-2 | ✅ Fixed | The `>64` early return was removed, so single-token usernames are always scrubbed (fails closed). |
| R2-3 | ✅ Fixed | The in-window chord goes through `is_non_repeat_panic_chord`, which accepts only `Event::Key { pressed: true, repeat: false }` with Ctrl+Alt. Covered by unit test `panic_chord_ignores_key_auto_repeat_events`. |
| R2-4 | ✅ Fixed | Only `NotFound` or a SHA mismatch now counts as rotation; other I/O errors return `VaultError::Io` with no poisoning and no zeroization. The test takes a real `share_mode(0)` lock and recovers once it is released. |

### Final release integrity (independently re-verified by auditor)

- Sandbox (verifier): **65/65 tests passed** across 7 binaries. Live Panic Wipe 1.022 ms. Dual-framing MCP leaked 0 secrets, paths or trackers. 0 `%APPDATA%`/`%LOCALAPPDATA%` writes.
- `git diff 67fc470 HEAD -- crates tests scripts sandbox Cargo.*` is **empty**: 0 code drift between the tested and released HEAD; only PNGs and manifest hashes changed.
- **5-way SHA-256 parity** `d58550e2d17a9770d1c356247722a15f7c1398d4d4b326832a4fffd6e96585f3` across ZIP, `.sha256`, `BUILD_MANIFEST.json`, Scoop and Winget. EXE `ec71fe2c58c42436e725c5ef754413e0157c46dcaf8bb5437a61b1ccd30a6d85`.
- `clipaegis.exe`: 0 host-username hits (ASCII and UTF-16LE), 0 `vcruntime140`/dynamic-CRT references, cargo paths remapped.
- Defender `MpCmdRun` reports `ExitCode: 0`. `wsb list --raw` returns `{"WindowsSandboxEnvironments": []}`.
- Every commit is authored and committed by `byahmadammar <309700570+byahmadammar@users.noreply.github.com>`. `git grep` for the host username returns 0 hits. Nothing has been pushed.

### Residual advisories (non-blocking, tracked for v1.1)

- The global `Alt+V` takes the system-wide "View" menu accelerator; make hotkeys configurable.
- MCP and read-only CLI commands call `Vault::open`, which can create or regenerate `master.key.dpapi` when no vault exists. This is harmless, but read paths could open without creating files.
- Image clips are stored encrypted when OCR is unavailable, so a screenshot that contains a secret cannot be text-scanned in that state. This is documented behaviour; consider an opt-in "block images when OCR is unavailable" setting.
- The `Local\` mutex namespace is per session. Two concurrent sessions of the same user on one data dir (rare RDP case) are not mutually excluded; the key-SHA save guard still prevents a stale overwrite.
