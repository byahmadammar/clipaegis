# ClipAegis v1.0.0 — Release Report

**Status: `UNCONDITIONAL V1.0.0 STABLE GO` (0 P0 / 0 P1 / 0 P2)** — signed off by `@independent-auditor` after 3 cold adversarial audit rounds. Full findings are in [`INTERNAL_AUDIT_CLIPAEGIS_V100.md`](INTERNAL_AUDIT_CLIPAEGIS_V100.md).

## Release artifacts (`release_publish_v100/`, not committed)

| Artifact | Value |
|---|---|
| `ClipAegis-v1.0.0-win-x64-Portable.zip` | 5,240,108 bytes · SHA-256 `d58550e2d17a9770d1c356247722a15f7c1398d4d4b326832a4fffd6e96585f3` |
| `clipaegis.exe` (static CRT, x86_64-pc-windows-msvc) | 11.17 MiB · SHA-256 `ec71fe2c58c42436e725c5ef754413e0157c46dcaf8bb5437a61b1ccd30a6d85` |
| Tested source HEAD | `67fc47000b73413597666a776921105316e7f723` (released HEAD differs only by PNGs + manifest hashes) |
| 5-way hash parity | ZIP = `.sha256` = `BUILD_MANIFEST.json` = `packaging/clipaegis.json` (Scoop) = `packaging/winget/byahmadammar.ClipAegis.installer.yaml` |

## Verification summary

| Gate | Result |
|---|---|
| `cargo fmt --check` / `clippy -D warnings` | 0 / 0 |
| License audit | 331 crates, 0 copyleft |
| Air-gapped Windows Sandbox | **65/65 tests passed** (7 binaries). Live clipboard round-trip, DPAPI + AEAD, `doctor` healthy (65 detectors) |
| Panic Wipe latency (Sandbox) | 1.022 ms (target < 10 ms) |
| MCP stdio (Content-Length + newline) | 0 secret, path or tracker leaks; fails closed and never aborts |
| Portable isolation | 0 `%APPDATA%` / `%LOCALAPPDATA%` writes (ZIP/Scoop); WinGet location documented |
| Binary hygiene | 0 host-PII bytes, 0 `vcruntime140.dll`, `--remap-path-prefix` |
| Microsoft Defender | `ExitCode: 0` |
| Windows Sandbox VMs left running | `wsb list --raw` → `[]` |
| Screenshots | 5/5 at 1360×823: no tofu, no clipping, connected Arabic RTL, demo vault free of secrets |

## Security fixes landed during audit

- **P1:** Global Paste-Redacted now redacts the *live* clipboard and never pastes a stale vault entry. The panic hotkey needs a double press (guards against AltGr = Ctrl+Alt). A partial Panic Wipe can no longer leave an all-zero AES key. A cross-process single-writer mutex plus a key-SHA continuity guard prevent the vault from being resurrected or bricked after `wipe`.
- **P2:** Spaced and WSL username scrubbing (with and without a trailing separator). New `URL_BASIC_AUTH_CREDENTIALS` rule. PNG decompression-bomb limits. Key-loss self-healing on open. `Vault::force_reset` recovery. Native error dialogs. The demo vault no longer depicts a stored secret. WinGet `doctor` false-FAIL fixed. SECURITY.md accuracy corrections (wipe durability, DPAPI binding, physical remnants, BitLocker).
- **P3:** `aes-gcm` zeroize. MCP fails closed instead of `assert!`/abort. O(gaps) smuggling map. Unified 65-rule count. Auto-repeat-safe panic chord. A transient key-read error no longer poisons the vault.

## Git state

Branch `main`, working tree clean. All commits are by `byahmadammar <309700570+byahmadammar@users.noreply.github.com>`. **Not pushed**: publishing waits for the owner to run `publish_clipaegis_v100_when_approved.ps1 -ConfirmOwnerApproval`.
