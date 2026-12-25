# ClipAegis v1.1.0

**Let AI agents read your clipboard via MCP without ever leaking an API key, password, or local username.**

---

## Highlights

- **MCP Protocol Version Negotiation (`2024-11-05` .. `2025-11-25`):** `clipaegis mcp` negotiates `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25` during `initialize` (falling back to `2025-11-25`) while enforcing `0` raw secret bytes across stdio.
- **"Secret Blocked!" Live Alert & 1-Click `Paste Redacted`:** Real-time firewall alert bar shows the triggered rule, masked preview, source app, `0 Disk Writes` badge, live 30-second auto-clear countdown, and a 1-click **`Paste Redacted (Ctrl+Shift+R)`** button.
- **Password-Manager Exclusion Manager UI:** Click the footer `Excluded` pill to view, add, remove, or reset excluded apps (`bitwarden.exe`, `1password.exe`, `keepassxc.exe`, etc.), persisted atomically in portable `<data_dir>/excluded_processes.json`.
- **Keyboard-First `Alt+V` Quick-Paste HUD & Pinned Clips Strip:** Compact Pinned Clips strip (`Ctrl+1..6`), `Up`/`Down`, `1..9` instant paste, `Tab`/`Ctrl+F` search focus, and layered `Esc` dismissal.
- **Complete Arabic RTL UI & Hardened Arabic Search Normalization:** Localized all remaining Arabic chrome labels (`مسح`, `0 كتابة على القرص`, `الآن`, `مستبعدة`, `65 قاعدة`, `MCP منقّح`) and added Arabic-Indic digit (`٠..٩` / `۰..۹` ↔ `0..9`) and mixed Arabic/English/Windows-path search normalization.
- **CI & Governance:** Added read-only GitHub Actions CI (`.github/workflows/ci.yml` on `windows-latest`), `CHANGELOG.md`, `CONTRIBUTING.md`, issue/PR templates, and WinGet submission checklist.
- **Deferred (Tracked for Separate Security Review):** Portable passphrase-encrypted vault export/import (`C5`) was intentionally deferred for a dedicated cryptographic audit; DPAPI single-PC/user binding behavior remains unchanged.

---

## Install or Upgrade

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install clipaegis
# Or upgrade:
scoop update clipaegis
```

---

## Verified Checksums & Security Audit

| Artifact | Size | SHA-256 |
| --- | ---: | --- |
| `ClipAegis-v1.1.0-win-x64-Portable.zip` | `5,291,031` bytes (`5.05 MiB`) | `743bf4fefe4117ca74092d7678adc30936db0e56d46f77036a9ebc341e47b61d` |
| `ClipAegis-v1.1.0-Portable/clipaegis.exe` | `11,824,128` bytes (`11.28 MiB`) | `e61ae68b0cf6d0197aba076a72f09a14c7c6941d6fa7f1b45076b77e28717488` |

- **Tests:** `78 / 78` passed (`0` failed), including `12 / 12` adversarial security tests (`tests/adversarial_security.rs`).
- **Live Checks:** `0` raw secret bytes leaked over stdio MCP (`AWS_ACCESS_KEY_ID`, `GITHUB_PAT_CLASSIC`, `OPENAI_PROJECT_KEY`, `URL_BASIC_AUTH_CREDENTIALS`, spaced `C:\Users\John Smith\`, tracking params); `9.52 ms` live release Panic Wipe (`<10 ms` target passed).
- **Binary & Security Hygiene:** `331` transitive crates (`0` copyleft), `0` dynamic CRT (`vcruntime140.dll`), `0` ASCII/UTF-16LE PII hits across `75` files, Microsoft Defender `ExitCode: 0` (`0` threats).
