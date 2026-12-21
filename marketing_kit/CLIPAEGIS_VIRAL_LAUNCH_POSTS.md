# ClipAegis v1.0.0 — Marketing & Community Launch Kit

See [`../CLIPAEGIS_VIRAL_LAUNCH_POSTS.md`](../CLIPAEGIS_VIRAL_LAUNCH_POSTS.md) for the complete platform-tailored launch copy (`r/rust`, `r/Windows11`, `r/ClaudeAI`, `r/cursor`, Hacker News `Show HN`, X/Twitter 6-part thread, and LinkedIn), paired with the 5 air-gapped Windows Sandbox screenshots in `docs/screenshots/`:

1. `docs/screenshots/01-vault-overview-en.png` — Obsidian Aegis Vault full two-pane workspace (EN)
2. `docs/screenshots/02-secret-firewall-redactor.png` — 65-rule Secret Firewall shield toast & live Before/After Smart Paste AI Redactor
3. `docs/screenshots/03-offline-ocr-vault.png` — 100% offline WinRT `Windows.Media.Ocr` screenshot vault
4. `docs/screenshots/04-arabic-rtl-vault.png` — Live العربية RTL interface with `harfrust` shaping & normalized Arabic fuzzy search
5. `docs/screenshots/05-quick-popup-incognito.png` — Streamlined `Alt+V` Quick-Paste HUD & Incognito / Security Posture

## Recommended Rollout Sequence

| T+Window | Channel | Primary Hook | Featured Screenshot |
| --- | --- | --- | --- |
| T+00h | GitHub Release + Scoop Bucket | `v1.0.0` Portable ZIP + `.sha256` + `scoop install clipaegis` | `01-vault-overview-en.png` |
| T+01h | `r/rust` | Pure-Rust `DPAPI + AES-256-GCM` Header AAD, Win32 RAII, WinRT OCR, `egui` BiDi | `01` + `02` + `04` |
| T+03h | Hacker News (`Show HN`) | Clipboard as a cryptographic & MCP credential boundary | `02-secret-firewall-redactor.png` |
| T+06h | `r/ClaudeAI` & `r/cursor` | Mandatory-redacted `clipaegis mcp` (`0` `.env` leaks across `stdio`) | `02` + `05` |
| T+12h | `r/Windows11` | Zero-cloud, `0` `%APPDATA%` portable clipboard manager + offline OCR | `01` + `03` |
| T+24h | X / Twitter + LinkedIn | 6-post visual engineering breakdown | All 5 PNGs |
