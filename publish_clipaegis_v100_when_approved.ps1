#Requires -Version 5.1
param(
    [switch]$ConfirmOwnerApproval
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $ConfirmOwnerApproval) {
    Write-Error 'ABORTED: Refusing to publish to GitHub without explicit -ConfirmOwnerApproval switch.'
    exit 1
}

# Dynamically ensure Git and GitHub CLI are on PATH across both Windows PowerShell 5.1 and pwsh 7.
foreach ($toolDir in @('C:\Program Files\Git\cmd', 'C:\Program Files\GitHub CLI')) {
    if ((Test-Path $toolDir) -and ($env:PATH -notlike "*$toolDir*")) {
        $env:PATH = "$toolDir;$env:PATH"
    }
}

$RepoRoot = (Resolve-Path $PSScriptRoot).Path
Set-Location $RepoRoot
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Invoke-NativeQuery {
    param([Parameter(Mandatory = $true)][scriptblock]$Command)
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $Command 2>$null
        return [PSCustomObject]@{
            ExitCode = $LASTEXITCODE
            Output = ($out | Out-String).Trim()
        }
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
}

$Owner = 'byahmadammar'
$RepoName = 'clipaegis'
$FullRepo = "$Owner/$RepoName"
$ScoopRepo = "$Owner/scoop-bucket"
$ProfileRepo = "$Owner/$Owner"
$Version = '1.0.0'
$Tag = "v$Version"

$ReleaseDir = Join-Path $RepoRoot 'release_publish_v100'
$ZipPath = Join-Path $ReleaseDir "ClipAegis-v$Version-win-x64-Portable.zip"
$ShaPath = "$ZipPath.sha256"
$PortableDir = Join-Path $ReleaseDir "ClipAegis-v$Version-Portable"
$OuterManifestPath = Join-Path $ReleaseDir 'BUILD_MANIFEST.json'
$DefenderLog = Join-Path $ReleaseDir 'defender_scan_v100.log'
$DonePath = Join-Path $RepoRoot 'sandbox_results\DONE.json'
$ScoopPath = Join-Path $RepoRoot 'packaging\clipaegis.json'
$WingetInstaller = Join-Path $RepoRoot 'packaging\winget\byahmadammar.ClipAegis.installer.yaml'

foreach ($req in @($ZipPath, $ShaPath, $PortableDir, $OuterManifestPath, $DefenderLog, $DonePath, $ScoopPath, $WingetInstaller)) {
    if (-not (Test-Path $req)) {
        throw "Required pre-publish artifact missing: $req"
    }
}

# Preflight 1: Clean git working tree.
$Dirty = (git status --porcelain | Out-String).Trim()
if (-not [string]::IsNullOrWhiteSpace($Dirty)) {
    throw "ABORTED: Git working tree is not clean:`n$Dirty"
}

# Preflight 2: Air-gapped Windows Sandbox DONE.json passed and matches tested_head.
$Done = Get-Content $DonePath -Raw | ConvertFrom-Json
if ($Done.all_passed -ne $true) {
    throw 'ABORTED: sandbox_results\DONE.json does not report all_passed=true.'
}
if ($Done.appdata_zero_leak_verified -ne $true) {
    throw 'ABORTED: sandbox_results\DONE.json does not confirm appdata_zero_leak_verified=true.'
}
if ($Done.panic_wipe_under_10ms -ne $true) {
    throw 'ABORTED: sandbox_results\DONE.json does not confirm panic_wipe_under_10ms=true.'
}
if (@($Done.screenshots).Count -lt 5) {
    throw 'ABORTED: sandbox_results\DONE.json does not list all 5 verified screenshots.'
}

$CurrentHead = (git rev-parse HEAD | Out-String).Trim()
$TestedHead = if ($Done.PSObject.Properties.Name -contains 'tested_head') { [string]$Done.tested_head } else { '' }
if ([string]::IsNullOrWhiteSpace($TestedHead)) {
    throw 'ABORTED: sandbox_results\DONE.json is missing tested_head.'
}
if ($TestedHead -ne $CurrentHead) {
    $CatCheck = Invoke-NativeQuery { git cat-file -e "$TestedHead^{commit}" }
    if ($CatCheck.ExitCode -ne 0) {
        throw "ABORTED: tested_head ($TestedHead) is not a valid commit in this repository."
    }
    $ChangedFiles = @(git diff --name-only "$TestedHead..$CurrentHead" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $CodeDrift = @($ChangedFiles | Where-Object { $_ -match '^(crates/|tests/|Cargo\.toml$|Cargo\.lock$|\.cargo/)' })
    if ($CodeDrift.Count -gt 0) {
        throw "ABORTED: Source/test files changed since tested_head ($TestedHead): $($CodeDrift -join ', ')"
    }
    Write-Host "[preflight] HEAD ($CurrentHead) differs from tested_head ($TestedHead) only in docs/packaging/metadata ($($ChangedFiles.Count) files)."
}
else {
    Write-Host "[preflight] HEAD matches tested_head ($CurrentHead)."
}

# Preflight 3: Strict 5-way ZIP SHA-256 parity (ZIP, .sha256, BUILD_MANIFEST.json, Scoop, Winget) + EXE SHA-256 parity + BOM-free Scoop JSON.
$ActualZipSha = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$SidecarSha = (((Get-Content $ShaPath -Raw).Trim() -split '\s+')[0]).ToLowerInvariant()
$ManifestObj = Get-Content $OuterManifestPath -Raw | ConvertFrom-Json
$ManifestZipSha = ([string]$ManifestObj.zip_sha256).ToLowerInvariant()
$ScoopRawText = [System.IO.File]::ReadAllText($ScoopPath, [System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF)
$ScoopParsed = $ScoopRawText | ConvertFrom-Json
$ScoopSha = ([string]$ScoopParsed.hash).ToLowerInvariant()
$WingetRaw = Get-Content $WingetInstaller -Raw
$WingetMatch = [regex]::Match($WingetRaw, '(?m)^\s*InstallerSha256:\s*([0-9A-Fa-f]{64})\s*$')
if (-not $WingetMatch.Success) {
    throw "ABORTED: Could not parse InstallerSha256 in $WingetInstaller"
}
$WingetSha = $WingetMatch.Groups[1].Value.ToLowerInvariant()

if ($ActualZipSha -ne $SidecarSha -or $ActualZipSha -ne $ManifestZipSha -or $ActualZipSha -ne $ScoopSha -or $ActualZipSha -ne $WingetSha) {
    throw "ABORTED: 5-way ZIP SHA-256 parity mismatch! actual=$ActualZipSha sidecar=$SidecarSha manifest=$ManifestZipSha scoop=$ScoopSha winget=$WingetSha"
}

$ActualExeSha = (Get-FileHash -Path (Join-Path $PortableDir 'clipaegis.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
if ($ActualExeSha -ne ([string]$ManifestObj.executable_sha256).ToLowerInvariant()) {
    throw "ABORTED: EXE SHA-256 mismatch vs BUILD_MANIFEST.json! actual=$ActualExeSha manifest=$($ManifestObj.executable_sha256)"
}
$ZipSha = $ActualZipSha
$ZipShaShort = $ZipSha.Substring(0, 8)
Write-Host "[preflight] 5-way SHA-256 parity verified ($ZipSha)."

# Preflight 4: Microsoft Defender custom scan log clean (>= 2 scans, all ExitCode: 0).
$DefText = Get-Content $DefenderLog -Raw
$ExitCodes = @([regex]::Matches($DefText, 'ExitCode:\s*(\d+)') | ForEach-Object { [int]$_.Groups[1].Value })
$NonZeroCodes = @($ExitCodes | Where-Object { $_ -ne 0 })
if ($ExitCodes.Count -lt 2 -or $NonZeroCodes.Count -gt 0) {
    throw "ABORTED: Defender scan log does not confirm clean ExitCode: 0 for EXE and ZIP ($DefenderLog)."
}
Write-Host "[preflight] Defender scan log verified clean ($($ExitCodes.Count) scans, ExitCode: 0)."

# Non-interactive GitHub CLI & Git Credential Manager Auth Bootstrap (process memory ONLY; NEVER print token!).
$InitialGhProbe = Invoke-NativeQuery { gh auth status }
$GhStatusOk = ($InitialGhProbe.ExitCode -eq 0)

if (-not $GhStatusOk -and [string]::IsNullOrWhiteSpace($env:GH_TOKEN)) {
    $GitExePath = 'C:\Program Files\Git\cmd\git.exe'
    if (-not (Test-Path $GitExePath)) {
        $GitCmdObj = Get-Command 'git.exe' -ErrorAction SilentlyContinue
        if ($null -ne $GitCmdObj) { $GitExePath = $GitCmdObj.Source }
    }
    if (Test-Path $GitExePath) {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $GitExePath
        $psi.Arguments = 'credential fill'
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.EnvironmentVariables['GCM_INTERACTIVE'] = 'never'
        $psi.EnvironmentVariables['GIT_TERMINAL_PROMPT'] = '0'

        $credProc = New-Object System.Diagnostics.Process
        $credProc.StartInfo = $psi
        [void]$credProc.Start()
        $credProc.StandardInput.Write("protocol=https`nhost=github.com`nusername=$Owner`n`n")
        $credProc.StandardInput.Close()
        $credOut = $credProc.StandardOutput.ReadToEnd()
        [void]$credProc.WaitForExit(15000)
        if ($credProc.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($credOut)) {
            $pwMatch = [regex]::Match($credOut, '(?m)^password=(.+)$')
            if ($pwMatch.Success) {
                $env:GH_TOKEN = $pwMatch.Groups[1].Value.Trim()
            }
        }
        $credOut = $null
    }
}

$FinalGhProbe = Invoke-NativeQuery { gh auth status }
if ($FinalGhProbe.ExitCode -ne 0) {
    throw 'GitHub CLI (gh) authentication failed even after non-interactive GCM bootstrap.'
}
Write-Host "[auth] GitHub CLI authentication verified for $Owner."

function Invoke-GhPutJson {
    param(
        [Parameter(Mandatory = $true)][string]$Endpoint,
        [Parameter(Mandatory = $true)][hashtable]$BodyTable
    )
    $tmpFile = Join-Path $env:TEMP ('clipaegis_gh_payload_' + [guid]::NewGuid().ToString('N') + '.json')
    try {
        $jsonBody = $BodyTable | ConvertTo-Json -Depth 6 -Compress
        [System.IO.File]::WriteAllText($tmpFile, $jsonBody, $Utf8NoBom)
        gh api -X PUT $Endpoint --input $tmpFile | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "gh api PUT $Endpoint failed (exit $LASTEXITCODE)"
        }
    }
    finally {
        if (Test-Path $tmpFile) { Remove-Item -Force $tmpFile -ErrorAction SilentlyContinue }
    }
}

# 1. Create or update standalone public repository byahmadammar/clipaegis (fork: false).
$RepoDesc = 'Zero-cloud DPAPI + AES-256-GCM Windows clipboard vault with 65-rule Secret Firewall, Smart Paste URL/path sanitizer, offline WinRT OCR, <10 ms Panic Wipe, GPU GUI (EN/AR), and mandatory-redacted MCP server.'
$RepoProbe = Invoke-NativeQuery { gh api "repos/$FullRepo" }
if ($RepoProbe.ExitCode -ne 0) {
    Write-Host "[publish] Creating standalone public repository $FullRepo..."
    gh api -X POST user/repos `
        -f name=$RepoName `
        -f description=$RepoDesc `
        -f homepage="https://github.com/$FullRepo" `
        -F private=false `
        -F has_issues=true `
        -F has_wiki=false `
        -F has_projects=false | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to create repository $FullRepo" }
}
else {
    Write-Host "[publish] Repository $FullRepo exists; syncing repository metadata..."
    gh api -X PATCH "repos/$FullRepo" `
        -f description=$RepoDesc `
        -f homepage="https://github.com/$FullRepo" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to update repository metadata on $FullRepo" }
}

# 2. Configure 20 GitHub SEO topics.
$Topics = @(
    'rust',
    'windows',
    'windows-11',
    'clipboard',
    'clipboard-manager',
    'security',
    'privacy',
    'encryption',
    'aes-gcm',
    'dpapi',
    'secret-scanner',
    'ocr',
    'mcp',
    'mcp-server',
    'claude-code',
    'cursor',
    'ai-agents',
    'egui',
    'developer-tools',
    'portable'
)
Invoke-GhPutJson -Endpoint "repos/$FullRepo/topics" -BodyTable @{ names = $Topics }
Write-Host "[publish] Applied $($Topics.Count) SEO topics on $FullRepo."

# 3. Disable GitHub Actions BEFORE git push so the repository has enabled=false and 0 workflow runs.
gh api -X PUT "repos/$FullRepo/actions/permissions" -F enabled=false | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Failed to disable GitHub Actions on $FullRepo before push."
}
Write-Host "[publish] Confirmed GitHub Actions disabled on $FullRepo."

# 4. Push main branch + annotated tag v1.0.0 with explicit credential.username=byahmadammar.
$RemoteUrl = "https://github.com/$FullRepo.git"
$OriginProbe = Invoke-NativeQuery { git remote get-url origin }
if ($OriginProbe.ExitCode -ne 0) {
    git remote add origin $RemoteUrl
}
else {
    git remote set-url origin $RemoteUrl
}

git branch -M main
$TagExists = (git tag -l $Tag | Out-String).Trim()
if ([string]::IsNullOrWhiteSpace($TagExists)) {
    git tag -a $Tag -m "ClipAegis $Tag — First stable production release"
}

$env:GCM_INTERACTIVE = 'never'
$env:GIT_TERMINAL_PROMPT = '0'
git -c "credential.username=$Owner" push -u origin main
if ($LASTEXITCODE -ne 0) { throw 'git push main failed' }
git -c "credential.username=$Owner" push origin $Tag
if ($LASTEXITCODE -ne 0) { throw "git push $Tag failed" }
Write-Host "[publish] Pushed main and $Tag to $FullRepo."

# 5. Publish v1.0.0 GitHub Release with Portable ZIP + .sha256 sidecar.
$ReleaseNotes = @'
## ClipAegis v__VERSION__ — Portable Windows x64

Single zero-cloud, zero-telemetry pure-Rust Windows executable combining an **encrypted `DPAPI + AES-256-GCM` clipboard vault**, **65-rule Secret Firewall**, **Smart Paste URL/path sanitizer**, **100% offline WinRT `Windows.Media.Ocr`**, **`<10 ms` armed cryptographic Panic Wipe**, **native GPU GUI (English / العربية RTL)**, and **mandatory-redacted MCP server**.

### Highlights
- **Hardware/User-Bound Vault (`DPAPI + AES-256-GCM`)** — 256-bit CSPRNG master key, 24-byte `CAEGIS01` header bound as AEAD AAD, unique 96-bit nonce per save, single-writer named-mutex lock, atomic `MoveFileExW(MOVEFILE_WRITE_THROUGH)` commits, `0` `%APPDATA%` footprint.
- **65-Rule Secret Firewall & Password-Manager Shield** — Intercepts API keys, cloud credentials, JWTs, PEM/OpenSSH keys, DB & URL basic-auth credentials, BIP-39 12/24-word mnemonics, Luhn payment cards, and OTPs (`0` disk writes + sequence-guarded 30s OS clipboard auto-clear) while honoring Bitwarden, 1Password, KeePassXC, ProtonPass, and Windows 11 exclusion formats.
- **Smart Paste Sanitizer (`Ctrl+Shift+R` Global · `Ctrl+R` / `Shift+Enter` In-Vault)** — Strips `utm_*`, `fbclid`, `gclid`, and zero-width URL homographs, or pastes AI-safe prompts with secrets redacted and `C:\Users\<user>\` (including spaced usernames & WSL paths) anonymized to `[USER]`.
- **100% Offline Screenshot OCR (`Windows.Media.Ocr`)** — Local English & Arabic OCR extraction with Secret Firewall inspection on extracted image text.
- **`<10 ms` Armed Cryptographic Panic Wipe (`Ctrl+Alt+Backspace` ×2 in 2s)** — Destroys DPAPI master key + vault ciphertext, rotates key, and empties OS clipboard immediately.
- **Mandatory-Redacted Dual-Framing MCP Server (`clipaegis mcp`)** — Fail-closed clipboard access for Claude Code, Cursor, Antigravity, and Codex (`list_recent_clips`, `search_clips`, `get_clip_redacted`, `sanitize_text_for_ai`, `vault_security_status`).

### Scoop 1-Command Install
```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install clipaegis
```

### Checksum (`SHA-256`)
```
__ZIP_SHA__  ClipAegis-v__VERSION__-win-x64-Portable.zip
```

### MCP 1-Line Setup
```bash
claude mcp add clipaegis -- clipaegis mcp
```
'@
$ReleaseNotes = $ReleaseNotes.Replace('__VERSION__', $Version).Replace('__ZIP_SHA__', $ZipSha)
$NotesFile = Join-Path $env:TEMP "clipaegis_release_notes_$Tag.md"
[System.IO.File]::WriteAllText($NotesFile, $ReleaseNotes, $Utf8NoBom)
try {
    $RelProbe = Invoke-NativeQuery { gh release view $Tag --repo $FullRepo }
    if ($RelProbe.ExitCode -eq 0) {
        Write-Host "[publish] Release $Tag exists; updating assets & release notes idempotently..."
        gh release upload $Tag $ZipPath $ShaPath --repo $FullRepo --clobber
        if ($LASTEXITCODE -ne 0) { throw 'gh release upload failed' }
        gh release edit $Tag --repo $FullRepo --title "ClipAegis $Tag — Encrypted DPAPI Vault, Secret Firewall & AI-Safe MCP" --notes-file $NotesFile --latest
        if ($LASTEXITCODE -ne 0) { throw 'gh release edit failed' }
    }
    else {
        gh release create $Tag $ZipPath $ShaPath `
            --repo $FullRepo `
            --title "ClipAegis $Tag — Encrypted DPAPI Vault, Secret Firewall & AI-Safe MCP" `
            --notes-file $NotesFile `
            --latest
        if ($LASTEXITCODE -ne 0) { throw 'gh release create failed' }
    }
}
finally {
    if (Test-Path $NotesFile) { Remove-Item -Force $NotesFile -ErrorAction SilentlyContinue }
}
Write-Host "[publish] Published GitHub Release $Tag on $FullRepo."

# 6. Commit & push BOM-free bucket/clipaegis.json (+ clean README.md) into byahmadammar/scoop-bucket.
$ExpectedZipUrl = "https://github.com/$FullRepo/releases/download/$Tag/ClipAegis-v$Version-win-x64-Portable.zip"
if ([string]$ScoopParsed.version -ne $Version -or [string]$ScoopParsed.url -ne $ExpectedZipUrl) {
    throw "ABORTED: packaging\clipaegis.json version/url mismatch ($($ScoopParsed.version) / $($ScoopParsed.url))"
}
$ScoopCleanText = ($ScoopRawText.Trim() -replace "`r`n", "`n") + "`n"
$ScoopManifestBytes = $Utf8NoBom.GetBytes($ScoopCleanText)
if ($ScoopManifestBytes.Length -lt 2 -or $ScoopManifestBytes[0] -ne 0x7B) {
    throw "ABORTED: bucket/clipaegis.json first byte is not 0x7B '{' (UTF-8 BOM forbidden in Scoop manifests)."
}
$ScoopManifestB64 = [System.Convert]::ToBase64String($ScoopManifestBytes)

$ScoopEntryProbe = Invoke-NativeQuery { gh api "repos/$ScoopRepo/contents/bucket/clipaegis.json" }
$ScoopPutTable = @{
    message = "clipaegis: add v$Version ($ZipShaShort)"
    content = $ScoopManifestB64
}
if ($ScoopEntryProbe.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($ScoopEntryProbe.Output)) {
    $ExistingScoopObj = $ScoopEntryProbe.Output | ConvertFrom-Json
    if ($null -ne $ExistingScoopObj.sha) {
        $ScoopPutTable['sha'] = [string]$ExistingScoopObj.sha
        $ScoopPutTable['message'] = "clipaegis: update to v$Version ($ZipShaShort)"
    }
}
Invoke-GhPutJson -Endpoint "repos/$ScoopRepo/contents/bucket/clipaegis.json" -BodyTable $ScoopPutTable
Write-Host "[publish] Synced BOM-free bucket/clipaegis.json in $ScoopRepo."

$ScoopBucketReadme = @'
# Official Scoop Bucket — `@byahmadammar`

Official [Scoop](https://scoop.sh/) bucket for portable, zero-telemetry Windows developer and systems tools written in Rust by [Ahmed Ammar (`@byahmadammar`)](https://github.com/byahmadammar).

Every manifest downloads directly from official GitHub Release HTTPS assets, verifies the release archive against its pinned `SHA-256` digest before extraction, and persists portable `data\` state cleanly across upgrades.

## Quick Install

Add the bucket once:

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
```

Install tools:

```powershell
# Zero-cloud DPAPI + AES-256-GCM clipboard vault, 65-rule Secret Firewall, offline WinRT OCR & MCP server
scoop install clipaegis

# Reclaim stale Rust/JS/Python/.NET/C++ build artifacts & local AI model caches safely
scoop install buildreap

# Crash-hardened, zero-footprint Portable Windows 11 file manager (GPUI + Direct3D 11)
scoop install aegisfiles
```

## Available Packages

| Package | Version | License | Binary / Shim | Description |
| --- | :---: | :---: | --- | --- |
| [**`clipaegis`**](https://github.com/byahmadammar/clipaegis) | `__VERSION__` | MIT | `clipaegis.exe` (+ `ClipAegis` Start Menu shortcut) | Zero-cloud `DPAPI + AES-256-GCM` Windows 11 clipboard vault with a 65-rule Secret Firewall (`0` disk writes + 30s sequence-guarded auto-clear & password-manager immunity), Smart Paste URL/path sanitizer (`Ctrl+Shift+R`), offline WinRT `Windows.Media.Ocr`, `<10 ms` armed Panic Wipe, native `egui` GPU GUI (EN / العربية RTL), and mandatory-redacted `stdio` MCP server (`clipaegis mcp`). |
| [**`buildreap`**](https://github.com/byahmadammar/buildreap) | `1.0.0` | MIT | `buildreap.exe` (+ `BuildReap` Start Menu shortcut) | Portable Rust dev-bloat & local AI model cache reclaimer with NTFS hardlink deduplication, `SHA-256` dry-run plans, TOCTOU file-ID locks, junction immunity, native `egui` GPU GUI (EN / العربية RTL), `ratatui` TUI, CLI, and `stdio` MCP server (`buildreap mcp`). |
| [**`aegisfiles`**](https://github.com/byahmadammar/aegisfiles) | `1.3.1` | MIT | `aegisfiles` (`current\rustyfiles-launcher.exe` + `AegisFiles` Start Menu shortcut) | Fast, crash-hardened, zero-footprint Portable Windows 11 file manager built on `rustyfiles` (Direct3D 11 + GPUI) with `~1 ms` Everything IPC + Smart Arabic/RTL search, transactional crash recovery, handle-bound Recycle-Bin-only Copy Undo, and streaming `SHA-256` verifier. |

## Upgrading & Integrity Verification

```powershell
scoop update
scoop update clipaegis buildreap aegisfiles
```

All manifests enforce:
- Pinned `SHA-256` archive verification (`__ZIP_SHA_SHORT__...` for `ClipAegis v__VERSION__`, `d997927a...` for `BuildReap v1.0.0`, `aa891caf...` for `AegisFiles v1.3.1`)
- Isolated `persist: "data"` portable directories so user settings, encrypted vaults, `keep_list.json`, and crash-recovery journals survive updates intact
- Zero telemetry, zero background services, and zero Registry / `%APPDATA%` installer side effects

## License

Manifests in this repository are released under the [MIT License](https://opensource.org/licenses/MIT). See each package's upstream repository for binary and source license notices.
'@
$ScoopBucketReadme = (($ScoopBucketReadme.Replace('__VERSION__', $Version).Replace('__ZIP_SHA_SHORT__', $ZipShaShort).TrimEnd() -replace "`r`n", "`n") + "`n")
$ScoopReadmeB64 = [System.Convert]::ToBase64String($Utf8NoBom.GetBytes($ScoopBucketReadme))

$ScoopReadmeProbe = Invoke-NativeQuery { gh api "repos/$ScoopRepo/contents/README.md" }
$ScoopReadmePut = @{
    message = "docs: add ClipAegis v$Version ($ZipShaShort) to Scoop bucket README"
    content = $ScoopReadmeB64
}
if ($ScoopReadmeProbe.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($ScoopReadmeProbe.Output)) {
    $ScoopReadmeObj = $ScoopReadmeProbe.Output | ConvertFrom-Json
    if ($null -ne $ScoopReadmeObj.sha) {
        $ScoopReadmePut['sha'] = [string]$ScoopReadmeObj.sha
    }
}
Invoke-GhPutJson -Endpoint "repos/$ScoopRepo/contents/README.md" -BodyTable $ScoopReadmePut
Write-Host "[publish] Updated $ScoopRepo README.md with clipaegis, buildreap, and aegisfiles."

# 7. Update byahmadammar/byahmadammar Profile README.md showcasing ALL 3 standalone Rust flagship products
#    (ClipAegis v1.0.0, BuildReap v1.0.0, AegisFiles v1.3.1) + Upstream & Community Contributions (gelenmedya/rustyfiles & rustyfiles-ce).
$ProfileReadmeContent = @'
### Ahmed Ammar (`@byahmadammar`)

Systems & security-focused developer based in Egypt — building crash-hardened Rust desktop software, applied cryptography & privacy tooling, Win32/NTFS file-system engines, AI agent MCP infrastructure, and Arabic/RTL systems engineering.

---

### Flagship Projects

<table>
<tr>
<td colspan="2" valign="top">

#### [ClipAegis](https://github.com/byahmadammar/clipaegis)
**Zero-Cloud `DPAPI + AES-256-GCM` Windows Clipboard Vault, 65-Rule Secret Firewall & AI-Safe MCP Server** (`Rust` · `egui` GPU · `WinRT OCR` · `CLI` · `MCP`)

[![Latest Release](https://img.shields.io/github/v/release/byahmadammar/clipaegis?label=ClipAegis&style=flat-square&color=06B6D4)](https://github.com/byahmadammar/clipaegis/releases/latest) [![Downloads](https://img.shields.io/github/downloads/byahmadammar/clipaegis/total?label=Downloads&style=flat-square&color=0969da)](https://github.com/byahmadammar/clipaegis/releases/latest) [![MCP Ready](https://img.shields.io/badge/MCP-Mandatory%20Redaction-6366F1?style=flat-square)](https://github.com/byahmadammar/clipaegis#mcp-server-setup-1-line) [![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square)](https://github.com/byahmadammar/clipaegis/blob/main/LICENSE)

- **Hardware/User-Bound Vault & `<10 ms` Armed Panic Wipe:** 256-bit CSPRNG master key wrapped via Windows `CryptProtectData` (`CRYPTPROTECT_UI_FORBIDDEN`), 24-byte `CAEGIS01` header bound as `AES-256-GCM` AAD, fresh 96-bit nonce per save, single-writer mutex lock, atomic `MoveFileExW(MOVEFILE_WRITE_THROUGH)` commits, and armed double-press `Ctrl+Alt+Backspace` cryptographic erasure (`0` `%APPDATA%` footprint).
- **65-Rule Secret Firewall, Password-Manager Shield & Smart Paste:** Blocks API keys, cloud tokens, JWTs, PEM/OpenSSH keys, DB & URL basic-auth credentials, 2048-word BIP-39 mnemonics, Luhn payment cards, and OTPs in RAM (**`0` disk writes** + sequence-guarded 30s OS clipboard auto-clear) while honoring Bitwarden, 1Password, KeePassXC & Win11 exclusion flags; `Ctrl+Shift+R` scrubs live clipboard secrets, `utm_*`/`fbclid` trackers, and `C:\Users\<name>\` → `[USER]` paths.
- **100% Offline WinRT OCR, Bilingual EN/AR GPU UI & Fail-Closed MCP:** Local `Windows.Media.Ocr` screenshot extraction (with OCR secret blocking), native `egui` dark UI with live English / العربية RTL & normalized Arabic search, and dual-framing **`clipaegis mcp`** server guaranteeing `0` raw secret bytes ever cross `stdio`.
- **[⬇ Download Portable ZIP (`v__VERSION__`)](https://github.com/byahmadammar/clipaegis/releases/latest)**  
  `scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket && scoop install clipaegis`  
  `claude mcp add clipaegis -- clipaegis mcp`

</td>
</tr>
<tr>
<td width="50%" valign="top">

#### [BuildReap](https://github.com/byahmadammar/buildreap)
**Safe Developer & AI Model Bloat Reclaimer for Windows** (`Rust` · `egui` GPU · `ratatui` TUI · `CLI` · `MCP`)

[![Latest Release](https://img.shields.io/github/v/release/byahmadammar/buildreap?label=BuildReap&style=flat-square&color=10B981)](https://github.com/byahmadammar/buildreap/releases/latest) [![Downloads](https://img.shields.io/github/downloads/byahmadammar/buildreap/total?label=Downloads&style=flat-square&color=0969da)](https://github.com/byahmadammar/buildreap/releases/latest) [![MCP Ready](https://img.shields.io/badge/MCP-Claude%20%7C%20Cursor%20%7C%20Codex-6366F1?style=flat-square)](https://github.com/byahmadammar/buildreap#mcp-server-setup-1-line) [![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square)](https://github.com/byahmadammar/buildreap/blob/main/LICENSE)

- **58+ Verified Artifact & AI Cache Rules:** Requires *both* a sibling manifest and internal tool marker, plus detects HuggingFace, Ollama, LM Studio `.gguf`, PyTorch, `uv`, `pnpm`, `cargo`, `nuget`, and `gradle` bloat.
- **Mathematical Filesystem Safety:** NTFS hardlink-deduplicated physical savings (`GetCompressedFileSizeW` + file IDs), Active-Project Shield (Win32 locks, dirty Git, `keep_list.json`), SHA-256 dry-run plans with TOCTOU lock, and NTFS junction escape immunity across Fast Purge & Recycle Bin.
- **4-in-1 Single Binary + Bilingual EN/AR:** Native GPU dashboard with live English / العربية RTL toggle, interactive TUI, CLI, and stdio **MCP JSON-RPC 2.0 server** (`0` telemetry).
- **[⬇ Download Portable ZIP (`v1.0.0`)](https://github.com/byahmadammar/buildreap/releases/latest)**  
  `claude mcp add buildreap -- buildreap mcp`  
  `scoop install byahmadammar/buildreap`

</td>
<td width="50%" valign="top">

#### [AegisFiles](https://github.com/byahmadammar/aegisfiles)
**Crash-Hardened, Zero-Footprint Portable File Manager for Windows 11** (`Rust` · `GPUI` · `Direct3D 11`)

[![Latest Release](https://img.shields.io/github/v/release/byahmadammar/aegisfiles?label=AegisFiles&style=flat-square&color=2ea043)](https://github.com/byahmadammar/aegisfiles/releases/latest) [![Downloads](https://img.shields.io/github/downloads/byahmadammar/aegisfiles/total?label=Downloads&style=flat-square&color=0969da)](https://github.com/byahmadammar/aegisfiles/releases/latest) [![Windows 10/11 x64 Portable](https://img.shields.io/badge/Windows%2010%2F11-x64%20Portable-0078d4?style=flat-square)](https://github.com/byahmadammar/aegisfiles) [![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square)](https://github.com/byahmadammar/aegisfiles/blob/main/LICENSE)

- **Speed & Smart Arabic/RTL Search:** `~140 ms` warm window · `~1.0 ms` local `Everything` `WM_COPYDATA` IPC (`0` Everything binaries bundled) + automatic Native fallback · **Smart Arabic Normalization** (`أ/إ/آ/ٱ → ا`, `ة ↔ ه`, `ى ↔ ي`, tatweel, harakat — `12/12` `100%` hit parity).
- **Crash-Safe File Integrity:** Handle-bound Win32 Copy Undo (`VolumeSerial + FileIndex + SHA-256`, Recycle-Bin-only, zero silent permanent delete), transactional `.rnj` v2 rename & `.jrn` copy/move recovery journals, CRC32 `.rfaside.rec` archive staging, and Copy-only `SFTP`/`FTP` direct handle streaming.
- **Forensics-Verified Isolation:** Constant-memory 64 KiB streaming `.sha256` sidecar verifier (`--ce-verify-sha256`), Portable Health Doctor (`--ce-doctor`), Windows N/KN `/DELAYLOAD`, and **`0` Registry / `0` `AppData` writes** across `6,928` air-gapped Sandbox checks.
- **[⬇ Download Portable ZIP (`v1.3.1`)](https://github.com/byahmadammar/aegisfiles/releases/latest)**  
  `scoop install byahmadammar/aegisfiles`

</td>
</tr>
</table>

---

### Upstream & Community Contributions
- **[`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles)** — Contributing upstream reliability and data-safety fixes (unreadable `tags.json` overwrite protection, FLAC tail-block encoding validation, Windows N/KN `directlook.exe` Media Foundation `/DELAYLOAD`).
- **[`byahmadammar/rustyfiles-ce`](https://github.com/byahmadammar/rustyfiles-ce)** — Upstream integration & PR staging fork *(for the standalone Portable release, see **[AegisFiles](https://github.com/byahmadammar/aegisfiles)**)*.

**Focus Areas:** `Rust` · `Win32 & NTFS Internals` · `Applied Cryptography & Privacy` · `AI Agent & MCP Tooling` · `Data Integrity & Crash Recovery` · `Arabic / BiDi Systems`
'@
$ProfileReadmeContent = (($ProfileReadmeContent.Replace('__VERSION__', $Version).TrimEnd() -replace "`r`n", "`n") + "`n")
$ProfileB64 = [System.Convert]::ToBase64String($Utf8NoBom.GetBytes($ProfileReadmeContent))

$ProfileProbe = Invoke-NativeQuery { gh api "repos/$ProfileRepo/contents/README.md" }
$ProfilePutTable = @{
    message = "docs: showcase ClipAegis v$Version, BuildReap v1.0.0, and AegisFiles v1.3.1 flagship cards"
    content = $ProfileB64
}
if ($ProfileProbe.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($ProfileProbe.Output)) {
    $ExistingProfileObj = $ProfileProbe.Output | ConvertFrom-Json
    if ($null -ne $ExistingProfileObj.sha) {
        $ProfilePutTable['sha'] = [string]$ExistingProfileObj.sha
    }
}
Invoke-GhPutJson -Endpoint "repos/$ProfileRepo/contents/README.md" -BodyTable $ProfilePutTable
Write-Host "[publish] Updated $ProfileRepo Profile README.md with all 3 flagship cards (ClipAegis, BuildReap, AegisFiles) + upstream contributions."

Write-Host "[publish] SUCCESS: https://github.com/$FullRepo/releases/tag/$Tag"
