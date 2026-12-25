# WinGet Submission Checklist — `byahmadammar.ClipAegis` `1.1.0`

This runbook covers validating and submitting **ClipAegis `1.1.0`** (`byahmadammar.ClipAegis`) to [`microsoft/winget-pkgs`](https://github.com/microsoft/winget-pkgs) under:

```text
manifests/b/byahmadammar/ClipAegis/1.1.0/
├── byahmadammar.ClipAegis.yaml
├── byahmadammar.ClipAegis.installer.yaml
└── byahmadammar.ClipAegis.locale.en-US.yaml
```

---

## 1. Pre-Flight Release Prerequisites

Confirm every item below **before** opening a PR against `microsoft/winget-pkgs`:

- [ ] GitHub Release [`v1.1.0`](https://github.com/byahmadammar/clipaegis/releases/tag/v1.1.0) is **published and public** (not Draft).
- [ ] Release assets attached and downloadable (HTTP `200`):
  - `ClipAegis-v1.1.0-win-x64-Portable.zip`
  - `ClipAegis-v1.1.0-win-x64-Portable.zip.sha256`
- [ ] `scripts/package_portable.ps1` has updated all three files under `packaging/winget/` to `PackageVersion: 1.1.0`:
  - `byahmadammar.ClipAegis.yaml`: `PackageIdentifier: byahmadammar.ClipAegis`, `PackageVersion: 1.1.0`, `ManifestType: version`, `ManifestVersion: 1.6.0`
  - `byahmadammar.ClipAegis.installer.yaml`:
    - `PackageVersion: 1.1.0`
    - `InstallerType: zip` and `NestedInstallerType: portable`
    - `RelativeFilePath: ClipAegis-v1.1.0-Portable\clipaegis.exe`
    - `PortableCommandAlias: clipaegis`
    - `InstallerUrl: https://github.com/byahmadammar/clipaegis/releases/download/v1.1.0/ClipAegis-v1.1.0-win-x64-Portable.zip`
    - `InstallerSha256`: 64-character **uppercase** hexadecimal SHA-256 matching the live release ZIP
  - `byahmadammar.ClipAegis.locale.en-US.yaml`:
    - `PackageVersion: 1.1.0`
    - `ReleaseNotesUrl: https://github.com/byahmadammar/clipaegis/releases/tag/v1.1.0`
- [ ] All three manifest files are saved as **UTF-8 without BOM** and contain zero host-specific paths or usernames.

---

## 2. SHA-256 Parity Verification (Local Artifacts + Live GitHub Release Asset)

Run from the repository root in PowerShell to verify 6-way SHA-256 parity across the local sealed ZIP, `.sha256` sidecar, `BUILD_MANIFEST.json`, Scoop manifest, WinGet installer manifest, and the live downloaded GitHub Release ZIP:

```powershell
$ErrorActionPreference = 'Stop'

$version       = '1.1.0'
$zipName       = "ClipAegis-v$version-win-x64-Portable.zip"
$releaseUrl    = "https://github.com/byahmadammar/clipaegis/releases/download/v$version/$zipName"
$localZip      = "release_publish_v110\$zipName"
$localShaFile  = "release_publish_v110\$zipName.sha256"
$buildManifest = 'release_publish_v110\BUILD_MANIFEST.json'
$scoopManifest = 'packaging\clipaegis.json'
$wingetInst    = 'packaging\winget\byahmadammar.ClipAegis.installer.yaml'

# 1. Local sealed ZIP
$hashLocalZip = (Get-FileHash -Path $localZip -Algorithm SHA256).Hash.ToUpperInvariant()

# 2. .sha256 sidecar
$hashSidecar = ((Get-Content $localShaFile -Raw).Trim() -split '\s+')[0].ToUpperInvariant()

# 3. Outer BUILD_MANIFEST.json
$hashBuildManifest = ((Get-Content $buildManifest -Raw | ConvertFrom-Json).zip_sha256).ToUpperInvariant()

# 4. Scoop packaging\clipaegis.json
$scoopObj  = Get-Content $scoopManifest -Raw | ConvertFrom-Json
$hashScoop = ($scoopObj.hash).ToUpperInvariant()

# 5. WinGet byahmadammar.ClipAegis.installer.yaml
$wingetRaw = Get-Content $wingetInst -Raw
$m = [regex]::Match($wingetRaw, '(?m)^\s*InstallerSha256:\s*([0-9A-Fa-f]{64})\s*$')
if (-not $m.Success) { throw "InstallerSha256 not found in $wingetInst" }
$hashWinget = $m.Groups[1].Value.ToUpperInvariant()

# 6. Live GitHub Release download (proves exact bytes served by release URL)
$tempZip = Join-Path ([System.IO.Path]::GetTempPath()) "verify-$zipName"
try {
    Invoke-WebRequest -Uri $releaseUrl -OutFile $tempZip -UseBasicParsing
    $hashLiveUrl = (Get-FileHash -Path $tempZip -Algorithm SHA256).Hash.ToUpperInvariant()
} finally {
    if (Test-Path $tempZip) { Remove-Item -Force $tempZip }
}

$table = [ordered]@{
    LocalZip      = $hashLocalZip
    Sha256Sidecar = $hashSidecar
    BuildManifest = $hashBuildManifest
    ScoopJson     = $hashScoop
    WingetYaml    = $hashWinget
    LiveRelease   = $hashLiveUrl
}
$table.GetEnumerator() | Format-Table -AutoSize

$unique = @($table.Values | Sort-Object -Unique)
if ($unique.Count -ne 1) {
    throw "SHA-256 PARITY MISMATCH detected across artifacts!"
}
Write-Host "PASSED: 6-way SHA-256 parity verified ($($unique[0]))." -ForegroundColor Green
```

---

## 3. Local `winget validate` & Install Smoke Test

### Validate Manifest Schema & Structure

Run Windows Package Manager's built-in validator directly against `packaging\winget\`:

```powershell
winget validate --manifest .\packaging\winget\
```

- [ ] Command exits with code `0` and prints `Manifest validation succeeded.` (zero errors and zero warnings).

### Optional Local Install Smoke Test (Windows Sandbox / Clean VM)

1. Enable local manifest installs (administrator PowerShell inside Sandbox/VM):
   ```powershell
   winget settings --enable LocalManifestFiles
   ```
2. Install from the local manifests:
   ```powershell
   winget install --manifest .\packaging\winget\
   ```
3. Verify command alias, version, and portable health check:
   ```powershell
   clipaegis --version
   clipaegis doctor --json
   ```
   *(Note: WinGet installs portable packages under `%LOCALAPPDATA%\Microsoft\WinGet\Packages\byahmadammar.ClipAegis_...`, so `clipaegis doctor --json` passes with an informational note on the exe-adjacent WinGet package directory.)*
4. Cleanly uninstall and verify removal:
   ```powershell
   winget uninstall --id byahmadammar.ClipAegis
   ```

---

## 4. Submit to `microsoft/winget-pkgs`

Choose **Option A** (manual PR — recommended for initial package submission or full manifest control) or **Option B** (`wingetcreate` CLI).

### Option A: Manual Fork & Pull Request (Recommended)

1. Fork [`https://github.com/microsoft/winget-pkgs`](https://github.com/microsoft/winget-pkgs) and sync your fork's `master` branch.
2. Clone your fork and create a dedicated release branch:
   ```powershell
   git clone https://github.com/<your-github-handle>/winget-pkgs.git
   cd winget-pkgs
   git checkout -b byahmadammar.ClipAegis-1.1.0
   ```
3. Create the exact manifest directory and copy the three validated files from ClipAegis:
   ```powershell
   $dest = 'manifests\b\byahmadammar\ClipAegis\1.1.0'
   New-Item -ItemType Directory -Force -Path $dest | Out-Null

   Copy-Item '<path-to-clipaegis>\packaging\winget\byahmadammar.ClipAegis.yaml'              $dest
   Copy-Item '<path-to-clipaegis>\packaging\winget\byahmadammar.ClipAegis.installer.yaml'    $dest
   Copy-Item '<path-to-clipaegis>\packaging\winget\byahmadammar.ClipAegis.locale.en-US.yaml' $dest
   ```
4. Re-validate directly inside the `winget-pkgs` checkout:
   ```powershell
   winget validate --manifest manifests\b\byahmadammar\ClipAegis\1.1.0
   ```
5. Commit using the `microsoft/winget-pkgs` naming convention:
   - First-time package submission:
     ```powershell
     git add manifests/b/byahmadammar/ClipAegis/1.1.0
     git commit -m "New package: byahmadammar.ClipAegis version 1.1.0"
     ```
   - Update to an existing package:
     ```powershell
     git add manifests/b/byahmadammar/ClipAegis/1.1.0
     git commit -m "New version: byahmadammar.ClipAegis version 1.1.0"
     ```
6. Push your branch and open a Pull Request against `microsoft/winget-pkgs` `master`, filling out all required checkboxes in the WinGet PR template.

### Option B: Submit Directly with `wingetcreate`

Install or update `wingetcreate` (`winget install Microsoft.WingetCreate`) and submit the already-validated manifest directory:

```powershell
# Submit the local validated manifests/ folder directly as a PR to microsoft/winget-pkgs
wingetcreate submit .\packaging\winget\
```

*(For future version bumps once `byahmadammar.ClipAegis` is already live in `microsoft/winget-pkgs`, you can also use `wingetcreate update byahmadammar.ClipAegis --version 1.1.0 --urls https://github.com/byahmadammar/clipaegis/releases/download/v1.1.0/ClipAegis-v1.1.0-win-x64-Portable.zip --submit`, then verify `NestedInstallerFiles` and `PortableCommandAlias` match the curated manifest.)*

---

## 5. Post-Submission Monitoring & Verification

- [ ] All automated `microsoft/winget-pkgs` validation pipelines pass (schema validation, installer download & SHA-256 verification, SmartScreen / Defender checks, and Windows Sandbox install/uninstall test).
- [ ] PR is approved and merged into `microsoft/winget-pkgs` `master`.
- [ ] After WinGet CDN index propagation, verify installation from the public catalog on a clean Windows machine:
  ```powershell
  winget source update
  winget show byahmadammar.ClipAegis
  winget install byahmadammar.ClipAegis
  clipaegis --version
  clipaegis doctor --json
  ```
