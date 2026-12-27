#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $RepoRoot

$CargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
$GitCmd = 'C:\Program Files\Git\cmd'
$env:PATH = "$CargoBin;$GitCmd;$env:PATH"

$CargoTomlRaw = Get-Content (Join-Path $RepoRoot 'Cargo.toml') -Raw
$VerMatch = [regex]::Match($CargoTomlRaw, '(?m)^version\s*=\s*"([^"]+)"')
if (-not $VerMatch.Success) { throw "Could not read workspace version from Cargo.toml" }
$Version = $VerMatch.Groups[1].Value
$VerTag = ($Version -replace '\.', '')
$ReleaseDir = Join-Path $RepoRoot "release_publish_v$VerTag"
$PortableDir = Join-Path $ReleaseDir "ClipAegis-v$Version-Portable"
$ZipPath = Join-Path $ReleaseDir "ClipAegis-v$Version-win-x64-Portable.zip"
$ShaPath = "$ZipPath.sha256"
$RootManifestPath = Join-Path $ReleaseDir 'BUILD_MANIFEST.json'
$ExeSource = Join-Path $RepoRoot 'target\x86_64-pc-windows-msvc\release\clipaegis.exe'
$DefenderLog = Join-Path $ReleaseDir "defender_scan_v$VerTag.log"
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (-not (Test-Path $ExeSource)) {
    throw "Release binary not found at $ExeSource. Run scripts/build_release.ps1 first."
}

# Clean and recreate portable staging directory.
if (Test-Path $PortableDir) { Remove-Item -Recurse -Force $PortableDir }
New-Item -ItemType Directory -Force -Path $PortableDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $PortableDir 'data') | Out-Null

$StagedExe = Join-Path $PortableDir 'clipaegis.exe'
Copy-Item -Path $ExeSource -Destination $StagedExe -Force
foreach ($doc in @('README.md', 'LICENSE', 'SECURITY.md')) {
    $src = Join-Path $RepoRoot $doc
    if (-not (Test-Path $src)) { throw "Required documentation file missing: $src" }
    Copy-Item -Path $src -Destination (Join-Path $PortableDir $doc) -Force
}
[System.IO.File]::WriteAllText((Join-Path $PortableDir 'data\.gitkeep'), '', [System.Text.Encoding]::ASCII)

# Generate THIRD_PARTY_LICENSES.txt and CycloneDX 1.5 SBOM via locked offline cargo metadata.
$MetaRaw = cargo metadata --format-version 1 --locked --offline
if ($LASTEXITCODE -ne 0) { throw "cargo metadata --locked --offline failed" }
$Meta = $MetaRaw | ConvertFrom-Json
$BuiltAtUtc = (Get-Date).ToUniversalTime().ToString('o')
$LicenseLines = @(
    "ClipAegis v$Version - Third-Party Dependency License Notice",
    "Generated: $BuiltAtUtc",
    "================================================================",
    ""
)
$SbomComponents = @()
foreach ($pkg in ($Meta.packages | Sort-Object name, version)) {
    $lic = if ($null -ne $pkg.license) { [string]$pkg.license } else { 'UNKNOWN (see crate repository)' }
    $repo = if ($null -ne $pkg.repository) { [string]$pkg.repository } else { '' }
    $LicenseLines += "- $($pkg.name) v$($pkg.version) | $lic | $repo"
    $comp = [ordered]@{
        type = 'library'
        name = [string]$pkg.name
        version = [string]$pkg.version
        purl = "pkg:cargo/$($pkg.name)@$($pkg.version)"
    }
    if (-not [string]::IsNullOrWhiteSpace([string]$pkg.license)) {
        $comp['licenses'] = @([ordered]@{ expression = [string]$pkg.license })
    }
    $SbomComponents += [PSCustomObject]$comp
}
[System.IO.File]::WriteAllText((Join-Path $PortableDir 'THIRD_PARTY_LICENSES.txt'), (($LicenseLines -join "`n") + "`n"), $Utf8NoBom)

$SbomObj = [PSCustomObject]@{
    bomFormat = 'CycloneDX'
    specVersion = '1.5'
    version = 1
    metadata = [PSCustomObject]@{
        timestamp = $BuiltAtUtc
        component = [PSCustomObject]@{
            type = 'application'
            name = 'clipaegis'
            version = $Version
        }
    }
    components = $SbomComponents
}
$SbomJson = ($SbomObj | ConvertTo-Json -Depth 6) + "`n"
$InnerSbomPath = Join-Path $PortableDir 'SBOM.cdx.json'
$OuterSbomPath = Join-Path $ReleaseDir "ClipAegis-v$Version-sbom.cdx.json"
[System.IO.File]::WriteAllText($InnerSbomPath, $SbomJson, $Utf8NoBom)
[System.IO.File]::WriteAllText($OuterSbomPath, $SbomJson, $Utf8NoBom)
$SbomSha256 = (Get-FileHash -Path $InnerSbomPath -Algorithm SHA256).Hash.ToLowerInvariant()

# Compute executable SHA-256 and write inner portable BUILD_MANIFEST.json.
$ExeSha256 = (Get-FileHash -Path $StagedExe -Algorithm SHA256).Hash.ToLowerInvariant()
$ExeBytes = (Get-Item $StagedExe).Length
$BuildTimingPath = Join-Path $RepoRoot 'target\release_meta\build_timing.json'
$BuildTiming = if (Test-Path $BuildTimingPath) { Get-Content $BuildTimingPath -Raw | ConvertFrom-Json } else { $null }
$DoneJsonPath = Join-Path $RepoRoot 'sandbox_results\DONE.json'
$TestedHead = ''
if (Test-Path $DoneJsonPath) {
    $DoneObj = Get-Content $DoneJsonPath -Raw | ConvertFrom-Json
    if ($DoneObj.PSObject.Properties.Name -contains 'tested_head' -and -not [string]::IsNullOrWhiteSpace($DoneObj.tested_head)) {
        $TestedHead = [string]$DoneObj.tested_head
    }
}
if ([string]::IsNullOrWhiteSpace($TestedHead)) {
    $TestedHead = (git -C $RepoRoot rev-parse HEAD 2>$null | Out-String).Trim()
}

$InnerManifest = [PSCustomObject]@{
    product = 'ClipAegis'
    version = $Version
    target = 'x86_64-pc-windows-msvc'
    static_crt = $true
    dpapi_aead = 'DPAPI + AES-256-GCM'
    mandatory_mcp_redaction = $true
    built_at_utc = $BuiltAtUtc
    tested_head = $TestedHead
    executable = 'clipaegis.exe'
    executable_bytes = $ExeBytes
    executable_sha256 = $ExeSha256
    sbom = 'SBOM.cdx.json'
    sbom_sha256 = $SbomSha256
    release_build_seconds = if ($null -ne $BuildTiming) { $BuildTiming.release_build_seconds } else { $null }
    telemetry = $false
    network_access = $false
}
[System.IO.File]::WriteAllText((Join-Path $PortableDir 'BUILD_MANIFEST.json'), (($InnerManifest | ConvertTo-Json -Depth 4) + "`n"), $Utf8NoBom)

# Seal ZIP archive, emit .sha256 sidecar, outer BUILD_MANIFEST.json, and consolidated SHA256SUMS.txt.
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
Compress-Archive -Path $PortableDir -DestinationPath $ZipPath -CompressionLevel Optimal
$ZipSha256 = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$ZipBytes = (Get-Item $ZipPath).Length
$ZipFileName = Split-Path -Leaf $ZipPath
[System.IO.File]::WriteAllText($ShaPath, "$ZipSha256  $ZipFileName`n", [System.Text.Encoding]::ASCII)

$OuterManifest = [PSCustomObject]@{
    product = 'ClipAegis'
    version = $Version
    target = 'x86_64-pc-windows-msvc'
    static_crt = $true
    dpapi_aead = 'DPAPI + AES-256-GCM'
    mandatory_mcp_redaction = $true
    built_at_utc = $BuiltAtUtc
    tested_head = $TestedHead
    executable = 'clipaegis.exe'
    executable_bytes = $ExeBytes
    executable_sha256 = $ExeSha256
    zip_archive = $ZipFileName
    zip_bytes = $ZipBytes
    zip_sha256 = $ZipSha256
    sbom = (Split-Path -Leaf $OuterSbomPath)
    sbom_sha256 = $SbomSha256
    release_build_seconds = if ($null -ne $BuildTiming) { $BuildTiming.release_build_seconds } else { $null }
    telemetry = $false
    network_access = $false
}
[System.IO.File]::WriteAllText($RootManifestPath, (($OuterManifest | ConvertTo-Json -Depth 4) + "`n"), $Utf8NoBom)

$ManifestSha256 = (Get-FileHash -Path $RootManifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
$ShaSumsPath = Join-Path $ReleaseDir 'SHA256SUMS.txt'
$ShaSumsLines = @(
    "$ZipSha256  $ZipFileName",
    "$SbomSha256  $(Split-Path -Leaf $OuterSbomPath)",
    "$ManifestSha256  BUILD_MANIFEST.json"
)
[System.IO.File]::WriteAllText($ShaSumsPath, (($ShaSumsLines -join "`n") + "`n"), [System.Text.Encoding]::ASCII)

Write-Host "[package] ZIP: $ZipFileName ($ZipBytes bytes)"
Write-Host "[package] ZIP SHA-256: $ZipSha256"
Write-Host "[package] EXE SHA-256: $ExeSha256"
Write-Host "[package] SBOM SHA-256: $SbomSha256"

# Sync version & SHA-256 into Scoop and Winget manifests (UTF-8 without BOM).
$ScoopPath = Join-Path $RepoRoot 'packaging\clipaegis.json'
if (Test-Path $ScoopPath) {
    $Scoop = Get-Content $ScoopPath -Raw | ConvertFrom-Json
    $Scoop.version = $Version
    if ($Scoop.PSObject.Properties.Name -contains 'architecture' -and $null -ne $Scoop.architecture.'64bit') {
        $Scoop.architecture.'64bit'.url = "https://github.com/byahmadammar/clipaegis/releases/download/v$Version/ClipAegis-v$Version-win-x64-Portable.zip"
        $Scoop.architecture.'64bit'.hash = $ZipSha256
    } else {
        $Scoop.url = "https://github.com/byahmadammar/clipaegis/releases/download/v$Version/ClipAegis-v$Version-win-x64-Portable.zip"
        $Scoop.hash = $ZipSha256
    }
    $Scoop.extract_dir = "ClipAegis-v$Version-Portable"
    $ScoopJson = ($Scoop | ConvertTo-Json -Depth 8) + "`n"
    [System.IO.File]::WriteAllText($ScoopPath, $ScoopJson, $Utf8NoBom)
    Write-Host "[package] Synced Scoop packaging\clipaegis.json version & hash."
}

$WingetInstaller = Join-Path $RepoRoot 'packaging\winget\byahmadammar.ClipAegis.installer.yaml'
if (Test-Path $WingetInstaller) {
    $WingetRaw = Get-Content $WingetInstaller -Raw
    $WingetUpdated = [regex]::Replace($WingetRaw, '(?m)^(PackageVersion:\s*).+$', "`${1}$Version")
    $WingetUpdated = [regex]::Replace($WingetUpdated, 'ClipAegis-v[0-9]+\.[0-9]+\.[0-9]+-Portable', "ClipAegis-v$Version-Portable")
    $WingetUpdated = [regex]::Replace($WingetUpdated, 'download/v[0-9]+\.[0-9]+\.[0-9]+/ClipAegis-v[0-9]+\.[0-9]+\.[0-9]+-win-x64-Portable\.zip', "download/v$Version/ClipAegis-v$Version-win-x64-Portable.zip")
    $WingetUpdated = [regex]::Replace($WingetUpdated, '(?m)^(\s*InstallerSha256:\s*)[0-9A-Fa-f]{64}\s*$', "`${1}$($ZipSha256.ToUpperInvariant())")
    [System.IO.File]::WriteAllText($WingetInstaller, $WingetUpdated, $Utf8NoBom)
    Write-Host "[package] Synced Winget byahmadammar.ClipAegis.installer.yaml version & InstallerSha256."
}

foreach ($wm in @('byahmadammar.ClipAegis.yaml', 'byahmadammar.ClipAegis.locale.en-US.yaml')) {
    $wmPath = Join-Path $RepoRoot "packaging\winget\$wm"
    if (Test-Path $wmPath) {
        $raw = Get-Content $wmPath -Raw
        $upd = [regex]::Replace($raw, '(?m)^(PackageVersion:\s*).+$', "`${1}$Version")
        $upd = [regex]::Replace($upd, 'releases/tag/v[0-9]+\.[0-9]+\.[0-9]+', "releases/tag/v$Version")
        [System.IO.File]::WriteAllText($wmPath, $upd, $Utf8NoBom)
    }
}

function Find-BytesCaseSensitive {
    param([byte[]]$Haystack, [byte[]]$Needle)
    $hLen = $Haystack.Length
    $nLen = $Needle.Length
    if ($nLen -eq 0 -or $hLen -lt $nLen) { return $false }
    $first = $Needle[0]
    for ($i = 0; $i -le ($hLen - $nLen); $i++) {
        if ($Haystack[$i] -eq $first) {
            $match = $true
            for ($j = 1; $j -lt $nLen; $j++) {
                if ($Haystack[$i + $j] -ne $Needle[$j]) {
                    $match = $false
                    break
                }
            }
            if ($match) { return $true }
        }
    }
    return $false
}

# Verify 0 dynamic CRT dependency (vcruntime140.dll / vcruntime140_1.dll / msvcp140.dll) in clipaegis.exe!
$ExeRawBytes = [System.IO.File]::ReadAllBytes($StagedExe)
$ExeAsciiLower = [System.Text.Encoding]::ASCII.GetString($ExeRawBytes).ToLowerInvariant()
foreach ($forbiddenDll in @('vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll')) {
    if ($ExeAsciiLower.Contains($forbiddenDll)) {
        throw "STATIC CRT GATE FAILED: Found dynamic dependency '$forbiddenDll' inside clipaegis.exe!"
    }
}
Write-Host "[crt-scan] PASSED (0 vcruntime140.dll / dynamic CRT dependencies in clipaegis.exe)."

# ASCII + UTF-16LE PII byte scan across repository files, staged portable dir, and outer manifest.
$Needles = @()
foreach ($val in @($env:USERNAME, $env:USERPROFILE, $env:COMPUTERNAME)) {
    if (-not [string]::IsNullOrWhiteSpace($val) -and $val.Length -ge 3) {
        $Needles += $val
        $Needles += $val.ToLowerInvariant()
        $Needles += $val.ToUpperInvariant()
    }
}
$Needles = $Needles | Sort-Object -Unique

$EncodedNeedles = @()
foreach ($n in $Needles) {
    $EncodedNeedles += [PSCustomObject]@{ Label = 'ASCII'; TextLen = $n.Length; Bytes = [System.Text.Encoding]::ASCII.GetBytes($n) }
    $EncodedNeedles += [PSCustomObject]@{ Label = 'UTF-16LE'; TextLen = $n.Length; Bytes = [System.Text.Encoding]::Unicode.GetBytes($n) }
}

$ExcludedDirs = @('.git', 'target', 'sandbox_staging', 'sandbox_results', 'release_publish_v100', "release_publish_v$VerTag")
$FilesToScan = @()
Get-ChildItem -Path $RepoRoot -Recurse -File -Force | ForEach-Object {
    $rel = $_.FullName.Substring($RepoRoot.Length).TrimStart('\', '/')
    $firstSeg = ($rel -split '[\\/]', 2)[0]
    if ($ExcludedDirs -notcontains $firstSeg) {
        $FilesToScan += $_.FullName
    }
}
Get-ChildItem -Path $PortableDir -Recurse -File -Force | ForEach-Object {
    $FilesToScan += $_.FullName
}
$FilesToScan += $RootManifestPath
$FilesToScan += $OuterSbomPath
$FilesToScan = $FilesToScan | Sort-Object -Unique

Write-Host "[pii-scan] Scanning $($FilesToScan.Count) files (including clipaegis.exe) for ASCII + UTF-16LE host identifiers..."
$PiiHits = 0
foreach ($file in $FilesToScan) {
    $bytes = [System.IO.File]::ReadAllBytes($file)
    if ($bytes.Length -eq 0) { continue }
    foreach ($enc in $EncodedNeedles) {
        if (Find-BytesCaseSensitive -Haystack $bytes -Needle $enc.Bytes) {
            $relDisplay = if ($file.StartsWith($RepoRoot)) { $file.Substring($RepoRoot.Length).TrimStart('\', '/') } else { Split-Path -Leaf $file }
            Write-Error "[pii-scan] PII HIT ($($enc.Label), len=$($enc.TextLen)) in: $relDisplay"
            $PiiHits++
        }
    }
}
if ($PiiHits -gt 0) {
    throw "PII scan FAILED with $PiiHits hit(s). Aborting packaging."
}
Write-Host "[pii-scan] PASSED (0 ASCII/UTF-16LE host PII hits across repo + clipaegis.exe + portable package)."

# Microsoft Defender scan on clipaegis.exe and sealed ZIP.
$MpCmdRun = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
if (-not (Test-Path $MpCmdRun)) {
    $MpAlt = Get-ChildItem -Path (Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform') -Filter 'MpCmdRun.exe' -Recurse -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
    if ($null -ne $MpAlt) { $MpCmdRun = $MpAlt.FullName }
}
if (-not (Test-Path $MpCmdRun)) {
    throw "Windows Defender MpCmdRun.exe not found."
}

$DefenderOut = @(
    "=== ClipAegis v$Version Microsoft Defender Custom Scan ===",
    "Timestamp: $((Get-Date).ToUniversalTime().ToString('o'))",
    ""
)
foreach ($scanTarget in @($StagedExe, $ZipPath)) {
    $targetLeaf = Split-Path -Leaf $scanTarget
    Write-Host "[defender] Scanning $targetLeaf ..."
    $DefenderOut += "--- Scanning: $targetLeaf ---"
    $res = & $MpCmdRun -Scan -ScanType 3 -File $scanTarget 2>&1
    $code = $LASTEXITCODE
    foreach ($line in $res) {
        $cleanLine = ([string]$line).Replace($RepoRoot, '[REPO_ROOT]').Replace($env:USERPROFILE, '[USERPROFILE]')
        $DefenderOut += $cleanLine
    }
    $DefenderOut += "ExitCode: $code"
    $DefenderOut += ""
    if ($code -ne 0) {
        [System.IO.File]::WriteAllText($DefenderLog, (($DefenderOut -join "`n") + "`n"), $Utf8NoBom)
        throw "Microsoft Defender scan FAILED for $targetLeaf (exit $code)."
    }
}
[System.IO.File]::WriteAllText($DefenderLog, (($DefenderOut -join "`n") + "`n"), $Utf8NoBom)
Write-Host "[defender] PASSED (2 scans, ExitCode: 0). Log written to release_publish_v$VerTag\defender_scan_v$VerTag.log"
