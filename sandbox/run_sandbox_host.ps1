#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$GitCmd = 'C:\Program Files\Git\cmd'
if (Test-Path $GitCmd) { $env:PATH = "$GitCmd;$env:PATH" }

$StagingDir = Join-Path $RepoRoot 'sandbox_staging'
$ResultsDir = Join-Path $RepoRoot 'sandbox_results'
$TestsStageDir = Join-Path $StagingDir 'tests'
$DocsScreenshotsDir = Join-Path $RepoRoot 'docs\screenshots'
$WsbTempDir = Join-Path $env:TEMP 'clipaegis_wsb'
$WsbConfigPath = Join-Path $WsbTempDir 'ClipAegisV100.wsb'
$ReleaseExe = Join-Path $RepoRoot 'target\x86_64-pc-windows-msvc\release\clipaegis.exe'
$TestManifestPath = Join-Path $RepoRoot 'target\release_meta\test_binaries_manifest.json'
$GuestScriptSource = Join-Path $PSScriptRoot 'run_sandbox_guest.ps1'

if (-not (Test-Path $ReleaseExe)) {
    throw "Release binary missing: $ReleaseExe. Run scripts/build_release.ps1 first."
}
if (-not (Test-Path $TestManifestPath)) {
    throw "Test manifest missing: $TestManifestPath. Run scripts/build_release.ps1 first."
}

# Prepare clean staging & results directories.
foreach ($d in @($StagingDir, $ResultsDir)) {
    if (Test-Path $d) { Remove-Item -Recurse -Force $d }
    New-Item -ItemType Directory -Force -Path $d | Out-Null
}
New-Item -ItemType Directory -Force -Path $TestsStageDir | Out-Null
New-Item -ItemType Directory -Force -Path $WsbTempDir | Out-Null
New-Item -ItemType Directory -Force -Path $DocsScreenshotsDir | Out-Null

# Stage clipaegis.exe, guest runner script, and compiled --no-run test binaries.
Copy-Item -Path $ReleaseExe -Destination (Join-Path $StagingDir 'clipaegis.exe') -Force
Copy-Item -Path $GuestScriptSource -Destination (Join-Path $StagingDir 'run_sandbox_guest.ps1') -Force

$ManifestData = Get-Content $TestManifestPath -Raw | ConvertFrom-Json
$ManifestEntries = if ($ManifestData -is [array]) { $ManifestData } else { @($ManifestData) }
$StagedTestCount = 0
foreach ($entry in $ManifestEntries) {
    if ($null -eq $entry -or [string]::IsNullOrWhiteSpace($entry.executable)) { continue }
    if (Test-Path $entry.executable) {
        Copy-Item -Path $entry.executable -Destination (Join-Path $TestsStageDir (Split-Path -Leaf $entry.executable)) -Force
        $StagedTestCount++
    }
}
Write-Host "[sandbox-host] Staged clipaegis.exe + $StagedTestCount test binaries."

# Emit transient air-gapped .wsb configuration strictly inside %TEMP%\clipaegis_wsb (outside git).
$EscStaging = [System.Security.SecurityElement]::Escape($StagingDir)
$EscResults = [System.Security.SecurityElement]::Escape($ResultsDir)
$WsbXml = @"
<Configuration>
  <VGpu>Enable</VGpu>
  <Networking>Disable</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <MemoryInMB>6144</MemoryInMB>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$EscStaging</HostFolder>
      <SandboxFolder>C:\SandboxKit</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$EscResults</HostFolder>
      <SandboxFolder>C:\SandboxResults</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\SandboxKit\run_sandbox_guest.ps1</Command>
  </LogonCommand>
</Configuration>
"@

# Single-line minified XML string required by `wsb start --config`.
$WsbXmlSingleLine = ($WsbXml -replace '\r?\n\s*', '').Trim()
Set-Content -Path $WsbConfigPath -Value $WsbXml -Encoding UTF8

$WsbCli = Get-Command 'wsb.exe' -ErrorAction SilentlyContinue
$SandboxId = $null
$UsedWsbCli = $false
$DonePath = Join-Path $ResultsDir 'DONE.json'
$HeartbeatPath = Join-Path $ResultsDir 'HEARTBEAT.txt'
$TimeoutSeconds = 360
$PollInterval = 5

try {
    if ($null -ne $WsbCli) {
        $UsedWsbCli = $true
        Write-Host "[sandbox-host] Starting air-gapped Windows Sandbox via wsb CLI..."
        $StartOut = wsb start --config $WsbXmlSingleLine --raw
        if ($LASTEXITCODE -ne 0) {
            throw "wsb start failed (exit $LASTEXITCODE): $StartOut"
        }
        $StartJson = $StartOut | ConvertFrom-Json
        $SandboxId = $StartJson.Id
        if ([string]::IsNullOrWhiteSpace($SandboxId)) {
            throw "wsb start returned empty Sandbox Id: $StartOut"
        }
        Write-Host "[sandbox-host] Sandbox started (Id: $SandboxId)"
        Write-Host "[sandbox-host] Connecting Sandbox session (non-blocking) to trigger WDAGUtilityAccount logon..."
        Start-Process -FilePath 'wsb.exe' -ArgumentList @('connect', '--id', $SandboxId) -WindowStyle Minimized | Out-Null
        Write-Host "[sandbox-host] Sandbox session connected."
    }
    else {
        Write-Host "[sandbox-host] wsb CLI unavailable; falling back to WindowsSandbox.exe..."
        Start-Process -FilePath 'WindowsSandbox.exe' -ArgumentList "`"$WsbConfigPath`"" | Out-Null
    }

    $Elapsed = 0
    $LastHb = ''
    while ($Elapsed -lt $TimeoutSeconds) {
        Start-Sleep -Seconds $PollInterval
        $Elapsed += $PollInterval

        if (Test-Path $HeartbeatPath) {
            $Hb = (Get-Content $HeartbeatPath -Raw -ErrorAction SilentlyContinue).Trim()
            if ($Hb -ne $LastHb) {
                $LastHb = $Hb
                Write-Host "[sandbox-host] [${Elapsed}s] HEARTBEAT: $Hb"
            }
        }
        if (Test-Path $DonePath) {
            Write-Host "[sandbox-host] DONE.json detected at ${Elapsed}s!"
            break
        }
    }

    if (-not (Test-Path $DonePath)) {
        throw "Timed out waiting for Sandbox DONE.json after ${TimeoutSeconds}s."
    }
}
finally {
    if ($UsedWsbCli) {
        if (-not [string]::IsNullOrWhiteSpace($SandboxId)) {
            Write-Host "[sandbox-host] Stopping Sandbox $SandboxId..."
            wsb stop --id $SandboxId --raw 2>&1 | Out-Null
            Start-Sleep -Seconds 2
        }
        $ListOut = wsb list --raw 2>&1
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($ListOut)) {
            try {
                $ListJson = $ListOut | ConvertFrom-Json
                if ($null -ne $ListJson.WindowsSandboxEnvironments -and $ListJson.WindowsSandboxEnvironments.Count -gt 0) {
                    foreach ($envItem in $ListJson.WindowsSandboxEnvironments) {
                        if (-not [string]::IsNullOrWhiteSpace($envItem.Id)) {
                            wsb stop --id $envItem.Id --raw 2>&1 | Out-Null
                        }
                    }
                    Start-Sleep -Seconds 2
                }
                $VerifyOut = wsb list --raw 2>&1
                $VerifyJson = $VerifyOut | ConvertFrom-Json
                if ($null -ne $VerifyJson.WindowsSandboxEnvironments -and $VerifyJson.WindowsSandboxEnvironments.Count -gt 0) {
                    Write-Warning "[sandbox-host] Active Sandbox environments still listed: $VerifyOut"
                }
                else {
                    Write-Host "[sandbox-host] Verified 0 lingering Windows Sandbox VMs (wsb list --raw empty)."
                }
            }
            catch {
                Write-Warning "[sandbox-host] Could not parse wsb list output: $ListOut"
            }
        }
    }
    if (Test-Path $WsbConfigPath) {
        Remove-Item -Force $WsbConfigPath -ErrorAction SilentlyContinue
    }
}

# Validate DONE.json and stamp tested_head.
$Done = Get-Content $DonePath -Raw | ConvertFrom-Json
if ($Done.all_passed -ne $true) {
    throw "Sandbox verification reported failures. Inspect $DonePath"
}

$TestedHead = (git -C $RepoRoot rev-parse HEAD 2>$null | Out-String).Trim()
if (-not [string]::IsNullOrWhiteSpace($TestedHead)) {
    if ($Done.PSObject.Properties.Name -contains 'tested_head') {
        $Done.tested_head = $TestedHead
    }
    else {
        $Done | Add-Member -NotePropertyName 'tested_head' -NotePropertyValue $TestedHead
    }
}
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($DonePath, ($Done | ConvertTo-Json -Depth 7), $Utf8NoBom)
if (-not [string]::IsNullOrWhiteSpace($TestedHead)) {
    Write-Host "[sandbox-host] Stamped tested_head=$TestedHead in DONE.json"
}

Add-Type -AssemblyName System.Drawing
$RequiredShots = @(
    '01-vault-overview-en.png',
    '02-secret-firewall-redactor.png',
    '03-offline-ocr-vault.png',
    '04-arabic-rtl-vault.png',
    '05-quick-popup-incognito.png'
)
$GuestShotsDir = Join-Path $ResultsDir 'screenshots'
foreach ($shot in $RequiredShots) {
    $src = Join-Path $GuestShotsDir $shot
    if (-not (Test-Path $src)) {
        throw "Missing expected screenshot from Sandbox: $src"
    }
    $bmp = [System.Drawing.Bitmap]::FromFile($src)
    try {
        $w = $bmp.Width
        $h = $bmp.Height
        if ($w -lt 1024 -or $h -lt 600) {
            throw "Screenshot $shot too small: ${w}x${h}"
        }
        $lumas = @()
        $stepX = [Math]::Max(1, [int]($w / 24))
        $stepY = [Math]::Max(1, [int]($h / 18))
        for ($y = $stepY; $y -lt $h; $y += $stepY) {
            for ($x = $stepX; $x -lt $w; $x += $stepX) {
                $px = $bmp.GetPixel($x, $y)
                $lumas += (0.299 * $px.R + 0.587 * $px.G + 0.114 * $px.B)
            }
        }
        $avg = ($lumas | Measure-Object -Average).Average
        $var = ($lumas | ForEach-Object { [Math]::Pow($_ - $avg, 2) } | Measure-Object -Average).Average
        if ($var -lt 5.0) {
            throw "Screenshot $shot appears blank or uniform (variance=$([Math]::Round($var,2)))."
        }
        $sha = (Get-FileHash -Path $src -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-Host "[sandbox-host] Validated $shot (${w}x${h}, variance=$([Math]::Round($var,1)), sha256=$sha)"
    }
    finally {
        $bmp.Dispose()
    }
    Copy-Item -Path $src -Destination (Join-Path $DocsScreenshotsDir $shot) -Force
}

Write-Host "[sandbox-host] ALL AIR-GAPPED SANDBOX CHECKS PASSED. 5 PNGs copied to docs\screenshots\."
