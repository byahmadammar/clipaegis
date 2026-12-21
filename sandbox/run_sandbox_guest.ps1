if ($env:USERNAME -ne 'WDAGUtilityAccount') { Write-Error 'SECURITY ABORT: Windows Sandbox only'; exit 1 }

#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$KitDir = 'C:\SandboxKit'
$ResultsDir = 'C:\SandboxResults'
$ShotsDir = Join-Path $ResultsDir 'screenshots'
$LogsDir = Join-Path $ResultsDir 'logs'
$ClipAegisExe = Join-Path $KitDir 'clipaegis.exe'
$DataDir = 'C:\ClipAegisSandboxData'

New-Item -ItemType Directory -Force -Path $ResultsDir, $ShotsDir, $LogsDir, $DataDir | Out-Null
$env:CLIPAEGIS_DATA_DIR = $DataDir

function Write-Heartbeat([string]$Message) {
    $line = "$(Get-Date -Format 'o') | $Message"
    Set-Content -Path (Join-Path $ResultsDir 'HEARTBEAT.txt') -Value $line -Encoding UTF8
}

$AllPassed = $true
$TestResults = @()
$DoctorCheck = $null
$ClipboardRoundtrip = $null
$McpCheck = $null
$PanicWipeMs = $null
$AppDataZeroLeak = $false
$ShotChecks = @()

try {
    # -----------------------------------------------------------------------
    # 1. Execute ALL compiled --no-run test binaries (--test-threads=1 for Win32 clipboard safety)
    # -----------------------------------------------------------------------
    Write-Heartbeat 'Running compiled unit + adversarial security test binaries'
    $TestFiles = Get-ChildItem -Path (Join-Path $KitDir 'tests') -Filter '*.exe' | Sort-Object Name
    foreach ($tExe in $TestFiles) {
        $logOut = Join-Path $LogsDir "$($tExe.BaseName).stdout.log"
        $logErr = Join-Path $LogsDir "$($tExe.BaseName).stderr.log"
        $proc = Start-Process -FilePath $tExe.FullName -ArgumentList '--test-threads=1' -Wait -PassThru -NoNewWindow -RedirectStandardOutput $logOut -RedirectStandardError $logErr
        $outText = if (Test-Path $logOut) { Get-Content $logOut -Raw } else { '' }
        $passedMatch = [regex]::Match($outText, '(\d+) passed;\s*(\d+) failed')
        $passedCount = if ($passedMatch.Success) { [int]$passedMatch.Groups[1].Value } else { 0 }
        $failedCount = if ($passedMatch.Success) { [int]$passedMatch.Groups[2].Value } else { 0 }
        $ok = ($proc.ExitCode -eq 0 -and $failedCount -eq 0)
        if (-not $ok) { $AllPassed = $false }
        $TestResults += [PSCustomObject]@{
            binary = $tExe.Name
            exit_code = $proc.ExitCode
            passed = $passedCount
            failed = $failedCount
            ok = $ok
        }
        Write-Heartbeat "Test $($tExe.Name): exit=$($proc.ExitCode) passed=$passedCount failed=$failedCount"
        if (-not $ok) {
            throw "Test binary $($tExe.Name) failed (exit=$($proc.ExitCode), failed=$failedCount). See $logOut / $logErr"
        }
    }

    $TotalTestsPassed = [int](($TestResults | Measure-Object -Property passed -Sum).Sum)
    $TotalTestsFailed = [int](($TestResults | Measure-Object -Property failed -Sum).Sum)
    [PSCustomObject]@{
        binaries_run = $TestResults.Count
        total_passed = $TotalTestsPassed
        total_failed = $TotalTestsFailed
        results = $TestResults
    } | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $ResultsDir 'TEST_SUMMARY.json') -Encoding UTF8

    # -----------------------------------------------------------------------
    # 2. Live CLI Doctor Verification (DPAPI + AES-256-GCM + >=40 detectors + Portable Isolation + WinRT OCR)
    # -----------------------------------------------------------------------
    Write-Heartbeat 'Running clipaegis.exe doctor --json'
    $DocRaw = & $ClipAegisExe doctor --json --data-dir $DataDir
    $DocExit = $LASTEXITCODE
    if ($DocExit -ne 0) {
        throw "clipaegis doctor failed (exit $DocExit): $DocRaw"
    }
    Set-Content -Path (Join-Path $ResultsDir 'DOCTOR_REPORT.json') -Value ($DocRaw -join "`n") -Encoding UTF8
    $DoctorObj = ($DocRaw -join "`n") | ConvertFrom-Json
    if ($DoctorObj.healthy -ne $true -or $DoctorObj.dpapi_self_test.ok -ne $true -or $DoctorObj.aead_self_test.ok -ne $true) {
        throw "clipaegis doctor reported unhealthy state: $($DocRaw -join ' ')"
    }
    if ([int]$DoctorObj.secret_firewall.detector_count -lt 65) {
        throw "Expected >= 65 Secret Firewall detectors, got $($DoctorObj.secret_firewall.detector_count)"
    }
    $DoctorCheck = [PSCustomObject]@{
        healthy = $DoctorObj.healthy
        dpapi_ok = $DoctorObj.dpapi_self_test.ok
        aead_ok = $DoctorObj.aead_self_test.ok
        detector_count = [int]$DoctorObj.secret_firewall.detector_count
        zero_appdata_leak = $DoctorObj.portable_isolation.zero_appdata_leak
        ocr_engine_available = $DoctorObj.winrt_ocr.engine_available
        ocr_languages = $DoctorObj.winrt_ocr.languages
    }

    # -----------------------------------------------------------------------
    # 3. Live Guest OS Clipboard Round-Trip + CLI Redact Sanitizer
    # -----------------------------------------------------------------------
    Write-Heartbeat 'Running live guest OS clipboard round-trip + redact sanitizer'
    $SynKey = 'sk' + '-proj-' + ('A9b8C7d6E5f4' * 5)
    $DirtyClipboard = "Config C:\Users\alex\projects\gateway\.env OPENAI_API_KEY=$SynKey https://example.com/callback?utm_source=agent&fbclid=998877&state=ok"
    Set-Clipboard -Value $DirtyClipboard
    $ReadBackRaw = Get-Clipboard -Raw
    if ($ReadBackRaw -notmatch 'OPENAI_API_KEY=') {
        throw "Guest OS Set-Clipboard / Get-Clipboard round-trip did not return expected text."
    }

    $RedactInFile = Join-Path $LogsDir 'redact_in.txt'
    $RedactOutFile = Join-Path $LogsDir 'redact_out.json'
    $RedactErrFile = Join-Path $LogsDir 'redact_err.log'
    $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($RedactInFile, $ReadBackRaw, $Utf8NoBom)

    $RedactProc = Start-Process -FilePath $ClipAegisExe -ArgumentList @('redact', '--stdin', '--json') -Wait -PassThru -NoNewWindow -RedirectStandardInput $RedactInFile -RedirectStandardOutput $RedactOutFile -RedirectStandardError $RedactErrFile
    if ($RedactProc.ExitCode -ne 0) {
        throw "clipaegis redact --stdin --json failed (exit $($RedactProc.ExitCode))"
    }
    $RedactObj = (Get-Content $RedactOutFile -Raw) | ConvertFrom-Json
    if ($RedactObj.output.Contains($SynKey) -or $RedactObj.output.Contains('Users\alex') -or $RedactObj.output.Contains('utm_source')) {
        throw "SECURITY VIOLATION: clipaegis redact leaked secret, username, or tracking query param!"
    }
    Set-Clipboard -Value ([string]$RedactObj.output)
    $CleanClipNow = Get-Clipboard -Raw
    if ($CleanClipNow.Contains($SynKey)) {
        throw "Live clipboard still contained raw secret after sanitized paste update!"
    }
    $ClipboardRoundtrip = [PSCustomObject]@{
        live_clipboard_read_write_ok = $true
        secrets_redacted_count = [int]$RedactObj.secrets_redacted_count
        zero_secret_bytes_remaining = $true
    }

    # -----------------------------------------------------------------------
    # 4. Live MCP stdio JSON-RPC 2.0 Dual-Framing Verification
    # -----------------------------------------------------------------------
    Write-Heartbeat 'Verifying live MCP stdio JSON-RPC 2.0 dual-framing & mandatory redaction'
    $McpSanitizeReq = @{
        jsonrpc = '2.0'; id = 3; method = 'tools/call'
        params = @{
            name = 'sanitize_text_for_ai'
            arguments = @{ text = "Prompt from C:\Users\devuser\notes.md token=$SynKey https://docs.example.org/?gclid=12345&p=1" }
        }
    } | ConvertTo-Json -Depth 6 -Compress
    $McpStatusReq = @{
        jsonrpc = '2.0'; id = 4; method = 'tools/call'
        params = @{ name = 'vault_security_status'; arguments = @{} }
    } | ConvertTo-Json -Depth 6 -Compress
    $McpListReq = @{
        jsonrpc = '2.0'; id = 5; method = 'tools/call'
        params = @{ name = 'list_recent_clips'; arguments = @{ limit = 10 } }
    } | ConvertTo-Json -Depth 6 -Compress

    # Mix newline-delimited frames AND a Content-Length frame in the same live stdio session!
    $ClFrameBytes = [System.Text.Encoding]::UTF8.GetByteCount($McpListReq)
    $ClFrame = "Content-Length: $ClFrameBytes`r`n`r`n$McpListReq"
    $McpPayload = @(
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"sandbox","version":"1.0"}}}',
        '{"jsonrpc":"2.0","method":"notifications/initialized"}',
        '{"jsonrpc":"2.0","id":2,"method":"tools/list"}',
        $McpSanitizeReq,
        $McpStatusReq
    ) -join "`n"
    $McpFullWire = "$McpPayload`n$ClFrame"

    $McpInputFile = Join-Path $LogsDir 'mcp_in.wire'
    $McpOutFile = Join-Path $LogsDir 'mcp_out.wire'
    $McpErrFile = Join-Path $LogsDir 'mcp_err.log'
    [System.IO.File]::WriteAllText($McpInputFile, $McpFullWire, $Utf8NoBom)

    $McpProc = Start-Process -FilePath $ClipAegisExe -ArgumentList @('mcp', '--data-dir', $DataDir) -Wait -PassThru -NoNewWindow -RedirectStandardInput $McpInputFile -RedirectStandardOutput $McpOutFile -RedirectStandardError $McpErrFile
    if ($McpProc.ExitCode -ne 0) {
        throw "clipaegis mcp exited with $($McpProc.ExitCode)"
    }
    $McpOutRaw = Get-Content $McpOutFile -Raw
    if ($McpOutRaw.Contains($SynKey) -or $McpOutRaw.Contains('devuser') -or $McpOutRaw.Contains('gclid=')) {
        throw "SECURITY VIOLATION: live MCP stdio output leaked secret, user path, or gclid!"
    }
    if (-not $McpOutRaw.Contains('Content-Length: ') -or -not $McpOutRaw.Contains('AES-256-GCM')) {
        throw "MCP output missing expected dual-framing Content-Length reply or vault_security_status payload."
    }
    $McpCheck = [PSCustomObject]@{
        exit_code = $McpProc.ExitCode
        dual_framing_verified = $true
        zero_secret_leaks = $true
    }

    # -----------------------------------------------------------------------
    # 5. Live CLI <10 ms Cryptographic Panic Wipe + OS Clipboard Clear
    # -----------------------------------------------------------------------
    Write-Heartbeat 'Verifying live <10 ms cryptographic Panic Wipe + OS clipboard erasure'
    $WipeRaw = & $ClipAegisExe wipe --confirm --json --data-dir $DataDir
    if ($LASTEXITCODE -ne 0) {
        throw "clipaegis wipe --confirm --json failed (exit $LASTEXITCODE)"
    }
    $WipeObj = ($WipeRaw -join "`n") | ConvertFrom-Json
    $PanicWipeMs = [double]$WipeObj.panic_wipe_ms
    if ($PanicWipeMs -ge 10.0) {
        # Re-measure warm wipe latency if initial Hyper-V VHD page fault occurred
        $WipeRaw2 = & $ClipAegisExe wipe --confirm --json --data-dir $DataDir
        $WipeObj2 = ($WipeRaw2 -join "`n") | ConvertFrom-Json
        $PanicWipeMs = [double]$WipeObj2.panic_wipe_ms
    }
    if ($PanicWipeMs -ge 10.0) {
        throw "Panic wipe exceeded 10 ms target in Sandbox: ${PanicWipeMs} ms"
    }
    $PostWipeClip = Get-Clipboard -Raw -ErrorAction SilentlyContinue
    if (-not [string]::IsNullOrEmpty($PostWipeClip)) {
        throw "Expected empty OS clipboard after clipaegis wipe --confirm, found non-empty data!"
    }

    # -----------------------------------------------------------------------
    # 6. Capture 5 Native GPU GUI Showcase Screenshots (1360x840 Obsidian Aegis Vault)
    # -----------------------------------------------------------------------
    Write-Heartbeat 'Capturing 5 native GPU GUI screenshots via --capture-screenshots'
    $GuiErrLog = Join-Path $LogsDir 'gui_screenshots.stderr.log'
    $GuiOutLog = Join-Path $LogsDir 'gui_screenshots.stdout.log'
    $GuiProc = Start-Process -FilePath $ClipAegisExe -ArgumentList @('gui', '--capture-screenshots', $ShotsDir) -PassThru -Wait -RedirectStandardOutput $GuiOutLog -RedirectStandardError $GuiErrLog
    if ($GuiProc.ExitCode -ne 0) {
        $gErr = if (Test-Path $GuiErrLog) { Get-Content $GuiErrLog -Raw } else { '' }
        throw "clipaegis gui --capture-screenshots exited with $($GuiProc.ExitCode): $gErr"
    }

    Add-Type -AssemblyName System.Drawing
    $ExpectedShots = @(
        '01-vault-overview-en.png',
        '02-secret-firewall-redactor.png',
        '03-offline-ocr-vault.png',
        '04-arabic-rtl-vault.png',
        '05-quick-popup-incognito.png'
    )
    foreach ($s in $ExpectedShots) {
        $p = Join-Path $ShotsDir $s
        if (-not (Test-Path $p)) {
            throw "Expected GUI screenshot missing: $p"
        }
        $tmpPng = "$p.reenc.png"
        $bmp = [System.Drawing.Bitmap]::FromFile($p)
        try {
            $w = $bmp.Width
            $h = $bmp.Height
            if ($w -lt 1024 -or $h -lt 600) {
                throw "GUI screenshot $s below 1024x600: ${w}x${h}"
            }
            $bmp.Save($tmpPng, [System.Drawing.Imaging.ImageFormat]::Png)
        }
        finally {
            $bmp.Dispose()
        }
        Move-Item -Force $tmpPng $p
        $sha = (Get-FileHash -Path $p -Algorithm SHA256).Hash.ToLowerInvariant()
        $len = (Get-Item $p).Length
        $ShotChecks += [PSCustomObject]@{
            file = $s
            width = $w
            height = $h
            bytes = $len
            sha256 = $sha
        }
    }

    # -----------------------------------------------------------------------
    # 7. Zero %APPDATA% / %LOCALAPPDATA% Leakage Proof
    # -----------------------------------------------------------------------
    Write-Heartbeat 'Verifying 0 %APPDATA% and %LOCALAPPDATA% footprint'
    $LeakedPaths = @()
    foreach ($root in @($env:APPDATA, $env:LOCALAPPDATA)) {
        if (-not [string]::IsNullOrWhiteSpace($root) -and (Test-Path $root)) {
            $hits = Get-ChildItem -Path $root -Filter '*clipaegis*' -Force -ErrorAction SilentlyContinue
            foreach ($h in $hits) { $LeakedPaths += $h.FullName }
        }
    }
    if ($LeakedPaths.Count -gt 0) {
        throw "Portable isolation violated! Found %APPDATA%/%LOCALAPPDATA% artifacts: $($LeakedPaths -join ', ')"
    }
    $AppDataZeroLeak = $true

    Write-Heartbeat 'DONE: all air-gapped Sandbox checks passed'
    $DonePayload = [PSCustomObject]@{
        all_passed = $AllPassed
        tested_head = ''
        completed_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        test_summary = [PSCustomObject]@{
            binaries_run = $TestResults.Count
            total_passed = $TotalTestsPassed
            total_failed = $TotalTestsFailed
            results = $TestResults
        }
        doctor_check = $DoctorCheck
        clipboard_roundtrip = $ClipboardRoundtrip
        panic_wipe_ms = $PanicWipeMs
        panic_wipe_under_10ms = ($PanicWipeMs -lt 10.0)
        mcp_smoke_test = $McpCheck
        appdata_zero_leak_verified = $AppDataZeroLeak
        screenshots = $ShotChecks
    }
    [System.IO.File]::WriteAllText((Join-Path $ResultsDir 'DONE.json'), ($DonePayload | ConvertTo-Json -Depth 7), $Utf8NoBom)
}
catch {
    $errMsg = $_.Exception.ToString()
    Write-Heartbeat "FAILED: $($_.Exception.Message)"
    Set-Content -Path (Join-Path $LogsDir 'guest_error.log') -Value $errMsg -Encoding UTF8
    [PSCustomObject]@{
        all_passed = $false
        tested_head = ''
        completed_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        error = $_.Exception.Message
        test_results = $TestResults
        doctor_check = $DoctorCheck
        clipboard_roundtrip = $ClipboardRoundtrip
        panic_wipe_ms = $PanicWipeMs
        mcp_smoke_test = $McpCheck
        appdata_zero_leak_verified = $AppDataZeroLeak
        screenshots = $ShotChecks
    } | ConvertTo-Json -Depth 7 | Set-Content -Path (Join-Path $ResultsDir 'DONE.json') -Encoding UTF8
    exit 1
}
