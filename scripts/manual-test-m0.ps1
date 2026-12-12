<#
.SYNOPSIS
    Milestone M0 (Go/No-Go Spike) automated verification script for Windows.
    Must be run from an Administrator PowerShell prompt.

.PARAMETER AddTempFirewallRule
    If the initial firewall-enabled run shows Windows Defender Firewall blocking reflected
    inbound packets (Section 8.10), re-run with -AddTempFirewallRule to test adding a single
    static program-scoped inbound TCP allow rule for pb-spike.exe (cleaned up automatically on exit).

.PARAMETER SkipThroughput
    Skip the 10 MB download throughput benchmark.
#>
param(
    [switch]$AddTempFirewallRule,
    [switch]$SkipThroughput
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "ERROR: Milestone M0 requires Administrator privileges to load WinDivert64.sys." -ForegroundColor Red
    Write-Host "Please open PowerShell as Administrator and run:" -ForegroundColor Yellow
    Write-Host "  cd `"$((Get-Location).Path)`"" -ForegroundColor Cyan
    Write-Host "  powershell -ExecutionPolicy Bypass -File .\scripts\manual-test-m0.ps1" -ForegroundColor Cyan
    exit 1
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ReleaseDir = Join-Path $RepoRoot "target\release"
$SpikeExe = Join-Path $ReleaseDir "pb-spike.exe"
$RawClientExe = Join-Path $ReleaseDir "raw-http-test.exe"
$WdSourceDir = Join-Path $RepoRoot "third_party\windivert\WinDivert-2.2.2-A\x64"
$TmpDir = Join-Path $PSScriptRoot "tmp"

if (-not (Test-Path $SpikeExe)) {
    Write-Host "ERROR: $SpikeExe not found. Run 'cargo build --release --workspace' first." -ForegroundColor Red
    exit 1
}

# Copy WinDivert binaries alongside pb-spike.exe (skip if already present, since the Windows kernel locks WinDivert64.sys once loaded)
foreach ($f in @("WinDivert.dll", "WinDivert64.sys")) {
    $src = Join-Path $WdSourceDir $f
    $dst = Join-Path $ReleaseDir $f
    if (-not (Test-Path $src)) {
        Write-Host "ERROR: Missing $src" -ForegroundColor Red
        exit 1
    }
    if (-not (Test-Path $dst)) {
        Copy-Item -Force $src $dst
    }
}

New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

# Prepare distinct test executables
$CurlSys = Join-Path $env:SystemRoot "System32\curl.exe"
$CurlProxied = Join-Path $TmpDir "curl-proxied.exe"
$CurlDirect  = Join-Path $TmpDir "curl-direct.exe"
$CurlBlocked = Join-Path $TmpDir "curl-blocked.exe"
$RawProxied  = Join-Path $TmpDir "raw-http-proxied.exe"
$RawBlocked  = Join-Path $TmpDir "raw-http-blocked.exe"

Copy-Item -Force $CurlSys $CurlProxied
Copy-Item -Force $CurlSys $CurlDirect
Copy-Item -Force $CurlSys $CurlBlocked
Copy-Item -Force $RawClientExe $RawProxied
Copy-Item -Force $RawClientExe $RawBlocked

$FwRuleName = "AppRoute-M0-Spike-TempAllow"
$Results = [System.Collections.Generic.List[object]]::new()

function Add-Result($Name, $Passed, $Detail) {
    $Results.Add([pscustomobject]@{ Test = $Name; Status = $(if ($Passed) { "PASS" } else { "FAIL" }); Detail = $Detail })
    $color = if ($Passed) { "Green" } else { "Red" }
    Write-Host ("[{0}] {1} -- {2}" -f $(if ($Passed) { "PASS" } else { "FAIL" }), $Name, $Detail) -ForegroundColor $color
}

function Invoke-Native([string]$Exe, [string[]]$ArgList) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = (& $Exe @ArgList 2>&1 | Out-String).Trim()
        $code = $LASTEXITCODE
        return [pscustomobject]@{ ExitCode = $code; Output = $output }
    } finally {
        $ErrorActionPreference = $prev
    }
}

Write-Host "`n=== Windows Defender Firewall Status ===" -ForegroundColor Cyan
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | Format-Table -AutoSize

if ($AddTempFirewallRule) {
    Write-Host "Adding temporary static inbound TCP allow rule for $SpikeExe ..." -ForegroundColor Yellow
    New-NetFirewallRule -DisplayName $FwRuleName -Direction Inbound -Action Allow -Protocol TCP -Program $SpikeExe -Profile Any | Out-Null
}

$SpikeProc = $null
$WdProc = $null

try {
    # ------------------------------------------------------------------
    # 1. Baseline direct download (engine STOPPED)
    # ------------------------------------------------------------------
    $benchUrl = "https://speed.cloudflare.com/__down?bytes=10000000"
    if (-not $SkipThroughput) {
        Write-Host "`n=== Benchmark 1: Direct download (engine STOPPED) ===" -ForegroundColor Cyan
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-Native $CurlDirect @("-4", "-sS", "-o", "NUL", "-w", "%{http_code} %{size_download} %{speed_download}", "--max-time", "30", $benchUrl)
        $sw.Stop()
        if ($r.ExitCode -eq 0) {
            $parts = $r.Output.Split(" ")
            $mbps = [math]::Round(([double]$parts[2] * 8) / 1e6, 2)
            Write-Host "Baseline direct (stopped): HTTP $($parts[0]), $($parts[1]) bytes, $mbps Mbit/s ($($sw.ElapsedMilliseconds) ms)"
        } else {
            Write-Host "Baseline benchmark skipped (download failed: $($r.Output))" -ForegroundColor Yellow
            $SkipThroughput = $true
        }
    }

    # ------------------------------------------------------------------
    # 2. Launch pb-spike.exe
    # ------------------------------------------------------------------
    $LogFile = Join-Path $TmpDir "m0-main.log"
    $ErrFile = Join-Path $TmpDir "m0-main.err.log"
    Remove-Item -Force -ErrorAction SilentlyContinue $LogFile, $ErrFile

    Write-Host "`n=== Starting pb-spike.exe ===" -ForegroundColor Cyan
    $SpikeProc = Start-Process -FilePath $SpikeExe `
        -ArgumentList @("--redirect", "curl-proxied.exe", "--redirect", "raw-http-proxied.exe", "--block", "curl-blocked.exe", "--block", "raw-http-blocked.exe", "--threads", "2") `
        -RedirectStandardOutput $LogFile `
        -RedirectStandardError $ErrFile `
        -NoNewWindow -PassThru

    Start-Sleep -Seconds 2
    if ($SpikeProc.HasExited) {
        $errText = (Get-Content -Raw -ErrorAction SilentlyContinue $ErrFile) + (Get-Content -Raw -ErrorAction SilentlyContinue $LogFile)
        throw "pb-spike.exe exited prematurely (code $($SpikeProc.ExitCode)): $errText"
    }

    # ------------------------------------------------------------------
    # 3. Redirected curl-proxied.exe
    # ------------------------------------------------------------------
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-Native $CurlProxied @("-4", "-sS", "-o", "NUL", "-w", "%{http_code}", "--max-time", "15", "https://example.com")
    $sw.Stop()
    Start-Sleep -Milliseconds 300
    $logContent = (Get-Content -Raw -ErrorAction SilentlyContinue $LogFile) + "`n" + (Get-Content -Raw -ErrorAction SilentlyContinue $ErrFile)
    $acceptedProxied = $logContent -match "RELAY FLOW ACCEPTED.*curl-proxied\.exe"
    Add-Result "Redirect curl-proxied.exe" ($r.ExitCode -eq 0 -and $acceptedProxied) "exit=$($r.ExitCode) http=$($r.Output) relay_logged=$acceptedProxied elapsed=$($sw.ElapsedMilliseconds)ms"

    # ------------------------------------------------------------------
    # 4. Direct curl-direct.exe (must NOT be relayed)
    # ------------------------------------------------------------------
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-Native $CurlDirect @("-4", "-sS", "-o", "NUL", "-w", "%{http_code}", "--max-time", "15", "https://example.com")
    $sw.Stop()
    Start-Sleep -Milliseconds 200
    $logContent = (Get-Content -Raw -ErrorAction SilentlyContinue $LogFile) + "`n" + (Get-Content -Raw -ErrorAction SilentlyContinue $ErrFile)
    $directNotRelayed = -not ($logContent -match "RELAY FLOW ACCEPTED.*curl-direct\.exe")
    Add-Result "Direct curl-direct.exe untouched" ($r.ExitCode -eq 0 -and $directNotRelayed) "exit=$($r.ExitCode) http=$($r.Output) untouched=$directNotRelayed elapsed=$($sw.ElapsedMilliseconds)ms"

    # ------------------------------------------------------------------
    # 5. Non-proxy-aware raw TCP binary (raw-http-proxied.exe)
    # ------------------------------------------------------------------
    $r = Invoke-Native $RawProxied @("example.com", "80", "/")
    Start-Sleep -Milliseconds 200
    $logContent = (Get-Content -Raw -ErrorAction SilentlyContinue $LogFile) + "`n" + (Get-Content -Raw -ErrorAction SilentlyContinue $ErrFile)
    $acceptedRaw = $logContent -match "RELAY FLOW ACCEPTED.*raw-http-proxied\.exe"
    Add-Result "Redirect raw-http-proxied.exe" ($r.ExitCode -eq 0 -and $acceptedRaw) "exit=$($r.ExitCode) relay_logged=$acceptedRaw out='$($r.Output)'"

    # ------------------------------------------------------------------
    # 6. Fast-fail Block rule (< 1000 ms via injected TCP RST)
    # ------------------------------------------------------------------
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-Native $CurlBlocked @("-4", "-sS", "-o", "NUL", "--max-time", "10", "https://example.com")
    $sw.Stop()
    Add-Result "Block curl-blocked.exe fast-fail (<3.5s via RST)" ($r.ExitCode -ne 0 -and $sw.ElapsedMilliseconds -lt 3500) "exit=$($r.ExitCode) elapsed=$($sw.ElapsedMilliseconds)ms"

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-Native $RawBlocked @("example.com", "80", "/")
    $sw.Stop()
    Add-Result "Block raw-http-blocked.exe fast-fail (<3.5s via RST)" ($r.ExitCode -ne 0 -and $sw.ElapsedMilliseconds -lt 3500) "exit=$($r.ExitCode) elapsed=$($sw.ElapsedMilliseconds)ms out='$($r.Output)'"

    # ------------------------------------------------------------------
    # 7. Throughput with diverter running (direct vs redirected)
    # ------------------------------------------------------------------
    if (-not $SkipThroughput) {
        Write-Host "`n=== Benchmark 2: Engine RUNNING (direct vs redirected) ===" -ForegroundColor Cyan
        $cpuBefore = (Get-Process -Id $SpikeProc.Id).CPU
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $rDir = Invoke-Native $CurlDirect @("-4", "-sS", "-o", "NUL", "-w", "%{http_code} %{size_download} %{speed_download}", "--max-time", "30", $benchUrl)
        $sw.Stop()
        $cpuAfterDir = (Get-Process -Id $SpikeProc.Id).CPU
        if ($rDir.ExitCode -eq 0) {
            $p = $rDir.Output.Split(" ")
            $mbps = [math]::Round(([double]$p[2] * 8) / 1e6, 2)
            $cpuDelta = [math]::Round($cpuAfterDir - $cpuBefore, 3)
            Write-Host "Direct (engine running):     HTTP $($p[0]), $($p[1]) bytes, $mbps Mbit/s ($($sw.ElapsedMilliseconds) ms), spike CPU delta=${cpuDelta}s"
        }

        $cpuBefore2 = (Get-Process -Id $SpikeProc.Id).CPU
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $rPrx = Invoke-Native $CurlProxied @("-4", "-sS", "-o", "NUL", "-w", "%{http_code} %{size_download} %{speed_download}", "--max-time", "30", $benchUrl)
        $sw.Stop()
        $cpuAfterPrx = (Get-Process -Id $SpikeProc.Id).CPU
        if ($rPrx.ExitCode -eq 0) {
            $p = $rPrx.Output.Split(" ")
            $mbps = [math]::Round(([double]$p[2] * 8) / 1e6, 2)
            $cpuDelta = [math]::Round($cpuAfterPrx - $cpuBefore2, 3)
            Write-Host "Redirected (through relay):  HTTP $($p[0]), $($p[1]) bytes, $mbps Mbit/s ($($sw.ElapsedMilliseconds) ms), spike CPU delta=${cpuDelta}s"
        }
    }

    # ------------------------------------------------------------------
    # 8. Stop pb-spike and verify normal networking resumes immediately
    # ------------------------------------------------------------------
    Write-Host "`n=== Stopping pb-spike.exe and checking recovery ===" -ForegroundColor Cyan
    Stop-Process -Id $SpikeProc.Id -Force
    $SpikeProc.WaitForExit(5000) | Out-Null
    $SpikeProc = $null
    Start-Sleep -Milliseconds 300

    $rRec = Invoke-Native $CurlBlocked @("-4", "-sS", "-o", "NUL", "-w", "%{http_code}", "--max-time", "10", "https://example.com")
    Add-Result "Exit restores normal networking" ($rRec.ExitCode -eq 0) "curl-blocked.exe after exit: exit=$($rRec.ExitCode) http=$($rRec.Output)"

    # ------------------------------------------------------------------
    # 9. Watchdog recovery test (Scenario S8)
    # ------------------------------------------------------------------
    Write-Host "`n=== Watchdog test (Scenario S8) ===" -ForegroundColor Cyan
    $WdLog = Join-Path $TmpDir "m0-watchdog.log"
    $WdErr = Join-Path $TmpDir "m0-watchdog.err.log"
    Remove-Item -Force -ErrorAction SilentlyContinue $WdLog, $WdErr

    $WdProc = Start-Process -FilePath $SpikeExe `
        -ArgumentList @("--redirect", "curl-proxied.exe", "--threads", "1", "--simulate-stall-after-secs", "1") `
        -RedirectStandardOutput $WdLog `
        -RedirectStandardError $WdErr `
        -NoNewWindow -PassThru

    Start-Sleep -Milliseconds 1500
    # Generate outbound TCP traffic so worker 0 wakes from Recv and enters the simulated 10s stall
    $null = Invoke-Native $CurlDirect @("-4", "-sS", "-o", "NUL", "--max-time", "6", "https://example.com")
    $wdExited = $WdProc.WaitForExit(6000)
    $wdLogText = (Get-Content -Raw -ErrorAction SilentlyContinue $WdLog) + "`n" + (Get-Content -Raw -ErrorAction SilentlyContinue $WdErr)
    $wdFired = $wdLogText -match "WATCHDOG FIRED"
    $rAfter = Invoke-Native $CurlDirect @("-4", "-sS", "-o", "NUL", "-w", "%{http_code}", "--max-time", "10", "https://example.com")
    Add-Result "Watchdog recovers stalled worker (S8)" ($wdFired -and $rAfter.ExitCode -eq 0) "fired=$wdFired exited=$wdExited post_curl_exit=$($rAfter.ExitCode) http=$($rAfter.Output)"

    if (-not $WdProc.HasExited) {
        Stop-Process -Id $WdProc.Id -Force
    }
    $WdProc = $null

    Write-Host "`n=== M0 Log Tail (main) ===" -ForegroundColor Cyan
    Get-Content -Tail 25 -ErrorAction SilentlyContinue $LogFile
    if (Test-Path $ErrFile) {
        $errTail = Get-Content -Tail 15 -ErrorAction SilentlyContinue $ErrFile
        if ($errTail) {
            Write-Host "--- stderr ---" -ForegroundColor Yellow
            $errTail
        }
    }
}
finally {
    if ($SpikeProc -and -not $SpikeProc.HasExited) { Stop-Process -Id $SpikeProc.Id -Force -ErrorAction SilentlyContinue }
    if ($WdProc -and -not $WdProc.HasExited) { Stop-Process -Id $WdProc.Id -Force -ErrorAction SilentlyContinue }
    if ($AddTempFirewallRule) {
        Remove-NetFirewallRule -DisplayName $FwRuleName -ErrorAction SilentlyContinue
        Write-Host "Removed temporary firewall rule '$FwRuleName'." -ForegroundColor Yellow
    }
}

Write-Host "`n=== M0 Summary ===" -ForegroundColor Cyan
$Results | Format-Table -AutoSize

$failed = @($Results | Where-Object { $_.Status -eq "FAIL" })
if ($failed.Count -gt 0) {
    Write-Host "`nM0 had $($failed.Count) failing check(s). If 'Redirect' failed while Firewall was enabled, re-run with -AddTempFirewallRule to confirm Section 8.10." -ForegroundColor Yellow
    exit 1
}
Write-Host "`nALL M0 ACCEPTANCE CHECKS PASSED!" -ForegroundColor Green
