<#
.SYNOPSIS
    Milestone M2 full integration test suite for Windows (Scenarios S1 through S8).
    Must be run from an Administrator PowerShell prompt.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "ERROR: Milestone M2 integration tests require Administrator privileges." -ForegroundColor Red
    exit 1
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ReleaseDir = Join-Path $RepoRoot "target\release"
$CliExe = Join-Path $ReleaseDir "pb-cli.exe"
$RawClientExe = Join-Path $ReleaseDir "raw-http-test.exe"
$WdSourceDir = Join-Path $RepoRoot "third_party\windivert\WinDivert-2.2.2-A\x64"
$TmpDir = Join-Path $PSScriptRoot "tmp\m2"

if (-not (Test-Path $CliExe)) {
    throw "Missing $CliExe. Run 'cargo build --release -p pb-cli -p pb-spike' first."
}

foreach ($f in @("WinDivert.dll", "WinDivert64.sys")) {
    $src = Join-Path $WdSourceDir $f
    $dst = Join-Path $ReleaseDir $f
    if (-not (Test-Path $dst)) {
        Copy-Item -Force $src $dst
    }
}

New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

$CurlSys = Join-Path $env:SystemRoot "System32\curl.exe"
$CmdSys  = Join-Path $env:SystemRoot "System32\cmd.exe"

$CurlAppA     = Join-Path $TmpDir "curl-app-a.exe"
$CurlAppB     = Join-Path $TmpDir "curl-app-b.exe"
$CurlAppC     = Join-Path $TmpDir "curl-app-c.exe"
$CurlAppD     = Join-Path $TmpDir "curl-app-d.exe"
$CurlUnmatch  = Join-Path $TmpDir "curl-unmatched.exe"
$CurlDeadPrx  = Join-Path $TmpDir "curl-dead-proxy.exe"
$CurlOrphan   = Join-Path $TmpDir "curl-orphan-child.exe"
$RawAppA      = Join-Path $TmpDir "raw-http-app-a.exe"
$ParentLaunch = Join-Path $TmpDir "parent-launcher.exe"
$MockSocksExe = Join-Path $TmpDir "mock-socks-loop.exe"

foreach ($dst in @($CurlAppA, $CurlAppB, $CurlAppC, $CurlAppD, $CurlUnmatch, $CurlDeadPrx, $CurlOrphan)) {
    Copy-Item -Force $CurlSys $dst
}
Copy-Item -Force $RawClientExe $RawAppA
Copy-Item -Force $CmdSys $ParentLaunch
Copy-Item -Force $CliExe $MockSocksExe

$Results = [System.Collections.Generic.List[object]]::new()
function Add-Result($Name, $Passed, $Detail) {
    $Results.Add([pscustomobject]@{ Scenario = $Name; Status = $(if ($Passed) { "PASS" } else { "FAIL" }); Detail = $Detail })
    $color = if ($Passed) { "Green" } else { "Red" }
    Write-Host ("[{0}] {1} -- {2}" -f $(if ($Passed) { "PASS" } else { "FAIL" }), $Name, $Detail) -ForegroundColor $color
}

function Invoke-Native([string]$Exe, [string[]]$ArgList) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = (& $Exe @ArgList 2>&1 | Out-String).Trim()
        return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $output }
    } finally {
        $ErrorActionPreference = $prev
    }
}

$FwRuleName = "AppRoute-M2-Test-TempAllow"
Write-Host "`n=== Firewall Status (all profiles stay ENABLED) ===" -ForegroundColor Cyan
Get-NetFirewallProfile | Select-Object Name, Enabled | Format-Table -AutoSize
New-NetFirewallRule -DisplayName $FwRuleName -Direction Inbound -Action Allow -Protocol TCP -Program $CliExe -Profile Any | Out-Null

# Stable UUIDs for test config
$IdProxy1 = "11111111-1111-4111-8111-111111111111"
$IdProxy2 = "22222222-2222-4222-8222-222222222222"
$IdProxy3 = "33333333-3333-4333-8333-333333333333"

function Write-TestConfig([string]$Path, [string]$AppATargetProxyId) {
    $cfg = @{
        version = 1
        proxies = @(
            @{ id = $IdProxy1; name = "MockSOCKS5"; kind = "socks5"; host = "127.0.0.1"; port = 19999 },
            @{ id = $IdProxy2; name = "MockHTTP";   kind = "http";   host = "127.0.0.1"; port = 19998 },
            @{ id = $IdProxy3; name = "DeadProxy";  kind = "socks5"; host = "127.0.0.1"; port = 19991 }
        )
        apps = @(
            @{ id = "aaaa0001-0000-4000-8000-000000000001"; exe_path = $CurlAppA;     display_name = "AppA";        include_children = $true;  target = @{ type = "proxy"; proxy_id = $AppATargetProxyId } },
            @{ id = "aaaa0002-0000-4000-8000-000000000002"; exe_path = $RawAppA;      display_name = "RawAppA";     include_children = $false; target = @{ type = "proxy"; proxy_id = $IdProxy1 } },
            @{ id = "aaaa0003-0000-4000-8000-000000000003"; exe_path = $ParentLaunch; display_name = "ParentChild"; include_children = $true;  target = @{ type = "proxy"; proxy_id = $IdProxy1 } },
            @{ id = "aaaa0004-0000-4000-8000-000000000004"; exe_path = $CurlAppB;     display_name = "AppB";        include_children = $false; target = @{ type = "proxy"; proxy_id = $IdProxy2 } },
            @{ id = "aaaa0005-0000-4000-8000-000000000005"; exe_path = $CurlAppC;     display_name = "AppC";        include_children = $false; target = @{ type = "direct" } },
            @{ id = "aaaa0006-0000-4000-8000-000000000006"; exe_path = $CurlAppD;     display_name = "AppD";        include_children = $false; target = @{ type = "block" } },
            @{ id = "aaaa0007-0000-4000-8000-000000000007"; exe_path = $CurlDeadPrx;  display_name = "DeadApp";     include_children = $false; target = @{ type = "proxy"; proxy_id = $IdProxy3 } },
            # S6 Loop guard test: the local SOCKS5 proxy binary itself is configured to use Proxy1!
            @{ id = "aaaa0008-0000-4000-8000-000000000008"; exe_path = $MockSocksExe; display_name = "LoopProxy";   include_children = $false; target = @{ type = "proxy"; proxy_id = $IdProxy1 } }
        )
        settings = @{
            proxy_lan = $false
            block_quic_for_proxied = $true
            ipv6_policy_for_proxied = "redirect"
            domain_mode = "auto"
            fail_closed = $true
        }
    }
    $json = $cfg | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($Path, $json, [System.Text.UTF8Encoding]::new($false))
}

$CfgPath = Join-Path $TmpDir "m2-config.json"
Write-TestConfig $CfgPath $IdProxy1

$SocksLog  = Join-Path $TmpDir "socks1.log"
$HttpLog   = Join-Path $TmpDir "http2.log"
$EngineLog = Join-Path $TmpDir "engine.log"
$EngineErr = Join-Path $TmpDir "engine.err.log"
$WdLog     = Join-Path $TmpDir "watchdog.log"
$WdErr     = Join-Path $TmpDir "watchdog.err.log"
Remove-Item -Force -ErrorAction SilentlyContinue $SocksLog, $HttpLog, $EngineLog, $EngineErr, $WdLog, $WdErr

$SocksProc = $null
$HttpProc = $null
$EngineProc = $null
$WdProc = $null

try {
    Write-Host "Starting mock SOCKS5 (127.0.0.1:19999) and mock HTTP CONNECT (127.0.0.1:19998)..." -ForegroundColor Cyan
    $SocksProc = Start-Process -FilePath $MockSocksExe -ArgumentList @("mock-socks5", "--bind", "127.0.0.1:19999") -RedirectStandardOutput $SocksLog -NoNewWindow -PassThru
    $HttpProc  = Start-Process -FilePath $CliExe       -ArgumentList @("mock-http",   "--bind", "127.0.0.1:19998") -RedirectStandardOutput $HttpLog  -NoNewWindow -PassThru
    Start-Sleep -Seconds 1

    Write-Host "Starting AppRoute engine (pb-cli run --config m2-config.json)..." -ForegroundColor Cyan
    $EngineProc = Start-Process -FilePath $CliExe -ArgumentList @("run", "--config", "`"$CfgPath`"", "--threads", "2") -RedirectStandardOutput $EngineLog -RedirectStandardError $EngineErr -NoNewWindow -PassThru
    Start-Sleep -Seconds 2
    if ($EngineProc.HasExited) {
        $txt = (Get-Content -Raw -ErrorAction SilentlyContinue $EngineLog) + "`n" + (Get-Content -Raw -ErrorAction SilentlyContinue $EngineErr)
        throw "pb-cli run exited prematurely: $txt"
    }

    # --- S1: SOCKS5 + SNI domain forwarding ---
    $r1 = Invoke-Native $CurlAppA @("-4", "-sS", "-o", "NUL", "-w", "%{http_code}", "--max-time", "15", "https://example.com")
    Start-Sleep -Milliseconds 300
    $socksTxt = Get-Content -Raw -ErrorAction SilentlyContinue $SocksLog
    $sniSeen = $socksTxt -match "MOCK SOCKS5 CONNECT target=example\.com port=443"
    Add-Result "S1: SOCKS5 + TLS SNI domain forwarding" ($r1.ExitCode -eq 0 -and $sniSeen) "exit=$($r1.ExitCode) http=$($r1.Output) sni_logged=$sniSeen"

    # --- S1: Non-proxy-aware runtime + HTTP Host sniffing ---
    $rRaw = Invoke-Native $RawAppA @("example.com", "80", "/")
    Start-Sleep -Milliseconds 300
    $socksTxt = Get-Content -Raw -ErrorAction SilentlyContinue $SocksLog
    $httpHostSeen = $socksTxt -match "MOCK SOCKS5 CONNECT target=example\.com port=80"
    Add-Result "S1: Non-proxy-aware binary + HTTP Host sniff" ($rRaw.ExitCode -eq 0 -and $httpHostSeen) "exit=$($rRaw.ExitCode) host_logged=$httpHostSeen"

    # --- S1: Unmatched app untouched ---
    $countBefore = ([regex]::Matches((Get-Content -Raw -ErrorAction SilentlyContinue $SocksLog), "MOCK SOCKS5 CONNECT")).Count
    $rUn = Invoke-Native $CurlUnmatch @("-4", "-sS", "-o", "NUL", "-w", "%{http_code}", "--max-time", "15", "https://example.com")
    Start-Sleep -Milliseconds 200
    $countAfter = ([regex]::Matches((Get-Content -Raw -ErrorAction SilentlyContinue $SocksLog), "MOCK SOCKS5 CONNECT")).Count
    Add-Result "S1: Unmatched app stays Direct" ($rUn.ExitCode -eq 0 -and $countBefore -eq $countAfter) "exit=$($rUn.ExitCode) http=$($rUn.Output) proxy_hits_delta=$($countAfter - $countBefore)"

    # --- S1 (Orphaned child): parent exits before child connects ---
    $orphanOutFile = Join-Path $TmpDir "orphan-body.html"
    Remove-Item -Force -ErrorAction SilentlyContinue $orphanOutFile
    $countBeforeOrphan = ([regex]::Matches((Get-Content -Raw -ErrorAction SilentlyContinue $SocksLog), "MOCK SOCKS5 CONNECT")).Count
    # parent-launcher.exe (copy of cmd.exe) runs briefly (so Windows ETW flushes ProcessStart),
    # spawns curl-orphan-child.exe detached, and exits BEFORE the child makes its HTTPS connection!
    $cmdLine = "/c ping -n 2 127.0.0.1 > NUL && start `"`" /b `"$CurlOrphan`" -4 -sS -o `"$orphanOutFile`" --max-time 15 https://example.com"
    $parentProc = Start-Process -FilePath $ParentLaunch -ArgumentList $cmdLine -NoNewWindow -PassThru
    $parentProc.WaitForExit(5000) | Out-Null
    # Wait up to 8s for detached child to finish downloading into orphan-body.html
    for ($i = 0; $i -lt 40; $i++) {
        if ((Test-Path $orphanOutFile) -and (Get-Item $orphanOutFile).Length -gt 100) { break }
        Start-Sleep -Milliseconds 200
    }
    Start-Sleep -Milliseconds 300
    $orphanBytes = if (Test-Path $orphanOutFile) { (Get-Item $orphanOutFile).Length } else { 0 }
    $countAfterOrphan = ([regex]::Matches((Get-Content -Raw -ErrorAction SilentlyContinue $SocksLog), "MOCK SOCKS5 CONNECT")).Count
    Add-Result "S1: Orphaned child inherits parent rule" ($orphanBytes -gt 100 -and $countAfterOrphan -gt $countBeforeOrphan) "child_bytes=$orphanBytes socks_hits_delta=$($countAfterOrphan - $countBeforeOrphan)"

    # --- S6: Loop guard (mock-socks-loop.exe was in apps->Proxy1 yet stayed Direct + warned) ---
    $engTxt = (Get-Content -Raw -ErrorAction SilentlyContinue $EngineLog) + "`n" + (Get-Content -Raw -ErrorAction SilentlyContinue $EngineErr)
    $loopWarned = $engTxt -match "Loop guard:"
    Add-Result "S6: Loop guard prevents local proxy loop" ($r1.ExitCode -eq 0 -and $loopWarned) "proxy_worked=$($r1.ExitCode -eq 0) warning_emitted=$loopWarned"

    # --- S2: Multi-proxy simultaneously (AppB -> HTTP CONNECT Proxy 2, AppC -> Direct, AppD -> Block) ---
    $rB = Invoke-Native $CurlAppB @("-4", "-sS", "-o", "NUL", "-w", "%{http_code}", "--max-time", "15", "https://example.com")
    Start-Sleep -Milliseconds 300
    $httpTxt = Get-Content -Raw -ErrorAction SilentlyContinue $HttpLog
    $httpProxyHit = $httpTxt -match "MOCK HTTP CONNECT target=example\.com port=443"
    $rC = Invoke-Native $CurlAppC @("-4", "-sS", "-o", "NUL", "-w", "%{http_code}", "--max-time", "15", "https://example.com")
    Add-Result "S2: Multi-proxy (HTTP CONNECT + Direct)" ($rB.ExitCode -eq 0 -and $httpProxyHit -and $rC.ExitCode -eq 0) "appB_http=$($rB.Output) http2_logged=$httpProxyHit appC_direct=$($rC.Output)"

    # --- S7: Block fast-fail via RST (< 3.5s on Windows) ---
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $rD = Invoke-Native $CurlAppD @("-4", "-sS", "-o", "NUL", "--max-time", "10", "https://example.com")
    $sw.Stop()
    Add-Result "S7: Block rule fast-fail via RST" ($rD.ExitCode -ne 0 -and $sw.ElapsedMilliseconds -lt 3500) "exit=$($rD.ExitCode) elapsed=$($sw.ElapsedMilliseconds)ms"

    # --- S4: Fail-closed when proxy is dead ---
    $rDead = Invoke-Native $CurlDeadPrx @("-4", "-sS", "-o", "NUL", "--max-time", "8", "https://example.com")
    Add-Result "S4: Dead proxy fails closed (no direct fallback)" ($rDead.ExitCode -ne 0) "exit=$($rDead.ExitCode)"

    # --- S3: Hot reload switches AppA from Proxy1 (SOCKS5) to Proxy2 (HTTP CONNECT) ---
    $httpCountBefore = ([regex]::Matches((Get-Content -Raw -ErrorAction SilentlyContinue $HttpLog), "MOCK HTTP CONNECT")).Count
    Start-Sleep -Milliseconds 1100  # Ensure NTFS mtime advances cleanly
    Write-TestConfig $CfgPath $IdProxy2
    Start-Sleep -Milliseconds 1200
    $rHot = Invoke-Native $CurlAppA @("-4", "-sS", "-o", "NUL", "-w", "%{http_code}", "--max-time", "15", "https://example.com")
    Start-Sleep -Milliseconds 300
    $httpCountAfter = ([regex]::Matches((Get-Content -Raw -ErrorAction SilentlyContinue $HttpLog), "MOCK HTTP CONNECT")).Count
    $engTxt2 = (Get-Content -Raw -ErrorAction SilentlyContinue $EngineLog) + "`n" + (Get-Content -Raw -ErrorAction SilentlyContinue $EngineErr)
    $hotLogged = $engTxt2 -match "CONFIG HOT-RELOADED"
    Add-Result "S3: Live hot-reload switches proxy" ($rHot.ExitCode -eq 0 -and $hotLogged -and $httpCountAfter -gt $httpCountBefore) "http=$($rHot.Output) reloaded=$hotLogged http2_delta=$($httpCountAfter - $httpCountBefore)"

    # --- S5: Abrupt kill restores normal networking immediately ---
    Stop-Process -Id $EngineProc.Id -Force
    $EngineProc.WaitForExit(5000) | Out-Null
    $EngineProc = $null
    Start-Sleep -Milliseconds 300
    $rS5 = Invoke-Native $CurlAppD @("-4", "-sS", "-o", "NUL", "-w", "%{http_code}", "--max-time", "10", "https://example.com")
    Add-Result "S5: Abrupt kill restores normal networking" ($rS5.ExitCode -eq 0) "previously_blocked_app_http=$($rS5.Output)"

    # --- S8: Watchdog recovers stalled worker ---
    $WdProc = Start-Process -FilePath $CliExe -ArgumentList @("run", "--config", "`"$CfgPath`"", "--threads", "1", "--simulate-stall-after-secs", "1") -RedirectStandardOutput $WdLog -RedirectStandardError $WdErr -NoNewWindow -PassThru
    Start-Sleep -Milliseconds 1500
    $null = Invoke-Native $CurlUnmatch @("-4", "-sS", "-o", "NUL", "--max-time", "6", "https://example.com")
    $wdExited = $WdProc.WaitForExit(6000)
    $wdTxt = (Get-Content -Raw -ErrorAction SilentlyContinue $WdLog) + "`n" + (Get-Content -Raw -ErrorAction SilentlyContinue $WdErr)
    $wdFired = $wdTxt -match "WATCHDOG FIRED|Watchdog fired"
    $rS8 = Invoke-Native $CurlUnmatch @("-4", "-sS", "-o", "NUL", "-w", "%{http_code}", "--max-time", "10", "https://example.com")
    Add-Result "S8: Watchdog recovers stalled packet loop" ($wdFired -and $rS8.ExitCode -eq 0) "fired=$wdFired exited=$wdExited post_http=$($rS8.Output)"
    if (-not $WdProc.HasExited) { Stop-Process -Id $WdProc.Id -Force }
    $WdProc = $null
}
finally {
    foreach ($p in @($EngineProc, $WdProc, $SocksProc, $HttpProc)) {
        if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    }
    Remove-NetFirewallRule -DisplayName $FwRuleName -ErrorAction SilentlyContinue
}

Write-Host "`n=== Milestone M2 Summary (Scenarios S1-S8) ===" -ForegroundColor Cyan
$Results | Format-Table -AutoSize

$failed = @($Results | Where-Object { $_.Status -eq "FAIL" })
if ($failed.Count -gt 0) {
    Write-Host "`n--- Engine Log Tail ---" -ForegroundColor Yellow
    Get-Content -Tail 40 -ErrorAction SilentlyContinue $EngineLog
    Write-Host "`n--- SOCKS5 Log ---" -ForegroundColor Yellow
    Get-Content -Tail 15 -ErrorAction SilentlyContinue $SocksLog
    Write-Host "`n--- HTTP Proxy Log ---" -ForegroundColor Yellow
    Get-Content -Tail 15 -ErrorAction SilentlyContinue $HttpLog
    Write-Host "M2 had $($failed.Count) failing check(s)." -ForegroundColor Red
    exit 1
}
Write-Host "`nALL MILESTONE M2 SCENARIOS (S1-S8) PASSED!" -ForegroundColor Green
