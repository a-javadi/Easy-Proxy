<#
.SYNOPSIS
    Stages WinDivert 2.2.2 binaries, builds the React frontend, and packages the
    Easy-Proxy Windows NSIS installer via Tauri v2.

.DESCRIPTION
    PowerShell 5.1 compatible script that:
      1. Validates `app/src-tauri/tauri.conf.json`, `app/src-tauri/tauri.bundle.conf.json`,
         and `app/src-tauri/nsis/hooks.nsh`.
      2. Stages unmodified signed `WinDivert.dll`, `WinDivert64.sys`, and `LICENSE`
         (as `WinDivert-LICENSE.txt`) into `target/windivert-staging/`.
      3. Installs `app/ui` npm dependencies if `node_modules` is absent and runs
         `npm run build` (unless `-DryRun` / `-CheckOnly` is specified).
      4. Invokes the Tauri v2 CLI (`tauri build --bundles nsis --config ...`) to produce
         the per-machine NSIS installer (`Easy-Proxy_<version>_x64-setup.exe`).
      5. Verifies the generated `.exe` installer exists and reports its path and size.

.PARAMETER DryRun
    (Alias: -CheckOnly) Validates configuration JSON, NSIS hooks, WinDivert staging,
    and runs `cargo check -p approute-app` with `TAURI_CONFIG` merged, without running
    a full release build or makensis bundle.

.PARAMETER WinDivertDir
    Optional path to the extracted WinDivert 2.2.2 directory (either the root
    `WinDivert-2.2.2-A` folder or its `x64` subfolder). Defaults to
    `<RepoRoot>\third_party\windivert\WinDivert-2.2.2-A`.

.PARAMETER SkipFrontendInstall
    Skip automatic `npm ci` when `app\ui\node_modules` is not present.

.PARAMETER IgnoreVersionMismatches
    Pass `--ignore-version-mismatches` to Tauri CLI if `@tauri-apps/api` and `tauri`
    minor versions differ.

.PARAMETER Sign
    Sign the built NSIS installer with Minisign (`tauri signer sign`) and generate
    `<installer>.sig`, `latest.json`, and `SHA256SUMS.txt` alongside the installer.
    Signing is also enabled automatically when `TAURI_SIGNING_PRIVATE_KEY` or
    `TAURI_SIGNING_PRIVATE_KEY_PATH` is set (or `-SigningKeyPath` is passed).

.PARAMETER SigningKeyPath
    Optional path to the Minisign private key file. Defaults to
    `$env:TAURI_SIGNING_PRIVATE_KEY_PATH` or `%USERPROFILE%\.easy-proxy\updater.key`
    when `-Sign` is specified without `TAURI_SIGNING_PRIVATE_KEY`.

.PARAMETER ReleaseTag
    GitHub release tag used in `latest.json` download URLs (defaults to `v<version>`).

.PARAMETER ReleaseNotes
    Optional release notes text embedded in `latest.json`.

.PARAMETER GithubRepo
    GitHub `<owner>/<repo>` used in `latest.json` download URLs (default: `a-javadi/Easy-Proxy`).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\build-installer.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\build-installer.ps1 -Sign -ReleaseNotes "Bug fixes"

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\build-installer.ps1 -DryRun
#>
[CmdletBinding()]
param(
    [Alias("CheckOnly")]
    [switch]$DryRun,

    [string]$WinDivertDir = "",

    [switch]$SkipFrontendInstall,

    [switch]$IgnoreVersionMismatches,

    [switch]$Sign,

    [string]$SigningKeyPath = "",

    [string]$ReleaseTag = "",

    [string]$ReleaseNotes = "",

    [string]$GithubRepo = "a-javadi/Easy-Proxy"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Step([string]$Message) {
    Write-Host "`n==> $Message" -ForegroundColor Cyan
}

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$WorkingDirectory,
        [Parameter(Mandatory = $true)][string]$Description
    )

    Push-Location -LiteralPath $WorkingDirectory
    try {
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & $FilePath @Arguments
            $exitCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevPref
        }
        if ($exitCode -ne 0) {
            throw "$Description failed with exit code $exitCode."
        }
    } finally {
        Pop-Location
    }
}

function Resolve-CargoTargetDirectory([string]$RepoRoot) {
    $cargoCmd = Get-Command "cargo" -ErrorAction SilentlyContinue
    if ($null -eq $cargoCmd) {
        return (Join-Path $RepoRoot "target")
    }

    Push-Location -LiteralPath $RepoRoot
    try {
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $metaJson = & $cargoCmd.Source "metadata" "--no-deps" "--format-version" "1" 2>$null
            $rc = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevPref
        }
        if ($rc -eq 0 -and -not [string]::IsNullOrWhiteSpace($metaJson)) {
            $meta = ($metaJson | Out-String) | ConvertFrom-Json
            if ($null -ne $meta.target_directory -and -not [string]::IsNullOrWhiteSpace($meta.target_directory)) {
                return [string]$meta.target_directory
            }
        }
    } finally {
        Pop-Location
    }

    return (Join-Path $RepoRoot "target")
}

function Test-FileLocked([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        return $false
    }
    try {
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        $stream.Dispose()
        return $false
    } catch {
        return $true
    }
}

$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$AppDir = Join-Path $RepoRoot "app"
$SrcTauriDir = Join-Path $AppDir "src-tauri"
$UiDir = Join-Path $AppDir "ui"
$TauriConfPath = Join-Path $SrcTauriDir "tauri.conf.json"
$BundleConfPath = Join-Path $SrcTauriDir "tauri.bundle.conf.json"
$HooksNshPath = Join-Path $SrcTauriDir "nsis\hooks.nsh"
$StagingDir = Join-Path $RepoRoot "target\windivert-staging"

Write-Step "Validating Tauri configuration and NSIS hooks"

foreach ($requiredPath in @($TauriConfPath, $BundleConfPath, $HooksNshPath)) {
    if (-not (Test-Path -LiteralPath $requiredPath)) {
        throw "Required file missing: $requiredPath"
    }
}

$tauriConf = (Get-Content -LiteralPath $TauriConfPath -Raw -Encoding UTF8) | ConvertFrom-Json
$bundleConf = (Get-Content -LiteralPath $BundleConfPath -Raw -Encoding UTF8) | ConvertFrom-Json

if ($tauriConf.productName -ne "Easy-Proxy") {
    throw "Expected productName 'Easy-Proxy' in $TauriConfPath, found '$($tauriConf.productName)'."
}
if ($tauriConf.mainBinaryName -ne "Easy-Proxy") {
    throw "Expected mainBinaryName 'Easy-Proxy' in $TauriConfPath, found '$($tauriConf.mainBinaryName)'."
}
if (-not $tauriConf.bundle.active) {
    throw "bundle.active must be true in $TauriConfPath."
}
if (@($tauriConf.bundle.targets) -notcontains "nsis") {
    throw "bundle.targets must include 'nsis' in $TauriConfPath."
}
if ($tauriConf.bundle.windows.nsis.installMode -ne "perMachine") {
    throw "bundle.windows.nsis.installMode must be 'perMachine' in $TauriConfPath."
}
if ([string]::IsNullOrWhiteSpace($tauriConf.app.security.csp) -or ($tauriConf.app.security.csp -notmatch "default-src 'self'")) {
    throw "app.security.csp must remain strict in $TauriConfPath."
}

$hooksRel = [string]$tauriConf.bundle.windows.nsis.installerHooks
if ([string]::IsNullOrWhiteSpace($hooksRel)) {
    throw "bundle.windows.nsis.installerHooks is not configured in $TauriConfPath."
}
$resolvedHooks = (Resolve-Path -LiteralPath (Join-Path $SrcTauriDir $hooksRel)).Path
if ($resolvedHooks -ne $HooksNshPath) {
    throw "installerHooks '$hooksRel' resolved to '$resolvedHooks', expected '$HooksNshPath'."
}

$hooksText = Get-Content -LiteralPath $HooksNshPath -Raw -Encoding UTF8
foreach ($token in @("NSIS_HOOK_PREINSTALL", "NSIS_HOOK_POSTINSTALL", "NSIS_HOOK_PREUNINSTALL", "NSIS_HOOK_POSTUNINSTALL", "nsExec::ExecToLog", "IfSilent", "Easy-Proxy Local Relay", "EasyProxyService", "AllowedUserSid", "sc.exe", "schtasks.exe")) {
    if ($hooksText -notmatch [regex]::Escape($token)) {
        throw "Expected '$token' inside $HooksNshPath."
    }
}
if ($hooksText -match [regex]::Escape('binPath= "$\"')) {
    throw "Invalid sc.exe quoting in ${HooksNshPath}: use backslash-quote inside single quotes so CommandLineToArgvW keeps spaces in Program Files intact."
}
if ($hooksText -notmatch [regex]::Escape('binPath= "\"')) {
    throw "Expected properly escaped sc.exe binPath quoting inside $HooksNshPath."
}

$resourceProps = @($bundleConf.bundle.resources.PSObject.Properties | ForEach-Object { $_.Name })
if ($resourceProps.Count -lt 3 -or (@($resourceProps | Where-Object { $_ -match "easy-proxy-service\.exe" }).Count -eq 0)) {
    throw "Expected WinDivert and easy-proxy-service.exe resource mappings in $BundleConfPath."
}

Write-Host "  Config OK: $($tauriConf.productName) v$($tauriConf.version) (binary: $($tauriConf.mainBinaryName).exe)"
Write-Host "  NSIS hooks OK: $HooksNshPath"

Write-Step "Checking toolchain"

$RequiredTools = @("cargo", "rustc", "node", "npm", "npx")
$ToolPaths = @{}
foreach ($tool in $RequiredTools) {
    $found = Get-Command $tool -ErrorAction SilentlyContinue
    if ($null -eq $found) {
        throw "Required tool '$tool' was not found on PATH."
    }
    $ToolPaths[$tool] = $found.Source
    Write-Host ("  {0,-6} => {1}" -f $tool, $found.Source)
}

Write-Step "Staging WinDivert 2.2.2 binaries"

if ([string]::IsNullOrWhiteSpace($WinDivertDir)) {
    $WinDivertBase = Join-Path $RepoRoot "third_party\windivert\WinDivert-2.2.2-A"
} else {
    $WinDivertBase = $WinDivertDir
}

if (-not (Test-Path -LiteralPath $WinDivertBase)) {
    throw @"
WinDivert 2.2.2 directory not found at: $WinDivertBase
Download the official signed WinDivert 2.2.2-A release and extract it to:
  $(Join-Path $RepoRoot 'third_party\windivert\WinDivert-2.2.2-A')
or pass -WinDivertDir <path>. See docs\THIRD_PARTY.md for details.
"@
}

$WinDivertBaseResolved = (Resolve-Path -LiteralPath $WinDivertBase).Path
if ((Test-Path -LiteralPath (Join-Path $WinDivertBaseResolved "WinDivert.dll")) -and (Test-Path -LiteralPath (Join-Path $WinDivertBaseResolved "WinDivert64.sys"))) {
    $WinDivertX64Dir = $WinDivertBaseResolved
    $WinDivertLicensePath = Join-Path (Split-Path -Parent $WinDivertBaseResolved) "LICENSE"
} else {
    $WinDivertX64Dir = Join-Path $WinDivertBaseResolved "x64"
    $WinDivertLicensePath = Join-Path $WinDivertBaseResolved "LICENSE"
}

$SourceDll = Join-Path $WinDivertX64Dir "WinDivert.dll"
$SourceSys = Join-Path $WinDivertX64Dir "WinDivert64.sys"

foreach ($f in @($SourceDll, $SourceSys, $WinDivertLicensePath)) {
    if (-not (Test-Path -LiteralPath $f)) {
        throw "Missing required WinDivert file: $f"
    }
}

New-Item -ItemType Directory -Force -Path $StagingDir | Out-Null
$StagedDll = Join-Path $StagingDir "WinDivert.dll"
$StagedSys = Join-Path $StagingDir "WinDivert64.sys"
$StagedLicense = Join-Path $StagingDir "WinDivert-LICENSE.txt"

Copy-Item -LiteralPath $SourceDll -Destination $StagedDll -Force
Copy-Item -LiteralPath $SourceSys -Destination $StagedSys -Force
Copy-Item -LiteralPath $WinDivertLicensePath -Destination $StagedLicense -Force

foreach ($staged in @($StagedDll, $StagedSys, $StagedLicense)) {
    $item = Get-Item -LiteralPath $staged
    if ($item.Length -le 0) {
        throw "Staged file is empty: $staged"
    }
    Write-Host ("  Staged {0,-22} ({1:N0} bytes)" -f $item.Name, $item.Length)
}

Write-Step "Checking Cargo target directory for locked binary or WinDivert files"

$OriginalCargoTargetDir = $env:CARGO_TARGET_DIR
$BaseCargoTargetDir = Resolve-CargoTargetDirectory -RepoRoot $RepoRoot
$ProfileSubdir = if ($DryRun) { "debug" } else { "release" }
$ProfileTargetDir = Join-Path $BaseCargoTargetDir $ProfileSubdir
$CheckFiles = @("WinDivert64.sys", "WinDivert.dll", "$($tauriConf.mainBinaryName).exe", "approute-app.exe", "easy-proxy-service.exe")
$LockedFiles = @($CheckFiles | ForEach-Object { Join-Path $ProfileTargetDir $_ } | Where-Object { Test-FileLocked $_ })

if ($LockedFiles.Count -gt 0) {
    Write-Host "  Detected write-locked file(s) in ${ProfileTargetDir}:" -ForegroundColor Yellow
    foreach ($lockedPath in $LockedFiles) {
        Write-Host "    $lockedPath" -ForegroundColor Yellow
    }

    $hasLockedDriver = @($LockedFiles | Where-Object { $_ -match 'WinDivert' }).Count -gt 0
    $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($hasLockedDriver -and $isAdmin) {
        Write-Host "  Running elevated; attempting 'sc.exe stop WinDivert'..."
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & "$env:WINDIR\System32\sc.exe" stop WinDivert | Out-Null
        } finally {
            $ErrorActionPreference = $prevPref
        }
        Start-Sleep -Milliseconds 500
        $LockedFiles = @($CheckFiles | ForEach-Object { Join-Path $ProfileTargetDir $_ } | Where-Object { Test-FileLocked $_ })
    }
}

$EffectiveTargetDir = $BaseCargoTargetDir
$IsolatedCargoTarget = $false
if ($LockedFiles.Count -gt 0) {
    if ([string]::IsNullOrWhiteSpace($OriginalCargoTargetDir)) {
        $Candidates = @("target\installer-build") + (2..5 | ForEach-Object { "target\installer-build-$_" })
        $Chosen = $null
        foreach ($relCandidate in $Candidates) {
            $candidateDir = Join-Path $RepoRoot $relCandidate
            $candidateLocked = @($CheckFiles | ForEach-Object { Join-Path (Join-Path $candidateDir $ProfileSubdir) $_ } | Where-Object { Test-FileLocked $_ })
            if ($candidateLocked.Count -eq 0) {
                $Chosen = $candidateDir
                break
            }
        }
        if ($null -eq $Chosen) {
            throw "All isolated target directories also have write-locked binary or driver files."
        }
        $EffectiveTargetDir = $Chosen
        $env:CARGO_TARGET_DIR = $EffectiveTargetDir
        $IsolatedCargoTarget = $true
        Write-Host "  Locked file(s) remain in '$ProfileTargetDir'. Isolating build in '$EffectiveTargetDir'." -ForegroundColor Yellow
    } else {
        throw "Locked file(s) in '$ProfileTargetDir' prevent writing and CARGO_TARGET_DIR is explicitly pinned ('$OriginalCargoTargetDir'). Close running Easy-Proxy / stop WinDivert or unset CARGO_TARGET_DIR and retry."
    }
} else {
    Write-Host "  Target directory OK: $ProfileTargetDir"
}

try {
if ($DryRun) {
    Write-Step "DryRun: running cargo check -p pb-service and -p approute-app with bundle resource overlay"

    $DistDir = Join-Path $UiDir "dist"
    $CreatedStubDist = $false
    if (-not (Test-Path -LiteralPath $DistDir)) {
        New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
        Set-Content -LiteralPath (Join-Path $DistDir "index.html") -Value "<!doctype html><html><body></body></html>" -Encoding UTF8
        $CreatedStubDist = $true
    }

    $StagedServiceExe = Join-Path $StagingDir "easy-proxy-service.exe"
    $CreatedStubServiceExe = $false
    if (-not (Test-Path -LiteralPath $StagedServiceExe)) {
        Set-Content -LiteralPath $StagedServiceExe -Value "" -Encoding ASCII
        $CreatedStubServiceExe = $true
    }

    $PrevTauriConfig = $env:TAURI_CONFIG
    try {
        Invoke-Checked -FilePath $ToolPaths["cargo"] -Arguments @("check", "-p", "pb-service") -WorkingDirectory $RepoRoot -Description "cargo check -p pb-service"
        $env:TAURI_CONFIG = Get-Content -LiteralPath $BundleConfPath -Raw -Encoding UTF8
        Invoke-Checked -FilePath $ToolPaths["cargo"] -Arguments @("check", "-p", "approute-app") -WorkingDirectory $RepoRoot -Description "cargo check -p approute-app"
    } finally {
        if ($null -eq $PrevTauriConfig) {
            Remove-Item Env:TAURI_CONFIG -ErrorAction SilentlyContinue
        } else {
            $env:TAURI_CONFIG = $PrevTauriConfig
        }
        if ($CreatedStubServiceExe -and (Test-Path -LiteralPath $StagedServiceExe)) {
            Remove-Item -LiteralPath $StagedServiceExe -Force
        }
        if ($CreatedStubDist -and (Test-Path -LiteralPath $DistDir)) {
            Remove-Item -LiteralPath $DistDir -Recurse -Force
        }
    }

    Write-Host "`n[PASS] Dry-run validation succeeded (configs, NSIS hooks, WinDivert staging, cargo check)." -ForegroundColor Green
    exit 0
}

Write-Step "Building privileged service binary (easy-proxy-service)"
Invoke-Checked -FilePath $ToolPaths["cargo"] -Arguments @("build", "--release", "-p", "pb-service", "--bin", "easy-proxy-service") -WorkingDirectory $RepoRoot -Description "cargo build --release -p pb-service --bin easy-proxy-service"

$BuiltServiceExe = Join-Path $EffectiveTargetDir "release\easy-proxy-service.exe"
if (-not (Test-Path -LiteralPath $BuiltServiceExe)) {
    throw "Built easy-proxy-service.exe not found at: $BuiltServiceExe"
}
$StagedServiceExe = Join-Path $StagingDir "easy-proxy-service.exe"
Copy-Item -LiteralPath $BuiltServiceExe -Destination $StagedServiceExe -Force
$StagedServiceItem = Get-Item -LiteralPath $StagedServiceExe
if ($StagedServiceItem.Length -le 0) {
    throw "Staged file is empty: $StagedServiceExe"
}
Write-Host ("  Staged {0,-22} ({1:N0} bytes)" -f $StagedServiceItem.Name, $StagedServiceItem.Length)

$NodeModulesDir = Join-Path $UiDir "node_modules"
if (-not (Test-Path -LiteralPath $NodeModulesDir)) {
    if ($SkipFrontendInstall) {
        throw "Missing $NodeModulesDir and -SkipFrontendInstall was specified."
    }
    Write-Step "Installing frontend dependencies (npm ci)"
    Invoke-Checked -FilePath $ToolPaths["npm"] -Arguments @("--prefix", $UiDir, "ci") -WorkingDirectory $RepoRoot -Description "npm ci"
}

Write-Step "Building frontend assets (app/ui)"
Invoke-Checked -FilePath $ToolPaths["npm"] -Arguments @("--prefix", $UiDir, "run", "build") -WorkingDirectory $RepoRoot -Description "npm run build"

$DistIndex = Join-Path $UiDir "dist\index.html"
if (-not (Test-Path -LiteralPath $DistIndex)) {
    throw "Frontend build succeeded but $DistIndex was not produced."
}

Write-Step "Running Tauri v2 NSIS bundler"

# Use relative path from $RepoRoot so npx/cmd argument parsing never trips on spaces in $RepoRoot.
$BundleConfRel = "app\src-tauri\tauri.bundle.conf.json"
$LocalTauriCli = Join-Path $UiDir "node_modules\.bin\tauri.cmd"
$CargoTauriCmd = Get-Command "cargo-tauri" -ErrorAction SilentlyContinue

$TauriArgs = @("build", "--bundles", "nsis", "--config", $BundleConfRel)
if ($IgnoreVersionMismatches) {
    $TauriArgs += "--ignore-version-mismatches"
}

if (Test-Path -LiteralPath $LocalTauriCli) {
    Write-Host "  Using local Tauri CLI: $LocalTauriCli"
    Invoke-Checked -FilePath $LocalTauriCli -Arguments $TauriArgs -WorkingDirectory $RepoRoot -Description "tauri build"
} elseif ($null -ne $CargoTauriCmd) {
    $cargoTauriVer = (& $CargoTauriCmd.Source "--version" 2>&1 | Out-String).Trim()
    if ($cargoTauriVer -match "tauri-cli\s+2\." -or $cargoTauriVer -match "^2\.") {
        Write-Host "  Using cargo-tauri ($cargoTauriVer)"
        $CargoTauriArgs = @("tauri") + $TauriArgs
        Invoke-Checked -FilePath $ToolPaths["cargo"] -Arguments $CargoTauriArgs -WorkingDirectory $RepoRoot -Description "cargo tauri build"
    } else {
        Write-Host "  Found $cargoTauriVer (not v2); using npx @tauri-apps/cli@^2"
        $NpxArgs = @("--yes", "@tauri-apps/cli@^2") + $TauriArgs
        Invoke-Checked -FilePath $ToolPaths["npx"] -Arguments $NpxArgs -WorkingDirectory $RepoRoot -Description "npx @tauri-apps/cli build"
    }
} else {
    Write-Host "  Using npx --yes @tauri-apps/cli@^2"
    $NpxArgs = @("--yes", "@tauri-apps/cli@^2") + $TauriArgs
    Invoke-Checked -FilePath $ToolPaths["npx"] -Arguments $NpxArgs -WorkingDirectory $RepoRoot -Description "npx @tauri-apps/cli build"
}

Write-Step "Verifying NSIS installer artifact"

$NsisOutDir = Join-Path $EffectiveTargetDir "release\bundle\nsis"
if (-not (Test-Path -LiteralPath $NsisOutDir)) {
    throw "Expected NSIS bundle output directory not found: $NsisOutDir"
}

$ExpectedPattern = "$($tauriConf.productName)_$($tauriConf.version)_*-setup.exe"
$Installers = @(Get-ChildItem -LiteralPath $NsisOutDir -Filter $ExpectedPattern -File | Sort-Object LastWriteTime -Descending)
if ($Installers.Count -eq 0) {
    $Installers = @(Get-ChildItem -LiteralPath $NsisOutDir -Filter "*-setup.exe" -File | Sort-Object LastWriteTime -Descending)
}
if ($Installers.Count -eq 0) {
    throw "No NSIS setup executable (*-setup.exe) found in $NsisOutDir."
}

$SetupExe = $Installers[0]
if ($SetupExe.Length -le 0) {
    throw "Generated NSIS installer is empty: $($SetupExe.FullName)"
}

$SizeMb = [math]::Round($SetupExe.Length / 1MB, 2)
$Hash = (Get-FileHash -LiteralPath $SetupExe.FullName -Algorithm SHA256).Hash

Write-Host "`n[PASS] NSIS installer built successfully:" -ForegroundColor Green
Write-Host "  Path   : $($SetupExe.FullName)"
Write-Host "  Size   : $SizeMb MB ($($SetupExe.Length) bytes)"
Write-Host "  SHA256 : $Hash"

$HasEnvKey = -not [string]::IsNullOrWhiteSpace($env:TAURI_SIGNING_PRIVATE_KEY)
$HasEnvKeyPath = -not [string]::IsNullOrWhiteSpace($env:TAURI_SIGNING_PRIVATE_KEY_PATH)
$ShouldSign = $Sign -or $HasEnvKey -or $HasEnvKeyPath -or (-not [string]::IsNullOrWhiteSpace($SigningKeyPath))

if ($ShouldSign) {
    Write-Step "Signing installer with Minisign and generating latest.json"

    $ResolvedKeyPath = ""
    if (-not [string]::IsNullOrWhiteSpace($SigningKeyPath)) {
        $ResolvedKeyPath = $SigningKeyPath
    } elseif ($HasEnvKeyPath) {
        $ResolvedKeyPath = $env:TAURI_SIGNING_PRIVATE_KEY_PATH
    } elseif (-not $HasEnvKey) {
        $DefaultUserKey = Join-Path $env:USERPROFILE ".easy-proxy\updater.key"
        if (Test-Path -LiteralPath $DefaultUserKey) {
            $ResolvedKeyPath = $DefaultUserKey
        }
    }

    if (-not $HasEnvKey -and ([string]::IsNullOrWhiteSpace($ResolvedKeyPath) -or -not (Test-Path -LiteralPath $ResolvedKeyPath))) {
        throw "Signing was requested, but neither TAURI_SIGNING_PRIVATE_KEY nor a valid private key file was found (checked -SigningKeyPath, TAURI_SIGNING_PRIVATE_KEY_PATH, and %USERPROFILE%\.easy-proxy\updater.key)."
    }

    $SignArgs = @("signer", "sign", "--app-version", "$($tauriConf.version)")
    if (-not [string]::IsNullOrWhiteSpace($ResolvedKeyPath)) {
        $SignArgs += @("-f", $ResolvedKeyPath)
    }
    $SignArgs += $SetupExe.FullName

    if (Test-Path -LiteralPath $LocalTauriCli) {
        Invoke-Checked -FilePath $LocalTauriCli -Arguments $SignArgs -WorkingDirectory $RepoRoot -Description "tauri signer sign"
    } elseif ($null -ne $CargoTauriCmd -and ((& $CargoTauriCmd.Source "--version" 2>&1 | Out-String).Trim() -match "(tauri-cli\s+2\.|^2\.)")) {
        Invoke-Checked -FilePath $ToolPaths["cargo"] -Arguments (@("tauri") + $SignArgs) -WorkingDirectory $RepoRoot -Description "cargo tauri signer sign"
    } else {
        Invoke-Checked -FilePath $ToolPaths["npx"] -Arguments (@("--yes", "@tauri-apps/cli@^2") + $SignArgs) -WorkingDirectory $RepoRoot -Description "npx @tauri-apps/cli signer sign"
    }

    $SigFilePath = "$($SetupExe.FullName).sig"
    if (-not (Test-Path -LiteralPath $SigFilePath)) {
        throw "Expected Minisign signature file not found after signing: $SigFilePath"
    }
    $SigRawText = [System.IO.File]::ReadAllText($SigFilePath, [System.Text.Encoding]::UTF8).Trim()
    if ([string]::IsNullOrWhiteSpace($SigRawText)) {
        throw "Generated signature file is empty: $SigFilePath"
    }
    # `tauri signer sign` already writes a base64-encoded minisign signature file; only encode if raw text.
    $SigBase64 = if ($SigRawText -match "^untrusted comment:") {
        [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($SigRawText))
    } else {
        $SigRawText
    }

    $EffectiveTag = if ([string]::IsNullOrWhiteSpace($ReleaseTag)) { "v$($tauriConf.version)" } else { $ReleaseTag.Trim() }
    $DownloadUrl = "https://github.com/$GithubRepo/releases/download/$EffectiveTag/$($SetupExe.Name)"
    $PubDate = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")

    $ManifestObj = [ordered]@{
        version   = [string]$tauriConf.version
        notes     = if ([string]::IsNullOrWhiteSpace($ReleaseNotes)) { "Easy-Proxy $EffectiveTag" } else { $ReleaseNotes }
        pub_date  = $PubDate
        platforms = [ordered]@{
            "windows-x86_64" = [ordered]@{
                signature = $SigBase64
                url       = $DownloadUrl
            }
        }
    }
    $ManifestJson = $ManifestObj | ConvertTo-Json -Depth 6
    $LatestJsonPath = Join-Path $NsisOutDir "latest.json"
    $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($LatestJsonPath, "$ManifestJson`n", $Utf8NoBom)

    $SigHash = (Get-FileHash -LiteralPath $SigFilePath -Algorithm SHA256).Hash
    $LatestHash = (Get-FileHash -LiteralPath $LatestJsonPath -Algorithm SHA256).Hash
    $ChecksumsPath = Join-Path $NsisOutDir "SHA256SUMS.txt"
    $ChecksumLines = @(
        "$Hash  $($SetupExe.Name)",
        "$SigHash  $($SetupExe.Name).sig",
        "$LatestHash  latest.json"
    ) -join "`n"
    [System.IO.File]::WriteAllText($ChecksumsPath, "$ChecksumLines`n", $Utf8NoBom)

    Write-Step "Self-verifying signed installer + latest.json with compiled-in public key"
    Invoke-Checked -FilePath $StagedServiceExe -Arguments @("--verify-manifest", $LatestJsonPath, "--verify-installer", $SetupExe.FullName) -WorkingDirectory $RepoRoot -Description "easy-proxy-service --verify-manifest"

    Write-Host "`n[PASS] Signed release artifacts generated and cryptographically verified:" -ForegroundColor Green
    Write-Host "  Sig         : $SigFilePath"
    Write-Host "  latest.json : $LatestJsonPath"
    Write-Host "  SHA256SUMS  : $ChecksumsPath"
    Write-Host "  Download URL: $DownloadUrl"
}
} finally {
    if ($IsolatedCargoTarget) {
        if ($null -eq $OriginalCargoTargetDir) {
            Remove-Item Env:CARGO_TARGET_DIR -ErrorAction SilentlyContinue
        } else {
            $env:CARGO_TARGET_DIR = $OriginalCargoTargetDir
        }
    }
}
