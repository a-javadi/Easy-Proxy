<#
.SYNOPSIS
  Release guard: fails if shipped executables dynamically import the redistributable MSVC runtime DLLs.

.DESCRIPTION
  Clean Windows installs do not ship VCRUNTIME140.dll / MSVCP140.dll. A service binary that imports them
  dies at start with 0xC0000135 (STATUS_DLL_NOT_FOUND) and the UI shows "Privileged service is not running".
  The workspace builds with `-C target-feature=+crt-static` (see .cargo/config.toml); this script makes sure
  that never silently regresses. Pure PowerShell PE parser (no dumpbin / Visual Studio required).

.PARAMETER Path
  One or more .exe/.dll files to inspect.
#>
param(
    [Parameter(Mandatory = $true, ValueFromRemainingArguments = $true)]
    [string[]]$Path
)

$ErrorActionPreference = "Stop"
# UCRT (ucrtbase / api-ms-win-crt-*) is an OS component on Windows 10+, so only the redistributable VC runtime DLLs are forbidden.
$forbidden = '^(vcruntime\d*(_\d+)?|msvcp\d+(_\d+)?|concrt\d+|vcomp\d+)\.dll$'

function Get-PeImports([string]$File) {
    $b = [System.IO.File]::ReadAllBytes($File)
    if ($b.Length -lt 0x40 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { throw "Not a PE file: $File" }
    $pe = [BitConverter]::ToInt32($b, 0x3C)
    if ([BitConverter]::ToUInt32($b, $pe) -ne 0x00004550) { throw "Bad PE signature: $File" }
    $numSections = [BitConverter]::ToUInt16($b, $pe + 6)
    $optSize = [BitConverter]::ToUInt16($b, $pe + 20)
    $opt = $pe + 24
    $magic = [BitConverter]::ToUInt16($b, $opt)
    $ddOffset = if ($magic -eq 0x20B) { $opt + 112 } elseif ($magic -eq 0x10B) { $opt + 96 } else { throw "Unknown optional header magic: $magic" }
    $sectBase = $opt + $optSize
    $sections = for ($i = 0; $i -lt $numSections; $i++) {
        $o = $sectBase + 40 * $i
        [pscustomobject]@{
            VA   = [BitConverter]::ToUInt32($b, $o + 12)
            VSz  = [BitConverter]::ToUInt32($b, $o + 8)
            Raw  = [BitConverter]::ToUInt32($b, $o + 20)
            RawSz = [BitConverter]::ToUInt32($b, $o + 16)
        }
    }
    function Rva2Off([uint32]$rva) {
        foreach ($s in $sections) {
            $size = [Math]::Max($s.VSz, $s.RawSz)
            if ($rva -ge $s.VA -and $rva -lt ($s.VA + $size)) { return [int]($rva - $s.VA + $s.Raw) }
        }
        return -1
    }
    function Read-CStr([int]$off) {
        $e = $off
        while ($b[$e] -ne 0) { $e++ }
        return [System.Text.Encoding]::ASCII.GetString($b, $off, $e - $off)
    }
    $names = New-Object System.Collections.Generic.List[string]
    # Regular imports (dir 1): 20-byte descriptors, Name at +12. Delay imports (dir 13): 32-byte descriptors, Name at +4.
    foreach ($spec in @(@{ Idx = 1; Size = 20; NameOff = 12 }, @{ Idx = 13; Size = 32; NameOff = 4 })) {
        $rva = [BitConverter]::ToUInt32($b, $ddOffset + 8 * $spec.Idx)
        if ($rva -eq 0) { continue }
        $off = Rva2Off $rva
        if ($off -lt 0) { continue }
        while ($true) {
            $nameRva = [BitConverter]::ToUInt32($b, $off + $spec.NameOff)
            if ($nameRva -eq 0) { break }
            $nOff = Rva2Off $nameRva
            if ($nOff -ge 0) { $names.Add((Read-CStr $nOff)) }
            $off += $spec.Size
        }
    }
    return $names
}

$failed = $false
foreach ($p in $Path) {
    if (-not (Test-Path -LiteralPath $p)) { throw "File not found: $p" }
    $deps = @(Get-PeImports (Resolve-Path -LiteralPath $p).Path)
    $bad = @($deps | Where-Object { $_.ToLowerInvariant() -match $forbidden })
    if ($bad.Count -gt 0) {
        Write-Host "FAIL  $p imports runtime DLLs missing on clean Windows: $($bad -join ', ')" -ForegroundColor Red
        $failed = $true
    } else {
        Write-Host "OK    $p ($($deps.Count) imported DLLs, no MSVC VC-runtime DLLs)" -ForegroundColor Green
    }
}

if ($failed) { exit 1 }
