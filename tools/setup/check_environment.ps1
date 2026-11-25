<#
.SYNOPSIS
    Checks availability and versions of reverse-engineering, Android, and BLE dependencies.
.DESCRIPTION
    Idempotent environment check script. Never modifies existing installations.
    Exits 0 if core minimum dependencies are present, or reports missing tools.
#>
[CmdletBinding()]
param(
    [switch]$Json
)

$ErrorActionPreference = 'Continue'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$LocalToolDir = Join-Path $env:LOCALAPPDATA 'Programs\dr-trust-re-tools'
$VendorToolDir = Join-Path $RepoRoot 'tools\vendor'

function Find-ToolPath {
    param(
        [string[]]$Commands,
        [string[]]$ExtraPaths = @()
    )
    foreach ($cmd in $Commands) {
        $found = Get-Command $cmd -ErrorAction SilentlyContinue
        if ($found) { return $found.Source }
    }
    foreach ($p in $ExtraPaths) {
        if ($p -and (Test-Path $p)) {
            $resolved = Resolve-Path $p -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($resolved) { return $resolved.Path }
        }
    }
    return $null
}

$javaPath = Find-ToolPath -Commands @('java') -ExtraPaths @(
    "$LocalToolDir\jdk\bin\java.exe",
    "$VendorToolDir\jdk\bin\java.exe",
    "$env:ProgramFiles\Eclipse Adoptium\jdk-*\bin\java.exe",
    "$env:ProgramFiles\Java\jdk-*\bin\java.exe"
)
$jadxPath = Find-ToolPath -Commands @('jadx') -ExtraPaths @(
    "$LocalToolDir\jadx\bin\jadx.bat",
    "$VendorToolDir\jadx\bin\jadx.bat",
    "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\Skylot.jadx*\*\bin\jadx.bat"
)
$apktoolPath = Find-ToolPath -Commands @('apktool') -ExtraPaths @(
    "$LocalToolDir\apktool\apktool.bat",
    "$VendorToolDir\apktool\apktool.bat"
)
$apktoolJar = $null
foreach ($cand in @("$LocalToolDir\apktool\apktool.jar", "$VendorToolDir\apktool\apktool.jar")) {
    if (Test-Path $cand) { $apktoolJar = $cand; break }
}
$ghidraPath = Find-ToolPath -Commands @('ghidraRun', 'ghidra') -ExtraPaths @(
    "$LocalToolDir\ghidra\ghidraRun.bat",
    "$env:ProgramFiles\ghidra*\ghidraRun.bat",
    "C:\tools\ghidra*\ghidraRun.bat"
)
$wiresharkPath = Find-ToolPath -Commands @('wireshark', 'tshark') -ExtraPaths @(
    "$env:ProgramFiles\Wireshark\Wireshark.exe",
    "$env:ProgramFiles\Wireshark\tshark.exe"
)
$adbPath = Find-ToolPath -Commands @('adb') -ExtraPaths @(
    "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe"
)
$androidSdkPath = if ($env:ANDROID_HOME -and (Test-Path $env:ANDROID_HOME)) {
    $env:ANDROID_HOME
} elseif (Test-Path "$env:LOCALAPPDATA\Android\Sdk") {
    "$env:LOCALAPPDATA\Android\Sdk"
} else {
    $null
}

$pythonPath = Find-ToolPath -Commands @('python', 'py')
$nodePath = Find-ToolPath -Commands @('node')
$npmPath = Find-ToolPath -Commands @('npm')
$gitPath = Find-ToolPath -Commands @('git')
$fridaPath = Find-ToolPath -Commands @('frida')

$pyPackages = @{}
if ($pythonPath) {
    foreach ($pkg in @('bleak', 'pytest', 'androguard', 'apkInspector', 'openpyxl', 'pandas', 'numpy', 'frida')) {
        $null = & $pythonPath -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('$pkg') else 1)" 2>$null
        $pyPackages[$pkg] = ($LASTEXITCODE -eq 0)
    }
}

$btAdapters = @()
try {
    $btAdapters = @(Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'OK' } | Select-Object -ExpandProperty FriendlyName)
} catch {}

$results = [ordered]@{
    timestamp = (Get-Date).ToString('o')
    tools = [ordered]@{
        git         = @{ installed = [bool]$gitPath; path = $gitPath; required = $true }
        python      = @{ installed = [bool]$pythonPath; path = $pythonPath; required = $true }
        node        = @{ installed = [bool]$nodePath; path = $nodePath; required = $false }
        npm         = @{ installed = [bool]$npmPath; path = $npmPath; required = $false }
        adb         = @{ installed = [bool]$adbPath; path = $adbPath; required = $true }
        android_sdk = @{ installed = [bool]$androidSdkPath; path = $androidSdkPath; required = $false }
        java        = @{ installed = [bool]$javaPath; path = $javaPath; required = $true }
        jadx        = @{ installed = [bool]$jadxPath; path = $jadxPath; required = $true }
        apktool     = @{ installed = ([bool]$apktoolPath -or [bool]$apktoolJar); path = $(if ($apktoolPath) { $apktoolPath } else { $apktoolJar }); required = $true }
        ghidra      = @{ installed = [bool]$ghidraPath; path = $ghidraPath; required = $false }
        frida       = @{ installed = [bool]$fridaPath; path = $fridaPath; required = $false }
        wireshark   = @{ installed = [bool]$wiresharkPath; path = $wiresharkPath; required = $false }
    }
    python_packages = $pyPackages
    bluetooth_adapters = $btAdapters
}

if ($Json) {
    $results | ConvertTo-Json -Depth 5
    exit 0
}

Write-Host "=== Environment Check ===" -ForegroundColor Cyan
foreach ($name in $results.tools.Keys) {
    $entry = $results.tools[$name]
    $status = if ($entry.installed) { "OK     " } elseif ($entry.required) { "MISSING" } else { "OPT    " }
    $color = if ($entry.installed) { "Green" } elseif ($entry.required) { "Red" } else { "Yellow" }
    $displayPath = if ($entry.path) { $entry.path } else { "(not found)" }
    Write-Host ("[{0}] {1,-14} {2}" -f $status, $name, $displayPath) -ForegroundColor $color
}

Write-Host "`n=== Python Packages ===" -ForegroundColor Cyan
foreach ($pkg in $pyPackages.Keys) {
    $ok = $pyPackages[$pkg]
    $status = if ($ok) { "OK" } else { "MISSING" }
    $color = if ($ok) { "Green" } else { "Yellow" }
    Write-Host ("[{0,-7}] {1}" -f $status, $pkg) -ForegroundColor $color
}

Write-Host "`n=== Bluetooth Adapters ===" -ForegroundColor Cyan
if ($btAdapters.Count -gt 0) {
    $btAdapters | ForEach-Object { Write-Host "[OK     ] $_" -ForegroundColor Green }
} else {
    Write-Host "[WARN   ] No active Bluetooth adapter detected via PnP" -ForegroundColor Yellow
}
