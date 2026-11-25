<#
.SYNOPSIS
    Collects non-invasive runtime diagnostics from a connected Android phone via ADB.
.DESCRIPTION
    Collects Android OS info, DrTrust 360 package metadata, granted permissions,
    process state, and Bluetooth manager summary into analysis/runtime/.
#>
[CmdletBinding()]
param(
    [string]$PackageName = 'com.nurecausa.drtrustscaleconnect',
    [string]$DeviceSerial
)

$ErrorActionPreference = 'Continue'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$OutDir = Join-Path $RepoRoot 'analysis\runtime'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$adb = (Get-Command adb -ErrorAction SilentlyContinue).Source
if (-not $adb -and (Test-Path "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe")) {
    $adb = "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe"
}
if (-not $adb) { throw "ADB not found." }

$adbArgs = @()
if ($DeviceSerial) { $adbArgs += @('-s', $DeviceSerial) }

$state = (& $adb @adbArgs get-state 2>$null | Out-String).Trim()
if ($state -ne 'device') {
    Write-Error "No ready ADB device found (state='$state'). Connect phone with USB debugging enabled."
    exit 2
}

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$reportPath = Join-Path $OutDir "device_info_$ts.txt"

$sections = @()
$sections += "=== TIMESTAMP: $((Get-Date).ToString('o')) ==="
$sections += "=== DEVICE PROPERTIES ==="
foreach ($prop in @('ro.product.manufacturer','ro.product.model','ro.build.version.release','ro.build.version.sdk','ro.product.cpu.abilist')) {
    $val = (& $adb @adbArgs shell getprop $prop | Out-String).Trim()
    $sections += "$prop = $val"
}

$sections += "`n=== BLUETOOTH HCI SNOOP SETTING ==="
$sections += "secure/bluetooth_hci_log = $((& $adb @adbArgs shell settings get secure bluetooth_hci_log | Out-String).Trim())"
$sections += "persist.bluetooth.btsnoopenable = $((& $adb @adbArgs shell getprop persist.bluetooth.btsnoopenable | Out-String).Trim())"

$sections += "`n=== PACKAGE PATHS ($PackageName) ==="
$sections += (& $adb @adbArgs shell pm path $PackageName | Out-String).Trim()

$sections += "`n=== PACKAGE DUMPSYS ==="
$sections += (& $adb @adbArgs shell dumpsys package $PackageName | Out-String)

$sections += "`n=== PROCESS INFO ==="
$sections += (& $adb @adbArgs shell ps -A | Select-String -Pattern 'drtrust|bluetooth' | Out-String)

$sections += "`n=== BLUETOOTH MANAGER DUMPSYS (HEAD) ==="
$btDump = & $adb @adbArgs shell dumpsys bluetooth_manager
$sections += ($btDump | Select-Object -First 250 | Out-String)

$sections -join "`r`n" | Set-Content -Path $reportPath -Encoding UTF8
Write-Host "Saved Android diagnostic report to $reportPath" -ForegroundColor Green
