<#
.SYNOPSIS
    Checks connected Android devices via ADB and inspects DrTrust 360 package state.
.DESCRIPTION
    Non-destructive check using ADB. Reports device model, Android version,
    installed DrTrust 360 package details, permissions, and Bluetooth snoop settings.
#>
[CmdletBinding()]
param(
    [string]$PackageName = 'com.nurecausa.drtrustscaleconnect',
    [string]$OutputJson
)

$ErrorActionPreference = 'Continue'
$adb = (Get-Command adb -ErrorAction SilentlyContinue).Source
if (-not $adb -and (Test-Path "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe")) {
    $adb = "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe"
}
if (-not $adb) {
    Write-Error "ADB not found in PATH or standard Android SDK path."
    exit 1
}

$rawDevices = & $adb devices -l 2>&1
$deviceLines = $rawDevices | Select-String -Pattern '^(\S+)\s+(device|unauthorized|offline)\b'
if (-not $deviceLines) {
    Write-Host "No Android devices attached via ADB." -ForegroundColor Yellow
    Write-Host "To connect your Android phone:"
    Write-Host "  1. Enable Developer Options -> USB Debugging on your phone."
    Write-Host "  2. Connect via USB cable and accept the RSA debugging prompt."
    Write-Host "  3. Re-run .\tools\setup\check_android_device.ps1"
    exit 2
}

$report = @()
foreach ($match in $deviceLines) {
    $serial = $match.Matches[0].Groups[1].Value
    $state  = $match.Matches[0].Groups[2].Value
    if ($state -ne 'device') {
        Write-Host "Device $serial is in state '$state'. Please unlock phone and accept USB debugging prompt." -ForegroundColor Yellow
        $report += [ordered]@{ serial = $serial; state = $state }
        continue
    }

    $model = (& $adb -s $serial shell getprop ro.product.model).Trim()
    $manufacturer = (& $adb -s $serial shell getprop ro.product.manufacturer).Trim()
    $androidVer = (& $adb -s $serial shell getprop ro.build.version.release).Trim()
    $sdkVer = (& $adb -s $serial shell getprop ro.build.version.sdk).Trim()
    $btSnoop = (& $adb -s $serial shell settings get secure bluetooth_hci_log).Trim()
    $pkgPath = (& $adb -s $serial shell pm path $PackageName 2>$null | Out-String).Trim()
    $pkgDump = if ($pkgPath) { (& $adb -s $serial shell dumpsys package $PackageName 2>$null | Select-String -Pattern 'versionName=|versionCode=|grantedPermissions:|android.permission.BLUETOOTH').Line } else { @() }

    $entry = [ordered]@{
        serial = $serial
        state = $state
        manufacturer = $manufacturer
        model = $model
        android_version = $androidVer
        sdk_version = $sdkVer
        bluetooth_hci_log_setting = $btSnoop
        target_package = $PackageName
        package_installed = [bool]$pkgPath
        package_paths = ($pkgPath -split "`r?`n" | Where-Object { $_ })
        package_summary = @($pkgDump | ForEach-Object { $_.Trim() })
    }
    $report += $entry

    Write-Host "=== Android Device: $manufacturer $model ($serial) ===" -ForegroundColor Cyan
    Write-Host "Android Version : $androidVer (SDK $sdkVer)"
    Write-Host "BT HCI Snoop    : $btSnoop"
    Write-Host "DrTrust 360     : $(if ($entry.package_installed) { 'Installed' } else { 'Not installed' })"
}

if ($OutputJson) {
    $report | ConvertTo-Json -Depth 5 | Set-Content -Path $OutputJson -Encoding UTF8
    Write-Host "Saved report to $OutputJson"
}
