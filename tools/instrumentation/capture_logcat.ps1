<#
.SYNOPSIS
    Captures filtered Android logcat output for DrTrust 360 and BLE stack diagnostics.
.DESCRIPTION
    Streams or snapshots ADB logcat lines relevant to Bluetooth GATT, BLE scanning,
    and DrTrust 360 into analysis/runtime/.
#>
[CmdletBinding()]
param(
    [string]$PackageName = 'com.nurecausa.drtrustscaleconnect',
    [string]$DeviceSerial,
    [int]$DurationSeconds = 30,
    [switch]$DumpOnly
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
    Write-Error "No ready ADB device found (state='$state')."
    exit 2
}

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$rawLog = Join-Path $OutDir "logcat_raw_$ts.log"
$filteredLog = Join-Path $OutDir "logcat_ble_filtered_$ts.log"
$pattern = 'Bluetooth|Gatt|BtGatt|Scan|drtrust|nureca|welland|scale|SSW526|W526|impedance|bodyfat'

if ($DumpOnly) {
    & $adb @adbArgs logcat -d -v threadtime | Set-Content -Path $rawLog -Encoding UTF8
} else {
    Write-Host "Capturing logcat for $DurationSeconds seconds... (perform your scale action now)" -ForegroundColor Cyan
    & $adb @adbArgs logcat -c
    $proc = Start-Process -FilePath $adb -ArgumentList ($adbArgs + @('logcat', '-v', 'threadtime')) -RedirectStandardOutput $rawLog -NoNewWindow -PassThru
    Start-Sleep -Seconds $DurationSeconds
    if (-not $proc.HasExited) { $proc.Kill() }
}

if (Test-Path $rawLog) {
    Select-String -Path $rawLog -Pattern $pattern | ForEach-Object { $_.Line } | Set-Content -Path $filteredLog -Encoding UTF8
    Write-Host "Saved raw logcat: $rawLog" -ForegroundColor Green
    Write-Host "Saved filtered BLE/app logcat: $filteredLog" -ForegroundColor Green
}
