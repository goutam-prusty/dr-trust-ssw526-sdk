param(
    [string]$OutDir = "input\bluetooth-captures",
    [switch]$CaptureBugreport
)

$ErrorActionPreference = "Stop"

$devices = & adb devices | Select-String "\tdevice$"
if (-not $devices) {
    Write-Error "No authorized Android device detected over ADB."
    exit 1
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$model = (& adb shell getprop ro.product.model).Trim()
$release = (& adb shell getprop ro.build.version.release).Trim()
$hciSecure = (& adb shell settings get secure bluetooth_hci_log).Trim()
$btSnoopProp = (& adb shell getprop persist.bluetooth.btsnoopenable).Trim()
$btSnoopMode = (& adb shell getprop persist.bluetooth.btsnooplogmode).Trim()

Write-Host "=== Android Bluetooth HCI Snoop Diagnostics ==="
Write-Host "Device   : $model (Android $release)"
Write-Host "settings/secure bluetooth_hci_log     : $hciSecure"
Write-Host "prop persist.bluetooth.btsnoopenable  : $btSnoopProp"
Write-Host "prop persist.bluetooth.btsnooplogmode : $btSnoopMode"

if ($hciSecure -ne "1" -and $hciSecure -ne "true" -and $btSnoopProp -ne "true") {
    Write-Host ""
    Write-Host "[!] Bluetooth HCI snoop logging appears OFF on the phone." -ForegroundColor Yellow
    Write-Host "    To enable cleanly on Samsung / Android:"
    Write-Host "    1. Open Settings -> Developer options -> Enable Bluetooth HCI snoop log."
    Write-Host "       (On Samsung One UI: choose 'Enabled' or 'Filtered' -> toggle Bluetooth OFF then ON.)"
    Write-Host "    2. Reproduce a weigh-in in Dr Trust 360 so HCI ATT/GATT frames are logged."
    Write-Host "    3. Re-run this script with -CaptureBugreport to extract btsnoop_hci.log locally."
}

if ($CaptureBugreport) {
    $ts = Get-Date -Format "yyyyMMdd_HHmmss"
    $zipPath = Join-Path $OutDir "bugreport_${ts}.zip"
    Write-Host "[+] Capturing ADB bugreport -> $zipPath (may take 30-90 seconds) ..."
    & adb bugreport $zipPath
    if (Test-Path $zipPath) {
        $extractScript = @"
import zipfile, pathlib, sys
zp = pathlib.Path(sys.argv[1])
out = pathlib.Path(sys.argv[2])
found = []
with zipfile.ZipFile(zp) as zf:
    for name in zf.namelist():
        if 'btsnoop' in name.lower() or name.lower().endswith('.cfa'):
            dest = out / (pathlib.Path(zp.stem).name + '_' + pathlib.Path(name).name)
            dest.write_bytes(zf.read(name))
            found.append((name, str(dest), dest.stat().st_size))
for item in found:
    print(f'Extracted: {item[0]} -> {item[1]} ({item[2]} bytes)')
if not found:
    print('No btsnoop_hci.log found inside bugreport ZIP.')
"@
        & python -c $extractScript $zipPath $OutDir
    }
}
