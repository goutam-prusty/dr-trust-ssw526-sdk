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
$btSnoopDefaultMode = (& adb shell settings get global bluetooth_btsnoop_default_mode).Trim()
$btSnoopProp = (& adb shell getprop persist.bluetooth.btsnoopenable).Trim()
$btSnoopMode = (& adb shell getprop persist.bluetooth.btsnooplogmode).Trim()

Write-Host "=== Android Bluetooth HCI Snoop Diagnostics ==="
Write-Host "Device   : $model (Android $release)"
Write-Host "settings/secure bluetooth_hci_log          : $hciSecure"
Write-Host "settings/global bluetooth_btsnoop_default  : $btSnoopDefaultMode"
Write-Host "prop persist.bluetooth.btsnoopenable       : $btSnoopProp"
Write-Host "prop persist.bluetooth.btsnooplogmode      : $btSnoopMode"

if (($hciSecure -ne "1" -and $hciSecure -ne "true") -and ($btSnoopProp -ne "true") -and ($btSnoopDefaultMode -ne "full" -and $btSnoopDefaultMode -ne "filtered")) {
    Write-Host ""
    Write-Host "[!] Full Bluetooth HCI snoop logging appears OFF / empty on the phone." -ForegroundColor Yellow
    Write-Host "    (Default Samsung BTSNOOP_LOG_SUMMARY filters out ACL/ATT GATT payloads!)" -ForegroundColor Yellow
    Write-Host "    To capture wire ATT packets on Samsung One UI:"
    Write-Host "    1. Settings -> Developer options -> Enable Bluetooth HCI snoop log -> Enabled (All packets)."
    Write-Host "    2. Toggle Bluetooth OFF then ON."
    Write-Host "    3. Perform a weigh-in in Dr Trust 360 so ATT writes/notifications are recorded."
    Write-Host "    4. Re-run this script with -CaptureBugreport to extract btsnoop_hci.log or BTSNOOP_LOG_SUMMARY."
}

if ($CaptureBugreport) {
    $ts = Get-Date -Format "yyyyMMdd_HHmmss"
    $zipPath = Join-Path $OutDir "bugreport_${ts}.zip"
    Write-Host "[+] Capturing ADB bugreport -> $zipPath (may take 30-90 seconds) ..."
    & adb bugreport $zipPath
    if (Test-Path $zipPath) {
        $extractScript = @"
import base64, pathlib, re, subprocess, sys, zipfile, zlib

zp = pathlib.Path(sys.argv[1])
out = pathlib.Path(sys.argv[2])
found = []
with zipfile.ZipFile(zp) as zf:
    for name in zf.namelist():
        if 'btsnoop' in name.lower() or name.lower().endswith('.cfa'):
            dest = out / (pathlib.Path(zp.stem).name + '_' + pathlib.Path(name).name)
            dest.write_bytes(zf.read(name))
            found.append((name, str(dest), dest.stat().st_size))

    if not found:
        dump_names = [n for n in zf.namelist() if n.startswith('dumpstate-') and n.endswith('.txt')]
        for dname in dump_names:
            text = zf.read(dname).decode('utf-8', errors='replace')
            m = re.search(r'--- BEGIN:BTSNOOP_LOG_SUMMARY\r?\n(.*?)\r?\n--- END:BTSNOOP_LOG_SUMMARY', text, re.S)
            if m:
                raw_b64 = base64.b64decode(re.sub(r'\s+', '', m.group(1)))
                zoff = raw_b64.find(b'\x78\x9c')
                if zoff != -1:
                    stream = zlib.decompress(raw_b64[zoff:])
                    dest = out / f'btsnoop_{zp.stem.replace("bugreport_", "")}.log'
                    dest.write_bytes(b'btsnoop\x00\x00\x00\x00\x01\x00\x00\x03\xea' + stream)
                    found.append((f'{dname}#BTSNOOP_LOG_SUMMARY', str(dest), dest.stat().st_size))
                    res = subprocess.run([sys.executable, 'tools/decoding/parse_samsung_btsnoop.py', str(dest)], check=False)
                    if res.returncode != 0:
                        print('[!] parse_samsung_btsnoop.py exited with non-zero status')

for item in found:
    print(f'Extracted: {item[0]} -> {item[1]} ({item[2]} bytes)')
if not found:
    print('No standalone btsnoop_hci.log or BTSNOOP_LOG_SUMMARY block found inside bugreport ZIP.')
"@
        & python -c $extractScript $zipPath $OutDir
    }
}
