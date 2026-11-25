param(
    [string]$PackageName = "com.nurecausa.drtrustscaleconnect",
    [string]$OutApkDir = "input\apk\device_pull",
    [string]$OutSoDir = "analysis\native-libraries"
)

$ErrorActionPreference = "Stop"

$devices = & adb devices | Select-String "\tdevice$"
if (-not $devices) {
    Write-Error "No authorized Android device detected over ADB."
    exit 1
}

New-Item -ItemType Directory -Force -Path $OutApkDir | Out-Null
New-Item -ItemType Directory -Force -Path $OutSoDir | Out-Null

Write-Host "[+] Checking installed package paths for $PackageName ..."
$paths = & adb shell pm path $PackageName | ForEach-Object { ($_ -replace "^package:", "").Trim() } | Where-Object { $_ }
if (-not $paths) {
    Write-Error "Package $PackageName not found on connected device."
    exit 1
}

foreach ($remote in $paths) {
    $leaf = Split-Path -Leaf $remote
    $dest = Join-Path $OutApkDir $leaf
    Write-Host "[+] Pulling $remote -> $dest"
    & adb pull $remote $dest | Out-Null
    $h = (Get-FileHash -Algorithm SHA256 $dest).Hash
    $len = (Get-Item $dest).Length
    Write-Host "    Size=$len bytes | SHA256=$h"
}

Write-Host "[+] Done. Use unzip / Python zipfile to extract split_config.<abi>.apk lib/*.so read-only."
