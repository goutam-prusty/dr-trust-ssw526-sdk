<#
.SYNOPSIS
    Decompiles the immutable DrTrust 360 APK with JADX and Apktool.
.DESCRIPTION
    Idempotent static decompilation runner. Never modifies input/apk/DrTrust 360.apk.
    Outputs JADX Java/Kotlin sources to analysis/jadx/ and Apktool smali/resources to analysis/apktool/.
#>
[CmdletBinding()]
param(
    [string]$ApkPath = "",
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $ApkPath) {
    $ApkPath = Join-Path $RepoRoot 'input\apk\DrTrust 360.apk'
}
$LocalToolDir = Join-Path $env:LOCALAPPDATA 'Programs\dr-trust-re-tools'

if (-not (Test-Path $ApkPath)) {
    throw "APK not found at: $ApkPath"
}

$jdkBin = Join-Path $LocalToolDir 'jdk\bin'
if ((Test-Path $jdkBin) -and ($env:Path -notlike "*$jdkBin*")) {
    $env:JAVA_HOME = Join-Path $LocalToolDir 'jdk'
    $env:Path = "$jdkBin;$env:Path"
}

$jadx = (Get-Command jadx -ErrorAction SilentlyContinue).Source
if (-not $jadx) {
    $cand = Join-Path $LocalToolDir 'jadx\bin\jadx.bat'
    if (Test-Path $cand) { $jadx = $cand }
}
$apktool = (Get-Command apktool -ErrorAction SilentlyContinue).Source
if (-not $apktool) {
    $cand = Join-Path $LocalToolDir 'apktool\apktool.bat'
    if (Test-Path $cand) { $apktool = $cand }
}

$jadxOut = Join-Path $RepoRoot 'analysis\jadx'
$apktoolOut = Join-Path $RepoRoot 'analysis\apktool'

if ($jadx) {
    $jadxMarker = Join-Path $jadxOut 'sources'
    if ($Force -or -not (Test-Path $jadxMarker)) {
        Write-Host "Running JADX decompilation into $jadxOut ..." -ForegroundColor Cyan
        New-Item -ItemType Directory -Force -Path $jadxOut | Out-Null
        & $jadx --deobf --show-bad-code -d $jadxOut $ApkPath
        Write-Host "JADX completed with exit code $LASTEXITCODE" -ForegroundColor Green
    } else {
        Write-Host "[SKIP] JADX output already exists at $jadxOut (use -Force to re-run)." -ForegroundColor Yellow
    }
} else {
    Write-Warning "JADX not found; run tools\setup\install_dependencies.ps1 first."
}

if ($apktool) {
    $apktoolMarker = Join-Path $apktoolOut 'AndroidManifest.xml'
    if ($Force -or -not (Test-Path $apktoolMarker)) {
        Write-Host "Running Apktool decode into $apktoolOut ..." -ForegroundColor Cyan
        if (Test-Path $apktoolOut) { Remove-Item -Recurse -Force $apktoolOut }
        & $apktool d -f -o $apktoolOut $ApkPath
        if ($LASTEXITCODE -ne 0) { throw "Apktool failed with exit code $LASTEXITCODE" }
        Write-Host "Apktool completed." -ForegroundColor Green
    } else {
        Write-Host "[SKIP] Apktool output already exists at $apktoolOut (use -Force to re-run)." -ForegroundColor Yellow
    }
} else {
    Write-Warning "Apktool not found; run tools\setup\install_dependencies.ps1 first."
}
