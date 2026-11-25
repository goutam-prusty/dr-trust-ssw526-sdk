<#
.SYNOPSIS
    Single entry-point automation script for non-interactive reverse-engineering stages.
.DESCRIPTION
    Executes safe, idempotent, non-interactive checks and static APK analysis:
      1. Environment verification
      2. APK SHA-256 verification and DEX/metadata/asset inventory extraction
      3. JADX & Apktool decompilation (skipped if already present unless -ForceDecompile)
      4. Deep DEX cross-reference analysis
      5. Non-blocking ADB device availability check
      6. Unit tests (pytest) when tests exist
#>
[CmdletBinding()]
param(
    [switch]$ForceDecompile,
    [switch]$SkipDecompile
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path $PSScriptRoot).Path
$ApkPath = Join-Path $RepoRoot 'input\apk\DrTrust 360.apk'

Write-Host "=========================================" -ForegroundColor Cyan
Write-Host " Dr Trust Legend 526 (SSW526) Pipeline" -ForegroundColor Cyan
Write-Host "=========================================" -ForegroundColor Cyan

Write-Host "`n[1/6] Checking environment..." -ForegroundColor Yellow
& (Join-Path $RepoRoot 'tools\setup\check_environment.ps1')

Write-Host "`n[2/6] Verifying immutable APK..." -ForegroundColor Yellow
if (-not (Test-Path $ApkPath)) {
    throw "Expected APK at $ApkPath"
}
$apkInfo = Get-Item $ApkPath
$apkHash = (Get-FileHash -Path $ApkPath -Algorithm SHA256).Hash
Write-Host "APK: $($apkInfo.Name) ($($apkInfo.Length) bytes)"
Write-Host "SHA256: $apkHash"

Write-Host "`n[3/6] Extracting APK metadata, manifest, assets, and DEX inventory..." -ForegroundColor Yellow
Push-Location $RepoRoot
try {
    python (Join-Path $RepoRoot 'tools\apk-analysis\extract_apk_inventory.py') --apk $ApkPath --out (Join-Path $RepoRoot 'analysis')
    if ($LASTEXITCODE -ne 0) { throw "extract_apk_inventory.py failed" }

    if (-not $SkipDecompile) {
        Write-Host "`n[4/6] Running JADX & Apktool decompilation..." -ForegroundColor Yellow
        if ($ForceDecompile) {
            & (Join-Path $RepoRoot 'tools\apk-analysis\decompile_apk.ps1') -ApkPath $ApkPath -Force
        } else {
            & (Join-Path $RepoRoot 'tools\apk-analysis\decompile_apk.ps1') -ApkPath $ApkPath
        }
    } else {
        Write-Host "`n[4/6] Skipping JADX/Apktool decompilation (-SkipDecompile)." -ForegroundColor Yellow
    }

    Write-Host "`n[5/6] Running DEX cross-reference analysis & structured inventories..." -ForegroundColor Yellow
    python (Join-Path $RepoRoot 'tools\apk-analysis\analyze_dex_details.py')
    if ($LASTEXITCODE -ne 0) { throw "analyze_dex_details.py failed" }
    python (Join-Path $RepoRoot 'tools\apk-analysis\generate_inventories.py')
    if ($LASTEXITCODE -ne 0) { throw "generate_inventories.py failed" }

    Write-Host "`n[6/6] Checking attached Android device (non-blocking)..." -ForegroundColor Yellow
    $ErrorActionPreference = 'Continue'
    & (Join-Path $RepoRoot 'tools\setup\check_android_device.ps1') | Out-Host
    $ErrorActionPreference = 'Stop'

    $testFiles = Get-ChildItem -Path (Join-Path $RepoRoot 'tests') -Recurse -Filter 'test_*.py' -ErrorAction SilentlyContinue
    if ($testFiles) {
        Write-Host "`n[Tests] Running pytest suite..." -ForegroundColor Yellow
        python -m pytest (Join-Path $RepoRoot 'tests')
        if ($LASTEXITCODE -ne 0) { throw "pytest failed" }
    }
} finally {
    Pop-Location
}

Write-Host "`nPipeline finished." -ForegroundColor Green
