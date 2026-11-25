<#
.SYNOPSIS
    Installs missing core reverse-engineering dependencies from official sources with SHA-256 verification.
.DESCRIPTION
    Non-destructive installer that never overwrites existing installations.
    Installs portable Eclipse Temurin JDK 21, JADX, and Apktool into
    $env:LOCALAPPDATA\Programs\dr-trust-re-tools (no administrator rights required),
    and installs missing Python packages (bleak, pytest) via pip.
#>
[CmdletBinding()]
param(
    [switch]$UpdateUserPath
)

$ErrorActionPreference = 'Stop'
$ToolRoot = Join-Path $env:LOCALAPPDATA 'Programs\dr-trust-re-tools'
$DownloadCache = Join-Path $ToolRoot '_downloads'
New-Item -ItemType Directory -Force -Path $ToolRoot, $DownloadCache | Out-Null

function Test-CommandOrPath {
    param([string]$Command, [string[]]$Paths)
    if (Get-Command $Command -ErrorAction SilentlyContinue) { return $true }
    foreach ($p in $Paths) {
        if (Test-Path $p) { return $true }
    }
    return $false
}

function Get-VerifiedFile {
    param(
        [string]$Url,
        [string]$Destination,
        [string]$ExpectedSha256
    )
    if (Test-Path $Destination) {
        $existingHash = (Get-FileHash -Path $Destination -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($existingHash -eq $ExpectedSha256.ToLowerInvariant()) {
            Write-Host "Using verified cached download: $Destination" -ForegroundColor Gray
            return
        }
        Remove-Item -Force $Destination
    }
    Write-Host "Downloading $Url ..." -ForegroundColor Cyan
    & curl.exe -fL --retry 3 -o $Destination $Url
    if ($LASTEXITCODE -ne 0) { throw "Download failed: $Url" }
    $actualHash = (Get-FileHash -Path $Destination -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $ExpectedSha256.ToLowerInvariant()) {
        Remove-Item -Force $Destination
        throw "SHA-256 mismatch for $Destination. Expected $ExpectedSha256, got $actualHash"
    }
    Write-Host "SHA-256 verified: $actualHash" -ForegroundColor Green
}

# 1. Eclipse Temurin JDK 21 (portable zip)
$jdkDir = Join-Path $ToolRoot 'jdk'
if (Test-CommandOrPath -Command 'java' -Paths @("$jdkDir\bin\java.exe", "$env:ProgramFiles\Eclipse Adoptium\jdk-*\bin\java.exe", "$env:ProgramFiles\Java\jdk-*\bin\java.exe")) {
    Write-Host "[SKIP] Java already installed." -ForegroundColor Green
} else {
    $adoptium = Invoke-RestMethod -Uri 'https://api.adoptium.net/v3/assets/latest/21/hotspot?architecture=x64&os=windows&image_type=jdk' | Select-Object -First 1
    $pkg = $adoptium.binary.package
    $zipPath = Join-Path $DownloadCache $pkg.name
    Get-VerifiedFile -Url $pkg.link -Destination $zipPath -ExpectedSha256 $pkg.checksum
    $extractTmp = Join-Path $ToolRoot '_tmp_jdk'
    if (Test-Path $extractTmp) { Remove-Item -Recurse -Force $extractTmp }
    Expand-Archive -Path $zipPath -DestinationPath $extractTmp -Force
    $inner = Get-ChildItem -Path $extractTmp -Directory | Select-Object -First 1
    if (-not $inner) { throw "Unexpected JDK archive layout." }
    if (Test-Path $jdkDir) { Remove-Item -Recurse -Force $jdkDir }
    Move-Item -Path $inner.FullName -Destination $jdkDir
    Remove-Item -Recurse -Force $extractTmp
    Write-Host "[OK] Installed Temurin JDK 21 to $jdkDir" -ForegroundColor Green
    if (-not [Environment]::GetEnvironmentVariable('JAVA_HOME', 'User')) {
        [Environment]::SetEnvironmentVariable('JAVA_HOME', $jdkDir, 'User')
    }
    $env:JAVA_HOME = $jdkDir
    $env:Path = "$jdkDir\bin;$env:Path"
}

# 2. JADX
$jadxDir = Join-Path $ToolRoot 'jadx'
if (Test-CommandOrPath -Command 'jadx' -Paths @("$jadxDir\bin\jadx.bat", "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\Skylot.jadx*\*\bin\jadx.bat")) {
    Write-Host "[SKIP] JADX already installed." -ForegroundColor Green
} else {
    $jadxRel = Invoke-RestMethod -Uri 'https://api.github.com/repos/skylot/jadx/releases/latest'
    $jadxAsset = $jadxRel.assets | Where-Object { $_.name -match '^jadx-[\d\.]+\.zip$' } | Select-Object -First 1
    if (-not $jadxAsset -or -not $jadxAsset.digest) { throw "Could not find JADX release zip and SHA-256 digest." }
    $expectedSha = ($jadxAsset.digest -replace '^sha256:', '').Trim()
    $zipPath = Join-Path $DownloadCache $jadxAsset.name
    Get-VerifiedFile -Url $jadxAsset.browser_download_url -Destination $zipPath -ExpectedSha256 $expectedSha
    if (Test-Path $jadxDir) { Remove-Item -Recurse -Force $jadxDir }
    Expand-Archive -Path $zipPath -DestinationPath $jadxDir -Force
    Write-Host "[OK] Installed JADX ($($jadxAsset.name)) to $jadxDir" -ForegroundColor Green
}

# 3. Apktool
$apktoolDir = Join-Path $ToolRoot 'apktool'
if (Test-CommandOrPath -Command 'apktool' -Paths @("$apktoolDir\apktool.bat", "$apktoolDir\apktool.jar")) {
    Write-Host "[SKIP] Apktool already installed." -ForegroundColor Green
} else {
    $apktoolRel = Invoke-RestMethod -Uri 'https://api.github.com/repos/iBotPeaches/Apktool/releases/latest'
    $jarAsset = $apktoolRel.assets | Where-Object { $_.name -match '^apktool_[\d\.]+\.jar$' } | Select-Object -First 1
    if (-not $jarAsset -or -not $jarAsset.digest) { throw "Could not find Apktool release JAR and SHA-256 digest." }
    $expectedSha = ($jarAsset.digest -replace '^sha256:', '').Trim()
    New-Item -ItemType Directory -Force -Path $apktoolDir | Out-Null
    $jarDest = Join-Path $apktoolDir 'apktool.jar'
    Get-VerifiedFile -Url $jarAsset.browser_download_url -Destination $jarDest -ExpectedSha256 $expectedSha
    $batContent = "@echo off`r`nsetlocal`r`nset JAVA_EXE=java`r`nif exist `"$jdkDir\bin\java.exe`" set JAVA_EXE=`"$jdkDir\bin\java.exe`"`r`n%JAVA_EXE% -jar `"%~dp0apktool.jar`" %*`r`n"
    Set-Content -Path (Join-Path $apktoolDir 'apktool.bat') -Value $batContent -Encoding ASCII
    Write-Host "[OK] Installed Apktool ($($jarAsset.name)) to $apktoolDir" -ForegroundColor Green
}

# 4. Python packages (bleak, pytest)
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py) { $py = (Get-Command py -ErrorAction SilentlyContinue).Source }
if ($py) {
    foreach ($pkg in @('bleak', 'pytest')) {
        & $py -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('$pkg') else 1)" 2>$null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "[SKIP] Python package '$pkg' already installed." -ForegroundColor Green
        } else {
            Write-Host "Installing Python package '$pkg' ..." -ForegroundColor Cyan
            & $py -m pip install --disable-pip-version-check $pkg
            if ($LASTEXITCODE -ne 0) { throw "pip install $pkg failed" }
        }
    }
} else {
    Write-Warning "Python not found; skipping Python package installs."
}

if ($UpdateUserPath) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $toAdd = @("$jdkDir\bin", "$jadxDir\bin", $apktoolDir) | Where-Object { (Test-Path $_) -and ($userPath -notlike "*$_*") }
    if ($toAdd.Count -gt 0) {
        $newPath = ($userPath.TrimEnd(';'), ($toAdd -join ';')) -join ';'
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
        Write-Host "Updated User PATH with: $($toAdd -join ', ')" -ForegroundColor Green
    }
}

Write-Host "`nOptional tools not auto-installed (require separate setup or admin/Npcap if needed):" -ForegroundColor Yellow
Write-Host "  - Wireshark (WinGet: WiresharkFoundation.Wireshark; requires Npcap/admin)"
Write-Host "  - Ghidra (only needed if native .so analysis is required)"
Write-Host "  - Frida (pip install frida-tools; only needed if static + ADB analysis is insufficient)"
