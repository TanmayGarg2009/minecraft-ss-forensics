<#
.SYNOPSIS
    Automated build, test, and single-file publishing script for Minecraft SS Forensics v5.2.0.
.DESCRIPTION
    1. Verifies .NET 8.0 SDK availability.
    2. Restores all NuGet package dependencies.
    3. Compiles the master solution in Release mode (zero warnings target).
    4. Executes the automated test suite.
    5. Publishes the standalone self-contained single-file win-x64 scanner and zero-prerequisite launcher.
    6. Exports knowledge-base-bundle.json and generates SHA-256 checksum manifests (checksums.txt + checksums.sha256).
#>

[CmdletBinding()]
param(
    [string]$OutputDirectory = "release/win-x64",
    [string]$Version = "5.2.0",
    [switch]$SkipTests,
    [switch]$CrossPlatform
)

$ErrorActionPreference = 'Stop'

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " Minecraft SS Forensics v$Version - Reproducible Build" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Check or locate .NET 8.0 SDK
Write-Host "[1/6] Checking .NET SDK environment..." -ForegroundColor Yellow
$userDotnet = Join-Path $env:USERPROFILE ".dotnet"
if ($env:DOTNET_ROOT -and (Test-Path $env:DOTNET_ROOT)) {
    $env:PATH = "$($env:DOTNET_ROOT);$($env:PATH)"
} elseif (Test-Path $userDotnet) {
    $env:DOTNET_ROOT = $userDotnet
    $env:PATH = "$userDotnet;$($env:PATH)"
}

try {
    $dotnetVersion = dotnet --version
    Write-Host "      Detected .NET SDK Version: $dotnetVersion" -ForegroundColor Green
    if (-not $dotnetVersion.StartsWith("8.")) {
        Write-Warning "Recommended SDK is .NET 8.0 LTS. Detected: $dotnetVersion"
    }
} catch {
    Write-Error "CRITICAL: .NET SDK not found. Install .NET 8.0 SDK from https://dotnet.microsoft.com/download/dotnet/8.0"
    exit 1
}

$scriptRoot = $PSScriptRoot
if (-not $scriptRoot) { $scriptRoot = Get-Location }
$solutionPath = Join-Path $scriptRoot "backend\MinecraftSsForensics.sln"
$scannerAppProj = Join-Path $scriptRoot "backend\src\MinecraftSsForensics.Scanner.App\MinecraftSsForensics.Scanner.App.csproj"
$launcherProj = Join-Path $scriptRoot "backend\src\MinecraftSsLauncher\MinecraftSsLauncher.csproj"

$resolvedOutputDir = [System.IO.Path]::GetFullPath((Join-Path $scriptRoot $OutputDirectory))
if (-not (Test-Path $resolvedOutputDir)) {
    New-Item -ItemType Directory -Path $resolvedOutputDir -Force | Out-Null
}

# 2. Restore NuGet Packages
Write-Host "[2/6] Restoring package dependencies..." -ForegroundColor Yellow
dotnet restore "$solutionPath"
if ($LASTEXITCODE -ne 0) { Write-Error "Package restore failed!"; exit $LASTEXITCODE }

# 3. Build Solution in Release Configuration
Write-Host "[3/6] Compiling solution in Release configuration..." -ForegroundColor Yellow
dotnet build "$solutionPath" -c Release --no-restore
if ($LASTEXITCODE -ne 0) { Write-Error "Build failed!"; exit $LASTEXITCODE }

# 4. Run Automated Test Suite
if (-not $SkipTests) {
    Write-Host "[4/6] Running automated test suite..." -ForegroundColor Yellow
    dotnet test "$solutionPath" -c Release --no-build --logger "console;verbosity=normal"
    if ($LASTEXITCODE -ne 0) { Write-Error "Test suite failed!"; exit $LASTEXITCODE }
    Write-Host "      All automated verification tests passed!" -ForegroundColor Green
} else {
    Write-Host "[4/6] Skipping test execution (-SkipTests specified)." -ForegroundColor Gray
}

# 5. Publish Self-Contained Standalone Executables
Write-Host "[5/6] Publishing self-contained single-file win-x64 binaries..." -ForegroundColor Yellow
dotnet publish "$scannerAppProj" `
  -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
  -o "$resolvedOutputDir"
if ($LASTEXITCODE -ne 0) { Write-Error "Scanner publish failed!"; exit $LASTEXITCODE }

$versionedWin = Join-Path $resolvedOutputDir "MinecraftSsForensics-v$Version-win-x64.exe"
$plainWin = Join-Path $resolvedOutputDir "MinecraftSsForensics.exe"
Copy-Item $plainWin $versionedWin -Force

Write-Host "      Publishing zero-prerequisite launcher (MinecraftSsLauncher.exe)..." -ForegroundColor Gray
dotnet publish "$launcherProj" `
  -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true -p:PublishTrimmed=true -p:EnableCompressionInSingleFile=true `
  -o "$resolvedOutputDir"
if ($LASTEXITCODE -ne 0) { Write-Error "Launcher publish failed!"; exit $LASTEXITCODE }

if ($CrossPlatform) {
    foreach ($rid in @("osx-arm64", "osx-x64", "linux-x64")) {
        $ridOut = Join-Path (Split-Path $resolvedOutputDir -Parent) $rid
        New-Item -ItemType Directory -Path $ridOut -Force | Out-Null
        Write-Host "      Publishing $rid..." -ForegroundColor Gray
        dotnet publish "$scannerAppProj" `
          -c Release -r $rid --self-contained true `
          -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
          -o "$ridOut"
        if ($LASTEXITCODE -ne 0) { Write-Error "Publish failed for $rid!"; exit $LASTEXITCODE }
        Copy-Item (Join-Path $ridOut "MinecraftSsForensics") (Join-Path $resolvedOutputDir "MinecraftSsForensics-v$Version-$rid") -Force
    }
}

# Export Knowledge Base bundle directly from the compiled binary
$kbBundlePath = Join-Path $resolvedOutputDir "knowledge-base-bundle.json"
& $plainWin export-kb "$kbBundlePath" | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Error "Knowledge base export failed!"; exit $LASTEXITCODE }

# 6. Generate Cryptographic SHA-256 Checksum Manifests
Write-Host "[6/6] Generating cryptographic SHA-256 checksums..." -ForegroundColor Yellow
$checksumLines = @()
$targets = Get-ChildItem -Path $resolvedOutputDir -File | Where-Object {
    $_.Extension -ne ".sha256" -and (
        $_.Name -eq "MinecraftSsForensics.exe" -or
        $_.Name -eq "MinecraftSsLauncher.exe" -or
        $_.Name -like "MinecraftSsForensics-v$Version-*"
    )
} | Sort-Object Name

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
foreach ($file in $targets) {
    $hash = (Get-FileHash -Path $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $line = "$hash  $($file.Name)"
    $checksumLines += $line
    [System.IO.File]::WriteAllText((Join-Path $resolvedOutputDir "$($file.Name).sha256"), "$line`n", $utf8NoBom)
    Write-Host "      $($file.Name) -> $hash" -ForegroundColor White
}

[System.IO.File]::WriteAllText((Join-Path $resolvedOutputDir "checksums.sha256"), (($checksumLines -join "`n") + "`n"), $utf8NoBom)
[System.IO.File]::WriteAllText((Join-Path $resolvedOutputDir "checksums.txt"), (($checksumLines -join "`n") + "`n"), $utf8NoBom)

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " Build and Publishing Completed Successfully!" -ForegroundColor Green
Write-Host " Output Directory: $resolvedOutputDir" -ForegroundColor White
Write-Host "==========================================================" -ForegroundColor Cyan
