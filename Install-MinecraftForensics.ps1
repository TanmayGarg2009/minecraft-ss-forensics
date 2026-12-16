<#
.SYNOPSIS
    Downloads, cryptographically verifies (SHA-256 fail-closed), and launches
    the Minecraft SS Forensics Standalone CMD Scanner.

.DESCRIPTION
    Fetches the latest release binary (MinecraftSsForensics.exe) and its published
    SHA-256 checksum manifest from GitHub Releases, fails closed if checksum assets
    are missing or mismatched, and runs the local console binary only after exact
    hash verification succeeds.

    Never executes remote scripts, never calls Invoke-Expression / iex, never disables
    Windows Defender or security controls, and requires explicit user consent inside
    the scanner before performing any local read-only collection.

.PARAMETER Repository
    GitHub repository in 'owner/repo' format. Defaults to 'TanmayGarg2009/minecraft-ss-forensics'.

.PARAMETER TargetDirectory
    Destination directory for the verified executable. Defaults to '$env:LOCALAPPDATA\MinecraftSsForensics'.

.PARAMETER SkipLaunch
    Downloads and verifies the executable without launching it afterward.

.EXAMPLE
    .\Install-MinecraftForensics.ps1 -SkipLaunch
#>

[CmdletBinding()]
param(
    [string]$Repository = "TanmayGarg2009/minecraft-ss-forensics",
    [string]$TargetDirectory = "$env:LOCALAPPDATA\MinecraftSsForensics",
    [switch]$SkipLaunch
)

$ErrorActionPreference = 'Stop'
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " Minecraft SS Forensics - Verified Binary Downloader" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

if (-not (Test-Path $TargetDirectory)) {
    New-Item -ItemType Directory -Path $TargetDirectory -Force | Out-Null
}

$ExePath = Join-Path $TargetDirectory "MinecraftSsForensics.exe"
$ChecksumPath = Join-Path $TargetDirectory "MinecraftSsForensics.exe.sha256"
$ApiUrl = "https://api.github.com/repos/$Repository/releases/latest"

try {
    Write-Host "[*] Checking latest GitHub release ($Repository)..." -ForegroundColor Yellow
    $Release = Invoke-RestMethod -Uri $ApiUrl -Headers @{ "User-Agent" = "MinecraftForensics-Verifier" }
    $TagName = $Release.tag_name
    Write-Host "[+] Found release: $TagName" -ForegroundColor Green

    $ExeAsset = $Release.assets | Where-Object { $_.name -eq "MinecraftSsForensics.exe" } | Select-Object -First 1
    $ShaAsset = $Release.assets | Where-Object { $_.name -eq "MinecraftSsForensics.exe.sha256" -or $_.name -eq "checksums.sha256" } | Select-Object -First 1

    if (-not $ExeAsset) {
        throw "No MinecraftSsForensics.exe asset found in release '$TagName'."
    }
    if (-not $ShaAsset) {
        throw "No published SHA-256 checksum asset found in release '$TagName'. Aborting fail-closed."
    }

    Write-Host "[*] Downloading SHA-256 checksum manifest ($($ShaAsset.name))..." -ForegroundColor Yellow
    Invoke-WebRequest -Uri $ShaAsset.browser_download_url -OutFile $ChecksumPath -UseBasicParsing

    $ExpectedHash = ([regex]'[a-fA-F0-9]{64}').Match((Get-Content $ChecksumPath -Raw)).Value.ToLowerInvariant()
    if (-not $ExpectedHash) {
        throw "Checksum manifest '$($ShaAsset.name)' did not contain a valid 64-character SHA-256 digest."
    }
    Write-Host "[+] Expected SHA-256: $ExpectedHash" -ForegroundColor DarkGray

    Write-Host "[*] Downloading executable ($($ExeAsset.name), $([math]::Round($ExeAsset.size / 1MB, 2)) MB)..." -ForegroundColor Yellow
    Invoke-WebRequest -Uri $ExeAsset.browser_download_url -OutFile $ExePath -UseBasicParsing

    $LocalHash = (Get-FileHash -Path $ExePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($LocalHash -ne $ExpectedHash) {
        Remove-Item $ExePath -Force -ErrorAction SilentlyContinue
        throw "SECURITY ERROR: SHA-256 mismatch! Expected=$ExpectedHash Actual=$LocalHash. Deleted unverified file."
    }

    Write-Host "[+] Cryptographic SHA-256 verification PASSED ($LocalHash)." -ForegroundColor Green
}
catch {
    Remove-Item $ExePath -Force -ErrorAction SilentlyContinue
    Write-Error "Download/verification failed (fail-closed): $_"
    exit 1
}

if (-not $SkipLaunch -and (Test-Path $ExePath)) {
    Write-Host "[*] Starting Minecraft SS Forensics interactive CMD session..." -ForegroundColor Cyan
    & $ExePath
} else {
    Write-Host "[i] Verified binary saved at: $ExePath" -ForegroundColor Green
}
