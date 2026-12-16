<#
.SYNOPSIS
    Fail-closed verified release launcher for Minecraft SS Forensics CMD Scanner.

.DESCRIPTION
    Downloads MinecraftSsForensics.exe and its published SHA-256 checksum manifest,
    displays progress and speed, requires an exact 64-character SHA-256 match before
    retaining or executing the binary, and launches the interactive CMD scanner (where
    the user reviews collection scope and explicitly grants consent).
    Never uses Invoke-Expression / iex and never disables Windows Defender.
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

$exeUrl = "https://github.com/$Repository/releases/latest/download/MinecraftSsForensics.exe"
$shaUrl = "https://github.com/$Repository/releases/latest/download/MinecraftSsForensics.exe.sha256"

if (-not (Test-Path $TargetDirectory)) {
    New-Item -ItemType Directory -Path $TargetDirectory -Force | Out-Null
}

$exePath = Join-Path $TargetDirectory "MinecraftSsForensics.exe"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " Minecraft SS Forensics - Verified CMD Launcher" -ForegroundColor White
Write-Host "==========================================================" -ForegroundColor Cyan

$wc = $null
$res = $null
$stream = $null
$fs = $null

try {
    Write-Host "[1/4] Fetching cryptographic SHA-256 manifest..." -ForegroundColor Cyan
    $wc = New-Object System.Net.WebClient
    $manifestContent = $wc.DownloadString($shaUrl)
    $expectedHash = ([regex]'[0-9a-fA-F]{64}').Match($manifestContent).Value.ToLowerInvariant()

    if ([string]::IsNullOrWhiteSpace($expectedHash)) {
        throw "Could not extract valid 64-character SHA-256 hash from release manifest."
    }
    Write-Host "      Expected SHA-256: $expectedHash" -ForegroundColor Gray

    Write-Host "[2/4] Downloading release binary..." -ForegroundColor Cyan
    $req = [System.Net.HttpWebRequest]::Create($exeUrl)
    $res = $req.GetResponse()
    $total = $res.ContentLength
    $stream = $res.GetResponseStream()
    $fs = [System.IO.File]::Create($exePath)
    $buffer = New-Object byte[] 131072
    $downloaded = 0L
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $lastUpdate = 0L

    while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
        $fs.Write($buffer, 0, $read)
        $downloaded += $read

        if ($total -gt 0 -and ($sw.ElapsedMilliseconds - $lastUpdate -gt 250)) {
            $lastUpdate = $sw.ElapsedMilliseconds
            $pct = [math]::Round(($downloaded / $total) * 100, 1)
            $speed = if ($sw.Elapsed.TotalSeconds -gt 0) { ($downloaded / 1MB) / $sw.Elapsed.TotalSeconds } else { 0 }
            $eta = if ($speed -gt 0) { [math]::Round((($total - $downloaded) / 1MB) / $speed) } else { 0 }
            $curMb = [math]::Round($downloaded / 1MB, 1)
            $totMb = [math]::Round($total / 1MB, 1)
            $spdMb = [math]::Round($speed, 1)
            Write-Progress -Activity "Downloading Minecraft SS Forensics ($totMb MB)" -Status "$pct% ($curMb MB / $totMb MB) at $spdMb MB/s - ETA: ${eta}s" -PercentComplete $pct
        }
    }
    $fs.Close(); $fs = $null
    Write-Progress -Activity "Downloading Minecraft SS Forensics" -Completed
    Write-Host "      Download completed." -ForegroundColor Green

    Write-Host "[3/4] Verifying SHA-256 integrity..." -ForegroundColor Cyan
    $actualHash = (Get-FileHash -Path $exePath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "      Actual SHA-256:   $actualHash" -ForegroundColor Gray

    if ($actualHash -ne $expectedHash) {
        Remove-Item $exePath -Force -ErrorAction SilentlyContinue
        throw "SHA-256 mismatch! Expected=$expectedHash Actual=$actualHash."
    }

    Write-Host "[4/4] Cryptographic SHA-256 verified." -ForegroundColor Green
    if (-not $SkipLaunch) {
        Write-Host "Launching interactive CMD session (consent required before collection)..." -ForegroundColor Green
        & $exePath
    } else {
        Write-Host "Verified binary saved at: $exePath" -ForegroundColor Green
    }
}
catch {
    if ($fs) { try { $fs.Dispose() } catch {} }
    Remove-Item $exePath -Force -ErrorAction SilentlyContinue
    Write-Host "Launcher aborted (fail-closed): $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
finally {
    if ($fs) { try { $fs.Dispose() } catch {} }
    if ($stream) { try { $stream.Dispose() } catch {} }
    if ($res) { try { $res.Dispose() } catch {} }
    if ($wc) { try { $wc.Dispose() } catch {} }
}
