# Player Guide — Running a CMD Forensic Scan

Welcome to the **Minecraft SS Forensics** player guide. This document explains how to download, verify, run, and export your forensic report from Windows CMD or PowerShell when requested by server staff or tournament referees.

---

## 1. Prerequisites

- **Operating System**: Windows 10 or Windows 11 (64-bit).
- **Permissions**: Standard User works for most process, mod, user-registry, and staging checks; running CMD/PowerShell as Administrator adds read-only access to `C:\Windows\Prefetch`, NTFS `$UsnJrnl` deletion records, Defender `DetectionHistory`, and `Security` Event Logs `1102`/`4616`. Windows Defender does **not** need to be disabled.
- **Network**: Internet connection is optional (`--online` Modrinth hash verification is strictly opt-in).

---

## 2. Launching the CMD Scanner

**Minecraft SS Forensics** runs purely in CMD / PowerShell with zero desktop GUI windows.

### Option A: Verified Download & Interactive Consent
Download the published executable and verify its published SHA-256 checksum locally before launching (or build directly from source via `.\build.ps1`):

```powershell
.\Install-MinecraftForensics.ps1 -SkipLaunch
& "$env:LOCALAPPDATA\MinecraftSsForensics\MinecraftSsForensics.exe"
```

> [!NOTE]
> `Install-MinecraftForensics.ps1` requires an exact SHA-256 match against the published checksum file and aborts fail-closed if missing or mismatched. It never uses `Invoke-Expression` and never alters Windows Defender settings.

### Option B: Interactive CMD Mode
1. Download `MinecraftSsForensics.exe` (and `MinecraftSsForensics.exe.sha256` if verifying manually).
2. Run `MinecraftSsForensics.exe` from CMD or PowerShell.
3. Follow the interactive prompts to review consent, select scan mode (`QUICK` / `FULL`), choose the policy, choose optional opt-ins (`--browser`, `--online`), inspect findings via `[M]` / `[F]` / `[C]`, and export reports.

### Option C: Direct Headless CLI Flags
For scripted or one-command scans:
```cmd
MinecraftSsForensics.exe scan --consent --output C:\SS_Reports --mode FULL --gamemode "Crystal PvP" --format json,txt,csv,markdown
```

---

## 3. Configuring the Scan & Privacy Consent

Before collection starts (interactively or via `--consent`), you control the scope:

1. **Standard Local Scope**:
   - Minecraft folders & nested JAR archives, active processes, JVM flags, open handles, bounded memory strings (opt out via `--skip-string-scan`), staging discovery (`Downloads`, `Desktop`, `%TEMP%`, `$Recycle.Bin`), Prefetch/BAM/UserAssist/PSReadLine, USB history, services/drivers, anti-forensic checks (`--skip-anti-forensics`), and offline DNS cache.
2. **Optional Sensitive/Network Scopes (OFF by default)**:
   - `Browser History` (`--browser`): Queries ONLY known cheat domains in local Chromium databases; never reads passwords, cookies, or general web traffic.
   - `Online Mod Verification` (`--online`): Queries ONLY cryptographic mod file hashes (`SHA-512`) against Modrinth; never uploads local files or directories.
3. **Policy Mode**: Choose the ruleset requested by staff (`Crystal PvP`, `Sword PvP`, `UHC`, or `Default`).

---

## 4. Reviewing Results & Sharing Reports

Once the CMD scan completes:
1. Review the printed console summary: verdict, collection outcomes, limitations/access denials, verified/unverified mods, and prioritized findings.
2. Share the saved sanitized report (`.json` for cryptographic seal verification plus optional `.txt`, `.csv`, `.md`, or `.html`) via Discord or your ticket system.

> [!TIP]
> The exported `.json` file contains a cryptographic seal (`SHA256-CANONICAL-V2`). Do not open and re-save `.json` in text editors, as modifying formatting or fields will break the seal during `MinecraftSsForensics.exe verify <report.json>`.
