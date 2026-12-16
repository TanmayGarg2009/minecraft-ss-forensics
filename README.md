# Minecraft SS Forensics — Standalone CMD Forensic Scanner

[![.NET Version](https://img.shields.io/badge/.NET-8.0%20LTS-purple)](https://dotnet.microsoft.com/)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-blue)](https://microsoft.com/windows)
[![Interface](https://img.shields.io/badge/Interface-CMD%20Only%20(Zero%20GUI)-green)](README.md)
[![Latest Release](https://img.shields.io/badge/Download-MinecraftSsForensics.exe%20(Releases)-brightgreen)](https://github.com/TanmayGarg2009/minecraft-ss-forensics/releases/latest)
[![Architecture](https://img.shields.io/badge/Architecture-100%25%20Standalone%20%2F%20Serverless-orange)](ARCHITECTURE.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **Looking for the `.exe`?** Compiled executables are excluded from source commits (`.gitignore`) and published directly as release assets on **[GitHub Releases](https://github.com/TanmayGarg2009/minecraft-ss-forensics/releases/latest)** (`MinecraftSsForensics.exe` + `MinecraftSsForensics.exe.sha256`), or built locally into `release\win-x64\MinecraftSsForensics.exe` via `.\build.ps1`.

An open-source, consent-based, **100% CMD-only** Minecraft screenshare (SS) forensic investigation utility for Windows 10 and Windows 11. Built for server staff, tournament referees, and competitive PvP communities.

**Pure Console Execution (No GUI)**: All interactive menus, progress output, report inspection, and cryptographic seal verification execute strictly inside Windows CMD / PowerShell (`MinecraftSsForensics.exe`). Zero desktop windows, overlays, or GUI installers are launched.

**100% Standalone & Offline-First**: Operates locally with zero required backend servers, accounts, or telemetry uploads. External Modrinth hash verification is strictly opt-in (`--online`).

---

## 1. CMD-Only Dual Workflows (Player & Staff)

```mermaid
sequenceDiagram
    autonumber
    actor Player as Player (Under Investigation)
    participant CLI as MinecraftSsForensics.exe (CMD)
    actor Staff as Server Staff / Referee

    Note over Player,CLI: 1. Player Workflow (Interactive CMD or CLI Flags)
    Player->>CLI: Launch in CMD / PowerShell
    CLI->>Player: Prompt Explicit Consent, Mode (QUICK/FULL), Policy & Optional Opt-ins
    CLI->>CLI: Inspect Mods (Nested JAR/Bytecode/Mixin/Security), PE Binaries, Processes, Handles, History & Anti-Forensics
    CLI->>CLI: Build Validated Evidence Graph & Correlate Evidence States
    CLI->>CLI: Compute SHA256-CANONICAL-V2 Seal
    CLI->>Player: Render CMD Summary & Save Sanitized Reports (.json / .txt / .csv / .md / .html)
    Player->>Staff: Share Sanitized Report (.json / .txt)

    Note over Staff,CLI: 2. Staff Verification & Inspection (CMD)
    Staff->>CLI: MinecraftSsForensics.exe verify <report.json>
    CLI->>Staff: Confirm Cryptographic SHA256-CANONICAL-V2 Integrity Seal
    Staff->>CLI: MinecraftSsForensics.exe inspect <report.json>
    CLI->>Staff: Render Full Differentiated Findings & Coverage Matrix in CMD
```

---

## 2. Key Forensic & Architectural Features

### A. Pure CMD Scanner, Verifier & Inspector
- **Interactive Terminal Mode (`MinecraftSsForensics.exe`)**: Guided CMD menu with explicit `[Y/N]` consent prompt, privilege awareness, policy selection, browser/online opt-ins, category drill-down (`[M]/[F]/[C]`), seal verifier (`[V]`), and pure-text/JSON/CSV/Markdown/HTML exports.
- **Automation CLI (`MinecraftSsForensics.exe scan --consent`)**: Scriptable command-line execution with granular `--skip-*` switches and clean exit codes.
- **Terminal Report Tools (`verify` & `inspect`)**: Staff verify cryptographic seals (`MinecraftSsForensics.exe verify report.json`) and inspect detailed reports (`MinecraftSsForensics.exe inspect report.json`) directly in CMD without any separate viewer binary.

### B. Evidentiary Standards & Distinct Evidence States
Never collapses evidence into a simplistic "cheating detected" flag. Strictly distinguishes:
1. `SoftwarePresent`: File located in user staging folders (`Downloads`, `Desktop`, `$Recycle.Bin`).
2. `SoftwareInstalled`: Mod located in the active profile's `mods/` directory.
3. `SoftwareExecuted`: Recorded in Windows Prefetch, BAM/DAM, or UserAssist execution history.
4. `SoftwareActiveDuringSession`: Supported temporal and technical association to an identified Minecraft process/session; mere concurrent execution is not enough.
5. `SoftwareInteractingWithMinecraft`: Unsigned module mapped into game process address space.
6. `ProhibitedFunctionalityUsed`: Corroborated in-game feature or packet automation.
7. `SoftwareContainsProhibitedCapabilities`: Bytecode contains Robot / cursor / crystal APIs.
8. `Clean / Permitted`: Verified legitimate release matching server rules.

### C. Possession-Based vs Execution-Based Policy Engine
Configurable server gamemode policies evaluate findings under distinct enforcement standards:
- **`PROHIBITED_POSSESSION`**: Confirmed presence or installation is sufficient for a policy violation (e.g. hacked client JAR on disk or Recycle Bin).
- **`PROHIBITED_EXECUTION`**: Requires verified execution traces before flagging a violation.
- **`PROHIBITED_GAMEPLAY_USE`**: Requires corroborating in-game match session telemetry.
- **`ALLOWED`**, **`RESTRICTED`**, **`NEEDS_REVIEW`**, **`UNKNOWN`**.

### D. Native Win32 P/Invoke & Deep System Inspection
- **Process Identity & Launch Parsing**: Resolves command line (WMI + PEB fallback), remote `PEB.ProcessParameters.CurrentDirectory` (x64 & WoW64), parent PID/name, `@argfile` expansions, `-javaagent`/`-agentpath`/`-agentlib` (JDWP), `-Xbootclasspath`/`--patch-module`, `-Dfabric.addMods`/`-Dloader.addMods`, `-Djdk.attach.allowAttachSelf`, and `JAVA_TOOL_OPTIONS`/`_JAVA_OPTIONS` environment overrides.
- **Open File Handles & Loaded Modules**: Bounded `NtQuerySystemInformation` file-handle enumeration (catching locked off-mods JARs) paired with `Process.Modules` + Win32 `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`) Authenticode trust and JNA/LWJGL provenance checks.
- **Bounded Read-Only Memory Probes**: Inspects unbacked private executable memory regions (`MEM_PRIVATE` RX/RWX) for `MZ` headers or header-stripped JNI/MinHook stubs, cross-checks `NtQueryInformationThread` (`ThreadQuerySetWin32StartAddress`) for unbacked threads, verifies `opengl32.dll!wglSwapBuffers` bytes read-only against disk to surface non-trusted render hooks, cross-checks `MEM_IMAGE` mappings (`GetMappedFileNameW`) against PEB module lists for unlinked DLLs, and runs a bounded (`<= 256 MB` across private/mapped and unsigned non-runtime `MEM_IMAGE` pages, timeout-guarded) ASCII/UTF-16LE indicator scan (`--skip-string-scan` disables this). Never writes arbitrary dumps into reports.
- **Deep Archive, Nested JAR & Bytecode Analysis**: Depth-bounded (`<= 4` levels) recursive nested JAR inspection, polyglot/unindexed `PK` header detection, disguised magic probing, duplicate ZIP entry checks, fake-popular-mod heuristics, hollow-shell heuristics, obfuscator markers (`NeedsReview`), security capability flags (`Runtime.exec`, webhooks, dynamic `defineClass`, Attach API), and constant-pool combat/crystal/packet inspection.
- **Windows Staging & PE Binary Forensics**: Scans `Downloads`, `Desktop`, `%TEMP%`, and `$Recycle.Bin` (`$I`/`$R` v1/v2) for filenames, `Hidden`/`System` attributes, secondary non-`Zone.Identifier` NTFS Alternate Data Streams (`MZ`/`PK` magic), clicker/stager scripts, staged JAR bytecode, and PE32/PE32+ import tables/section entropy/packer sections (`PeBinaryAnalyzer`).
- **Execution History, Anti-Forensics, Drivers & Self-Destruct Trails**: Parses Windows Prefetch (`RtlDecompressBufferEx` MAM decompression), BAM/DAM NT device paths (`QueryDosDevice`), UserAssist 72-byte entries, `MuiCache`, `AppCompatFlags\Layers`, `AppCompatCache` (ShimCache), `FeatureUsage\AppSwitched`, `ComDlg32\OpenSavePidlMRU`, Explorer `WordWheelQuery`/`RunMRU`, `Recent\*.lnk` and `AutomaticDestinations` Jump Lists, `WER`/`CrashDumps`, `%TEMP%\hsperfdata_<user>`, read-only Defender `DetectionHistory` (when permitted), optional elevated read-only NTFS `$UsnJrnl` deletion bursts/resets, launcher & instance `latest.log` non-`[CHAT]` traces / 0-byte wipe checks, orphaned config remnants, PSReadLine PowerShell history, registry persistence, USB history, offline Windows DNS cache (`MSFT_DNSClientCache`), BYOVD/input-filter drivers, Prefetch `EnablePrefetcher` / read-only `.pf` checks, Event IDs `104`/`1102`/`4616`/`3079`/`501`, IFEO hooks, GPO/CMD `AutoRun` restrictions, `hosts` redirects, and WinRAR `ArcHistory`, assembling a unified chronological **Session Timeline**.
- **Launcher Provenance & Unicode Confusable Folding**: Parses `:Zone.Identifier` ADS plus Modrinth/Prism `.pw.toml` and CurseForge `minecraftinstance.json` metadata; normalizes `FormKD`, zero-width/bidi/tag characters, and Cyrillic/Greek homoglyphs (`NormalizeUnicodeEvasion`).
- **Chromium History (Opt-In Only)**: Sandboxed SQLite reader matching known cheat domains with exact WebKit microsecond conversion.

### E. Cryptographic Report Sealing (`SHA256-CANONICAL-V2`)
Every report is sealed with a deterministic SHA-256 digest computed across its canonical recursive JSON payload. Any modification to a single field, count, or character fails verification via `MinecraftSsForensics.exe verify <report.json>`.

---

## 3. Forensic Detection Coverage Matrix

| Category | Data Source / Mechanism | What Is Actually Observed | What Can Be Concluded | What Cannot Be Concluded | Required Permissions | Known Limitations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Active Minecraft Process** | Process APIs, WMI & PEB (`x64`/`WoW64`) + `@argfile` | PID, start time, image hash, parent PID, redacted cmdline, CWD, JVM flags | Genuine game process identity, launch directory, and configured JVM parameters | Does not prove external cheats were injected or toggled | Standard User | Protected processes or short-lived child helpers can limit visibility |
| **Loaded Modules & Handles** | `Process.Modules`, `WinVerifyTrust`, `NtQuerySystemInformation`, `GetMappedFileNameW`, PEB cross-check | Mapped DLLs, Authenticode trust, native PE hook/JNI imports, open `.jar`/process handles, PEB-unlinked `MEM_IMAGE` mappings | Module or open handle observed inside a specific process instance | Does not prove malicious intent or gameplay cheating | Standard User (some handles require Admin) | Cannot observe kernel-only or syscall-only techniques |
| **Read-Only Memory & Thread/Render Probes** | `VirtualQueryEx`, `ReadProcessMemory` (`<= 256 MB`), `NtQueryInformationThread` | Private RX/RWX `MZ` or stripped hook regions, unbacked thread start addresses, `wglSwapBuffers` prologue detours, high-specificity strings | Unbacked executable page, detour opcode, thread origin, or specific string observed in readable process memory | String hits can stem from chat/MOTD/logs; overlays can hook rendering legitimately; never standalone cheat proof | Standard User (own PID) | Encrypted/relocated code or protected pages can be missed |
| **Mods, Resource Packs & Bytecode** | Recursive ZIP (`depth <= 4`), Class constant pools, instance/launcher logs, `resourcepacks/`, Opt-in Modrinth (`--online`) | Mod manifests, SHA-256/512, nested JARs, embedded EXEs, obfuscation/capability symbols, X-Ray packs, non-chat log traces | Archive contents, static capabilities, log references, and exact hash identity (if verified) | Installed JARs/packs and obfuscation do NOT prove active match execution | Standard User | Heavy bytecode obfuscation or dynamic remote loaders may obscure logic |
| **Staged PEs, Scripts & NTFS ADS** | `PeBinaryAnalyzer`, script scanner, `FindFirstStreamW` | PE imports/entropy/packer sections, script cradles, `:Zone.Identifier`, hidden ADS (`MZ`/`PK`), orphaned config folders | Binary/script/stream existence, structure, and download source URL | File, ADS, or config presence on disk does NOT prove execution | Standard User | Bounded file sizes/budgets; non-NTFS volumes lack ADS |
| **Execution History, USN Journal & Anti-Forensics** | Prefetch, BAM/DAM, UserAssist, `ShimCache`, `FeatureUsage`, `OpenSavePidlMRU`, Jump Lists, `WER`/`CrashDumps`, `DetectionHistory`, USN `$J`, Event Logs | Prefetch runs, BAM/ShimCache paths, Recent shortcuts/Jump Lists, crash records, Defender detections, recent `.pf`/`.jar`/`.exe` delete bursts | Historical host interaction or log/journal changes at recorded timestamps | Missing/denied telemetry never proves deletion; historical records do not prove match execution | Mixed (`Standard` / `Admin` for `Prefetch`, `USN Journal`, `DetectionHistory`, `Security` log) | Disabled telemetry, log rotation, or standard-user ACLs produce partial coverage |
| **Drivers & DNS Cache** | `HKLM\Services` + `WinVerifyTrust`, `MSFT_DNSClientCache` | Registered user-dir/input/BYOVD drivers, offline host DNS resolver entries | Driver registration or host DNS resolution within active TTL | Dual-use hardware drivers or link previews do NOT prove cheating | Standard User (Defender exclusions require Admin) | No kernel-mode rootkit/hypervisor visibility; flushed DNS clears cache |
| **Browser History (`--browser`)** | Sandboxed SQLite copy + parameterized query | Domain URL and WebKit visit timestamp matching known cheat sites | Browser profile recorded URL row matching domain | Does not prove software download, installation, or use | Standard User | Chromium-based browsers only; disabled unless `--browser` is specified |

---

## 4. Quick Start & Safe Usage

> [!IMPORTANT]
> **Strict Safety, Consent & Read-Only Guarantees:**
> - **100% Read-Only & Non-Destructive**: Never modifies game or OS files, never injects code into processes, never disables Windows Defender or antivirus protections, and never installs background drivers or persistent services.
> - **Explicit Consent Before Scanning**: Interactive CMD mode prints the full collection scope and requires explicit `[Y/n]` confirmation before reading any artifact; CLI mode requires `--consent`.
> - **Offline-First & Zero Telemetry Uploads**: Works 100% locally. `--online` (Modrinth hash-only lookup) and `--browser` (known cheat domain lookup) are strictly OFF by default.
> - **No Remote Script Piping (`iex`)**: Never uses `Invoke-Expression` or encoded commands. Checksums are verified locally in fail-closed mode before execution.

### Option A: Build, Inspect & Run from Source (Recommended)
Requires [.NET 8.0 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) on Windows 10/11 (x64):
```powershell
git clone https://github.com/TanmayGarg2009/minecraft-ss-forensics.git
cd minecraft-ss-forensics
.\build.ps1
.\release\win-x64\MinecraftSsForensics.exe
```

### Option B: Download & Verify Published Release Binary (Interactive Consent)
To download the compiled release binary from GitHub Releases, verify its published SHA-256 checksum locally (fail-closed if missing or mismatched), and review consent interactively before scanning:
```powershell
.\Install-MinecraftForensics.ps1 -SkipLaunch
& "$env:LOCALAPPDATA\MinecraftSsForensics\MinecraftSsForensics.exe"
```
Or download and verify step-by-step using Windows' built-in `curl.exe` and `Get-FileHash`:
```powershell
$dir  = "$env:LOCALAPPDATA\MinecraftSsForensics"; New-Item -ItemType Directory -Path $dir -Force | Out-Null
$base = "https://github.com/TanmayGarg2009/minecraft-ss-forensics/releases/latest/download"
curl.exe -fsSL "$base/MinecraftSsForensics.exe.sha256" -o "$dir\MinecraftSsForensics.exe.sha256"
curl.exe -fSL  "$base/MinecraftSsForensics.exe"        -o "$dir\MinecraftSsForensics.exe"
$expected = ([regex]'[0-9a-fA-F]{64}').Match((Get-Content "$dir\MinecraftSsForensics.exe.sha256" -Raw)).Value.ToLowerInvariant()
$actual   = (Get-FileHash "$dir\MinecraftSsForensics.exe" -Algorithm SHA256).Hash.ToLowerInvariant()
if (-not $expected -or $actual -ne $expected) { Remove-Item "$dir\MinecraftSsForensics.exe" -Force; throw "SHA-256 verification failed" }
Write-Host "SHA-256 verified: $actual" -ForegroundColor Green
& "$dir\MinecraftSsForensics.exe"
```
*(Optional: Run CMD/PowerShell as Administrator for read-only visibility into `C:\Windows\Prefetch`, NTFS `$UsnJrnl` deletion bursts, Defender `DetectionHistory`, and `Security` Event Logs `1102`/`4616`. The scanner never requests elevation silently and never disables Windows Defender.)*

### Option C: Direct CLI Commands (CMD / PowerShell)
```cmd
:: Full interactive CMD session (prompts for explicit consent, policy, and opt-ins)
MinecraftSsForensics.exe

:: Automated headless scan (explicitly grants consent for local read-only collection)
MinecraftSsForensics.exe scan --consent --output "%USERPROFILE%\Documents\SS_Reports" --mode FULL --gamemode "Crystal PvP" --format "json,txt,csv"

:: List available gamemode policy rulesets
MinecraftSsForensics.exe list-policies

:: Staff cryptographic integrity seal check (in CMD)
MinecraftSsForensics.exe verify "%USERPROFILE%\Documents\SS_Reports\MinecraftSsForensics_rep_<id>.json"

:: Staff full terminal evidence inspection (in CMD)
MinecraftSsForensics.exe inspect "%USERPROFILE%\Documents\SS_Reports\MinecraftSsForensics_rep_<id>.json"
```

The required `--consent` flag acknowledges local read-only collection of process/module/handle, bounded memory string, Minecraft mod/JAR, PE/staging, historical execution, registry, USB, driver, anti-forensic, and local DNS cache evidence. Both `--browser` and `--online` are opt-in and off by default. Exit codes: `0` no prohibited indicators within inspected coverage, `1` execution/export/tamper error, `2` invalid arguments or suspicious/violation/inconclusive assessment.

#### CLI Command Reference:
| Option / Subcommand | Shorthand | Description | Default |
| :--- | :--- | :--- | :--- |
| `scan` (or `--scan`) | | Execute automated forensic scan | Interactive CMD |
| `verify <report.json>` | | Validate report `SHA256-CANONICAL-V2` integrity seal | |
| `inspect <report.json>` | | Verify seal and print full structured report in CMD | |
| `list-policies` | | Print supported gamemode rulesets | |
| `--consent` / `--yes` | | Required acknowledgement of collection scope | Required |
| `--mode <QUICK\|FULL>` | `-m` | Scan mode depth | `FULL` |
| `--gamemode <name>` | `-g` | Alias for `--policy` (`Crystal PvP`, `Sword PvP`, `UHC`, `Default`) | `Crystal PvP` |
| `--policy <name>` | `-p` | Active gamemode ruleset | `Crystal PvP` |
| `--dir <path>` | `-d` | Custom Minecraft installation directory | Auto-detected |
| `--format <types>` | `-f` | Export format(s): `json`, `txt`, `csv`, `markdown`, `html`, or `all` | `json,txt,csv,markdown` |
| `--browser` | | Opt in to Chromium cheat-domain history check | `false` |
| `--online` | | Opt in to Modrinth/provider hash lookup | `false` |
| `--skip-string-scan` | | Disable bounded JVM memory string scan | `false` |
| `--skip-anti-forensics` | | Disable anti-forensic/tampering checks | `false` |
| `--quiet` | `-q` | Suppress interactive banners | `false` |
| `--help` / `--version` | `-h` / `-v` | Display help or version | |

### Option C: For Staff Reviewers (CMD)
1. Collect the player's sealed `.json` (or companion `.txt`) report.
2. Run `MinecraftSsForensics.exe verify <report.json>` to confirm zero tampering (`SHA256-CANONICAL-V2`).
3. Run `MinecraftSsForensics.exe inspect <report.json>` to review differentiated evidence categories, collection completeness, and confidence notes directly in CMD.

---

## 5. Documentation Index

- [Architecture Guide](ARCHITECTURE.md): Full system architecture, offline-first design, and component interaction.
- [Player Guide](PLAYER_GUIDE.md): Step-by-step instructions for running scans, granting consent, and exporting reports.
- [Staff Guide](STAFF_GUIDE.md): Step-by-step instructions for opening reports, verifying seals, and evaluating evidence.
- [Evidence Sources](EVIDENCE_SOURCES.md): Technical breakdown of every evidence source and limitation.
- [Evidence Confidence](EVIDENCE_CONFIDENCE.md): 8 software states, 9 evidence states, and confidence calculation.
- [Policy Packs Guide](POLICY_PACKS.md): Reference policies, rule schemas, and customization.
- [Report Schema](REPORT_SCHEMA.md): Complete JSON schema and cryptographic seal algorithm.
- [Privacy Policy](PRIVACY.md): Data collection guarantees, redactions, and opt-in mechanics.
- [Security Model](SECURITY.md): Least privilege, Authenticode, safe extraction, and XSS defense.
- [Limitations](LIMITATIONS.md): Transparent disclosure of kernel-mode and anti-forensic limits.
- [Developer Build Guide](BUILD.md): SDK requirements, compilation, test commands, and packaging.
- [Troubleshooting & FAQ](TROUBLESHOOTING.md): Common solutions for players and staff.
- [Changelog](CHANGELOG.md): Complete release history.

---

## 6. Development & Testing

### Build Solution from Source
```powershell
$env:DOTNET_ROOT = "$env:USERPROFILE\.dotnet"; $env:PATH = "$env:DOTNET_ROOT;$env:PATH"
dotnet build backend/MinecraftSsForensics.sln -c Release
```

### Run Automated Forensic Test Suite
```powershell
$env:DOTNET_ROOT = "$env:USERPROFILE\.dotnet"; $env:PATH = "$env:DOTNET_ROOT;$env:PATH"
dotnet test backend/MinecraftSsForensics.sln -c Release -m:1
```

### Automated Release Pipeline
```powershell
.\build.ps1
```

---

## 7. Detection boundaries

A running Java process is treated as Minecraft only when its name is a supported Minecraft client or its command line contains a recognized Minecraft client/loader launch marker. Generic Java servers and unrelated Java applications are not assumed to be Minecraft. Loaded module enumeration, open handle enumeration, and bounded read-only memory inspection depend on Windows access rights and process architecture; unknown DLLs, packed installers, dual-use drivers, or strings in memory alone are not proof of cheating. Historical artifacts are best-effort sources, not exhaustive logs. Minecraft mods are inventoried and classified separately from proof that a mod loaded during a specific match.

## 8. License

Distributed under the [MIT License](LICENSE).
