# Minecraft SS Forensics

A read-only Windows forensic scanner for Minecraft screenshare checks. It runs natively in CMD/PowerShell, audits local installations, running Java processes, Windows execution history, staging folders, browser cheat-domain history, and Modrinth hashes after one consent confirmation, scores an evidence-weighted **Cheating Likelihood %**, and opens a self-contained offline GUI report in your browser on demand.

No kernel drivers, process injection, remote code execution, or Windows Defender modifications are ever used.

## Getting Started

### Option 1: Download & Verify Latest Windows Release

Download or run the launcher from this repository—it verifies the exact SHA-256 checksum published on GitHub Releases before running `MinecraftSsForensics.exe`:

```powershell
Invoke-WebRequest "https://raw.githubusercontent.com/TanmayGarg2009/minecraft-ss-forensics/master/launch.ps1" -OutFile "$env:TEMP\launch.ps1"
powershell -ExecutionPolicy Bypass -File "$env:TEMP\launch.ps1"
```

Or run a pre-downloaded binary directly:

```cmd
MinecraftSsForensics.exe
```

### Option 2: Build From Source (.NET 8.0 SDK)

```powershell
git clone https://github.com/TanmayGarg2009/minecraft-ss-forensics.git
cd minecraft-ss-forensics
.\build.ps1
```

Running `.\build.ps1` restores NuGet packages, runs the full test suite, and outputs a standalone single-file `release\win-x64\MinecraftSsForensics.exe` with `checksums.sha256`.

---

## How Scanning Works

1. **Single Consent Prompt** (`MinecraftSsForensics.exe`): Displays the exact local collection scope and privilege status (`Standard User` vs `Administrator`). Press `Enter` or `Y` to run—no gamemode menus or extra configuration questions.
2. **Automatic Full Coverage**:
   - Auto-discovers `.minecraft`, Prism Launcher, MultiMC, Modrinth App, CurseForge, Feather, Lunar, SKlauncher, ATLauncher, GDLauncher, TLauncher, Badlion, LabyMod, and any live `--gameDir` passed to a running `javaw.exe`.
   - Audits all installed JARs (including nested folders, disabled/renamed files, disguised `MZ`/`PK` headers, and static bytecode) under the unified all-modes ruleset and checks exact SHA-512 hashes online against Modrinth.
   - Inspects `resourcepacks/` and `shaderpacks/` archives for cloaked `.jar`/`.class`/`.dll`/`.exe`/script payloads or X-Ray markers, plus instance subfolders (`config/`, `saves/`, `screenshots/`, `crash-reports/`).
   - Audits running `java`/`javaw`/macro processes for loaded DLLs, JVM `-javaagent`/`-Dfabric.addMods` flags, open kernel file handles, external memory handles, PEB-unlinked DLLs, unbacked threads, `wglSwapBuffers` render hooks, spoofed Windows system process paths, and bounded memory cheat strings.
   - Checks Prefetch (`.pf`), BAM/DAM, ShimCache, NTFS `$UsnJrnl` deletion records, UserAssist, Jump Lists, WER/CrashDumps, `%TEMP%\hsperfdata_*`, `ConsoleHost_history.txt`, Downloads/Desktop/Startup/Temp/`$Recycle.Bin`, peripheral macro profiles (LGHUB/Synapse/Wooting/Bloody7), offline DNS cache, Chrome/Edge/Brave/Opera/Firefox cheat-domain history, and Windows anti-forensic tampering (cleared Event Logs `104`/`1102`, clock jumps `4616`, `vssadmin`/shadow deletion commands, ReadOnly Prefetch, IFEO, Defender exclusions, `hosts` overrides).
3. **Interactive Post-Scan Menu**:
   - `[G]` **Show in GUI**: Opens the offline interactive HTML report (`Overview` with Cheat Likelihood gauge + running processes, `Instances & Mods` showing exact root paths & per-instance mod lists, `All Findings`, `Processes & DLLs`, `History & Files`, and `Correlation & Scope`).
   - `[S]` **Save Report**: Exports sealed `.json`, `.txt`, `.csv`, `.md`, and/or `.html`.
   - `[M]`, `[F]`, `[C]`, `[V]`: Inspect mods, detailed findings, collector outcomes, or verify an existing JSON report SHA-256 seal in CMD.

### Headless CLI Usage

```cmd
MinecraftSsForensics.exe scan --consent --full-audit --gui --output C:\SS_Reports
MinecraftSsForensics.exe verify C:\SS_Reports\MinecraftSsForensics_rep_xxxx.json
MinecraftSsForensics.exe inspect C:\SS_Reports\MinecraftSsForensics_rep_xxxx.json
```

Useful switches: `--mode QUICK|FULL`, `--policy <id>`, `--dir <path>`, `--format json,txt,csv,markdown,html,all`, `--skip-string-scan`, `--skip-antiforensics`, `--skip-browser`.

---

## Understanding Findings & Limitations

- **Facts vs. Inferences**: Every finding records both `WhatIsProven` and `WhatIsNotProven` so passive disk presence, unverified community mods, or historical artifacts are never inflated into false active-cheating accusations.
- **Calibrated Risk Percentage**: The summary risk score weights corroborated evidence (active `javaw.exe` association > verified bytecode/execution > anti-forensic signals). Unlisted legitimate mods contribute `0%`. Disk-only or historical traces are capped below active-cheat scores.
- **Privilege Scope**: Standard User works for mods, user registries, staging folders, browser SQLite copies, and own-process modules. Running an elevated Administrator shell unlocks `C:\Windows\Prefetch`, NTFS `$UsnJrnl`, `Security` Event Logs (`1102`/`4616`), and Defender `DetectionHistory`. Unavailable collectors are always marked explicitly and produce an `Inconclusive` verdict rather than a false clean pass.
- **Privacy**: Authentication tokens (`--accessToken`, `--uuid`), session strings, and Windows usernames (`C:\Users\<name>\...` -> `C:\Users\[REDACTED_USER]\...`) are scrubbed before any report is written or opened.

---

## Further Reading

- [Player Guide](PLAYER_GUIDE.md) — running scans, permissions, and exporting reports
- [Staff Guide](STAFF_GUIDE.md) — verifying SHA-256 seals and evaluating evidence fairly
- [Architecture](ARCHITECTURE.md) & [Report Schema](REPORT_SCHEMA.md) — pipeline stages and JSON structure
- [Limitations](LIMITATIONS.md) & [Security](SECURITY.md) — telemetry bounds and threat model

## License

Released under the [MIT License](LICENSE).
