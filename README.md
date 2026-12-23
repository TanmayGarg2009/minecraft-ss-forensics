# Minecraft SS Forensics

A read-only cross-platform forensic scanner (Windows 10/11, macOS, Linux) for Minecraft screenshare checks. It audits local installations, running Java processes (including live HotSpot Metaspace), Modrinth/CurseForge hashes, bytecode/Mixin patterns, Windows execution and deletion history, VSS/raw `$MFT` recovery artifacts, and scoped browser download metadata after one consent confirmation. Every finding is graded into **Verified Proof** vs. **Unverified Historical Leads**, scored with recency decay, and viewable in an offline interactive HTML report.

No kernel drivers, process injection, remote code execution, OAuth/session token reads, or Windows Defender modifications are ever used.

## Getting Started

### Option 1: Download & Verify Latest Release (`v5.1.0`)

**Windows (PowerShell — zero `.NET` runtime prerequisite):**

```powershell
Invoke-WebRequest "https://raw.githubusercontent.com/TanmayGarg2009/minecraft-ss-forensics/master/launch.ps1" -OutFile "$env:TEMP\launch.ps1"
powershell -ExecutionPolicy Bypass -File "$env:TEMP\launch.ps1"
```

Or download `MinecraftSsLauncher.exe` from [GitHub Releases](https://github.com/TanmayGarg2009/minecraft-ss-forensics/releases/latest) directly. Both verify the published SHA-256 checksum fail-closed before launching `MinecraftSsForensics.exe`.

**macOS (Apple Silicon & Intel):**

```sh
curl -fsSL "https://raw.githubusercontent.com/TanmayGarg2009/minecraft-ss-forensics/master/install-mac.sh" -o /tmp/install-mac.sh && sh /tmp/install-mac.sh
```

**Linux (x64):**

```sh
curl -fsSL "https://github.com/TanmayGarg2009/minecraft-ss-forensics/releases/latest/download/minecraft-ss-launcher.sh" -o /tmp/ss-launcher.sh && sh /tmp/ss-launcher.sh
```

Companion docs, downloads, OS checklists, and searchable Knowledge Base: https://tanmaygarg2009.github.io/minecraft-ss-forensics-site/

### Option 2: Build From Source (.NET 8.0 SDK)

```powershell
git clone https://github.com/TanmayGarg2009/minecraft-ss-forensics.git
cd minecraft-ss-forensics
.\build.ps1 -CrossPlatform
```

Running `.\build.ps1 -CrossPlatform` restores NuGet packages, runs all 313 tests, publishes single-file binaries for `win-x64`, `osx-arm64`, `osx-x64`, and `linux-x64` (plus `MinecraftSsLauncher.exe`), exports `knowledge-base-bundle.json`, and generates `checksums.txt` / `checksums.sha256`.

---

## How Scanning Works

1. **Single Consent Prompt** (`MinecraftSsForensics.exe`): Displays the exact local collection scope and privilege status (`Standard User` vs `Administrator`). Press `Enter` or `Y` to run—no gamemode menus or extra configuration questions.
2. **Automatic Full Coverage**:
   - Auto-discovers `.minecraft`, **Polyfrost OneClient** (`clusters/*`, `hotwire/added`), Prism Launcher, MultiMC, Modrinth App, CurseForge, Feather, Lunar, SKlauncher, ATLauncher, GDLauncher (Carbon/Next), XMCL, HMCL, PCL2, Salwyrr, Crystal Launcher, TLauncher, Badlion, LabyMod, Flatpak/Snap roots, shallow secondary-drive roots (`D:\`, `E:\`, etc.), and dynamically walks sibling `clusters/`/`instances/`/`profiles/`/`modpacks/`/`versions/` from any running `javaw.exe` or open `.jar` handle.
   - Evaluates an explicit **per-instance "Hack Loaded?" verdict** (`YES - VERIFIED LOADED`, `POSSIBLE - REVIEW`, `NO - CLEAN`, or `UNVERIFIED - INCOMPLETE`) separating active/installed cheats from external downloads or `Windows.old` leftovers, alongside **Active Instance Risk %** vs. **Historical / External Risk %** and an exact-point **Score Breakdown**.
   - Audits all installed JARs (including nested Jar-in-Jar, disabled/renamed files, disguised `MZ`/`PK` headers, and static dual-mapping bytecode/Mixin rules for `1.20.4–1.21.11` Intermediary and `26.1+` Mojmap) and checks exact hashes against Modrinth batch `/v2/version_files` (plus optional CurseForge `/v1/fingerprints/432` when `CURSEFORGE_API_KEY` or `--curseforge-key` is supplied).
   - Inspects `resourcepacks/` and `shaderpacks/` archives for cloaked `.jar`/`.class`/`.dll`/`.exe`/script payloads or X-Ray markers, plus instance subfolders (`config/`, `saves/`, `screenshots/`, `crash-reports/`).
   - Audits running `java`/`javaw`/macro processes for loaded DLLs, wiped PE headers, JVM `-javaagent`/`-Dfabric.addMods` flags, active AttachListener pipes, open kernel file handles, external memory handles, PEB-unlinked DLLs (Authenticode/DriverStore gated), unbacked threads, `wglSwapBuffers` hooks, **live HotSpot Metaspace class enumeration** (`gHotSpotVMStructs` dynamically resolved via read-only `ReadProcessMemory`), `MEM_IMAGE` Copy-on-Write `.text` scars, and (when elevated) read-only `DPS`/`PcaSvc`/`DcomLaunch`/`DWM`/`Explorer`/`CSRSS` traces.
   - Checks Prefetch (`.pf`), Windows 11 PCA logs, structured `Amcache.hve` (`InventoryApplicationFile` SHA-1), `SRUDB.dat` (read-only temp copy via `esent.dll`), `ActivitiesCache.db`, `WER`, `Windows.db`, BAM/DAM, ShimCache (`10ts`), ShellBags, 7-Zip history, NTFS `$UsnJrnl` (including secure-wipe sequences and journal resets), read-only existing **VSS snapshot recovery**, **raw `$MFT` parsing** (TRIM/HDD-gated), compressed `YYYY-MM-DD-N.log.gz` session correlation (mod IDs, Mixin entries, multiplayer joins, missing-sequence gaps), UserAssist, Jump Lists, `RecentDocs`, `RunMRU`, `TypedPaths`, `SUBST`, CrashDumps, `ConsoleHost_history.txt`, PowerShell `4104`, CodeIntegrity `3076`/`3089`, AppLocker `8002`, Defender Operational `5007`/`1116`/`1117`, SCM `7036`/`7040`, Security `4688`/Sysmon, macro profiles, offline DNS cache, scoped Chromium/Firefox downloads, kernel integrity (`DSE`/`TestSigning`/`DebugMode`), persistence hijacks, and cross-platform macOS/Linux telemetry (`DYLD_INSERT_LIBRARIES`, `vmmap`, `/proc/<pid>/maps`, `/memfd:`, Trash, LaunchAgents/systemd).
   - Discovers Minecraft alt accounts across launchers (usernames, UUIDs, account types, launcher names, and last-used timestamps only — zero tokens read).
3. **Interactive Post-Scan Menu**:
   - `[G]` **Show in GUI**: Opens the detailed offline interactive HTML dashboard (`Overview`, `Instances & Mods`, `All Findings`, `Processes & DLLs`, `History & Files`, `Alt Accounts`, `Knowledge Base`, and `Correlation & Scope`).
   - `[S]` **Save Report**: Exports sealed `.json`, `.txt`, `.csv`, `.md`, and/or `.html`.
   - `[M]`, `[F]`, `[C]`, `[V]`: Inspect mods, detailed findings, collector outcomes, or verify an existing JSON report SHA-256 seal in CMD.

### Headless CLI Usage

```cmd
MinecraftSsForensics.exe scan --consent --full-audit --gui --output C:\SS_Reports
MinecraftSsForensics.exe verify C:\SS_Reports\MinecraftSsForensics_rep_xxxx.json
MinecraftSsForensics.exe inspect C:\SS_Reports\MinecraftSsForensics_rep_xxxx.json
MinecraftSsForensics.exe export-kb knowledge-base-bundle.json
```

Useful switches: `--mode QUICK|FULL`, `--policy <id>`, `--dir <path>`, `--curseforge-key <key>`, `--format json,txt,csv,markdown,html,all`, `--skip-string-scan`, `--skip-antiforensics`, `--skip-browser`.

---

## Understanding Findings & Limitations

- **Two-Tier Evidence Grading**: Every finding separates **Verified Proof** (file content, Modrinth/CurseForge hash, bytecode/Mixin hit, recovered VSS/MFT bytes, Amcache SHA-1, Defender/CI hash, or live Metaspace/memory) from **Unverified Historical Leads** (filename/metadata-only traces with no surviving content), alongside `WhatIsProven` and `WhatIsNotProven`.
- **Recency Decay & Systemic False-Positive Guardrails**: Findings decay across *Active Session*, *< 24h*, *< 7d*, *< 30d*, and *> 30d*. Uncorroborated weak/filename-only signals (MRU/LNK, clean unverified mods, non-MC temp installers, audit utilities) are hard-capped below **30%**. Validly Authenticode-signed trusted-publisher binaries (excluding BYOVD drivers), hash-verified renamed mods, duplicate mod IDs, benign OS/cloud ADS streams, and known SS/audit tools (`Audit/SS Utility`) are downgraded to Informational. Ambiguous short words only match with Minecraft/mod context or compound cheat qualifiers.
- **Privilege Scope**: Standard User works for mods, user registries, staging folders, browser SQLite copies, and own-process modules. Running an elevated Administrator shell unlocks `C:\Windows\Prefetch`, NTFS `$UsnJrnl`, existing VSS snapshots, raw `$MFT`, `SRUDB.dat`, `Amcache.hve`, `Security` Event Logs (`1102`/`4616`), and Defender logs. Unavailable collectors are always marked explicitly and produce an `Inconclusive` verdict rather than a false clean pass.
- **Privacy**: Authentication tokens (`--accessToken`, `--uuid`), session strings, and Windows usernames (`C:\Users\<name>\...` -> `C:\Users\[REDACTED_USER]\...`) are scrubbed before any report is written or opened.

---

## Further Reading

- [Player Guide](PLAYER_GUIDE.md) — running scans, permissions, and exporting reports
- [Staff Guide](STAFF_GUIDE.md) — verifying SHA-256 seals and evaluating evidence fairly
- [Architecture](ARCHITECTURE.md) & [Report Schema](REPORT_SCHEMA.md) — pipeline stages and JSON structure
- [Limitations](LIMITATIONS.md) & [Security](SECURITY.md) — telemetry bounds and threat model

## License

Released under the [MIT License](LICENSE).
