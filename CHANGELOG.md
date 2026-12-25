# Changelog

Notable changes to **Minecraft SS Forensics**. Formats follow [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [5.3.0] - 2026-12-25

### Systemic Low-False-Positive Architecture (Zero App-Specific Whitelisting)
- **Universal CA-Verified Authenticode Gate (`AuthenticodeTrustValidator`)**: Added `IsValidCaSignedNonBlockedBinary`, trusting any cryptographically valid CA-chained Authenticode signature (not expired, revoked, tampered, self-signed, BYOVD, or cheat-matched) instead of only 15 hardcoded vendors. Applied to non-injection, non-BYOVD findings (`FILE-DISGUISED-PAYLOAD`, Prefetch JVM loader checks, `PROC-UNSIGNED-NONRUNTIME-DLL`, etc.) while keeping the stricter publisher allowlist for stealth exceptions (e.g., PEB-unlinked GPU DriverStore DLLs).
- **Structural Prefetch Precision (`HistoricalEvidenceScanner`)**: Skipped setup/installer/updater/uninstaller `.pf` files from Minecraft deleted-mod/temp-DLL tracking, required actual `JVM.DLL` loading (or a missing/deleted exe referencing Minecraft paths) for `EXEC-PREFETCH-JVM-LOADER`, and skipped validly CA-signed executables present on disk so browsers, file pickers, archivers, and IDE tools never false-flag.
- **SRUM Evidence Honesty (`SrumParser`, `EvidenceTierClassifier`, `FindingCategoryMapper`)**: Reclassified `HIST-SRUM-DELETED-EXE` out of `VerifiedProof` / `ConfirmedCheat` into `UnverifiedHistoricalLead` / `SuspiciousNeedsReview` (SRUM records paths and byte counters only — never content or hashes), and marked any non-cheat deleted `Downloads\` or `Temp\` executable outside the `±2h` Minecraft session window as `Informational`.
- **Cheat Signature, Refmap & Lookalike Boundaries (`CheatDetectionDatabase`, `LookalikeDetector`)**: Enforced segment/token boundaries in `MatchClassOrPackage`, replaced bare `"Doomsday"` with bounded `"doomsday.client"` / `"bot.Doomsday"`, removed default Fabric Loom template `"client-refmap.json"` from combat bytecode keywords, trimmed generic QoL tokens (`elytraswap`, `keypearl`, `nobounce`, `fakepunch`, `auctionsniper`) from `HighSpecificityMemoryIndicators`, expanded structural temp installer dirs (`\squirreltemp\`, `\temp\msi*.tmp\`), and changed `LookalikeDetector` to stem-bounded matching excluding addon/compat suffixes (`-extra`, `-compat`, `-addon`, `-fix`, `-api`, etc.).
- **Corroborated Risk Scoring (`CheatingLikelihoodCalculator`, `StandaloneScannerEngine`)**: Required `MOD-EMBEDDED-EXECUTABLE` to match a cheat signature / `imgui` / `jnativehook` before qualifying as `ConfirmedCheatArtifact` / `91%+` floor (unverified audio/helper DLLs remain `StrongIndicator` / `ContextualReview`), downgraded bare unverified `java.lang.instrument` references without obfuscation or combat targets to `Medium / Needs Review`, moved `KERNEL-SECUREBOOT-DISABLED`, `KERNEL-MEASUREDBOOT-ANOMALY`, and `MACRO-PERIPHERAL-CONFIG` out of the execution-cheat bucket, required a `High+` anti-forensic finding or `tamperBucket >= 18` before lifting the `29%` uncorroborated cap, and corrected `MOD-MODRINTH-LOW-DOWNLOADS` text from `"under 2,000"` to `"under 500"`.

## [5.2.0] - 2026-12-25

### Major Clean-PC False-Positive Elimination (`rep_de72919ae19e` Audit)
- **Package-Boundary Fix for `catlean` (`CheatDetectionDatabase`)**: Required dot/slash package boundaries (`thunder.catlean`, `me.catlean`, `net.catlean`, `com.catlean`, `catlean.`, `catlean/`) instead of bare substring `"catlean"`, stopping false `Critical` / `YES - VERIFIED LOADED` hits on **Polyfrost Polydium** (`org/polyfrost/polydium/client/VulkanAvailability.class`).
- **Modrinth / CurseForge Hash-Verified Mod Hygiene (`StandaloneScannerEngine`, `LookalikeDetector`)**: Exact hash-verified official releases (e.g., **spark**, **Screencapper**, **UniLib**, **OneConfig**, **PolyPlus**) no longer trigger `High`/`Critical` `+64 pts` alerts for bundled native helpers (`attach_hotspot_windows.dll`), webhook/process APIs, nested JARs, multi-release packaging, or Java Agent manifests — downgraded cleanly to `Informational` (`0 pts`).
- **VSS & Raw `$MFT` Recovery Precision (`VssSnapshotInspector`, `RawMftScanner`)**: Stopped flagging bare vanilla Mixin target hits (`class_1511`, `method_1536`, `getBoundingBox`) as `RECOVERED-VSS-CHEAT` / `RECOVERED-MFT-CHEAT` (`+64 pts` each on `better-ping-display`, `ridingmousefix`, `ShieldFixes`, `AnchorOptimizer`, `ClientSideCrystals`, `marlows-crystal-optimizer`). Now requires actual cheat signatures, high-confidence single-feature rules, or obfuscated behavioral combat traits.
- **Crystal Optimizers Under `All Gamemodes` (`ModPolicyRegistry`)**: Changed `RULE-ALL-WALKSY` (`Marlow's Crystal Optimizer`, `Walksy Crystal Optimizer`) under the default **All Gamemodes** ruleset from `PROHIBITED` to `NEEDS_REVIEW` (*"Legitimate Modrinth optimization mod — NOT a hacked client; verify against your server's rules"*). Strict tournament banning remains available under the explicit `crystal-pvp-v1` policy.
- **Inno Setup / Stremio / Installers (`FileDiscoveryScanner`, `CheatDetectionDatabase`, `SrumParser`)**: Skipped Inno Setup / NSIS temp installer stubs (`AppData\Local\Temp\is-*.tmp\`, `\_isetup\`, e.g., `StremioSetup-v5.0.31_x64.tmp`, `_setup64.tmp`) in `FILE-DISGUISED-PAYLOAD`, recognized common desktop/dev installers (`python`, `winrar`, `OneClient`, `Antigravity IDE`, `Steam`, `Chrome`, `Brave`, `Roblox`, `Spotify`, `EpicGames`, `Stremio`), and downgraded non-cheat deleted `Downloads\` EXEs outside `±2h` of `javaw.exe` in SRUM to `Informational`.
- **Prefetch OS Apps & `wevtutil.exe` Scoring (`HistoricalEvidenceScanner`, `CheatingLikelihoodCalculator`, `StandaloneScannerEngine`)**: Excluded `PickerHost.exe` and other Windows shell/productivity apps from `EXEC-PREFETCH-JVM-LOADER`, routed `EXEC-ANTIFORENSIC-TOOL-RUN` into the bounded anti-forensic tamper bucket (instead of `+28 pts` execution cheat points), and clarified that Windows Update/installers routinely invoke `wevtutil.exe` (`Medium / NeedsReview` without Event Log clear `1102`/`104`).
- **Plain-English Windows Service Names (`AntiForensicScanner`)**: Added human-readable labels for cryptic Windows acronyms (`DusmSvc (Data Usage Monitor)`, `DPS (Diagnostic Policy Service)`, `DiagTrack (Windows Diagnostics & Telemetry)`, `PcaSvc (Program Compatibility Assistant)`, `SysMain (Windows Prefetch / Superfetch)`, `WSearch (Windows Search Indexer)`, `CDPSvc`, `DcomLaunch`).
- **Instance Verdict Precision**: Stopped isolated low-risk `EXEC-PREFETCH-DELETED-TARGET` mod-update records from turning `36/36` verified clean Modrinth profiles into `POSSIBLE - REVIEW`.

---

## [5.1.1] - 2026-12-24

### Hotfix — USN Journal Infinite Loop on Routine Log Rotation
- Fixed a critical infinite loop in `HistoricalEvidenceScanner` where skipping routine launcher log-rotation records (`latest.log`, `previous.log`, `last-close.log`) executed `continue;` before advancing the USN record `offset`, causing scans to hang permanently at `75%` when running as Administrator.

---

## [5.1.0] - 2026-12-23

### Real-World Multi-Launcher Discovery, Per-Instance "Hack Loaded?" Verdict & False-Positive Fixes
- **Universal Third-Party Launcher Discovery (`InstallationLocator`, `StandaloneScannerEngine`)**:
  - Added native discovery for **Polyfrost OneClient** (`clusters\*\mods`, `hotwire\added\*.jar`), **GDLauncher Carbon/Next**, **XMCL**, **HMCL**, **PCL2**, **Salwyrr**, **Crystal Launcher**, **LabyMod v4**, and shallow multi-drive roots across all fixed Windows drives (`D:\`, `E:\`, etc.).
  - Added `DiscoverSiblingInstancesFromRuntimeHints(...)` to walk upward from any running `javaw.exe` path, `--gameDir`, or open `.jar` handle and automatically discover sibling `clusters/`, `instances/`, `profiles/`, `modpacks/`, and `versions/` directories for arbitrary custom launchers.
  - Enhanced `ReadVersionMetadata` to extract Minecraft version & loader (`Fabric`, `Quilt`, `NeoForge`, `Forge`) from `cluster.json`, `profile.json`, `versions/*.json`, and `logs/latest.log`.
- **Per-Instance "Did a Hack Load in Each Instance?" Verdict & Transparent Score Breakdown (`StandaloneScannerEngine`, `CheatingLikelihoodCalculator`, `StandaloneHtmlExporter`, `ConsoleReportRenderer`)**:
  - Computes explicit per-instance verdict (`YES - VERIFIED LOADED`, `POSSIBLE - REVIEW`, `NO - CLEAN`, or `UNVERIFIED - INCOMPLETE / NO MODS FOUND`) separating hacks actually loaded in a Minecraft instance from external downloads or previous OS installs (`Windows.old`).
  - Splits risk display into **Active Instance Risk %** vs. **Historical / External Risk %** with an expandable exact-point **Score Breakdown** (`+N pts [...]`).
- **Critical Real-World False-Positive Fixes**:
  - **HotSpot Metaspace (`HotSpotMetaspaceScanner`)**: Raised `maxLoaders` from `256` to `8,192` (`maxClasses = 60,000`, `2.5s` cap) so heavily modded Fabric JDK 25 JVMs no longer truncate at 256 hidden lambda loaders.
  - **JNI/Hook DLL Precision (`ProcessScanner`)**: Stopped flagging bare `SetThreadContext` (used by MinGW `libwinpthread-1.dll` / `imgui-java`) as `PROC-INJECTED-JNI-DLL` — now requires JNI/JVMTI attach imports, native hook markers, cheat strings, or `>= 2` real cross-process injection APIs. Recognized launcher/mod runtime native folders (`metadata\natives\`, `polyplus\natives\`, `.djl.ai`, `onnxruntime-java`, `eos-natives-`, `c2me-opts-natives-`) while keeping `imgui-java*.dll` un-whitelisted for cheat-JAR escalation correlation.
  - **Prefetch JVM Loader Noise (`HistoricalEvidenceScanner`)**: Excluded built-in Windows shell/UWP/archive apps (`DataExchangeHost`, `DllHost`, `Photos`, `SystemSettings`, `WerFault`, `NanaZip`, `7zFM`, `WinRAR`, etc.) and legitimate Minecraft launchers (`OneClient`, `Modrinth`, `PrismLauncher`, `SKlauncher`, `Lunar`, `Feather`, `CurseForge`, etc.) from `EXEC-PREFETCH-JVM-LOADER`.
  - **`Windows.old` Leftovers (`ServiceMemoryForensics`, `RegistryScanner`, `CheatingLikelihoodCalculator`)**: Properly tagged `\windows.old\` paths as `[Windows.old]` (`Medium` / `UnverifiedHistoricalLead`, never `Active Session` Critical), stripped stray prefix byte artifacts before drive paths, and capped them out of active-instance risk.
  - **Installers, Browser Downloads, USN, `$MFT` & Duplicate Cross-Checks**: Extended zero-regex `IsTempInstallerOrUpdater` for glued installer/driver tokens (`PowerToysUserSetup`, `SetupExitLag`, `whql`, `dch`, `driver`), downgraded non-cheat/non-MC deleted browser downloads (e.g., `oCam`) to `Low`, filtered routine launcher log rotation (`hotwire\logs\`, `previous.log`, `last-close.log`) from `HIST-USN-SCOPED-DELETION`, fixed duplicate `Session log cross-check` notes and skipped High Temp-DLL escalation when a JAR was explicitly listed in the loader's mod list, and stopped flooding clean `$MFT` file-copy/OS-upgrade `$SI < $FN` dates as `[TIMESTOMP]`.
  - Removed UTF-8 BOM from generated `.sha256` and `checksums.txt` manifests in `build.ps1`.

---

## [5.0.0] - 2026-12-23

### Two-Tier Evidence Grading, Live HotSpot Metaspace, Dual-Mapping Bytecode Engine & Deep Recovery Forensics
- **Two-Tier Evidence Grading & Recency-Weighted Scoring (`EvidenceTierClassifier`, `CheatingLikelihoodCalculator`)**:
  - Splits findings into **Verified Proof** (file content, cryptographic hash, recovered VSS/MFT bytes, Amcache SHA-1, Defender/CI hash, SRUM, or live `javaw.exe` Metaspace/memory) vs. **Unverified Historical Leads** (filename/metadata-only USN, `RecentDocs`, `OpenSavePidlMRU`, `Prefetch`, `ShimCache`, `JumpLists`), plus **Anti-Forensic Anomalies** and **Contextual Review**.
  - Replaces the old binary 10-day cutoff with tiered recency decay (`Active Session`, `< 24h`, `< 7d`, `< 30d`, `> 30d`) so stale or filename-only leads never inflate a current-session verdict to `99% Very High`.
- **Compressed Session Log Correlator (`SessionLogCorrelator`)**:
  - Parses up to 40 newest `YYYY-MM-DD-N.log.gz` and `latest.log` files per instance for loaded mod IDs/versions, Mixin entries, session duration, multiplayer server joins, and missing-sequence log gaps (`HIST-LOGGZ-GAP`).
  - Automatically cross-checks deleted JAR timestamps against nearby session logs to distinguish harmless renamed/updated mods from unlogged or multiplayer-active cheat sessions.
- **Live `javaw.exe` HotSpot Metaspace & CoW `.text` Scars (`HotSpotMetaspaceScanner`)**:
  - Dynamically parses `jvm.dll`'s exported `gHotSpotVMStructs` table via read-only `ReadProcessMemory` (JDK 17, 21, and 25 — zero hardcoded struct offsets, unaffected by `-XX:+DisableAttachMechanism` or locked `hsperfdata`), diffs live classes against verified disk JARs + `META-INF/jars` children, and gracefully degrades on OpenJ9/unknown builds.
  - Scans `MEM_IMAGE` executable pages via `QueryWorkingSetEx` for private Copy-on-Write (`Shared == 0`) scars left by inline hooks or self-destruct restoration while strictly excluding HotSpot's `MEM_PRIVATE` RWX JIT `CodeCache`.
  - Correlates live Metaspace classes against open `.jar` handles (`PROC-HANDLE-STRIPPING`) to highlight potential `DUPLICATE_CLOSE_SOURCE` evasion.
- **Standalone Single-Feature Dual-Mapping Bytecode Engine (`StaticBytecodeAnalyzer`, `SafeArchiveInspector`, `CurseForgeVerificationProvider`)**:
  - Fixed CurseForge lookup to batch `POST /v1/fingerprints/432` (Murmur2 seed `1`, ASCII `9/10/13/32` stripped) when optional `CURSEFORGE_API_KEY` or `--curseforge-key` is configured, wired alongside Modrinth batch `/v2/version_files` (`sha512`) and recursive Jar-in-Jar SHA-512 hashing.
  - Added JVM method `Code` opcode (`PUTFIELD`/`PUTSTATIC`/`INVOKEVIRTUAL`/`INVOKESTATIC`/`INVOKEINTERFACE`/`IXOR`/`LXOR`) and annotation attribute decoding (`@Mixin`, `@Inject(cancellable=true)`, `@ModifyReturnValue`, `@Invoker`, `@At("RETURN")`).
  - Added verified dual-mapping rules (`1.20.4–1.21.11` Intermediary verified directly against Mojang/Fabric Maven `.tiny` files + `26.1+` Mojmap + `1.21.5+` `RenderPipeline` `NO_DEPTH_TEST`): Hitbox/Reach (`method_5871`, `method_55755`, `field_47820`, `field_47759`), Timer/Velocity/Speed (`field_51958`, `field_51965`, `method_5750`, `method_6091` + `class_2828`), Standalone ESP/StorageESP (`method_5851`/`method_27022` + `method_23286`, `NO_DEPTH_TEST` + container `BlockEntity`), AutoClicker/Crystal-Anchor (`method_1536`/`method_1583`/`method_2918`/`method_1420` + `field_1752`), reflection+XOR/Base64, unreferenced high-entropy `assets/*.bin` (`>= 7.90`), lookalike package prefixes (`net/fabric/`), and dual mod + `Main-Class`/`Premain-Class` entrypoints — all gated behind Modrinth/CurseForge hash verification and a class-level Mixin false-positive firewall.
- **Deep Disk, Deleted-File Recovery & Anti-Self-Destruct Forensics (Windows Admin, Read-Only)**:
  - `VssSnapshotInspector`: read-only `Win32_ShadowCopy` recovery (`\\?\GLOBALROOT\...`, zero shadow/symlink creation) producing Content-Verified Proof when deleted cheat JARs/EXEs/DLLs survive in existing restore points.
  - `RawMftScanner`: sector-aligned 64-bit raw `$MFT` parsing (`IN_USE=0`, USA fixups, resident `$DATA`, `$SI`/`$FN` timestamps) with TRIM/seek-penalty gating (`DisableDeleteNotify` + `IOCTL_STORAGE_QUERY_PROPERTY`) so non-resident recovery runs only on HDDs or TRIM-disabled volumes.
  - USN Journal secure-wipe sequence detection (`HIST-USN-SECURE-WIPE`: `DATA_OVERWRITE` + `TRUNCATION`/`RENAME` → `FILE_DELETE` on the same FRN) and journal reset tracking (`HIST-USN-JOURNAL-RESET`).
  - Pure-managed `RegfHiveParser` + `AmcacheParser` (`InventoryApplicationFile`/`InventoryDriverBinary` SHA-1 `FileId` with 30 MiB cap annotation + `ProgramId`→PCA cross-link), Windows-only `SrumParser` (`esent.dll` strictly on a deleted-in-`finally` temp copy, skipped if dirty), structured `ShimCache` `"10ts"` tamper detection + `CustomDestinations` JumpLists, `SurvivingArtifactsScanner` (`ActivitiesCache.db`, `WER` `Report.wer` `FaultModuleName`, bounded `Windows.db`/`Windows.edb`).
  - Extended Event Log auditing: `CodeIntegrity` `3076`/`3089` ActivityID hash linking, `AppLocker` `8002`, SCM `7036`/`7040` core service stops/disables, and Security `4688` / Sysmon `1` wipe commands (`vssadmin`/`wmic shadowcopy`/`diskshadow`/`fsutil`).
- **Systemic False-Positive Refactor (Zero-Regex Matching & `< 30%` Corroboration Cap)**:
  - Replaced substring/Regex filename & trace checks across `CheatDetectionDatabase`, `HistoricalEvidenceScanner`, and `ServiceMemoryForensics` with deterministic tokenizer/boundary/wildcard helpers; ambiguous short words (`echo`, `onyx`, `rise`, `flux`, `drip`, `raven`, `nova`, `aura`, `vape`, `future`, `impact`, `meteor`, etc.) only trigger with Minecraft/mod context or compound cheat qualifiers.
  - Added cached Windows Authenticode trusted-publisher gate (`AuthenticodeTrustValidator`) downgrading validly signed binaries from trusted vendors (Microsoft, Intel, NVIDIA, AMD, Google, Discord, Roblox, Valve, JetBrains, REALiX/HWiNFO, Logitech, Razer, Corsair — excluding BYOVD drivers and explicit cheat/injection proof) to Informational.
  - Classified known screenshare/audit tools as `Informational` (`Audit/SS Utility`), downgraded non-cheat ephemeral temp `.exe` installers/updaters (including concatenated `*Setup.exe`/`*Installer.exe`/`*Updater.exe` stems) outside `±2h` of `javaw.exe` (never `.dll`/`.jar`), skipped benign OS/cloud ADS names (`Zone.Identifier`, `StreamedFileState`, `SmartScreen`, `OECustomProperty`, `favicon`, `com.dropbox.*`), emitted `MOD-RENAMED-GENUINE` and `MOD-DUPLICATE-ID` as `Informational`, and excluded SRUM/ESE transaction log rotation & GPU shader compiler `DPAS`/`Macro` strings.
  - Hard-capped uncorroborated weak/circumstantial signals at `29%` (`< 30%`, never High/Very High) while preserving `>= 90%` for verified cheat bytecode, VSS recovery, and live `javaw.exe` injection.
- **Cross-Platform CI Fix, Knowledge Base & Report UI**:
  - Updated `knowledge-base/{bypasses,cheats,os-guides}.json` (additive schema-compatible entries) and refreshed `StandaloneHtmlExporter` / `ConsoleReportRenderer` with Two-Tier KPI strips, Evidence Tier + Recency badges, Metaspace live-vs-disk panels, VSS/MFT recovered tables, `.log.gz` session corroboration, and Amcache/SRUM views.
  - Fixed cross-platform Windows backslash path parsing in `HistoricalEvidenceScanner`, `StandaloneScannerEngine`, and `V33ForensicHardeningTests.cs` so Windows, macOS, and Linux CI all pass.

---

## [4.0.0] - 2026-12-20

### Deep Cross-Platform Forensics, Versioned Knowledge Base, Alt Accounts & Zero-Prerequisite Launchers
- **Carry-Over `v3.3.2` Polish Fixes**:
  - Increased NTFS USN Journal primary-volume read budget (`12 s` / `8,000` iterations, secondary `4 s`) while explicitly capturing post-boot `JAVA.EXE-`/`JAVAW.EXE-` Prefetch tamper events (`ANTIFORENSIC-PREFETCH-USN-TAMPERED`).
  - Fixed double-escaped `&amp;middot;` entity in `StandaloneHtmlExporter` Overview category cards so separators render cleanly as `·`.
  - Deduplicated Windows Defender Operational Event `1116` (detection) and `1117` (action taken) pairs matching the same normalized `(FilePath, ThreatName)` within 30 seconds (`AntiForensicScanner.MergeCorrelatedDefenderFindings`).
- **Website-Ready Embedded Knowledge Base (`knowledge-base/` & `KnowledgeBaseLoader`)**:
  - Added versioned JSON schemas (`knowledge-base/schema/*.schema.json`) and curated offline datasets: 45 bypass techniques (`bypasses.json`), 7 cheat families (`cheats.json`), 4 OS verification guides (`os-guides.json`), and 22 official read-only tools (`tools.json`).
  - Embedded datasets directly inside `MinecraftSsForensics.Scanner` and added `export-kb` CLI command to emit `knowledge-base-bundle.json` for companion website consumption.
  - Added expandable **How This Works & Manual Verification** `<details>` drawers on HTML report findings and a searchable **Knowledge Base** tab.
- **Deep Windows & Kernel-Level Forensics**:
  - Added `NtfsDeepInspector`: bounded raw MFT `$STANDARD_INFORMATION` (`0x10`) vs `$FILE_NAME` (`0x30`) timestomp checks (`FSCTL_GET_NTFS_FILE_RECORD`, admin-gated), Unicode RTLO/invisible/mixed-script homoglyph spoofing (`FILE-UNICODE-SPOOFING`), scoped ADS checks on Minecraft/mods roots, and `Help\OEM\IndexStore\Cache` inspection.
  - Expanded `AntiForensicScanner` (12 critical services + `WinDefend`, `Bam` driver disabled check, System EID `10006` Recycle Bin clear, `Kernel-PnP/Configuration` EID `400`, ScriptBlock/ActivityFeed policy checks, Secure Boot/Measured Boot anomalies, and read-only suspended service thread inspection via `NtQuerySystemInformation(5)`).
  - Expanded `KernelAndPersistenceScanner` (PowerShell Operational `4103`/`4100` & classic `403`/`600`/`800`, plus optional read-only Sysmon Operational EID `6`/`7`/`8`/`10`/`11`).
  - Extended `HistoricalEvidenceScanner` (Prefetch Hidden attribute, duplicate SHA-256 overwrite anomaly, and spoofed-extension `PK\x03\x04` references), `ServiceMemoryForensics` (`DcomLaunch`, `DWM`, and `DPS` localhost MUP), `CheatDetectionDatabase` (additional BYOVD/LOLDrivers tokens), `StaticBytecodeAnalyzer` (Java 22+ Panama FFM, `allowAttachSelf`, self-deletion, base64 `PK`/`CAFEBABE`), `FileDiscoveryScanner` (expanded peripheral macro suites), and `UsbHistoryScanner` (calibrated FAT32/exFAT non-journaled drive context & cloud-sync folder notice).
- **Privacy-Safe Alt Account Discovery (`AltAccountScanner`)**:
  - Cross-platform discovery across Official Launcher, MS Store, `usercache.json`, LabyMod, SKlauncher (`accounts.bin` presence / v4.0 JSON), Prism/MultiMC, Modrinth (`app.db`, `Pooling=false`), Lunar, Feather, ATLauncher, TLauncher, and Badlion.
  - Strictly reads ONLY usernames, UUIDs, account types, launcher names, and last-used timestamps — **never** OAuth, access, or refresh tokens — with a dedicated `Alt Accounts` HTML tab and explicit consent-banner disclosure.
- **Cross-Platform `net8.0` Retargeting & Native Collectors**:
  - Retargeted `Scanner`, `Scanner.App`, and `Scanner.Tests` to `net8.0` (keeping WPF `Viewer.App` strictly Windows-only `net8.0-windows`).
  - Added `MacOsForensicCollector` (`DYLD_INSERT_LIBRARIES`, `vmmap`, shell histories, `~/.Trash`, `LaunchAgents`, `csrutil`/`spctl`, `LSQuarantineEventsV2`, macro apps) and `LinuxForensicCollector` (`/proc/<pid>/{exe,environ,maps}` `/memfd:` & deleted `.so`, shell histories/RC files, Trash, systemd user units, active `xdotool`/`ydotool`, `journalctl`), plus dynamic macOS/Linux/Flatpak/Snap roots in `InstallationLocator`.
- **Zero-Prerequisite Native Launchers & Cross-Platform Release CI**:
  - Added trimmed self-contained single-file `MinecraftSsLauncher.exe` (Windows, SHA-256 fail-closed, optional UAC prompt with standard-user fallback, zero Defender modifications), `MinecraftSsLauncher.command` + `install-mac.sh` (macOS), `minecraft-ss-launcher.sh` (Linux), and updated `build.ps1` and GitHub Actions workflows for Windows/macOS/Linux matrix builds.

---

## [3.3.2] - 2026-12-19

### Smart Deleted-File Escalation, Defender Operational Event Log, Session-Log Cross-Check & Scoped Download Audit
- **Smart Escalation for `EXEC-PREFETCH-DELETED-TARGET` (`StandaloneScannerEngine`, `FindingCategoryMapper`, `CheatingLikelihoodCalculator`)**:
  - Defaults isolated missing `mods\*.jar` / `Temp\*.dll` references to `Medium` (`Suspicious / Needs Review`) instead of `High` / `Anti-Forensic Tampering`.
  - Downgrades missing `mods\*.jar` files to `Low` / `Informational` when another JAR sharing the same normalized mod prefix exists in the same `mods\` folder (consistent with a normal mod update/version bump; numeric/tiny/generic names like `1.jar` never match as updates).
  - Escalates to `High` (`Anti-Forensic Tampering`) only when corroborated by: (a) USN Journal delete/overwrite/truncate/rename within 60 min of scan or after `javaw.exe` started, (b) a paired unknown deleted `AppData\Local\Temp\*.dll` from the same Prefetch/USN timeframe, or (c) a matching cheat artifact, overlapping Defender exclusion / Event 5007, core service restart, or log clear.
- **Windows Defender Operational Event Log Parser (`AntiForensicScanner`)**: Read-only queries `Microsoft-Windows-Windows Defender/Operational` for Event ID `5007` (exclusion additions and Real-Time/Behavior/Tamper Protection disabling, escalated to `High` tampering when near/during the Minecraft session) and Event IDs `1116`/`1117` (recent detections/actions on `.jar`/`.dll`/`.exe`/scripts in Minecraft, `Temp`, `Downloads`, or `Desktop`, preserving evidence even after deletion).
- **Deleted-JAR Session Log Cross-Check (`StandaloneScannerEngine`)**: Cross-checks deleted `mods\*.jar` files from Prefetch and USN against the corresponding profile's `latest.log` or newest `.log.gz` and records whether the mod ID appeared in Fabric/Quilt/Forge/NeoForge's loaded mod list or was absent/hidden.
- **Privacy-Scoped Chromium Download Metadata (`BrowserHistoryScanner`)**: Extends the safe read-only SQLite `downloads` check (Chrome/Edge/Brave/etc.) to catch recent `.jar`/`.dll`/`.exe`/`.zip` downloads matching cheat keywords, deleted Prefetch/USN filenames, or Minecraft/`mods` target folders (skipping benign on-disk Modrinth/CurseForge downloads and never dumping unrelated URLs or downloads).

---

## [3.3.1] - 2026-12-19

### Post-Reboot Prefetch Deleted-Target Recovery, USN Tail Coverage & False-Positive Fixes
- **Windows 10/11 Prefetch `\VOLUME{...-<serial>}\` Path Resolution (`HistoricalEvidenceScanner`)**: Maps Prefetch volume serial numbers directly to drive letters via `GetVolumeInformationW`.
- **Deleted Mod JAR / Temp DLL Recovery from `JAVAW.EXE-*.pf` (`EXEC-PREFETCH-DELETED-TARGET`)**: Scans all referenced paths inside `JAVAW.EXE-*.pf`/`JAVA.EXE-*.pf` for `mods\*.jar` or `AppData\Local\Temp\*.dll` entries that no longer exist on disk (excluding LWJGL/JNA/Opus/OpenAL/SQLite/Discord-RPC/VC++ runtimes), catching self-destructed hacks even after reboot with zero hardcoded cheat names.
- **USN Journal Tail Coverage & Ring Buffer**: Removes high-volume `FILE_CREATE`/`DATA_OVERWRITE` from the bulk forward read mask, expands chunks to `4 MB` / `8.0 s`, replaces the old FIFO 15-item cap with newest-first ring buffers prioritizing `.minecraft`/`.sklauncher`/`mods` deletions, and reports exact `reached NextUsn` vs. partial cutoff timestamp.
- **Prefetch False-Positive Exclusions**: Excludes `TESTHOST`, `VSTEST`, `GAMEBAR`, `TASKMGR`, `PROCESSHACKER`, `SYSTEMINFORMER`, `OBS64`, and `NVIDIA` from generic recent `.pf` loader/injector screening.

---

## [3.3.0] - 2026-12-19

### Windows 11 Prefetch Fix, Self-Destruct Forensics, Active Injection Correlation & Speed Hardening
- **Fixed Browser Spam Loop (`TerminalUi`)**: Exiting cleanly on EOF (`Console.ReadLine() == null`) and defaulting to `[Q]` after opening the browser report once so repeated `Enter` presses never loop infinitely.
- **Fixed Windows 10/11 Prefetch Decompression (`PrefetchParser`)**: Allocates the required `XPRESS_HUFF` workspace via `RtlGetCompressionWorkSpaceSize` before calling `RtlDecompressBufferEx` (eliminating `NTSTATUS 0xC00000E8`), corrects the SCCA v30/v31 timestamp offset to `0x80`, and adds recent non-Minecraft `.pf` screening for renamed loaders referencing `jvm.dll`/`javaw.exe`/`.minecraft`.
- **Fixed `89%` Stall & Timer Freeze (`FileDiscoveryScanner`, `AuthenticodeTrustValidator`, `SmoothConsoleProgressBar`)**:
  - Added `WTD_CACHE_ONLY_URL_RETRIEVAL` to `WinVerifyTrust`, `SearchOption.TopDirectoryOnly` on `$Recycle.Bin`, OneDrive offline placeholder skipping, a 12 s staging safety budget, and a fast central-directory pre-filter for pure Bukkit/Paper server plugin JARs.
  - Replaced the ThreadPool timer in `SmoothConsoleProgressBar` with a dedicated background thread, reliable 1 s elapsed ticks, `Working...` at stage ceilings instead of frozen ETA equilibrium, and temporary Windows QuickEdit Mode disabling (restored on exit).
- **Behavioral Active Injection Correlation (Zero Hardcoded DLL Names)**: Escalates `MOD-EMBEDDED-EXECUTABLE` + `PROC-SUSP-TEMP-MODULE` to `PROC-ACTIVE-EMBEDDED-DLL-INJECTION` (`Active Injection / Payload`, Critical) only when the parent JAR is not hash-verified on Modrinth/CurseForge and the loaded temp DLL is unsigned.
- **JVM Manual-Map & RWX Hardening (`ProcessScanner`)**: Pairs adjacent private `R`/`RW` `.rdata` pages when probing header-stripped `RX`/`RWX` regions and cross-checks unbacked thread start addresses without flagging bare HotSpot JIT/JNA RWX pages.
- **Deletion, CrashDump, VHD & Service Restart Forensics**:
  - Expanded NTFS USN Journal reads to 2 MB chunks / 2.8 s budget (strictly forward from `journal.FirstUsn`) covering `CREATE`, `OVERWRITE`, `TRUNCATION`, `DELETE`, `RENAME`, `.log`/`.log.gz`, and cached `OpenFileById` parent-directory resolution for `.minecraft`/`.sklauncher`/`mods`/`Temp`/`Downloads`.
  - Added bounded read-only `javaw.exe.*.dmp` (`CrashDumps`) scanning, VHD/VHDX virtual disk mount forensics (`Enum\SCSI`, `MountedDevices`, `VHDMP/Operational`), sparse `Prefetch` / recently cleared `%TEMP%` detection, and broader `ConsoleHost_history.txt` (`taskkill`, `del`, `Remove-Item`, `subst`).
  - Added Fast Startup-calibrated service restart checks for `DPS`, `SysMain`, `PcaSvc`, and `EventLog` (High only when restarted post-`javaw` or within 30 min of scan), keeping `DiagTrack`/`DusmSvc` at Low/Informational.
- **4-Category Taxonomy, Session-Anchored Timeline & Parallel Collectors**: Groups findings into `Active Injection / Payload`, `Confirmed Cheat Artifact`, `Anti-Forensic Tampering`, and `Suspicious / Needs Review`, adds `+Xm vs javaw` offsets and plain-language `Why It Matters` explanations, runs collectors 5–11 in parallel, caches `ModMetadata` by SHA-256 across profiles, and flags dual-loader (`fabric.mod.json` + `plugin.yml`) or mismatched `fabric.mod.json`/`mods.toml` IDs.
- **Universal Behavioral Detection (Unlisted, Private & Renamed Cheats)**:
  - Pure-Java heuristics (`MOD-BEHAVIORAL-COMBAT-CLIENT`) on unverified JARs combining heavy/non-ASCII/invisible Unicode obfuscation with combat/hitbox/crystal/anchor/packet Mixin targets, `defineClass`, `Unsafe`/`VarHandle`, or `Instrumentation` (strictly skipping Modrinth/CurseForge hash-verified mods).
  - External ghost/self-destruct/macro coverage: detects deleted session-time staging executables via BAM (`EXEC-SESSION-SELF-DESTRUCT`), compiled AutoHotkey binaries (`MACRO-COMPILED-AHK`), recently modified mouse macro profiles (escalated to High within 2 h), and suspicious behavioral/embedded open `.jar` handles outside `mods/`.
  - Active `options.txt` X-Ray pack detection (`MOD-ACTIVE-XRAY-RESOURCEPACK`), flagging enabled packs by name or transparent terrain texture/model stubs (`stone.png`/`deepslate.png` `<110 B` or empty `stone.json`).

---

## [3.2.0] - 2026-12-19

### Kernel Integrity, Live Service Memory Forensics, PCA/Amcache & Persistence Hardening
- **Live Kernel Integrity & Code Integrity Logs (`KernelAndPersistenceScanner`)**:
  - Added read-only `NtQuerySystemInformation` checks for Driver Signature Enforcement disabled (`KERNEL-DSE-DISABLED`), `TESTSIGNING` (`KERNEL-TESTSIGNING-ENABLED`), `DEBUGMODE` (`KERNEL-DEBUGMODE-ENABLED`), and attached kernel debugger (`KERNEL-DEBUGGER-ATTACHED`), plus `HKLM\SYSTEM\CurrentControlSet\Control\SystemStartOptions` checks (`KERNEL-BCD-INTEGRITY-BYPASS`).
  - Added `Microsoft-Windows-CodeIntegrity/Operational` Event Log auditing (IDs `3001`/`3002`/`3004`/`3033`/`3077`) to detect blocked unsigned/revoked kernel drivers and suspicious protected-process injections within 10 days.
  - Fixed NTFS Event ID `3079` USN Journal deletion lookup to query `Microsoft-Windows-Ntfs/Operational` instead of `Application`.
- **PowerShell Script Block Logging (Event ID `4104`)**: Catches in-memory or wiped `iex`/`irm`/wiper/cheat scripts even when `ConsoleHost_history.txt` is cleared, explicitly excluding our own launcher/scanner paths and formal `[CmdletBinding()] param(...)` analyzer scripts unless wiper/tamper commands appear.
- **Live Read-Only Service Memory Forensics (`ServiceMemoryForensics`)**: Added bounded read-only ASCII + unaligned UTF-16LE scanning of `svchost.exe -s DPS` (`!!`/`.exe!`), `svchost.exe -s PcaSvc` (`TRACE,`), `explorer.exe` (`pcaclient` and paths), and best-effort `csrss.exe` when elevated.
- **Windows 11 PCA Text Logs & Amcache Read-Only Fallback**: Parses `C:\Windows\appcompat\pca\PcaAppLaunchDic.txt`, `PcaGeneralDb0.txt`, and `PcaGeneralDb1.txt` (auto-detecting UTF-16LE/UTF-8) plus truncated/locked PCA tampering detection, best-effort `Amcache.hve`/`.LOG1`/`.LOG2` scanning, and expanded BAM/DAM wiper/macro matching.
- **Stealth Persistence, Self-Destruct & Rotated Log Edge Cases**:
  - Added `ServiceDll` hijacking, per-user `HKCU` COM hijacking, `AppInit_DLLs`, `Winlogon` `Userinit`/`Shell`, WMI `root\subscription` consumers, non-Microsoft Scheduled Task XML checks, Defender Real-Time Protection status, 7-Zip history, and `ShellBags` (`BagMRU`) folder remnant checks.
  - Added PEB loaded-module zeroed 64-byte DOS header detection (`PROC-ZEROED-PE-HEADER`), active HotSpot AttachListener pipe detection (`PROC-JVM-ATTACH-ACTIVE`), rotated `.log.gz` archive scanning (last 10 days), `mods/` symlink/reparse point checks (`MOD-SYMLINK-REDIRECT`), `mods/*.jar` NTFS ADS checks, anomalous timestamp/timestomp detection (`FILE-TIMESTOMP-ANOMALY`), and USN Journal `HARD_LINK_CHANGE`/`STREAM_CHANGE`/`BASIC_INFO_CHANGE` tracking for cheat filenames.

---

## [3.1.3] - 2026-12-17

### 10-Day Cheat History >80% Scoring, 12-Hour IST Timestamps & Anti-Bypass Coverage
- **Past-10-Day & Corroborated Deletion Scoring (`>80%`)**: Updated `CheatingLikelihoodCalculator` so confirmed or corroborated hack-client execution, NTFS USN deletion (`HIST-USN-DELETION-TRACE`), Recycle Bin recovery, Prefetch/BAM runs, or shell dialog/shortcut traces within the last 10 days score `82–94%` (`Very High`).
- **12-Hour IST Clock Across All Reports**: Added `ForensicTimeFormatter` converting all user-facing CMD summary lines, HTML dashboard columns/timelines, `.txt`/`.md` exports, and forensic alert descriptions to 12-hour India Standard Time (`h:mm:ss tt IST`).
- **Anti-Bypass Detection Hardening**:
  - Expanded NTFS USN deletion & rename monitoring across all ready fixed NTFS volumes with a **10-day window** for cheat filenames (including `.ahk`/`.lua`/`.zip`/`.rar`/`.7z`/`.tmp`/extensionless renames) and genuine USN record timestamps.
  - Emitted real findings for `Prefetch` (`EXEC-PREFETCH-CHEAT`, `EXEC-ANTIFORENSIC-TOOL-RUN`), `WindowsBAM` (`EXEC-BAM-CHEAT`), and `PowerShell` anti-forensic/cheat commands (`EXEC-POWERSHELL-TAMPER`), and expanded Prefetch `.pf` module scanning across the full `CheatDetectionDatabase` and wiper/mount tools (`fsutil`, `vssadmin`, `wevtutil`, `cipher`, `sdelete`, `imdisk`, `osfmount`, `veracrypt`).
  - Added Chromium `downloads` table auditing (`BROWSER-CHEAT-DOWNLOAD`), `RecentDocs` multi-extension findings (`REG-RECENTDOCS-CHEAT`), `RunMRU` cheat/wiper findings (`REG-RUNMRU-CHEAT`, `ANTIFORENSIC-RUNMRU-COMMAND`), `Explorer\TypedPaths` (`REG-TYPEDPATHS-CHEAT`), `SUBST` virtual drive detection & staging inspection (`ANTIFORENSIC-SUBST-DRIVE`), saved launcher offline `-javaagent` / `-Dfabric.addMods` configuration auditing (`LAUNCHER-JVM-AGENT-CONFIG`), RAMDisk/mount driver flagging (`DRV-RAMDISK-OR-MOUNT-DRIVER`), and expanded staging (`Documents`, `Videos`, `Public`, `Windows\Temp`) & Recycle Bin coverage.

---

## [3.1.2] - 2026-12-16

### Critical Hack-Client Risk Scoring, Smooth Real-Time ETA Bar & Full Browser Dashboard
- **Confirmed Hack Client Severity & >90% Risk Calibration**: Elevated `CHEAT-BYTECODE-CLASS`, disguised cheat payloads (`MOD-EMBEDDED-EXECUTABLE`, `MOD-JAVA-AGENT-ENTRYPOINT`, `MOD-DISGUISED-OR-POLYGLOT-ARCHIVE` when matched against known cheat bytecode/natives), and high-risk cheat client Windows shell artifacts (`REG-DIALOG-MRU-CHEAT`, `FILE-RECENT-LNK-CHEAT`) to `Severity.Critical`. Calibrated `CheatingLikelihoodCalculator` so confirmed cheat client bytecode inside a Minecraft profile scores `91-98%` (`Very High`) without falsely raising clean/unverified mods (`0%`) or isolated non-Minecraft staging downloads.
- **Smooth 1%-by-1% Console Progress Bar & Real-Time ETA**: Added `SmoothConsoleProgressBar` displaying a clean single-line filling bar (`1%, 2%, ... 100%`) with live elapsed time and smoothed ETA instead of printing per-stage milestone text.
- **Full Detailed Browser GUI Preserved**: Restored the complete 6-tab offline HTML dashboard (`Overview`, `Instances & Mods`, `All Findings`, `Processes & DLLs`, `History & Files`, `Correlation & Scope`) with Key Alerts preview on Overview, collapsible empty profiles, per-instance SHA-256 mod inventories, and full `What This Proves` / `Limitations & Not Proven` technical panels.

---

## [3.1.1] - 2026-12-16

### Simplified CMD/GUI UX & False-Positive Reduction
- **Cleaner CMD & Browser Experience**: Streamlined the CMD summary to highlight Cheating Risk, verdict, running processes, and actionable findings (`>= Medium`), collapsed 300+ per-mod scanning log lines into concise stage updates, and simplified `StandaloneHtmlExporter` into a 4-tab layout (`Overview`, `Instances & Mods`, `Findings`, `System & Coverage`) with plain-English verdict headlines and collapsible technical details.
- **Reduced False Positives on Verified & Cross-Platform Files**:
  - Whitelisted benign native DLL paths under `META-INF/native/`, `native/`, `com/sun/jna/`, and `org/sqlite/native/` (when not matching known cheat filenames), eliminating false flags on legitimate Netty Quiche, SQLite, and JNA libraries while preserving detection of disguised cheat natives (`imgui-java64.dll`, `slinkyhook.dll`).
  - Exempted high-trust Modrinth exact-hash releases (`>= 5,000` downloads, non-prohibited, clean of cheat signatures) from benign `PacketManipulation`, `InputSimulation`, `lenni0451 reflect`/`Cipher+Base64` (`MOD-SECURITY-PRIMITIVE`), `MOD-ARCHIVE-ANOMALY` duplicate-entry, and `MOD-OBFUSCATED-BYTECODE` noise, and lowered `MOD-MODRINTH-LOW-DOWNLOADS` threshold from `< 2,000` to `< 500`.
  - Required `java/awt/Robot` in constant-pool fallback checks for `InputSimulation` instead of bare `glfwSetCursorPos` string literals.
  - Filtered non-Windows build archive shortcuts (`linux-`, `macos`, `darwin`) out of `WindowsRecentShortcuts` (`FILE-RECENT-LNK-CHEAT`).

---

## [3.1.0] - 2026-12-16

### Interactive Browser GUI Dashboard, Zero-Prompt Audit Flow & Expanded Cloaking Detections
- **One-Prompt Comprehensive Audit**: Streamlined interactive startup to a single consent prompt (`[Y/n]`) that automatically detects all Minecraft root profiles, evaluates the unified `all-modes-v1` competitive ruleset across all gamemodes, enables Chromium/Firefox cheat-domain checks, and performs online Modrinth hash verification. Fixed duplicate policy listing in `ModPolicyRegistry.GetAllPolicies()`.
- **Calibrated Cheating Likelihood Percentage**: Added `CheatingLikelihoodCalculator` outputting `LikelihoodScorePercent` (`0-99%`), `LikelihoodBand`, `LikelihoodSummary`, and contributing factors across CMD summary, `.txt`, `.md`, and `.html` reports without inflating unknown legitimate mods.
- **Interactive Offline Browser GUI (`[G] Show in GUI` & `--gui`)**: Redesigned `StandaloneHtmlExporter` into a multi-view local workstation dashboard with Overview gauge & running process locations, per-instance expandable mod inventories, filterable findings, loaded DLLs/processes, execution history, and collector coverage.
- **Cloaked Payloads & Macro Coverage**: Added bounded depth-3 `mods/` recursion, verified `MZ+PE` & `PK` disguised payload checks (`BinaryMagicDetector`), `resourcepacks/` & `shaderpacks/` zip content inspection for cloaked `.jar`/`.class`/`.dll`/`.exe`/scripts, `config/`/`saves/`/`screenshots/`/`crash-reports/` binary scans, `.ahk`/`.lua` macro scripts, `autohotkey`/`wscript` runtime process checks, `LGHUB`/`Razer`/`Wooting`/`Glorious`/`Bloody7` peripheral macro profile scanning, VSS shadow-deletion command detection, spoofed Windows process handle alerts, multi-profile Chromium + Firefox `places.sqlite` history support.

---

## [3.0.3] - 2026-12-16

### Public Release Packaging, Schema Alignment & Fail-Closed Launcher Distribution
- Attached fail-closed verified installer/launcher scripts (`Install-MinecraftForensics.ps1`, `launch.ps1`) alongside `MinecraftSsForensics.exe`, `MinecraftSsForensics.exe.sha256`, and `checksums.sha256` on GitHub Releases.
- Aligned `REPORT_SCHEMA.md` and `ARCHITECTURE.md` with `StandaloneReport` v2.0.0 (`TimelineEvents`, `CollectionOutcomes`, `Findings`, `SummaryCounts`, `ReportIntegrityHash`) and expanded `README.md` / `TROUBLESHOOTING.md` release and permissions guidance.

---

## [3.0.2] - 2026-12-16

### Injectable Runtime Forensics, Self-Destruct Trail Coverage & Verification Hardening
- **Live `javaw.exe` Injection & Stealth Detection**: Added `NtQueryInformationThread` (`ThreadQuerySetWin32StartAddress`) unbacked thread detection (`PROC-UNBACKED-THREAD`), read-only `opengl32.dll!wglSwapBuffers` prologue detour checks (`PROC-OPENGL-RENDER-HOOK`, ignoring signed overlays), `GetMappedFileNameW` vs PEB cross-checking for PEB-unlinked DLLs (`PROC-PEB-UNLINKED-DLL`), native PE JNI/hook import inspection on unsigned non-runtime DLLs (`PROC-INJECTED-JNI-DLL`, `PROC-UNSIGNED-NONRUNTIME-DLL`), and external handle auditing (`PROC-EXTERNAL-PROCESS-HANDLE`).
- **Self-Destruct & Deleted-File Artifacts**: Added read-only NTFS `$UsnJrnl` deletion burst/reset audit (`HIST-USN-DELETION-TRACE`, `ANTIFORENSIC-USN-TAMPERED`), `AppCompatCache`/`ShimCache`, `FeatureUsage\AppSwitched`, `ComDlg32\OpenSavePidlMRU`, Jump Lists (`AutomaticDestinations`), `Recent\*.lnk`, `MuiCache`/`WordWheelQuery`, `WER`/`CrashDumps`, `%TEMP%\hsperfdata_<user>`, read-only Defender `DetectionHistory`, launcher/`latest.log` non-`[CHAT]` traces & 0-byte wipes, X-Ray resource packs, orphaned config directories, and chronological `TimelineEvents` rendering.
- **False-Positive Eliminations**: Tightened `StaticBytecodeAnalyzer`, `StandaloneScannerEngine` offline security capability gates, `FileDiscoveryScanner` installer import filtering, Simple Voice Chat extracted native recognition (`libopus4j`/`librnnoise4j`/`libspeex4j`/`liblame4j`), and `krypton-0.2.8.jar` filename matching.
- **Distribution & Installer Safety**: Enforced fail-closed SHA-256 verification and source-first / interactive-consent Quick Start guides across `Install-MinecraftForensics.ps1`, `launch.ps1`, `README.md`, and `PLAYER_GUIDE.md`.

---

## [3.0.0] - 2026-12-12

### Pure CMD-Only Unified Tool, Deep Archive/PE/JVM Forensics & Anti-Forensic Telemetry
This release unifies scanning, seal verification (`verify`), and report inspection (`inspect`) into a single 100% CMD-only Windows console executable (`MinecraftSsForensics.exe`), eliminates GUI/WPF shipping dependencies, and deepens static, process, staging, driver, DNS, and anti-forensic collection while upholding strict evidentiary boundaries.

#### 1. 100% CMD-Only Architecture & Plain-Text Exporting
- **Unified Console Executable**: Pure console `Exe` (`MinecraftSsForensics.exe`) offering interactive CMD menus (`[Y/N]` consent, `[M]/[F]/[C]` drill-down, `[V]` seal verification) and scriptable CLI verbs (`scan`, `verify`, `inspect`, `list-policies`).
- **Control & Bidi Hardening**: Added `ConsoleReportRenderer.SanitizeForConsole` and `TxtReportExporter` (`.txt`) alongside sanitized `.json`, `.csv`, `.md`, and `.html` exporters.
- **Consent & Opt-In Granularity**: Enforced `--consent` and explicit opt-ins (`--browser`, `--online`, `--skip-string-scan`, `--skip-anti-forensics`, `--mode`, `--policy`, `--format`).

#### 2. Deep Archive, Provenance, & Mod Verification
- **Confusable Unicode Normalization**: Extended `NormalizeUnicodeEvasion` across `FormKD`, zero-width/bidi/format characters, and Cyrillic/Greek homoglyph folding.
- **Nested JARs & Polyglot Archives**: Added bounded recursive inspection (`depth <= 4`), local `PK` header delta polyglot detection, disguised magic probing, duplicate ZIP entry checks, embedded executable scanning, hollow-shell & fake-popular-mod heuristics, and versioned subfolder (`mods/<ver>/`) + concealed `.jar`/`.disabled` scanning.
- **Bytecode Obfuscation & Security Primitives**: Added `NeedsReview` flagging for obfuscator markers and sensitive capabilities (`Runtime.exec`, webhooks, `defineClass`, Attach API, JDK namespace squatting) without falsely labeling obfuscation as cheating.
- **Launcher Provenance & Modrinth Downloads**: Parsed offline `.pw.toml` and `minecraftinstance.json` provenance alongside `:Zone.Identifier`; flagged low-download (`< 2,000`) exact-hash Modrinth matches for manual review.

#### 3. Process, Handle, PE Binary, Anti-Forensic & Driver Coverage
- **JVM & PEB Expansion**: Added WoW64 PEB CWD + PEB command-line fallback, `@argfile` expansion, `-agentpath`/`-agentlib` (JDWP), `-Xbootclasspath`/`--patch-module`, `-Dfabric.addMods` inspection, `JAVA_TOOL_OPTIONS`/`_JAVA_OPTIONS` scanning, `NtQuerySystemInformation` open-handle JAR tracking, bounded read-only memory string scanning (`<= 128 MB`), and post-launch mod modification checks (`MOD-MODIFIED-AFTER-LAUNCH`).
- **Clean-Room PE & Staging Analyzer (`PeBinaryAnalyzer`)**: Parsed PE32/PE32+ import tables (`WriteProcessMemory`, `CreateRemoteThread`, `SendInput`, `JNI_GetCreatedJavaVMs`), section Shannon entropy, packer sections, clicker/stager scripts, and secondary NTFS Alternate Data Streams (`FindFirstStreamW`).
- **Deep Bytecode & Library Tampering**: Extended `StaticBytecodeAnalyzer` with dynamic `Mixins.addConfiguration`, `ScriptEngine.eval`, and reflective `addUrlFwd` capabilities; added instance `libraries/*.jar` unexpected-manifest/cheat checks and `MANIFEST.MF` `Premain-Class`/`Agent-Class` inspection.
- **Boot & Tamper Resilience**: Added `latest.log` `[CHAT]`/nickname cross-checking on read-only memory string hits, active cheat named-pipe detection (`\\.\pipe\`), HotSpot `hs_err_pid*.log` agent inspection, and process-hollowing/PE import filtering refinements (preventing false positives on benign MSVC CRT installers and GLFW input callbacks).
- **Multi-Launcher Discovery, Batch Verification & Active Session Correlation**: Added SKlauncher, ATLauncher, TLauncher, Badlion, and LabyMod discovery plus runtime `--gameDir` ingestion from live `javaw.exe` command lines; added opt-in Modrinth batch `/v2/version_files` + `/v2/projects` verification with explicit consent binding; scoped `MOD-DUPLICATE-ID` per profile folder; tightened `Walksy Crystal Optimizer` aliases away from `WalksyLib`; wired EvidenceGraph finding-to-artifact provenance edges; and added triple-corroborated `PROC-CHEAT-CORROBORATED-ACTIVE` session linking.
- **Anti-Forensics, Drivers & Offline DNS (`AntiForensicScanner`, `DnsCacheScanner`)**: Added `EnablePrefetcher` + post-boot key timestamp check, empty-Prefetch-when-enabled review, read-only `.pf` detection, read-only `ServiceControlManager` checks (`SysMain`, `EventLog`, `DPS`, `PcaSvc`), Event IDs `104`/`1102`/`4616`/`3079` (with boot grace/servicing filters), IFEO hooks, `SettingsPageVisibility`/`DisallowRun`/Firewall/`NotFileMru`/`USBSTOR` policies, `ZoneMap`/`URLBlocklist` blocks, `PSReadLine`/`latest.log` ReadOnly/Hidden tampering checks, `hosts` sinkholes, WinRAR `ArcHistory`, Disallowed certs, Defender exclusions, BYOVD/input filter driver review profiles, and offline `MSFT_DNSClientCache` matching.

---

## [2.2.0] - 2026-11-06

### Headless CLI Mode, Deep Memory Audits, Provenance & Expanded Test Suite
This release introduces headless CLI scanning, remote PEB working directory resolution, reflective PE injection memory scanning, NTFS Zone.Identifier provenance parsing, concealed file attribute detection, Unicode evasion normalization, RFC-4180 CSV export, and expands automated test coverage to 196 tests (100% pass rate).

#### 1. Headless CLI Scanning & Dual-Mode Executable
- **Headless CLI Execution**: Added non-interactive command-line mode (`MinecraftSsForensics.exe scan`) with options for `--output <dir>`, `--mode <QUICK|FULL>`, `--gamemode <name>`, `--dir <path>`, and `--format <json|html|csv|markdown|all>`.
- **RFC-4180 CSV Findings Export**: Created `CsvExporter` generating 20 standardized forensic columns for spreadsheet analysis and automated tournament pipelines.
- **Parent Console Attachment**: Dynamic Win32 `AttachConsole` / `AllocConsole` integration allowing smooth stdout logging in calling terminal shells without flashing GUI windows.

#### 2. Advanced Process & Memory Forensics
- **Remote PEB CWD Resolution**: Reads `PEB.ProcessParameters.CurrentDirectory` via `NtQueryInformationProcess` to determine exact process working directories.
- **Reflective PE Injection Memory Detection**: Implemented `VirtualQueryEx` scanning for unbacked private executable memory pages (`MEM_COMMIT | MEM_PRIVATE | PAGE_EXECUTE_READWRITE`), verifying DOS `MZ` headers to eliminate HotSpot JVM JIT compilation false positives.

#### 3. Provenance & Evasion Defenses
- **NTFS Alternate Data Stream (`:Zone.Identifier`)**: Extracts download origin metadata (`HostUrl`, `ReferrerUrl`, `ZoneId`) to verify mod distribution platforms (Modrinth, CurseForge, Discord, GitHub, or file lockers).
- **Concealed File Attribute Detection**: Discovers and flags executable/archive artifacts in user staging directories marked with `Hidden` or `System` attributes.
- **Full-Width Unicode Normalization**: Normalizes full-width Unicode characters (`0xFF01..0xFF5E`) to standard ASCII to defeat visual string evasion in cheat filenames, packages, and bytecode.
- **Walksy Crystal Optimizer Policy Support**: Added `RULE-CRYSTAL-WALKSY` under Crystal PvP policy, enforcing anti-tick-throttling rules while maintaining strict forensic distinction between competitive rule violations and malicious injectors.

#### 4. Verification & Hardening
- **196 Automated Tests**: Expanded xUnit test suite with 100% passing rate (0 failures, 0 skipped), verifying PEB resolution fallbacks, Zone.Identifier parsing, Unicode normalization, CSV escaping, and policy rules.

---

## [2.1.0] - 2026-10-30

### Complete Remediation, Production Hardening & Feature Completion
This release resolves all 18 findings identified during the full repository audit (BUG-P0-01 through BUG-P3-04), implements native Win32 P/Invoke subsystem inspection, expands automated test coverage to 79 tests (0 failures), and refines the offline forensic architecture.

#### 1. Security & Integrity Fixes (P0)
- **Full Recursive Report Sealing [BUG-P0-01]**: Replaced metadata-only hashing with `SHA256-CANONICAL-V2` recursive canonical JSON normalization covering all findings, telemetry items, discovered mods, and diagnostic counters. Implemented constant-time verification (`CryptographicOperations.FixedTimeEquals`).
- **Real Authenticode Trust Provider [BUG-P0-02]**: Replaced superficial `X509Certificate` inspection with native Win32 `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`) P/Invoke. Accurately verifies embedded PKCS#7 signatures and catalog-signed Windows system binaries while extracting publisher identity.
- **Sandboxed SQLite Chromium History [BUG-P0-03]**: Eliminated regex scanning on locked browser databases. Implemented safe file copying of `History` with `.wal`/`.shm` companions to isolated temporary files, parameterized SQL queries on `urls`, authentic WebKit epoch microsecond conversion, and eliminated synthetic timestamp fabrication.

#### 2. Forensic Accuracy & Detection Logic (P1)
- **Decoupled Minecraft Execution Correlation [BUG-P1-01]**: Fixed logic that previously marked all discovered mods executed if `javaw.exe` was running. Mods are now verified as executed only if explicitly referenced in the running Java command line (`SanitizedCommandLine`) or active profile directory.
- **Multi-Volume & Recycle Bin Recovery [BUG-P1-02]**: Extended filesystem scanning to all ready fixed drives (`DriveInfo.GetDrives()`). Implemented direct binary parsing for Windows Recycle Bin `$I` index files (Version 1 for Vista/7/8 and Version 2 for 10/11), recovering original file paths, deletion timestamps, and hashing paired `$R` payloads.
- **Native Prefetch MAM Decompression [BUG-P1-03]**: Added native `RtlDecompressBufferEx` (`XPRESS_HUFF`) P/Invoke to decompress Windows 10/11 MAM-compressed prefetch files. Parses SCCA format headers to extract run counts, all 8 execution timestamps, and loaded DLL modules.
- **BAM/DAM NT Device Path Translation [BUG-P1-04]**: Integrated `kernel32.dll!QueryDosDevice` to translate kernel device paths (`\Device\HarddiskVolumeX`) into standard DOS drive letters (`C:\`, `D:\`).
- **Non-Locking Shared Process Streams [BUG-P1-05]**: Updated process and file scanners to use `FileShare.ReadWrite | FileShare.Delete` with defensive error handling to prevent file lock crashes during active gaming sessions.

#### 3. Deep System Forensics & Engine Optimization (P2)
- **Deep Directory Recursion [BUG-P2-01]**: Replaced single-level lookups in user staging folders with depth-bounded recursive scanning (up to 3 levels) to discover cheats hidden in nested subdirectories.
- **Static Bytecode Method Invocation Analysis [BUG-P2-02]**: Upgraded `StaticBytecodeAnalyzer` to resolve constant pool `Methodref` and `InterfaceMethodref` entries into fully-qualified invoked methods (`invokevirtual`, `invokestatic`, `invokeinterface`) and mapped Fabric/Forge `@Mixin` annotations.
- **UserAssist 72-Byte Payload & USB Corroboration [BUG-P2-03]**: Parsed UserAssist 72-byte binary payloads to extract execution counts (offset 4) and `FILETIME` timestamps (offset 60). Correlated USB device hardware IDs with `setupapi.dev.log` to establish device connection timestamps.
- **Event Log Streaming & Driver Audits [BUG-P2-04]**: Configured `EventLogQuery` with `ReverseDirection = true` to stream newest Event ID 7045 entries first, avoiding full-log scans. Integrated Authenticode validation across service binaries.
- **Dead Code Elimination [BUG-P2-05]**: Completely purged obsolete, duplicate, and legacy classes (`ScannerEngine.cs`, `ReportExporter.cs`, `LegacyModels.cs`, and corresponding legacy tests).

#### 4. Architecture, Stability & UI (P3)
- **Symlink & Loop Protection [BUG-P3-01]**: Added path canonicalization and visited-directory tracking to prevent infinite recursion across NTFS reparse points.
- **Responsive Cancellation Handling [BUG-P3-02]**: Integrated `CancellationToken` checks across all forensic collection phases to ensure instantaneous scan cancellation.
- **RecentDocs UTF-16LE Decoding [BUG-P3-03]**: Implemented binary parsing of `RecentDocs` MRU payloads to correctly extract null-terminated UTF-16LE file paths.
- **Registry Access Resilience [BUG-P3-04]**: Added defensive `UnauthorizedAccessException` handlers to gracefully skip protected registry keys without terminating scans.

#### 5. Quality Assurance & Documentation
- **79 Passing Automated Tests**: Comprehensive xUnit test suite with 0 failures, 0 skipped, covering all collectors, negative tamper tests, Zip Slip security, HTML escaping, and roundtrip JSON integrity.
- **Complete Documentation Suite**: Published 14 comprehensive guides (`README.md`, `ARCHITECTURE.md`, `PLAYER_GUIDE.md`, `STAFF_GUIDE.md`, `EVIDENCE_SOURCES.md`, `EVIDENCE_CONFIDENCE.md`, `POLICY_PACKS.md`, `REPORT_SCHEMA.md`, `PRIVACY.md`, `SECURITY.md`, `LIMITATIONS.md`, `BUILD.md`, `TROUBLESHOOTING.md`, `CHANGELOG.md`).

---

## [2.0.0-standalone] - 2026-10-30

### Major Architectural Rebuild
* **100% Offline-First Architecture**: Completely eliminated all dependencies on ASP.NET backend APIs, SQLite databases, cloud report hosting, user accounts, and hosted frontend dashboards.
* **Dual Standalone Workflows**:
  * **Player Workflow**: Download and run the standalone scanner (`MinecraftSsForensics.exe`), complete a consented forensic audit, save portable reports (`.json`, `.html`, `.md`), and send directly to server staff.
  * **Staff Workflow**: Inspect reports locally using the dedicated `MinecraftSsForensics.Viewer.exe` desktop tool or by opening the self-contained interactive `.html` report in any standard browser.
* **Verified One-Line PowerShell Launcher**: Provided `launch.ps1` and a secure one-line launch command that enforces TLS 1.2, downloads binaries from GitHub releases, validates SHA-256 checksums against published manifests, and executes safely without unsafe `irm | iex` piping.

---

## [1.0.0] - 2026-10-29
* Initial multi-tier client-server prototype (deprecated in favor of standalone architecture).
