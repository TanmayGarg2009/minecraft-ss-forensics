# Staff & Reviewer Guide

How server staff and tournament referees verify report seals and evaluate evidence produced by `MinecraftSsForensics.exe`.

## 1. Verify the Report Seal First

Before trusting any exported `.json` dossier, check its canonical SHA-256 digest:

```cmd
MinecraftSsForensics.exe verify player_report.json
MinecraftSsForensics.exe inspect player_report.json
```

`SEAL VALID` confirms the payload matches its `SHA256-CANONICAL-V2` digest; `TamperedDigestMismatch` (exit code `2`) means the file was edited after export. Remember that a hash verifies file integrity since generation—not identity if the sender ran an altered scanner build, so players should share authentic reports generated cleanly during a supervised screenshare.

## 2. Opening in the GUI or CMD

- Interactive scans provide `[G] Show in GUI` to inspect the multi-tab browser report (`Overview` with the Likelihood % gauge & running processes, `Instances & Mods` grouped by each launcher root path, `All Findings`, `Processes & DLLs`, `History & Files`, and `Correlation & Scope`).
- Headless CLI scans can pass `--gui` (or `--format all`) to write the same offline `.html` file alongside `.json`/`.txt`/`.csv`/`.md`.

## 3. Reading Likelihood %, Verdicts, and Collector Gaps

- **`LikelihoodScorePercent` (0–99%)**: Summarizes corroborated weight cleanly without treating unlisted community mods (`UNKNOWN_OR_UNLISTED`) as cheat indicators.
  - **78–99% (`StrongEvidenceMinecraft`)**: Direct runtime evidence attached to an active `javaw.exe` (injected DLL, Java agent, unbacked thread, open handle, or bytecode matched inside the active `--gameDir` + JVM memory).
  - **35–68% (`ProhibitedArtifactNotActive` / `SuspiciousRuntimeReview`)**: Prohibited binary or execution trace discovered without proof it loaded into the running game session, or unverified runtime module/hook requiring review.
  - **0–34% (`Very Low` / `Low`)**: Clean or minor contextual hit (e.g., browser visit without matching files).
- **Incomplete Coverage (`InconclusiveTelemetry`)**: Whenever Prefetch, Security Event Logs, or process handles were restricted or skipped, the report marks `IncompleteOrFailedChecks > 0`. Never treat an incomplete scan as confirmed clean.

## 4. Key Distinctions During Review

| Evidence Observed | What It Establishes | What Still Requires Corroboration |
| :--- | :--- | :--- |
| Cheat JAR/EXE in `Downloads`, `$Recycle.Bin`, or `mods/*.jar.disabled` | Physical file possession on disk (`PROHIBITED_POSSESSION`) | Does not prove gameplay execution unless matched in Prefetch, BAM, JVM flags, or open handles |
| Disguised PE / Cloaked `.class` inside `resourcepacks/` or `shaderpacks/` | Binary or archive stored abnormally on disk | External execution or manual loading path |
| Anti-forensic anomaly (`SysMain` stopped, clock jump `4616`, missing `.pf`) | Telemetry gap or OS tweak occurred | Could come from Windows debloat/optimization scripts unless paired with cheat traces |
| `Walksy Crystal Optimizer` or `Freecam` verified on Modrinth | Competitive ruleset violation under Crystal PvP / UHC / All-Modes | Distinct from malware/injectors; review match rules |
| Memory cheat strings (`PROC-MEMORY-CHEAT-STRING`) | String appeared in readable JVM memory | Check `ChatFilteredMemoryHits`—players typing client names in chat or MOTDs leave heap strings |
