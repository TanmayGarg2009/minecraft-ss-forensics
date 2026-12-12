# Staff Guide — CMD Forensic Investigation & Report Review

This guide outlines the methodology for server staff, referees, and anti-cheat reviewers using **`MinecraftSsForensics.exe`** in Windows CMD / PowerShell to verify player reports, evaluate evidence, and render defensible disciplinary decisions.

---

## 1. Opening & Verifying a Player Report (CMD)

1. Save the `.json` report provided by the player.
2. **Verify Cryptographic Seal**:
   ```cmd
   MinecraftSsForensics.exe verify player_report.json
   ```
   - `SEAL VALID`: Recomputed `SHA256-CANONICAL-V2` digest matches the embedded digest.
   - `TAMPER DETECTED` (exit code `1`): Payload was altered after generation; reject tampered reports immediately.
3. **Inspect Full Findings in CMD**:
   ```cmd
   MinecraftSsForensics.exe inspect player_report.json
   ```
   *(Or launch `MinecraftSsForensics.exe` with no arguments and choose `[V] Verify Existing Sealed Report JSON` in the CMD menu).*

---

## 2. Interpreting Output Sections

The terminal inspector displays every forensic layer explicitly:

### 2.1 Overview & Collection Completeness
- Displays differentiated assessment (`NoProhibitedIndicators`, `InconclusiveTelemetry`, `ProhibitedArtifactNotActive`, `SuspiciousRuntimeReview`, `StrongEvidenceMinecraft`).
- Lists `CollectionOutcomes` and `TechnicalLimitations` explicitly so missing Admin permissions (`Prefetch`, `Security` Event Log 1102/4616) or skipped scopes are never mistaken for clean verification.

### 2.2 Finding Records & Evidentiary Standards
Every finding explicitly separates:
- **Rule & Evidence Source**: Exact rule ID (`MOD-*`, `PROC-*`, `FILE-*`, `ANTIFORENSIC-*`, `DRV-*`, `NET-*`) and file/process/registry source.
- **Software State & Execution State**: Distinguishes `SoftwarePresent`, `SoftwareInstalled`, `SoftwareExecuted`, `SoftwareActiveDuringSession`, `SoftwareInteractingWithMinecraft`, `SoftwareContainsProhibitedCapabilities`, and `ProhibitedFunctionalityUsed`.
- **WhatIsProven vs. WhatIsNotProven**: Reviews must respect evidentiary limits. For example:
  - Bytecode obfuscation (`MOD-OBFUSCATED-BYTECODE`), JVM flags (`PROC-ALLOW-ATTACH-SELF`), input/BYOVD drivers (`DRV-INPUT-MACRO-DRIVER`), or memory string hits (`PROC-MEMORY-CHEAT-STRING`) are flagged for review (`NeedsReview`/`Suspicious`) and NEVER constitute standalone proof of cheating.
  - A staged `.jar`/`.exe`/script/NTFS ADS in `Downloads` or `%TEMP%` proves disk presence, not runtime execution, unless corroborated by Prefetch/BAM/UserAssist or active `javaw.exe` association (`-javaagent`, `-Dfabric.addMods`, open handle, or loaded module).

---

## 3. Rendering a Defensible Verdict

Staff must evaluate evidence according to the server's published policy:

| Finding Scenario | Policy Standard | Recommended Staff Action |
| :--- | :--- | :--- |
| **Hacked Client in Downloads** | `PROHIBITED_POSSESSION` | Violation under possession rules once bytecode/hash identity is verified. |
| **Hacked Client in Downloads** | `PROHIBITED_EXECUTION` | Not an execution violation unless Prefetch / BAM / JVM correlation confirms launch or match load. |
| **Obfuscated / Nested / Security-Flag Mod** | `NEEDS_REVIEW` | Check `--online` Modrinth download count or inspect nested/referenced classes before acting. |
| **Memory Cheat Strings Only** | `NEEDS_REVIEW` | Corroborate with loaded modules, JARs, and chat logs; chat/MOTD strings can appear in JVM heap. |
| **Deleted Cheat in Recycle Bin** | `PROHIBITED_POSSESSION` | Check `$I` deletion timestamp vs active session start time. |
| **Unsigned Temp DLL / Reflective MZ** | `SUSPICIOUS` / `PROHIBITED_EXECUTION` | Check signer provenance and rule out screen-recorders/overlays or JNA/LWJGL extracts. |
| **Walksy Crystal Optimizer in Mods** | `PROHIBITED` in Crystal PvP | Competitive ruleset violation (`RULE-CRYSTAL-WALKSY`); distinguish from stealth malware/injectors. |

---

## 4. Exporting Archival Records

Players can export sanitized copies directly via interactive CMD or `--format json,txt,csv,markdown,html`:
- **`.json`**: Sealed canonical report verifiable with `MinecraftSsForensics.exe verify`.
- **`.txt`**: Pure plain-text CMD summary suitable for pasting or ticket attachments.
- **`.csv`**: RFC-4180 tabular findings with CSV formula-injection guarding.
- **`.md` / `.html`**: Structured human-readable and standalone browser reports.
