# Troubleshooting & Frequently Asked Questions

This guide addresses common issues encountered by players running scans and staff reviewing reports.

---

## 1. Player Troubleshooting

### Q: Windows Defender / SmartScreen warns "Windows protected your PC"
**Reason**: The scanner is open-source software built by community developers and does not hold an expensive commercial EV (Extended Validation) code-signing certificate from Microsoft.  
**Resolution**:
1. Click **More info** on the SmartScreen dialog.
2. Click **Run anyway**.
3. You can verify the executable's SHA-256 hash against the release checksums published on GitHub before running.

### Q: Prefetch, NTFS USN Journal, Defender DetectionHistory, or Security Log (1102/4616) are marked Unavailable / Limited
**Reason**: Windows restricts `C:\Windows\Prefetch`, raw NTFS volume handles (`$UsnJrnl`), Defender `DetectionHistory`, the `Security` event log, and Defender exclusion keys to elevated Administrators.
**Resolution**:
- Do **not** disable Windows Defender (the scanner never requires Defender to be turned off).
- Open **Windows CMD** or **PowerShell** via **Run as Administrator**.
- Re-run `MinecraftSsForensics.exe`.

### Q: The scan hangs or takes a very long time
**Reason**: Deep directory scanning across multiple secondary or network drives with millions of files.  
**Resolution**:
- Ensure external network/backup drives are disconnected during the scan.
- Cancel the scan and select **Quick Scan Mode** for a focused audit of standard Minecraft directories.

---

## 2. Staff Troubleshooting

### Q: `verify` displays `TAMPER DETECTED` / Digest Mismatch
**Reason**: The report JSON file has been altered after it was generated. This happens when:
1. A player manually edited fields in the JSON to hide a detected artifact.
2. A text editor reformatted lines or modified timestamp precision.
3. The file was truncated or corrupted during transfer.
**Action**: **Do not accept tampered reports**. Request that the player re-run the scan and send the unaltered `.json` directly.

### Q: BAM shows device paths like `\Device\HarddiskVolume3\...`
**Reason**: Background Activity Moderator records kernel volume identifiers rather than DOS drive letters.
**Resolution**: The scanner automatically translates these paths to `C:\`, `D:\`, etc. via `QueryDosDevice`. An unmapped volume usually represents a detached USB/external drive or mounted image.

### Q: Mod is marked `UNKNOWN` or `NeedsReview` (obfuscation / security capability / low Modrinth downloads)
**Reason**: The mod may be a private build, commercial cosmetic/anticheat mod, obfuscated utility, or a valid utility downloaded offline.
**Action**:
- Inspect the mod's findings and `WhatIsNotProven` guidance in `MinecraftSsForensics.exe inspect <report.json>`.
- Re-scan with `--online` (with player consent) to verify SHA-512 identity against Modrinth, and confirm obfuscation/reflection flags are not assumed guilty without cheat class/policy corroboration.
