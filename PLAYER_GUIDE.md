# Player Guide

How to download, verify, run, and export a report with **Minecraft SS Forensics** when asked during a server screenshare or tournament check.

## Requirements

- Windows 10 or Windows 11 (x64).
- Standard User works for mods, browser history, user registries, staging directories, and active Java checks.
- Running CMD/PowerShell as **Administrator** grants read-only access to `C:\Windows\Prefetch`, NTFS `$UsnJrnl`, `Security` Event Logs (`1102`/`4616`), and Defender `DetectionHistory`. Windows Defender does not need to be turned off.

## Running a Scan

1. Download or launch via `launch.ps1` / `Install-MinecraftForensics.ps1` (both verify the release SHA-256 before executing) or open `MinecraftSsForensics.exe` directly from a terminal.
2. Read the single consent notice showing the local scope and press `Enter` or `Y` to begin.
3. Wait for the progress steps to finish (no gamemode menus or extra prompts are needed—all policies, auto-discovered folders, browser cheat-domain checks, and Modrinth lookups run automatically).
4. Review the printed console summary, then choose:
   - **`G`** to open the offline interactive GUI report in your browser.
   - **`S`** to save `.json`, `.txt`, `.csv`, `.md`, or `.html` files into `./reports` (or a folder of your choice).

## Privacy & Redaction

- Browser checks look only for known cheat distribution domains inside Chromium/Firefox SQLite history copies; passwords, cookies, and unrelated browsing are never read.
- Modrinth verification sends only SHA-512 file hashes—never file paths, directory names, or archives.
- Personal usernames (`C:\Users\<name>\`), Minecraft `--accessToken`s, and UUIDs are redacted before writing any exported report.
- Never open and re-save an exported `.json` report in a text editor—altering whitespace or fields invalidates its `SHA256-CANONICAL-V2` seal.
