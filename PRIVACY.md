# Privacy Policy and Collection Scope

Minecraft SS Forensics is a CMD-only Windows forensic utility. Scans are read-only and store no results externally. Both interactive terminal mode and automated CLI mode require explicit consent (`[Y]` prompt or `--consent`) before starting collection. Neither silently elevates privileges or installs services/drivers.

## Local collection

Depending on consent scope and source availability, the scanner may inspect:

- Minecraft installation directories and immediate `mods` contents, launcher/config/log evidence supported by enabled collectors, mod archive metadata, and file hashes.
- A targeted set of currently running launcher, Java/Minecraft, and known-named processes. Minecraft attribution requires a supported client process name or Java command-line launch markers. Available process metadata includes PID, start time, image path/hash, parent PID/name, redacted command line, architecture, and loaded modules.
- Loaded module paths, base address, size, hash (when accessible), file metadata, and Windows Authenticode trust result. Module and memory visibility depends on Windows permissions and process architecture.
- Supported historical Windows artifacts and selected registry/service/driver records. They are best-effort sources, not complete execution logs.
- Bounded executable/archive file discovery in selected user staging locations and Recycle Bin metadata.
- USB storage device records. A USBSTOR entry is not proof that a device was used for cheating.

The scanner does not persist raw process memory dumps into reports or transmit system inventories. Process memory inspection is strictly read-only and bounded to: (1) probing unbacked private executable regions for PE headers (`MZ`) or stripped JNI/hook stubs, (2) checking thread start addresses (`ThreadQuerySetWin32StartAddress`), `wglSwapBuffers` bytes against on-disk `opengl32.dll`, and PEB-unlinked `MEM_IMAGE` mappings, and (3) scanning readable private/mapped and unsigned non-runtime `MEM_IMAGE` memory (`<= 256 MB`, timeout-guarded, disabled with `--skip-string-scan`) in-memory against high-specificity cheat indicators, recording only matched indicator names and region addresses. It does not dump arbitrary heap text or chat logs into reports.

## Optional sensitive data and network behavior

- Browser-history inspection is off by default and requires explicit confirmation or the CLI `--browser` flag. It copies selected Chromium history databases to a temporary directory, queries only known domain matches, and deletes its temporary copies on completion where possible. Results indicate a URL match only; they do not prove download, execution, or cheating.
- Online mod hash verification is off by default and requires explicit confirmation or the CLI `--online` flag. When enabled, the scanner sends ONLY file cryptographic hashes (`SHA-512` / project ID) to configured verification providers (Modrinth); it never uploads local files, directories, process lists, or raw memory.
- No analytics, telemetry, account service, or remote report upload is implemented. Exported HTML/TXT/Markdown/CSV/JSON reports require zero external requests to view.

## Report privacy

Exported JSON, TXT, HTML, and Markdown are sanitized copies. User profile directory components, common command-line secrets, and tokens are redacted; machine and account identifiers are replaced with placeholders. The source report held in memory is not changed by export. CSV applies path/command-line redaction to findings. Review every report before sharing: arbitrary text/artifact content (such as PowerShell history snippets or downloaded filenames) may include personal data not covered by a specific pattern.

Report SHA-256 integrity detects payload changes relative to the embedded digest; it does not authenticate the collector, prove the original machine, or establish chain of custody.

## Permissions

The application does not silently elevate. Standard-user access is sufficient for many user-profile and process checks. Windows may deny access to protected processes, other users' data, event logs, Prefetch, registry hives, services, drivers, or module details. Such outcomes should be reported as unavailable, partial, skipped, or permission denied and are not evidence of deletion or tampering. Administrator execution may expose additional OS-protected artifacts, but is optional and must be chosen by the user.

## Data not intentionally collected

The scanner does not intentionally collect personal documents, photos, credentials, saved passwords, browser cookies, keystrokes, screen/audio/video recordings, or full browsing history. It does not inspect unrelated process memory or upload personal files.

## Retention

Reports are saved only to the user-selected local destination. Temporary browser-history copies are removed on a best-effort basis after querying. The user controls report retention and sharing.
