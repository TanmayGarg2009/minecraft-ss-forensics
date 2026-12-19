using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using Microsoft.Win32;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;
using MinecraftSsForensics.Scanner.Process;

namespace MinecraftSsForensics.Scanner.Collectors;

/// <summary>
/// Read-only Windows kernel integrity, Code Integrity/PowerShell 4104 event logs,
/// persistence hijacking (ServiceDll, COM, AppInit_DLLs, Winlogon, Scheduled Tasks, WMI),
/// Defender real-time state, ShellBags/7-Zip history, and PCA log integrity checks.
/// </summary>
public static class KernelAndPersistenceScanner
{
    private const int SystemKernelDebuggerInformation = 0x23;
    private const int SystemCodeIntegrityInformation = 0x67;

    public const uint CODEINTEGRITY_OPTION_ENABLED = 0x0001;
    public const uint CODEINTEGRITY_OPTION_TESTSIGN = 0x0002;
    public const uint CODEINTEGRITY_OPTION_UMCI_ENABLED = 0x0004;
    public const uint CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED = 0x0080;
    public const uint CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED = 0x0400;

    private static readonly Regex WiperOrBypassScriptRegex = new(
        @"(fsutil\s+usn\s+deletejournal|wevtutil\s+(cl|clear-log)|clear-eventlog|vssadmin\s+delete\s+shadows|wbadmin\s+delete|set-mppreference.*exclusionpath|add-mppreference.*exclusionpath|disable-realtimemonitoring|stop-service\s+['""]?sysmain|sdelete|cipher\s+/w|bcdedit.*(testsigning|nointegritychecks|disable_integrity_checks)|remove-item.*(prefetch|consolehost_history)|frombase64string.*(iex|invoke-expression)|createremotethread|virtualallocex|writeprocessmemory)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex BenignOwnToolRegex = new(
        @"(minecraft-ss-forensics|MinecraftSsForensics|launch\.ps1|Install-MinecraftForensics\.ps1|SsForensics)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly string[] ScreenshareAnalyzerMarkers =
    {
        "$SkipRuntimeScan",
        "$SkipMemoryScan",
        "$NoModVerification",
        "$NoMegabase",
        "$MemoryScanMB",
        "ModAnalyzer"
    };

    private static bool IsScreenshareAnalyzerScriptBlock(string scriptText)
    {
        bool hasFormalHeader =
            scriptText.Contains("[CmdletBinding", StringComparison.OrdinalIgnoreCase) &&
            scriptText.Contains("param(", StringComparison.OrdinalIgnoreCase);
        if (!hasFormalHeader)
            return false;

        int markerHits = 0;
        foreach (string marker in ScreenshareAnalyzerMarkers)
        {
            if (scriptText.Contains(marker, StringComparison.OrdinalIgnoreCase))
                markerHits++;
            if (markerHits >= 2)
                return true;
        }

        return false;
    }

    private static readonly string[] SuspiciousDirTokens =
    {
        @"\temp\", @"\tmp\", @"\downloads\", @"\desktop\", @"\public\",
        @"\saved games\", @"\appdata\local\temp\", @"\users\public\"
    };

    public static void RunAll(List<FindingRecord> findings, List<string> limitations)
    {
        if (!OperatingSystem.IsWindows())
            return;

        CheckCodeIntegrityAndKernelDebugger(findings, limitations);
        CheckSystemStartOptions(findings);
        CheckCodeIntegrityEventLogs(findings, limitations);
        CheckPowerShellScriptBlockLogs(findings, limitations);
        CheckServiceDllHijacking(findings, limitations);
        CheckComHijacking(findings);
        CheckAppInitAndWinlogon(findings);
        CheckWmiEventConsumers(findings, limitations);
        CheckScheduledTasks(findings, limitations);
        CheckDefenderRealTimeStatus(findings);
        CheckArchiveMountAndShellBags(findings);
        CheckPcaTextLogIntegrity(findings, limitations);
    }

    public static List<FindingRecord> EvaluateCodeIntegrityOptions(uint options, bool kernelDebuggerEnabled, bool kernelDebuggerNotPresent)
    {
        var findings = new List<FindingRecord>();

        bool dseEnabled = (options & CODEINTEGRITY_OPTION_ENABLED) != 0;
        bool testSign = (options & CODEINTEGRITY_OPTION_TESTSIGN) != 0;
        bool debugMode = (options & CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED) != 0;

        if (!dseEnabled)
        {
            findings.Add(new FindingRecord
            {
                RuleId = "KERNEL-DSE-DISABLED",
                DetectionName = "Windows Driver Signature Enforcement (DSE) Disabled",
                FindingTitle = "Driver Signature Enforcement (DSE) Is Disabled",
                Category = FindingCategory.ProcessInjection,
                EvidenceCategory = EvidenceCategory.RunningProcess,
                Classification = FindingClassification.StrongIndicator,
                Severity = Severity.Critical,
                EvidenceStrength = EvidenceStrength.Strong,
                Confidence = ConfidenceLevel.Certain,
                DetectionMethod = DetectionMethod.RuntimeObservation,
                EvidenceSource = "NtQuerySystemInformation:CodeIntegrity",
                IsInScanWindow = true,
                Interpretation = $"SystemCodeIntegrityInformation flags = 0x{options:X8} (CODEINTEGRITY_OPTION_ENABLED is NOT set). Unsigned kernel drivers can be loaded.",
                TechnicalExplanation = "Driver Signature Enforcement (ci.dll / g_CiOptions) is disabled in live kernel state, a classic prerequisite for BYOVD/kernel cheat mapping or rootkits.",
                AlternativeLegitimateExplanations = "Custom kernel driver development or specialized debug machine configuration.",
                WhatIsProven = $"Live OS query returned CodeIntegrityOptions=0x{options:X8} with DSE bit cleared.",
                WhatIsNotProven = "Disabled DSE alone does not identify a specific loaded cheat driver.",
                RecommendedReview = "Audit loaded drivers, CodeIntegrity/Operational logs, and SystemStartOptions."
            });
        }

        if (testSign)
        {
            findings.Add(new FindingRecord
            {
                RuleId = "KERNEL-TESTSIGNING-ENABLED",
                DetectionName = "Windows TestSigning Mode Enabled",
                FindingTitle = "Windows TestSigning Mode Is Active",
                Category = FindingCategory.ProcessInjection,
                EvidenceCategory = EvidenceCategory.RunningProcess,
                Classification = FindingClassification.StrongIndicator,
                Severity = Severity.High,
                EvidenceStrength = EvidenceStrength.Strong,
                Confidence = ConfidenceLevel.Certain,
                DetectionMethod = DetectionMethod.RuntimeObservation,
                EvidenceSource = "NtQuerySystemInformation:CodeIntegrity",
                IsInScanWindow = true,
                Interpretation = $"Windows is currently booted with TESTSIGNING active (CodeIntegrityOptions=0x{options:X8}), permitting self-signed kernel drivers.",
                AlternativeLegitimateExplanations = "Hardware/driver developer testing unsigned drivers on a dev workstation.",
                WhatIsProven = "Kernel reports CODEINTEGRITY_OPTION_TESTSIGN is enabled for the active boot.",
                WhatIsNotProven = "Does not prove a self-signed cheat driver was loaded without driver/event corroboration.",
                RecommendedReview = "Inspect registered kernel services and CodeIntegrity Event IDs 3001/3004/3077."
            });
        }

        if (debugMode || (kernelDebuggerEnabled && !kernelDebuggerNotPresent))
        {
            findings.Add(new FindingRecord
            {
                RuleId = debugMode ? "KERNEL-DEBUGMODE-ENABLED" : "KERNEL-DEBUGGER-ATTACHED",
                DetectionName = debugMode
                    ? "Windows Kernel Debug Mode Enabled"
                    : "Active Windows Kernel Debugger Detected",
                FindingTitle = debugMode
                    ? "Kernel Debug Mode Enabled"
                    : "Active Kernel Debugger Detected",
                Category = FindingCategory.ProcessInjection,
                EvidenceCategory = EvidenceCategory.RunningProcess,
                Classification = FindingClassification.StrongIndicator,
                Severity = Severity.High,
                EvidenceStrength = EvidenceStrength.Strong,
                Confidence = ConfidenceLevel.Certain,
                DetectionMethod = DetectionMethod.RuntimeObservation,
                EvidenceSource = "NtQuerySystemInformation:KernelState",
                IsInScanWindow = true,
                Interpretation = $"Kernel reports debugMode={debugMode}, kernelDebuggerEnabled={kernelDebuggerEnabled}, notPresent={kernelDebuggerNotPresent} (CodeIntegrityOptions=0x{options:X8}).",
                AlternativeLegitimateExplanations = "Authorized kernel debugging / driver development workstation.",
                WhatIsProven = "Active Windows kernel exposes debug mode or an attached kernel debugger.",
                WhatIsNotProven = "Does not independently prove Minecraft memory manipulation.",
                RecommendedReview = "Review SystemStartOptions and recent driver installation events (Event 7045)."
            });
        }

        return findings;
    }

    private static void CheckCodeIntegrityAndKernelDebugger(List<FindingRecord> findings, List<string> limitations)
    {
        uint ciOptions = CODEINTEGRITY_OPTION_ENABLED;
        bool ciOk = false;
        bool kdbgEnabled = false;
        bool kdbgNotPresent = true;

        try
        {
            var ci = new SYSTEM_CODEINTEGRITY_INFORMATION
            {
                Length = (uint)Marshal.SizeOf<SYSTEM_CODEINTEGRITY_INFORMATION>()
            };
            int size = Marshal.SizeOf<SYSTEM_CODEINTEGRITY_INFORMATION>();
            IntPtr ptr = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.StructureToPtr(ci, ptr, false);
                int status = NtQuerySystemInformation(SystemCodeIntegrityInformation, ptr, size, out _);
                if (status == 0)
                {
                    var result = Marshal.PtrToStructure<SYSTEM_CODEINTEGRITY_INFORMATION>(ptr);
                    ciOptions = result.CodeIntegrityOptions;
                    ciOk = true;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }
        }
        catch (Exception ex)
        {
            limitations.Add($"CodeIntegrity kernel state query unavailable: {ex.Message}");
        }

        try
        {
            int size = Marshal.SizeOf<SYSTEM_KERNEL_DEBUGGER_INFORMATION>();
            IntPtr ptr = Marshal.AllocHGlobal(size);
            try
            {
                int status = NtQuerySystemInformation(SystemKernelDebuggerInformation, ptr, size, out _);
                if (status == 0)
                {
                    var dbg = Marshal.PtrToStructure<SYSTEM_KERNEL_DEBUGGER_INFORMATION>(ptr);
                    kdbgEnabled = dbg.KernelDebuggerEnabled != 0;
                    kdbgNotPresent = dbg.KernelDebuggerNotPresent != 0;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }
        }
        catch { }

        if (ciOk)
        {
            findings.AddRange(EvaluateCodeIntegrityOptions(ciOptions, kdbgEnabled, kdbgNotPresent));
        }
    }

    private static void CheckSystemStartOptions(List<FindingRecord> findings)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control");
            string opts = key?.GetValue("SystemStartOptions")?.ToString() ?? string.Empty;
            if (string.IsNullOrWhiteSpace(opts)) return;

            bool bypassFlag =
                opts.Contains("TESTSIGNING", StringComparison.OrdinalIgnoreCase) ||
                opts.Contains("NOINTEGRITYCHECKS", StringComparison.OrdinalIgnoreCase) ||
                opts.Contains("DISABLE_INTEGRITY_CHECKS", StringComparison.OrdinalIgnoreCase) ||
                opts.Contains("DEBUG ", StringComparison.OrdinalIgnoreCase) ||
                opts.EndsWith(" DEBUG", StringComparison.OrdinalIgnoreCase);

            if (bypassFlag)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "KERNEL-BCD-INTEGRITY-BYPASS",
                    DetectionName = "Boot Configuration Disables Driver Integrity Checks",
                    FindingTitle = "Boot Flag Disables Driver Integrity / Enables Test Mode",
                    Category = FindingCategory.ProcessInjection,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.StrongIndicator,
                    Severity = Severity.High,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    EvidenceSource = "Registry:SystemStartOptions",
                    Interpretation = $"HKLM SystemStartOptions contains integrity-bypass flag: '{opts}'.",
                    AlternativeLegitimateExplanations = "Intentional driver development or dual-boot debugging setup.",
                    WhatIsProven = $"Windows booted with SystemStartOptions='{opts}'.",
                    WhatIsNotProven = "Does not identify whether a cheat driver was loaded during the session.",
                    RecommendedReview = "Correlate with CodeIntegrity/Operational logs and loaded kernel drivers."
                });
            }
        }
        catch { }
    }

    private static void CheckCodeIntegrityEventLogs(List<FindingRecord> findings, List<string> limitations)
    {
        try
        {
            const string channel = "Microsoft-Windows-CodeIntegrity/Operational";
            const string xpath = "*[System[(EventID=3001 or EventID=3002 or EventID=3004 or EventID=3033 or EventID=3077)]]";
            var query = new EventLogQuery(channel, PathType.LogName, xpath) { ReverseDirection = true };
            using var reader = new EventLogReader(query);

            DateTime cutoffUtc = DateTime.UtcNow.AddDays(-10);
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int inspected = 0;
            EventRecord? rec;

            while ((rec = reader.ReadEvent()) != null && inspected < 120)
            {
                using (rec)
                {
                    inspected++;
                    DateTime? tc = rec.TimeCreated?.ToUniversalTime();
                    if (tc.HasValue && tc.Value < cutoffUtc) break;

                    string xml = string.Empty;
                    try { xml = rec.ToXml(); } catch { continue; }
                    string filePath = ExtractXmlDataField(xml, "FileNameBuffer") ??
                                      ExtractXmlDataField(xml, "FileName") ?? string.Empty;
                    string procPath = ExtractXmlDataField(xml, "ProcessNameBuffer") ?? string.Empty;

                    if (string.IsNullOrWhiteSpace(filePath)) continue;

                    // Ignore standard signed AV / Microsoft / cloud-sync PPL rejections on 3033
                    if (rec.Id == 3033 &&
                        (filePath.Contains(@"\Microsoft\", StringComparison.OrdinalIgnoreCase) ||
                         filePath.Contains(@"\Windows Defender\", StringComparison.OrdinalIgnoreCase) ||
                         filePath.Contains(@"\Program Files\Bitdefender", StringComparison.OrdinalIgnoreCase) ||
                         filePath.Contains(@"\Program Files\Malwarebytes", StringComparison.OrdinalIgnoreCase) ||
                         filePath.Contains(@"\Program Files\NVIDIA", StringComparison.OrdinalIgnoreCase) ||
                         filePath.Contains(@"\Program Files (x86)\Steam", StringComparison.OrdinalIgnoreCase) ||
                         filePath.Contains(@"\Discord\", StringComparison.OrdinalIgnoreCase)))
                    {
                        continue;
                    }

                    bool isDriverEvent = rec.Id is 3001 or 3002 or 3004;
                    bool isPolicyBlock = rec.Id == 3077;
                    var cheatSig = CheatDetectionDatabase.MatchFileName(filePath);
                    var reviewDrv = CheatDetectionDatabase.KnownReviewDrivers.FirstOrDefault(d =>
                        filePath.Contains(d.Token, StringComparison.OrdinalIgnoreCase));
                    bool suspiciousLoc = IsSuspiciousUserPath(filePath);

                    if (!isDriverEvent && !isPolicyBlock && cheatSig == null && reviewDrv.Token == null && !suspiciousLoc)
                        continue;

                    string dedup = $"{rec.Id}:{filePath}";
                    if (!seen.Add(dedup) || seen.Count > 15) continue;

                    string ruleId = isDriverEvent
                        ? "KERNEL-CODEINTEGRITY-DRIVER-BLOCK"
                        : isPolicyBlock
                            ? "KERNEL-CODEINTEGRITY-POLICY-BLOCK"
                            : "KERNEL-CODEINTEGRITY-IMAGE-BLOCK";

                    bool isCritical = cheatSig != null || (isDriverEvent && (reviewDrv.IsByovd || suspiciousLoc));

                    findings.Add(new FindingRecord
                    {
                        RuleId = ruleId,
                        DetectionName = $"Code Integrity Blocked Unsigned/Invalid Binary (Event {rec.Id}): {Path.GetFileName(filePath)}",
                        FindingTitle = $"Code Integrity Block (Event {rec.Id}): {Path.GetFileName(filePath)}",
                        Category = FindingCategory.ProcessInjection,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = isCritical ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.StrongIndicator,
                        Severity = isCritical ? Severity.Critical : Severity.High,
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = "EventLog:CodeIntegrity/Operational",
                        FilePath = filePath,
                        ObservedTimestamp = tc.HasValue ? new DateTimeOffset(tc.Value, TimeSpan.Zero) : null,
                        Interpretation = $"Windows Code Integrity Event {rec.Id} recorded blocked/invalid image '{filePath}'" +
                            (!string.IsNullOrWhiteSpace(procPath) ? $" (process: '{Path.GetFileName(procPath)}')" : string.Empty) +
                            (tc.HasValue ? $" at {ForensicTimeFormatter.FormatIstDateTime(tc.Value)}." : "."),
                        AlternativeLegitimateExplanations = "Corrupted driver update or third-party overlay rejected by Protected Process Light.",
                        WhatIsProven = $"Official Windows Code Integrity log recorded Event {rec.Id} for '{filePath}'.",
                        WhatIsNotProven = "Blocked load attempt does not prove the binary successfully ran in kernel mode.",
                        RecommendedReview = "Check whether the file still exists on disk and correlate with Event 7045 and USN deletions."
                    });
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add("CodeIntegrity/Operational event log requires Administrator privileges.");
        }
        catch (EventLogNotFoundException)
        {
            limitations.Add("CodeIntegrity/Operational event channel is unavailable on this Windows build.");
        }
        catch { }
    }

    public static bool IsSuspiciousScriptBlock(string scriptText, out string matchedReason)
    {
        matchedReason = string.Empty;
        if (string.IsNullOrWhiteSpace(scriptText) || scriptText.Length < 10)
            return false;

        // Always catch explicit wiper/tamper/injection primitives even if benign words appear as comments.
        var wiperMatch = WiperOrBypassScriptRegex.Match(scriptText);
        if (wiperMatch.Success)
        {
            matchedReason = wiperMatch.Value.Length > 80 ? wiperMatch.Value[..80] : wiperMatch.Value;
            return true;
        }

        if (BenignOwnToolRegex.IsMatch(scriptText) || IsScreenshareAnalyzerScriptBlock(scriptText))
            return false;

        var cheatHit = CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(scriptText);
        if (cheatHit != null)
        {
            matchedReason = $"cheat indicator '{cheatHit}'";
            return true;
        }

        return false;
    }

    private static void CheckPowerShellScriptBlockLogs(List<FindingRecord> findings, List<string> limitations)
    {
        try
        {
            const string channel = "Microsoft-Windows-PowerShell/Operational";
            const string xpath = "*[System[(EventID=4104)]]";
            var query = new EventLogQuery(channel, PathType.LogName, xpath) { ReverseDirection = true };
            using var reader = new EventLogReader(query);

            DateTime cutoffUtc = DateTime.UtcNow.AddDays(-10);
            int inspected = 0;
            int emitted = 0;
            var seenSnippets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            EventRecord? rec;

            while ((rec = reader.ReadEvent()) != null && inspected < 250 && emitted < 12)
            {
                using (rec)
                {
                    inspected++;
                    DateTime? tc = rec.TimeCreated?.ToUniversalTime();
                    if (tc.HasValue && tc.Value < cutoffUtc) break;

                    string xml = string.Empty;
                    try { xml = rec.ToXml(); } catch { continue; }
                    string text = ExtractXmlDataField(xml, "ScriptBlockText") ?? string.Empty;
                    if (!IsSuspiciousScriptBlock(text, out string reason))
                        continue;

                    string sigKey = reason.ToLowerInvariant();
                    if (!seenSnippets.Add(sigKey)) continue;

                    string snippet = CommandLineRedactor.Redact(text.Replace('\r', ' ').Replace('\n', ' ').Trim());
                    if (snippet.Length > 220) snippet = snippet[..220] + "...";
                    bool hasCheatToken = reason.StartsWith("cheat indicator", StringComparison.OrdinalIgnoreCase);

                    emitted++;
                    findings.Add(new FindingRecord
                    {
                        RuleId = "EXEC-PS-SCRIPTBLOCK-EVASION",
                        DetectionName = $"PowerShell Script Block Log Matched: {reason}",
                        FindingTitle = hasCheatToken
                            ? $"PowerShell Script Block Referenced Cheat ({reason})"
                            : $"PowerShell Script Block Ran Evasion/Wiper Command ({reason})",
                        Category = FindingCategory.ExecutionArtifacts,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = hasCheatToken ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.StrongIndicator,
                        Severity = hasCheatToken ? Severity.Critical : Severity.High,
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = "EventLog:PowerShell/Operational (4104)",
                        ObservedTimestamp = tc.HasValue ? new DateTimeOffset(tc.Value, TimeSpan.Zero) : null,
                        Interpretation = $"PowerShell Script Block 4104 recorded '{reason}'" +
                            (tc.HasValue ? $" at {ForensicTimeFormatter.FormatIstDateTime(tc.Value)}" : string.Empty) +
                            $" (persists even if ConsoleHost_history.txt is cleared). Snippet: {snippet}",
                        AlternativeLegitimateExplanations = "Administrative maintenance or security testing script run inside PowerShell.",
                        WhatIsProven = "Windows PowerShell Script Block Logging recorded execution of the matched script fragment.",
                        WhatIsNotProven = "Script block logging alone does not confirm whether the script succeeded against Minecraft.",
                        RecommendedReview = "Correlate timestamp with USN deletions, Event 104/1102, and Defender exclusions."
                    });
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add("PowerShell/Operational (Event 4104) requires Administrator privileges.");
        }
        catch (EventLogNotFoundException)
        {
            limitations.Add("PowerShell/Operational event channel is unavailable.");
        }
        catch { }
    }

    private static void CheckServiceDllHijacking(List<FindingRecord> findings, List<string> limitations)
    {
        try
        {
            using var servicesKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (servicesKey == null) return;

            int checkedCount = 0;
            foreach (string svcName in servicesKey.GetSubKeyNames())
            {
                if (++checkedCount > 800) break;
                try
                {
                    using var paramKey = servicesKey.OpenSubKey($@"{svcName}\Parameters");
                    string? rawDll = paramKey?.GetValue("ServiceDll")?.ToString();
                    if (string.IsNullOrWhiteSpace(rawDll)) continue;

                    string dllPath = Environment.ExpandEnvironmentVariables(rawDll.Trim('"', ' '));
                    bool inSuspiciousLoc = IsSuspiciousUserPath(dllPath);
                    bool inSystemRoot = dllPath.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase) ||
                                        dllPath.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), StringComparison.OrdinalIgnoreCase) ||
                                        dllPath.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), StringComparison.OrdinalIgnoreCase);

                    if (inSystemRoot && !inSuspiciousLoc) continue;

                    bool exists = File.Exists(dllPath);
                    bool trusted = exists && AuthenticodeTrustValidator.VerifyFileTrust(dllPath).IsTrusted;
                    if (trusted && !inSuspiciousLoc) continue;

                    findings.Add(new FindingRecord
                    {
                        RuleId = "PERSIST-SERVICE-DLL-HIJACK",
                        DetectionName = $"Unusual ServiceDll Registration: {svcName}",
                        FindingTitle = $"Unusual ServiceDll Hijack Candidate: {svcName}",
                        Category = FindingCategory.ProcessInjection,
                        EvidenceCategory = exists ? EvidenceCategory.Disk : EvidenceCategory.Historical,
                        Classification = inSuspiciousLoc && !trusted ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                        Severity = inSuspiciousLoc && !trusted ? Severity.High : Severity.Medium,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.MetadataRule,
                        EvidenceSource = @"Registry:Services\Parameters\ServiceDll",
                        FilePath = dllPath,
                        Interpretation = $"Service '{svcName}' specifies ServiceDll='{dllPath}' outside standard System32/Program Files directories (exists={exists}, trusted={trusted}).",
                        AlternativeLegitimateExplanations = "Custom enterprise agent or developer service installed under a non-standard path.",
                        WhatIsProven = $"HKLM Service '{svcName}' registers the listed DLL path for svchost execution.",
                        WhatIsNotProven = "Does not independently prove interaction with Minecraft."
                    });
                }
                catch { }
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add("ServiceDll inspection restricted on one or more registry keys.");
        }
        catch { }
    }

    private static void CheckComHijacking(List<FindingRecord> findings)
    {
        try
        {
            using var clsidRoot = Registry.CurrentUser.OpenSubKey(@"Software\Classes\CLSID");
            if (clsidRoot == null) return;

            int checkedCount = 0;
            int flagged = 0;
            foreach (string clsid in clsidRoot.GetSubKeyNames())
            {
                if (++checkedCount > 450 || flagged >= 8) break;
                foreach (string sub in new[] { "InprocServer32", "LocalServer32" })
                {
                    try
                    {
                        using var srv = clsidRoot.OpenSubKey($@"{clsid}\{sub}");
                        string? raw = srv?.GetValue(null)?.ToString();
                        if (string.IsNullOrWhiteSpace(raw)) continue;

                        string path = Environment.ExpandEnvironmentVariables(raw.Trim('"', ' '));
                        var cheatSig = CheatDetectionDatabase.MatchFileName(path);
                        bool suspPath = IsSuspiciousUserPath(path);
                        if (cheatSig == null && !suspPath) continue;

                        bool exists = File.Exists(path);
                        if (exists && cheatSig == null && AuthenticodeTrustValidator.VerifyFileTrust(path).IsTrusted)
                            continue;

                        flagged++;
                        findings.Add(new FindingRecord
                        {
                            RuleId = "PERSIST-COM-HIJACK",
                            DetectionName = $"Per-User COM Override ({sub}): {Path.GetFileName(path)}",
                            FindingTitle = $"Per-User COM Hijack Candidate: {Path.GetFileName(path)}",
                            Category = FindingCategory.RegistryArtifact,
                            EvidenceCategory = exists ? EvidenceCategory.Disk : EvidenceCategory.Historical,
                            Classification = cheatSig != null ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.Suspicious,
                            Severity = cheatSig != null ? Severity.Critical : Severity.High,
                            EvidenceStrength = EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.MetadataRule,
                            EvidenceSource = $@"HKCU\Software\Classes\CLSID\{clsid}\{sub}",
                            FilePath = path,
                            Interpretation = $"User-hive COM registration '{clsid}\\{sub}' overrides execution to '{path}' (exists={exists}). Per-user COM entries are a common fileless/stealth persistence technique.",
                            AlternativeLegitimateExplanations = "Per-user installer plugin or Electron/updater shell helper in LocalAppData.",
                            WhatIsProven = "HKCU COM registry key points to the listed user-writable path.",
                            WhatIsNotProven = "Does not establish execution inside Minecraft without runtime module loading."
                        });
                    }
                    catch { }
                }
            }
        }
        catch { }
    }

    private static void CheckAppInitAndWinlogon(List<FindingRecord> findings)
    {
        string[] appInitKeys =
        {
            @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows"
        };

        foreach (string keyPath in appInitKeys)
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(keyPath);
                if (k == null) continue;
                int loadFlag = k.GetValue("LoadAppInit_DLLs") is int i ? i : 0;
                string dlls = k.GetValue("AppInit_DLLs")?.ToString()?.Trim() ?? string.Empty;
                if (loadFlag == 1 && !string.IsNullOrEmpty(dlls))
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "PERSIST-APPINIT-DLL",
                        DetectionName = $"AppInit_DLLs Global Injection Enabled: {dlls}",
                        FindingTitle = "AppInit_DLLs Global DLL Injection Enabled",
                        Category = FindingCategory.ProcessInjection,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.Suspicious,
                        Severity = Severity.High,
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.MetadataRule,
                        EvidenceSource = $@"HKLM\{keyPath}",
                        FilePath = dlls,
                        Interpretation = $"LoadAppInit_DLLs=1 with AppInit_DLLs='{dlls}'. Windows injects listed DLLs into every GUI process loading user32.dll (including javaw.exe).",
                        AlternativeLegitimateExplanations = "Rare legacy accessibility or GPU software hooking globally.",
                        WhatIsProven = "AppInit_DLLs registry persistence is configured active.",
                        WhatIsNotProven = "Does not confirm cheat code inside the referenced DLL without inspection."
                    });
                }
            }
            catch { }
        }

        try
        {
            using var wl = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon");
            if (wl != null)
            {
                string userinit = wl.GetValue("Userinit")?.ToString()?.Trim() ?? string.Empty;
                string shell = wl.GetValue("Shell")?.ToString()?.Trim() ?? string.Empty;

                if (!string.IsNullOrEmpty(userinit) &&
                    !userinit.Equals(@"C:\Windows\system32\userinit.exe,", StringComparison.OrdinalIgnoreCase) &&
                    !userinit.Equals(@"C:\Windows\system32\userinit.exe", StringComparison.OrdinalIgnoreCase) &&
                    !userinit.EndsWith(@"\system32\userinit.exe,", StringComparison.OrdinalIgnoreCase))
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "PERSIST-WINLOGON-HIJACK",
                        DetectionName = "Winlogon Userinit Modified",
                        FindingTitle = "Winlogon Userinit Entry Modified",
                        Category = FindingCategory.RegistryArtifact,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.Suspicious,
                        Severity = Severity.High,
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.MetadataRule,
                        EvidenceSource = @"HKLM\...\Winlogon\Userinit",
                        FilePath = userinit,
                        Interpretation = $"Winlogon Userinit contains non-default executable chain: '{userinit}'.",
                        AlternativeLegitimateExplanations = "Custom kiosk shell or enterprise login agent.",
                        WhatIsProven = "Registry Userinit differs from standard Windows default.",
                        WhatIsNotProven = "Does not independently prove Minecraft cheating."
                    });
                }

                if (!string.IsNullOrEmpty(shell) && !shell.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase))
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "PERSIST-WINLOGON-HIJACK",
                        DetectionName = "Winlogon Shell Modified",
                        FindingTitle = "Winlogon Shell Entry Modified",
                        Category = FindingCategory.RegistryArtifact,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.Suspicious,
                        Severity = Severity.High,
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.MetadataRule,
                        EvidenceSource = @"HKLM\...\Winlogon\Shell",
                        FilePath = shell,
                        Interpretation = $"Winlogon Shell differs from standard 'explorer.exe': '{shell}'.",
                        AlternativeLegitimateExplanations = "Custom Windows desktop shell replacement.",
                        WhatIsProven = "Registry Shell value is non-default.",
                        WhatIsNotProven = "Does not independently prove Minecraft cheating."
                    });
                }
            }
        }
        catch { }
    }

    private static void CheckWmiEventConsumers(List<FindingRecord> findings, List<string> limitations)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                @"root\subscription",
                "SELECT Name, CommandLineTemplate, ExecutablePath FROM CommandLineEventConsumer");
            using var col = searcher.Get();
            foreach (ManagementObject obj in col)
            {
                string name = obj["Name"]?.ToString() ?? "Unknown";
                string cmd = obj["CommandLineTemplate"]?.ToString() ?? obj["ExecutablePath"]?.ToString() ?? string.Empty;
                if (string.IsNullOrWhiteSpace(cmd)) continue;

                findings.Add(new FindingRecord
                {
                    RuleId = "PERSIST-WMI-CONSUMER",
                    DetectionName = $"WMI CommandLineEventConsumer Persistence: {name}",
                    FindingTitle = $"WMI Persistent CommandLine Consumer: {name}",
                    Category = FindingCategory.RegistryArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.Suspicious,
                    Severity = Severity.High,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    EvidenceSource = @"WMI:root\subscription",
                    FilePath = CommandLineRedactor.Redact(cmd),
                    Interpretation = $"WMI CommandLineEventConsumer '{name}' executes '{CommandLineRedactor.Redact(cmd)}'. Rarely used outside stealth persistence or custom automation.",
                    AlternativeLegitimateExplanations = "Enterprise management agent (e.g., SCCM/monitoring hook).",
                    WhatIsProven = "WMI permanent event consumer exists in root\\subscription.",
                    WhatIsNotProven = "Does not prove execution against Minecraft without correlated payload inspection."
                });
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add("WMI root\\subscription query denied.");
        }
        catch { }

        try
        {
            using var searcher = new ManagementObjectSearcher(
                @"root\subscription",
                "SELECT Name, ScriptingEngine, ScriptText FROM ActiveScriptEventConsumer");
            using var col = searcher.Get();
            foreach (ManagementObject obj in col)
            {
                string name = obj["Name"]?.ToString() ?? "Unknown";
                string engine = obj["ScriptingEngine"]?.ToString() ?? "Script";
                findings.Add(new FindingRecord
                {
                    RuleId = "PERSIST-WMI-CONSUMER",
                    DetectionName = $"WMI ActiveScriptEventConsumer Persistence: {name}",
                    FindingTitle = $"WMI Persistent ActiveScript Consumer: {name}",
                    Category = FindingCategory.RegistryArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.Suspicious,
                    Severity = Severity.High,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    EvidenceSource = @"WMI:root\subscription",
                    Interpretation = $"WMI ActiveScriptEventConsumer '{name}' ({engine}) is registered for persistent script execution.",
                    AlternativeLegitimateExplanations = "Enterprise IT monitoring automation.",
                    WhatIsProven = "ActiveScriptEventConsumer exists in root\\subscription.",
                    WhatIsNotProven = "Does not independently prove Minecraft cheating."
                });
            }
        }
        catch { }
    }

    public static (bool Suspicious, bool IsCheatMatch, string Summary) AnalyzeScheduledTaskXml(string xmlContent)
    {
        if (string.IsNullOrWhiteSpace(xmlContent))
            return (false, false, string.Empty);

        try
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null
            };
            using var sr = new StringReader(xmlContent);
            using var xr = XmlReader.Create(sr, settings);
            var doc = new XmlDocument { XmlResolver = null };
            doc.Load(xr);

            var ns = new XmlNamespaceManager(doc.NameTable);
            string cmd = doc.SelectSingleNode("//*[local-name()='Exec']/*[local-name()='Command']")?.InnerText?.Trim() ?? string.Empty;
            string args = doc.SelectSingleNode("//*[local-name()='Exec']/*[local-name()='Arguments']")?.InnerText?.Trim() ?? string.Empty;
            string combined = $"{cmd} {args}".Trim();
            if (string.IsNullOrWhiteSpace(combined) || BenignOwnToolRegex.IsMatch(combined))
                return (false, false, string.Empty);

            var cheatSig = CheatDetectionDatabase.MatchFileName(combined);
            if (cheatSig != null)
                return (true, true, $"Task runs known cheat reference '{cheatSig.Name}': {CommandLineRedactor.Redact(combined)}");

            if (IsSuspiciousScriptBlock(combined, out string scriptReason))
                return (true, false, $"Task invokes evasion/wiper command ({scriptReason}): {CommandLineRedactor.Redact(combined)}");

            string expandedCmd = Environment.ExpandEnvironmentVariables(cmd.Trim('"', ' '));
            if (IsSuspiciousUserPath(expandedCmd) &&
                (expandedCmd.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                 expandedCmd.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase) ||
                 expandedCmd.EndsWith(".bat", StringComparison.OrdinalIgnoreCase) ||
                 expandedCmd.EndsWith(".vbs", StringComparison.OrdinalIgnoreCase) ||
                 expandedCmd.EndsWith(".hta", StringComparison.OrdinalIgnoreCase)))
            {
                return (true, false, $"Task executes payload from user/temp staging folder: {CommandLineRedactor.Redact(combined)}");
            }
        }
        catch { }

        return (false, false, string.Empty);
    }

    private static void CheckScheduledTasks(List<FindingRecord> findings, List<string> limitations)
    {
        try
        {
            string tasksRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\Tasks");
            if (!Directory.Exists(tasksRoot)) return;

            int scanned = 0;
            int flagged = 0;
            var queue = new Queue<string>();
            queue.Enqueue(tasksRoot);

            while (queue.Count > 0 && scanned < 250 && flagged < 10)
            {
                string dir = queue.Dequeue();
                try
                {
                    if (dir.EndsWith(@"\Microsoft", StringComparison.OrdinalIgnoreCase) ||
                        dir.Contains(@"\Microsoft\", StringComparison.OrdinalIgnoreCase))
                    {
                        continue; // Skip inbox Microsoft scheduled maintenance tasks
                    }

                    foreach (string sub in Directory.EnumerateDirectories(dir))
                        queue.Enqueue(sub);

                    foreach (string file in Directory.EnumerateFiles(dir))
                    {
                        if (++scanned > 250 || flagged >= 10) break;
                        var fi = new FileInfo(file);
                        if (fi.Length == 0 || fi.Length > 256 * 1024) continue;

                        string xml = File.ReadAllText(file);
                        var (susp, isCheat, summary) = AnalyzeScheduledTaskXml(xml);
                        if (!susp) continue;

                        flagged++;
                        findings.Add(new FindingRecord
                        {
                            RuleId = "PERSIST-SCHEDULED-TASK",
                            DetectionName = $"Suspicious Scheduled Task: {fi.Name}",
                            FindingTitle = isCheat
                                ? $"Scheduled Task References Cheat: {fi.Name}"
                                : $"Suspicious Scheduled Task: {fi.Name}",
                            Category = FindingCategory.ExecutionArtifacts,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = isCheat ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.Suspicious,
                            Severity = isCheat ? Severity.Critical : Severity.High,
                            EvidenceStrength = EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.MetadataRule,
                            EvidenceSource = "TaskScheduler:XML",
                            FilePath = file,
                            ObservedTimestamp = fi.LastWriteTimeUtc,
                            Interpretation = summary,
                            AlternativeLegitimateExplanations = "Custom user automation or third-party updater scheduled from AppData/Temp.",
                            WhatIsProven = $"Scheduled Task definition '{fi.Name}' exists on disk with the listed command.",
                            WhatIsNotProven = "Task definition presence does not prove cheat injection into Minecraft."
                        });
                    }
                }
                catch { }
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add("Scheduled Tasks directory requires Administrator privileges.");
        }
        catch { }
    }

    private static void CheckDefenderRealTimeStatus(List<FindingRecord> findings)
    {
        try
        {
            using var rtKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection");
            if (rtKey == null) return;

            int disableRt = rtKey.GetValue("DisableRealtimeMonitoring") is int rt ? rt : 0;
            int disableBm = rtKey.GetValue("DisableBehaviorMonitoring") is int bm ? bm : 0;
            if (disableRt == 1 || disableBm == 1)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "ANTIFORENSIC-DEFENDER-DISABLED",
                    DetectionName = "Windows Defender Real-Time Protection Disabled",
                    FindingTitle = "Microsoft Defender Real-Time Protection Disabled",
                    Category = FindingCategory.RegistryArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.NeedsReview,
                    Severity = Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Moderate,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    EvidenceSource = @"HKLM\...\Windows Defender\Real-Time Protection",
                    Interpretation = $"Defender Real-Time flags: DisableRealtimeMonitoring={disableRt}, DisableBehaviorMonitoring={disableBm}.",
                    AlternativeLegitimateExplanations = "Another antivirus suite replaced Windows Defender or user temporarily disabled AV.",
                    WhatIsProven = "Microsoft Defender Real-Time Protection registry values indicate disabled state.",
                    WhatIsNotProven = "Does not prove malicious exclusion or cheating."
                });
            }
        }
        catch { }
    }

    private static void CheckArchiveMountAndShellBags(List<FindingRecord> findings)
    {
        // 7-Zip FolderHistory / PathHistory
        string[] sevenZipPaths =
        {
            @"Software\7-Zip\FM",
            @"Software\7-Zip\Extraction",
            @"Software\7-Zip\Compression"
        };
        foreach (string regPath in sevenZipPaths)
        {
            try
            {
                using var k = Registry.CurrentUser.OpenSubKey(regPath);
                if (k == null) continue;
                foreach (string valName in k.GetValueNames())
                {
                    if (k.GetValue(valName) is byte[] raw && raw.Length >= 8)
                    {
                        string text = Encoding.Unicode.GetString(raw);
                        var sig = CheatDetectionDatabase.MatchFileName(text);
                        if (sig != null)
                        {
                            findings.Add(new FindingRecord
                            {
                                RuleId = "REG-ARCHIVE-HISTORY-CHEAT",
                                DetectionName = $"7-Zip Archive History Matches Cheat: {sig.Name}",
                                FindingTitle = $"7-Zip History Matches Cheat: {sig.Name}",
                                Category = FindingCategory.RegistryArtifact,
                                EvidenceCategory = EvidenceCategory.Historical,
                                Classification = FindingClassification.StrongIndicator,
                                Severity = Severity.High,
                                EvidenceStrength = EvidenceStrength.Moderate,
                                Confidence = ConfidenceLevel.High,
                                DetectionMethod = DetectionMethod.HistoricalArtifact,
                                EvidenceSource = $@"HKCU\{regPath}\{valName}",
                                Interpretation = $"7-Zip registry history retains path/folder reference matching '{sig.Name}'.",
                                WhatIsProven = "7-Zip opened or extracted an archive whose path matched the listed cheat pattern.",
                                WhatIsNotProven = "Does not prove active injection during the current session."
                            });
                            break;
                        }
                    }
                }
            }
            catch { }
        }

        // ShellBags (BagMRU) - bounded raw UTF-16/ASCII scan for deleted cheat folders
        try
        {
            using var bagRoot = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU");
            if (bagRoot != null)
            {
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                ScanBagMruRecursive(bagRoot, depth: 0, maxDepth: 3, remainingKeys: 250, seen, findings);
            }
        }
        catch { }
    }

    private static void ScanBagMruRecursive(
        RegistryKey key,
        int depth,
        int maxDepth,
        int remainingKeys,
        HashSet<string> seen,
        List<FindingRecord> findings)
    {
        if (depth > maxDepth || remainingKeys <= 0 || seen.Count >= 5) return;

        foreach (string valName in key.GetValueNames())
        {
            if (valName is "NodeSlot" or "MRUListEx") continue;
            if (key.GetValue(valName) is byte[] raw && raw.Length >= 16)
            {
                string unicode = Encoding.Unicode.GetString(raw);
                string ascii = Encoding.ASCII.GetString(raw);
                var sig = CheatDetectionDatabase.MatchFileName(unicode) ?? CheatDetectionDatabase.MatchFileName(ascii);
                if (sig != null && seen.Add(sig.Name))
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "REG-SHELLBAG-CHEAT",
                        DetectionName = $"Windows ShellBags Folder History Matches Cheat: {sig.Name}",
                        FindingTitle = $"ShellBags Folder History: {sig.Name}",
                        Category = FindingCategory.RegistryArtifact,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.StrongIndicator,
                        Severity = Severity.High,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = "Registry:Shell\\BagMRU",
                        Interpretation = $"Windows ShellBags (BagMRU) retains historical Explorer folder navigation matching '{sig.Name}'. ShellBags persist even after folders are deleted or drives unplugged.",
                        WhatIsProven = "Explorer previously rendered/navigated a folder matching the cheat indicator.",
                        WhatIsNotProven = "Folder navigation alone does not establish cheat execution."
                    });
                }
            }
        }

        if (depth >= maxDepth) return;
        foreach (string subName in key.GetSubKeyNames())
        {
            if (--remainingKeys <= 0 || seen.Count >= 5) break;
            try
            {
                using var sub = key.OpenSubKey(subName);
                if (sub != null)
                    ScanBagMruRecursive(sub, depth + 1, maxDepth, remainingKeys, seen, findings);
            }
            catch { }
        }
    }

    private static void CheckPcaTextLogIntegrity(List<FindingRecord> findings, List<string> limitations)
    {
        try
        {
            string pcaDic = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"appcompat\pca\PcaAppLaunchDic.txt");
            if (!File.Exists(pcaDic)) return;

            var fi = new FileInfo(pcaDic);
            if (fi.Length == 0 || (fi.Attributes & FileAttributes.ReadOnly) != 0 || (fi.Attributes & FileAttributes.Hidden) != 0)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "ANTIFORENSIC-PCA-TAMPERED",
                    DetectionName = "Windows 11 PCA Execution Log Truncated or Locked",
                    FindingTitle = "PCA AppLaunch Log Tampered or 0 Bytes",
                    Category = FindingCategory.ExecutionArtifacts,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.Suspicious,
                    Severity = Severity.High,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    EvidenceSource = "FileSystem:AppCompat\\PCA",
                    FilePath = pcaDic,
                    FileSizeBytes = fi.Length,
                    Interpretation = $"Windows PCA log '{pcaDic}' has size={fi.Length} bytes and attributes='{fi.Attributes}'. Normally this file accumulates executed EXE paths and timestamps.",
                    AlternativeLegitimateExplanations = "Freshly installed Windows build or automated disk-cleaning tool.",
                    WhatIsProven = "PcaAppLaunchDic.txt is either 0 bytes or carries ReadOnly/Hidden attributes.",
                    WhatIsNotProven = "Does not identify which specific program was run prior to truncation."
                });
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add(@"C:\Windows\appcompat\pca\PcaAppLaunchDic.txt requires Administrator privileges.");
        }
        catch { }
    }

    private static bool IsSuspiciousUserPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string lower = path.ToLowerInvariant();
        return SuspiciousDirTokens.Any(tok => lower.Contains(tok, StringComparison.Ordinal));
    }

    private static string? ExtractXmlDataField(string xml, string fieldName)
    {
        var m = Regex.Match(xml, $"<Data\\s+Name=[\"']{Regex.Escape(fieldName)}[\"'][^>]*>(.*?)</Data>",
            RegexOptions.IgnoreCase | RegexOptions.Singleline);
        if (!m.Success) return null;
        return System.Net.WebUtility.HtmlDecode(m.Groups[1].Value);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_CODEINTEGRITY_INFORMATION
    {
        public uint Length;
        public uint CodeIntegrityOptions;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_KERNEL_DEBUGGER_INFORMATION
    {
        public byte KernelDebuggerEnabled;
        public byte KernelDebuggerNotPresent;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(
        int SystemInformationClass,
        IntPtr SystemInformation,
        int SystemInformationLength,
        out int ReturnLength);
}
