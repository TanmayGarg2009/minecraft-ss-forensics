using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;
using MinecraftSsForensics.Scanner.Models;
using MinecraftSsForensics.Scanner.Observations;

namespace MinecraftSsForensics.Scanner.Collectors;

/// <summary>
/// Read-only Windows anti-forensics & tampering indicator collector.
/// Audits Prefetch configuration/attributes, critical Event Log clearing/time jumps (104/1102/4616),
/// IFEO debugger/SilentProcessExit hooks, command/tool restriction policies, hosts-file redirects,
/// WinRAR non-archive history, and Defender exclusion anomalies without silent privilege escalation.
/// </summary>
public class AntiForensicScanner
{
    private static readonly string[] SuspiciousIfeoTargets =
    {
        "javaw.exe", "java.exe", "cmd.exe", "powershell.exe", "taskmgr.exe",
        "regedit.exe", "explorer.exe", "minecraftlauncher.exe"
    };

    private static readonly string[] WatchedHostsDomains =
    {
        "github.com", "raw.githubusercontent.com", "modrinth.com", "api.modrinth.com",
        "curseforge.com", "virustotal.com", "discord.com", "discordapp.com"
    };

    public List<FindingRecord> ScanAntiForensicIndicators(
        out List<CollectionOutcome> outcomes,
        out List<string> limitations,
        DateTimeOffset? latestJavawStartUtc = null)
    {
        var findings = new List<FindingRecord>();
        outcomes = new List<CollectionOutcome>();
        limitations = new List<string>();

        if (!OperatingSystem.IsWindows())
        {
            outcomes.Add(CollectionOutcome.SourceUnavailable("AntiForensicScanner", "Requires Microsoft Windows."));
            return findings;
        }

        CheckPrefetchParameters(findings, limitations);
        CheckReadOnlyPrefetchFiles(findings, limitations);
        CheckTempFolderCleared(findings);
        CheckCriticalTelemetryServices(findings, limitations, latestJavawStartUtc);
        CheckSuspendedServiceThreads(findings, limitations);
        CheckLoggingAndActivityPolicies(findings);
        CheckSecureBootAndMeasuredBoot(findings, limitations);
        CheckEventLogs(findings, outcomes, limitations, latestJavawStartUtc);
        CheckIfeoHooks(findings, limitations);
        CheckRegistryRestrictions(findings);
        CheckUrlZonesAndBrowserPolicies(findings);
        CheckConsoleHostHistoryTampering(findings);
        CheckHostsFile(findings, limitations);
        CheckWinRarNonArchiveHistory(findings);
        CheckDisallowedCertificates(findings);
        CheckDefenderExclusions(findings, limitations);
        KernelAndPersistenceScanner.RunAll(findings, limitations);

        outcomes.Add(CollectionOutcome.Succeeded("AntiForensicScanner", findings.Count, TimeSpan.Zero, limitations));
        return findings;
    }

    [SupportedOSPlatform("windows")]
    internal static void CheckPrefetchParameters(List<FindingRecord> findings, List<string> limitations)
    {
        try
        {
            const string keySubPath = @"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters";
            using var key = Registry.LocalMachine.OpenSubKey(keySubPath);
            if (key == null) return;

            int? enablePrefetcher = key.GetValue("EnablePrefetcher") as int?;
            DateTimeOffset? lastWriteUtc = TryGetRegistryKeyLastWriteUtc(HKEY_LOCAL_MACHINE, keySubPath);
            DateTimeOffset approxBootUtc = DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
            bool modifiedPostBoot = lastWriteUtc.HasValue && lastWriteUtc.Value > approxBootUtc.AddMinutes(2);

            if (enablePrefetcher.HasValue && enablePrefetcher.Value == 0)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = modifiedPostBoot ? "ANTIFORENSIC-PREFETCH-DISABLED-POSTBOOT" : "ANTIFORENSIC-PREFETCH-DISABLED",
                    DetectionName = modifiedPostBoot
                        ? "Windows Prefetch Disabled Since Last OS Boot"
                        : "Windows Prefetch Disabled (EnablePrefetcher = 0)",
                    FindingTitle = modifiedPostBoot
                        ? "Windows Prefetch Disabled Since Last OS Boot"
                        : "Windows Prefetch Disabled (EnablePrefetcher = 0)",
                    Category = FindingCategory.RegistryArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = modifiedPostBoot ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                    Severity = modifiedPostBoot ? Severity.High : Severity.Medium,
                    EvidenceStrength = modifiedPostBoot ? EvidenceStrength.Strong : EvidenceStrength.Moderate,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    EvidenceSource = "Registry:PrefetchParameters",
                    ObservedTimestamp = lastWriteUtc,
                    Interpretation = modifiedPostBoot
                        ? $"EnablePrefetcher is 0 and PrefetchParameters key was modified at {ForensicTimeFormatter.FormatIstDateTime(lastWriteUtc)} (after boot ~{ForensicTimeFormatter.FormatIstDateTime(approxBootUtc)})."
                        : "Windows Prefetch logging is disabled in registry (EnablePrefetcher = 0).",
                    AlternativeLegitimateExplanations = "SSD optimization scripts, Windows tuning presets (debloaters), or custom OS image.",
                    WhatIsProven = "EnablePrefetcher registry value equals 0.",
                    WhatIsNotProven = "Disabling Prefetch alone does not prove cheat execution.",
                    RecommendedReview = "Check PowerShell history and Event Logs around Prefetch key modification time."
                });
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add("PrefetchParameters registry key access denied.");
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    internal static void CheckReadOnlyPrefetchFiles(List<FindingRecord> findings, List<string> limitations)
    {
        try
        {
            string pfDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
            if (!Directory.Exists(pfDir)) return;

            var readOnlyFiles = new List<string>();
            int totalPfCount = 0;
            foreach (var file in Directory.EnumerateFiles(pfDir, "*.pf"))
            {
                totalPfCount++;
                try
                {
                    var attrs = File.GetAttributes(file);
                    if ((attrs & FileAttributes.ReadOnly) != 0)
                    {
                        readOnlyFiles.Add(Path.GetFileName(file));
                    }
                }
                catch { }
            }

            if (totalPfCount == 0 && Environment.TickCount64 > 120_000)
            {
                bool prefetcherEnabled = true;
                try
                {
                    using var pk = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters");
                    if (pk?.GetValue("EnablePrefetcher") is int ep && ep == 0) prefetcherEnabled = false;
                }
                catch { }

                if (prefetcherEnabled)
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "ANTIFORENSIC-PREFETCH-EMPTY",
                        DetectionName = "Windows Prefetch Folder Empty Despite EnablePrefetcher Enabled",
                        FindingTitle = "Windows Prefetch Folder Empty Despite EnablePrefetcher Enabled",
                        Category = FindingCategory.ExecutionArtifacts,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.NeedsReview,
                        Severity = Severity.Medium,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = "FileSystem:Prefetch",
                        FilePath = pfDir,
                        Interpretation = "C:\\Windows\\Prefetch is accessible and EnablePrefetcher is active, yet zero .pf files exist.",
                        AlternativeLegitimateExplanations = "Recent cleanup utility, Windows reset/upgrade, or freshly booted VM/image.",
                        WhatIsProven = "Prefetch folder currently contains 0 .pf files.",
                        WhatIsNotProven = "Absence of Prefetch files alone does not prove deliberate wiping of cheat traces.",
                        RecommendedReview = "Check Security Event Log 1102 / System 104 / PowerShell history."
                    });
                }
            }

            if (totalPfCount > 0 && totalPfCount < 15 && Environment.TickCount64 > 3_600_000)
            {
                DateTime pfDirWriteUtc = Directory.GetLastWriteTimeUtc(pfDir);
                if ((DateTime.UtcNow - pfDirWriteUtc).TotalMinutes <= 30)
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "ANTIFORENSIC-PREFETCH-SPARSIFIED",
                        DetectionName = $"Windows Prefetch Folder Sparsely Populated ({totalPfCount} .pf files, recently modified)",
                        FindingTitle = $"Prefetch Folder Recently Cleared ({totalPfCount} files)",
                        Category = FindingCategory.ExecutionArtifacts,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.Suspicious,
                        Severity = Severity.Medium,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = "FileSystem:Prefetch",
                        FilePath = pfDir,
                        ObservedTimestamp = new DateTimeOffset(pfDirWriteUtc, TimeSpan.Zero),
                        Interpretation = $"C:\\Windows\\Prefetch contains only {totalPfCount} .pf file(s) despite >1 hour of uptime and was modified at {ForensicTimeFormatter.FormatIstDateTime(pfDirWriteUtc)}.",
                        WhyItMatters = "Normal Windows PCs hold 100-300+ Prefetch files; sudden drops right before a screenshare often indicate selective or full Prefetch clearing.",
                        AlternativeLegitimateExplanations = "Disk cleanup utility (e.g., CCleaner/BleachBit) or Windows feature update.",
                        WhatIsProven = $"Prefetch currently has {totalPfCount} .pf files and directory LastWriteTimeUtc={ForensicTimeFormatter.FormatIstDateTime(pfDirWriteUtc)}.",
                        WhatIsNotProven = "Does not identify which specific .pf files were removed."
                    });
                }
            }

            if (readOnlyFiles.Count > 0)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "ANTIFORENSIC-READONLY-PREFETCH",
                    DetectionName = $"Read-Only Prefetch Files Detected ({readOnlyFiles.Count})",
                    FindingTitle = $"Read-Only Prefetch Files Detected ({readOnlyFiles.Count})",
                    Category = FindingCategory.ExecutionArtifacts,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.Suspicious,
                    Severity = Severity.High,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    EvidenceSource = "FileSystem:Prefetch",
                    FilePath = pfDir,
                    Interpretation = $"Prefetch entries marked Read-Only prevent SysMain from updating timestamps/run counts: {string.Join(", ", readOnlyFiles.Take(15))}.",
                    AlternativeLegitimateExplanations = "Unusual third-party cleanup or manual attribute lock.",
                    WhatIsProven = "ReadOnly filesystem attribute is set on listed .pf files.",
                    WhatIsNotProven = "Does not identify who set the ReadOnly bit or establish cheat execution by itself.",
                    RecommendedReview = "Inspect run counts inside the locked .pf files and PowerShell history for attrib +r commands."
                });
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add(@"C:\Windows\Prefetch directory requires Administrator privileges to enumerate.");
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    private static void CheckEventLogs(List<FindingRecord> findings, List<CollectionOutcome> outcomes, List<string> limitations, DateTimeOffset? latestJavawStartUtc)
    {
        // System Log Event 104 (Log Cleared) & Microsoft-Windows-Ntfs/Operational Event 3079 (USN Journal Deleted)
        QueryRecentEventLog("System", "*[System[(EventID=104)]]", "ANTIFORENSIC-EVENTLOG-CLEARED", "System Event Log Cleared (Event ID 104)", findings, limitations);
        QueryRecentEventLog("Security", "*[System[(EventID=1102)]]", "ANTIFORENSIC-AUDITLOG-CLEARED", "Security Audit Log Cleared (Event ID 1102)", findings, limitations);
        QuerySystemTimeChangeEvents(findings, limitations);
        QueryRecentEventLog("Microsoft-Windows-Ntfs/Operational", "*[System[(EventID=3079)]]", "ANTIFORENSIC-USN-DELETED", "NTFS USN Journal Deletion Event (Event ID 3079)", findings, limitations);
        QueryRecentEventLog("System", "*[System[(EventID=10006)]]", "ANTIFORENSIC-RECYCLEBIN-CLEARED", "Recycle Bin Cleared Event Recorded (Event ID 10006)", findings, limitations);
        QueryRecentDeviceChangeEvents(findings, limitations);
        QueryDefenderOperationalEvents(findings, limitations, latestJavawStartUtc);
        QueryScmServiceTamperEvents(findings, limitations, latestJavawStartUtc);
        QuerySecurity4688WipeEvents(findings, limitations);
    }

    private static readonly string[] WatchedScmServices =
    {
        "Diagnostic Policy Service", "DPS", "Program Compatibility Assistant Service", "PcaSvc",
        "SysMain", "Windows Event Log", "EventLog", "Connected User Experiences and Telemetry", "DiagTrack",
        "DNS Client", "Dnscache"
    };

    private static readonly System.Text.RegularExpressions.Regex WipeCommandLineRegex = new(
        @"(vssadmin\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|diskshadow|fsutil\s+usn\s+deletejournal|wevtutil\s+(cl|clear-log)|clear-eventlog)",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.Compiled);

    public static bool IsWipeCommandLine(string? cmdLine, out string matchedToken)
    {
        matchedToken = string.Empty;
        if (string.IsNullOrWhiteSpace(cmdLine)) return false;
        var m = WipeCommandLineRegex.Match(cmdLine);
        if (!m.Success) return false;
        matchedToken = m.Value;
        return true;
    }

    [SupportedOSPlatform("windows")]
    private static void QueryScmServiceTamperEvents(
        List<FindingRecord> findings,
        List<string> limitations,
        DateTimeOffset? latestJavawStartUtc)
    {
        try
        {
            var query = new EventLogQuery("System", PathType.LogName, "*[System[(EventID=7036 or EventID=7040)]]")
            {
                ReverseDirection = true
            };
            using var reader = new EventLogReader(query);
            DateTimeOffset cutoff = DateTimeOffset.UtcNow.AddDays(-7);
            DateTimeOffset approxBootUtc = DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int inspected = 0;
            EventRecord? rec;
            while ((rec = reader.ReadEvent()) != null && inspected < 250 && seen.Count < 10)
            {
                using (rec)
                {
                    inspected++;
                    DateTimeOffset? tc = rec.TimeCreated.HasValue
                        ? new DateTimeOffset(rec.TimeCreated.Value.ToUniversalTime(), TimeSpan.Zero)
                        : null;
                    if (tc.HasValue && tc.Value < cutoff) break;
                    // Ignore normal boot-time startup events
                    if (tc.HasValue && tc.Value <= approxBootUtc.AddMinutes(3)) continue;

                    string xml = string.Empty;
                    try { xml = rec.ToXml(); } catch { continue; }
                    string param1 = ExtractXmlDataValue(xml, "param1");
                    string param2 = ExtractXmlDataValue(xml, "param2");
                    string param3 = ExtractXmlDataValue(xml, "param3");

                    if (string.IsNullOrWhiteSpace(param1) ||
                        !WatchedScmServices.Any(s => param1.Contains(s, StringComparison.OrdinalIgnoreCase)))
                    {
                        continue;
                    }

                    bool isStoppedOrDisabled =
                        (rec.Id == 7036 && param2.Contains("stopped", StringComparison.OrdinalIgnoreCase)) ||
                        (rec.Id == 7040 && (param3.Contains("disabled", StringComparison.OrdinalIgnoreCase) ||
                                            param2.Contains("disabled", StringComparison.OrdinalIgnoreCase)));
                    if (!isStoppedOrDisabled) continue;

                    bool nearSession = tc.HasValue && ((DateTimeOffset.UtcNow - tc.Value).TotalMinutes <= 60 ||
                        (latestJavawStartUtc.HasValue && tc.Value >= latestJavawStartUtc.Value.AddMinutes(-15)));
                    if (!nearSession && rec.Id == 7036) continue;

                    bool isSecondary = param1.Contains("DiagTrack", StringComparison.OrdinalIgnoreCase) ||
                                       param1.Contains("Connected User", StringComparison.OrdinalIgnoreCase) ||
                                       param1.Contains("DNS Client", StringComparison.OrdinalIgnoreCase) ||
                                       param1.Contains("Dnscache", StringComparison.OrdinalIgnoreCase);

                    string key = $"{rec.Id}:{param1}";
                    if (!seen.Add(key)) continue;

                    findings.Add(new FindingRecord
                    {
                        RuleId = isSecondary ? "ANTIFORENSIC-SECONDARY-SERVICE-RESTARTED" : "ANTIFORENSIC-SCM-SERVICE-EVENT",
                        DetectionName = $"SCM Event {rec.Id}: {param1} ({(rec.Id == 7040 ? "StartType Changed" : param2)})",
                        FindingTitle = $"Forensic Service State Change (SCM {rec.Id}): {param1}",
                        Category = FindingCategory.ExecutionArtifacts,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = isSecondary ? FindingClassification.NeedsReview : FindingClassification.StrongIndicator,
                        Severity = isSecondary ? Severity.Low : (nearSession ? Severity.High : Severity.Medium),
                        EvidenceStrength = isSecondary ? EvidenceStrength.Weak : EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceTier = isSecondary ? EvidenceTier.ContextualReview : EvidenceTier.AntiForensicAnomaly,
                        EvidenceTierExplicitlySet = true,
                        EvidenceSource = "EventLog:System (SCM)",
                        ObservedTimestamp = tc,
                        Interpretation = $"Service Control Manager logged Event {rec.Id} for '{param1}' ({param2} / {param3}) at {ForensicTimeFormatter.FormatIstDateTime(tc)}.",
                        WhyItMatters = "Stopping or disabling DPS, PcaSvc, SysMain, or EventLog removes execution history used during screenshares.",
                        AlternativeLegitimateExplanations = "Windows Update, optimization/debloat scripts, or troubleshooting.",
                        WhatIsProven = $"System Event Log recorded Event {rec.Id} for '{param1}'.",
                        WhatIsNotProven = "Does not independently confirm intentional cheat hiding."
                    });
                }
            }
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    private static void QuerySecurity4688WipeEvents(List<FindingRecord> findings, List<string> limitations)
    {
        try
        {
            var query = new EventLogQuery("Security", PathType.LogName, "*[System[(EventID=4688)]]")
            {
                ReverseDirection = true
            };
            using var reader = new EventLogReader(query);
            DateTimeOffset cutoff = DateTimeOffset.UtcNow.AddDays(-14);
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int inspected = 0;
            EventRecord? rec;
            while ((rec = reader.ReadEvent()) != null && inspected < 300 && seen.Count < 8)
            {
                using (rec)
                {
                    inspected++;
                    DateTimeOffset? tc = rec.TimeCreated.HasValue
                        ? new DateTimeOffset(rec.TimeCreated.Value.ToUniversalTime(), TimeSpan.Zero)
                        : null;
                    if (tc.HasValue && tc.Value < cutoff) break;

                    string xml = string.Empty;
                    try { xml = rec.ToXml(); } catch { continue; }
                    string cmdLine = ExtractXmlDataValue(xml, "CommandLine");
                    if (!IsWipeCommandLine(cmdLine, out string hit)) continue;
                    string procName = ExtractXmlDataValue(xml, "NewProcessName");
                    string key = $"{hit}:{cmdLine}".ToLowerInvariant();
                    if (!seen.Add(key)) continue;

                    findings.Add(new FindingRecord
                    {
                        RuleId = "HIST-CMDLINE-WIPE",
                        DetectionName = $"Process Audit (4688) Shadow/Log Wipe Command: {hit}",
                        FindingTitle = $"Wipe/Delete Command (Event 4688): {hit}",
                        Category = FindingCategory.ExecutionArtifacts,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.StrongIndicator,
                        Severity = Severity.High,
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceTier = EvidenceTier.AntiForensicAnomaly,
                        EvidenceTierExplicitlySet = true,
                        EvidenceSource = "EventLog:Security (4688)",
                        FilePath = string.IsNullOrWhiteSpace(procName) ? null : procName,
                        ObservedTimestamp = tc,
                        Interpretation = $"Security Event 4688 recorded command line matching '{hit}': {Process.CommandLineRedactor.Redact(cmdLine)}",
                        AlternativeLegitimateExplanations = "Intentional backup cleanup or system administration task.",
                        WhatIsProven = $"Windows recorded process creation with command '{hit}'.",
                        WhatIsNotProven = "Command logging does not specify which cheat files were targeted."
                    });
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add("Security Event Log (4688 process creation auditing) requires Administrator privileges.");
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    private static void QueryDefenderOperationalEvents(
        List<FindingRecord> findings,
        List<string> limitations,
        DateTimeOffset? latestJavawStartUtc)
    {
        const string logName = "Microsoft-Windows-Windows Defender/Operational";
        try
        {
            var query = new EventLogQuery(logName, PathType.LogName, "*[System[(EventID=5007 or EventID=1116 or EventID=1117)]]")
            {
                ReverseDirection = true
            };
            using var reader = new EventLogReader(query);
            DateTimeOffset scanTimeUtc = DateTimeOffset.UtcNow;
            DateTimeOffset cutoffUtc = scanTimeUtc.AddDays(-14);
            var rawFindings = new List<(int EventId, string ThreatName, string ActionName, FindingRecord Finding)>();
            var seen5007 = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int inspected = 0;
            EventRecord? rec;
            while ((rec = reader.ReadEvent()) != null && inspected < 180 && rawFindings.Count < 45)
            {
                using (rec)
                {
                    inspected++;
                    DateTimeOffset? eventTimeUtc = rec.TimeCreated.HasValue
                        ? new DateTimeOffset(rec.TimeCreated.Value.ToUniversalTime(), TimeSpan.Zero)
                        : null;
                    if (eventTimeUtc.HasValue && eventTimeUtc.Value < cutoffUtc)
                        break;

                    string xml = rec.ToXml();
                    var finding = ParseDefenderOperationalEventXml(rec.Id, eventTimeUtc, xml, latestJavawStartUtc, scanTimeUtc);
                    if (finding == null) continue;

                    if (rec.Id == 5007)
                    {
                        string dedup5007 = $"{finding.RuleId}|{finding.FilePath}|{finding.FindingTitle}";
                        if (seen5007.Add(dedup5007))
                            rawFindings.Add((rec.Id, string.Empty, string.Empty, finding));
                    }
                    else
                    {
                        string threat = ExtractXmlDataValue(xml, "Threat Name");
                        string action = ExtractXmlDataValue(xml, "Action Name");
                        rawFindings.Add((rec.Id, threat, action, finding));
                    }
                }
            }

            foreach (var merged in MergeCorrelatedDefenderFindings(rawFindings))
            {
                findings.Add(merged);
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add($"Event Log '{logName}' access denied without elevation.");
        }
        catch (EventLogNotFoundException)
        {
            // Defender Operational channel absent on custom/non-Defender SKUs
        }
        catch (EventLogException ex) when (ex.Message.Contains("unauthorized", StringComparison.OrdinalIgnoreCase) || ex.Message.Contains("denied", StringComparison.OrdinalIgnoreCase))
        {
            limitations.Add($"Event Log '{logName}' access denied without elevation.");
        }
        catch { }
    }

    /// <summary>
    /// Deduplicates Windows Defender Operational Event 1116 (detection) and 1117 (action taken) pairs
    /// sharing the same normalized file path and threat name within 30 seconds into a single correlated finding.
    /// </summary>
    public static List<FindingRecord> MergeCorrelatedDefenderFindings(
        IEnumerable<(int EventId, string ThreatName, string ActionName, FindingRecord Finding)> events)
    {
        var output = new List<FindingRecord>();
        var detectionClusters = new List<(string NormPath, string NormThreat, DateTimeOffset? Ts, bool Has1116, bool Has1117, string Action, FindingRecord Finding)>();

        foreach (var (eventId, threatName, actionName, finding) in events)
        {
            if (eventId == 5007)
            {
                output.Add(finding);
                continue;
            }

            string normPath = (finding.FilePath ?? string.Empty).Trim().ToLowerInvariant();
            string normThreat = (threatName ?? string.Empty).Trim().ToLowerInvariant();
            DateTimeOffset? ts = finding.ObservedTimestamp;

            int matchIdx = -1;
            for (int i = 0; i < detectionClusters.Count; i++)
            {
                var c = detectionClusters[i];
                if (!string.Equals(c.NormPath, normPath, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(c.NormThreat, normThreat, StringComparison.OrdinalIgnoreCase))
                    continue;

                bool within30s = !c.Ts.HasValue || !ts.HasValue || Math.Abs((c.Ts.Value - ts.Value).TotalSeconds) <= 30.0;
                if (within30s)
                {
                    matchIdx = i;
                    break;
                }
            }

            if (matchIdx < 0)
            {
                detectionClusters.Add((normPath, normThreat, ts, eventId == 1116, eventId == 1117, actionName ?? string.Empty, finding));
                continue;
            }

            var existing = detectionClusters[matchIdx];
            bool has1116 = existing.Has1116 || eventId == 1116;
            bool has1117 = existing.Has1117 || eventId == 1117;
            string bestAction = !string.IsNullOrWhiteSpace(actionName) ? actionName : existing.Action;
            var merged = existing.Finding;

            if (finding.Severity > merged.Severity)
                merged.Severity = finding.Severity;
            if (finding.Classification == FindingClassification.ConfirmedCheatArtifact)
                merged.Classification = FindingClassification.ConfirmedCheatArtifact;
            if (string.IsNullOrWhiteSpace(merged.ProcessName) && !string.IsNullOrWhiteSpace(finding.ProcessName))
                merged.ProcessName = finding.ProcessName;

            DateTimeOffset? chosenTs = existing.Ts.HasValue && ts.HasValue
                ? (ts.Value > existing.Ts.Value ? ts.Value : existing.Ts.Value)
                : (existing.Ts ?? ts);
            merged.ObservedTimestamp = chosenTs;

            string displayTarget = Path.GetFileName(merged.FilePath ?? string.Empty);
            if (string.IsNullOrWhiteSpace(displayTarget)) displayTarget = merged.FilePath ?? "Artifact";
            if (has1116 && has1117)
            {
                merged.FindingTitle = $"Defender Detection & Action (Events 1116/1117): {displayTarget}";
                merged.DetectionName = $"Defender Events 1116/1117: {(string.IsNullOrWhiteSpace(threatName) ? displayTarget : threatName)} ({displayTarget})";
                if (!string.IsNullOrWhiteSpace(bestAction) && !merged.Interpretation.Contains($"Action: {bestAction}", StringComparison.OrdinalIgnoreCase))
                {
                    merged.Interpretation += $" • Correlated action (Event 1117): {bestAction}.";
                }
            }

            detectionClusters[matchIdx] = (existing.NormPath, existing.NormThreat, chosenTs, has1116, has1117, bestAction, merged);
        }

        foreach (var c in detectionClusters)
            output.Add(c.Finding);

        return output;
    }

    /// <summary>
    /// Pure read-only parser for Microsoft-Windows-Windows Defender/Operational XML events
    /// covering configuration tampering (Event ID 5007) and threat detections/actions (Event IDs 1116/1117).
    /// </summary>
    public static FindingRecord? ParseDefenderOperationalEventXml(
        int eventId,
        DateTimeOffset? eventTimeUtc,
        string xml,
        DateTimeOffset? latestJavawStartUtc,
        DateTimeOffset scanTimeUtc)
    {
        if (string.IsNullOrWhiteSpace(xml)) return null;

        if (eventId == 5007)
        {
            string oldVal = ExtractXmlDataValue(xml, "Old Value");
            string newVal = ExtractXmlDataValue(xml, "New Value");
            if (string.IsNullOrWhiteSpace(newVal)) return null;

            string lowerNew = newVal.ToLowerInvariant();
            bool isExclusionAdded =
                (lowerNew.Contains(@"\exclusions\paths\", StringComparison.Ordinal) ||
                 lowerNew.Contains(@"\exclusions\processes\", StringComparison.Ordinal) ||
                 lowerNew.Contains(@"\exclusions\extensions\", StringComparison.Ordinal)) &&
                !string.Equals(oldVal.Trim(), newVal.Trim(), StringComparison.OrdinalIgnoreCase);

            bool isProtectionDisabled =
                (lowerNew.Contains("disablerealtimemonitoring", StringComparison.Ordinal) ||
                 lowerNew.Contains("disablebehaviormonitoring", StringComparison.Ordinal) ||
                 lowerNew.Contains("disableioavprotection", StringComparison.Ordinal) ||
                 lowerNew.Contains("disablescriptscanning", StringComparison.Ordinal) ||
                 lowerNew.Contains("disableantispyware", StringComparison.Ordinal) ||
                 lowerNew.Contains("disableonaccessprotection", StringComparison.Ordinal)) &&
                (lowerNew.EndsWith("= 0x1", StringComparison.Ordinal) || lowerNew.EndsWith("=0x1", StringComparison.Ordinal) || lowerNew.EndsWith("= 1", StringComparison.Ordinal));

            bool isTamperProtectionOff =
                lowerNew.Contains("tamperprotection", StringComparison.Ordinal) &&
                (lowerNew.EndsWith("= 0x4", StringComparison.Ordinal) || lowerNew.EndsWith("= 0x0", StringComparison.Ordinal));

            if (!isExclusionAdded && !isProtectionDisabled && !isTamperProtectionOff)
                return null;

            // Ignore removals (old non-empty, new value looks like a deletion/blank is already filtered)
            if (isExclusionAdded && !string.IsNullOrWhiteSpace(oldVal) && lowerNew.Contains("= 0x0", StringComparison.Ordinal) == false)
                return null;

            string targetPath = string.Empty;
            if (isExclusionAdded)
            {
                int exclIdx = newVal.IndexOf(@"\Exclusions\", StringComparison.OrdinalIgnoreCase);
                if (exclIdx >= 0)
                {
                    string afterExcl = newVal[(exclIdx + @"\Exclusions\".Length)..];
                    int slashIdx = afterExcl.IndexOf('\\');
                    if (slashIdx >= 0)
                    {
                        string valPart = afterExcl[(slashIdx + 1)..];
                        int eqIdx = valPart.IndexOf(" = ", StringComparison.Ordinal);
                        targetPath = (eqIdx >= 0 ? valPart[..eqIdx] : valPart).Trim();
                    }
                }
            }

            bool duringOrNearSession = false;
            if (eventTimeUtc.HasValue)
            {
                double minsBeforeScan = (scanTimeUtc - eventTimeUtc.Value).TotalMinutes;
                if (minsBeforeScan <= 60.0 && minsBeforeScan >= -1.0)
                    duringOrNearSession = true;
                else if (latestJavawStartUtc.HasValue && eventTimeUtc.Value >= latestJavawStartUtc.Value.AddMinutes(-60))
                    duringOrNearSession = true;
            }

            string changeLabel = isExclusionAdded
                ? $"Exclusion Added ({(string.IsNullOrWhiteSpace(targetPath) ? "Defender" : Path.GetFileName(targetPath.TrimEnd('\\')) == string.Empty ? targetPath : targetPath)})"
                : isTamperProtectionOff
                    ? "Tamper Protection Disabled"
                    : "Real-Time / Protection Disabled";

            return new FindingRecord
            {
                RuleId = "ANTIFORENSIC-DEFENDER-EVENT-5007",
                DetectionName = $"Defender Event 5007: {changeLabel}",
                FindingTitle = isExclusionAdded
                    ? $"Defender Exclusion Added (Event 5007): {targetPath}"
                    : $"Defender Protection Disabled (Event 5007): {changeLabel}",
                Category = FindingCategory.RegistryArtifact,
                EvidenceCategory = EvidenceCategory.Historical,
                Classification = duringOrNearSession ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                Severity = duringOrNearSession ? Severity.High : Severity.Medium,
                EvidenceStrength = duringOrNearSession ? EvidenceStrength.Strong : EvidenceStrength.Moderate,
                Confidence = ConfidenceLevel.Certain,
                DetectionMethod = DetectionMethod.HistoricalArtifact,
                EvidenceSource = "EventLog:WindowsDefender",
                FilePath = string.IsNullOrWhiteSpace(targetPath) ? null : targetPath,
                ObservedTimestamp = eventTimeUtc,
                IsInScanWindow = duringOrNearSession,
                Interpretation = $"Windows Defender Operational Event 5007 recorded '{newVal}'" +
                    (eventTimeUtc.HasValue ? $" at {ForensicTimeFormatter.FormatIstDateTime(eventTimeUtc.Value)}." : ".") +
                    (duringOrNearSession ? " Change occurred shortly before/during the Minecraft session or scan." : string.Empty),
                WhyItMatters = "Adding exclusions or turning off Real-Time Protection immediately before launching Minecraft allows injectors and unsigned cheat DLLs to run unflagged.",
                AlternativeLegitimateExplanations = "Manual troubleshooting, temporary gaming exclusion, or enterprise endpoint policy update.",
                WhatIsProven = $"Defender recorded configuration change '{newVal}' at the exact Event Log timestamp.",
                WhatIsNotProven = "A Defender configuration change alone does not prove cheat execution without a matching binary/injection trace.",
                RecommendedReview = "Correlate the Event 5007 timestamp with javaw.exe start time, Prefetch, USN deletions, and downloaded files."
            };
        }

        if (eventId is 1116 or 1117)
        {
            string threatName = ExtractXmlDataValue(xml, "Threat Name");
            string rawPath = ExtractXmlDataValue(xml, "Path");
            string actionName = ExtractXmlDataValue(xml, "Action Name");
            string processName = ExtractXmlDataValue(xml, "Process Name");
            if (string.IsNullOrWhiteSpace(rawPath)) return null;

            string normalizedPath = NormalizeDefenderPath(rawPath, out string? innerEntryName);
            string fileName = Path.GetFileName(normalizedPath);
            string lowerPath = normalizedPath.ToLowerInvariant();
            string lowerThreat = threatName.ToLowerInvariant();

            bool relevantExt =
                lowerPath.EndsWith(".jar", StringComparison.Ordinal) ||
                lowerPath.EndsWith(".dll", StringComparison.Ordinal) ||
                lowerPath.EndsWith(".exe", StringComparison.Ordinal) ||
                lowerPath.EndsWith(".ps1", StringComparison.Ordinal) ||
                lowerPath.EndsWith(".bat", StringComparison.Ordinal) ||
                lowerPath.EndsWith(".hta", StringComparison.Ordinal) ||
                lowerPath.EndsWith(".zip", StringComparison.Ordinal);

            bool inRelevantFolder =
                lowerPath.Contains(@"\.minecraft\", StringComparison.Ordinal) ||
                lowerPath.Contains(@"\.sklauncher\", StringComparison.Ordinal) ||
                lowerPath.Contains(@"\mods\", StringComparison.Ordinal) ||
                lowerPath.Contains(@"\appdata\local\temp\", StringComparison.Ordinal) ||
                lowerPath.Contains(@"\downloads\", StringComparison.Ordinal) ||
                lowerPath.Contains(@"\desktop\", StringComparison.Ordinal);

            var cheatSig = Cheats.CheatDetectionDatabase.MatchFileName(fileName) ??
                           (!string.IsNullOrWhiteSpace(innerEntryName) ? Cheats.CheatDetectionDatabase.MatchFileName(Path.GetFileName(innerEntryName)) : null);
            string? memSig = cheatSig == null ? Cheats.CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(rawPath) : null;

            if (cheatSig == null && memSig == null && !(relevantExt && inRelevantFolder))
                return null;

            bool isMinecraftFolder =
                lowerPath.Contains(@"\.minecraft\", StringComparison.Ordinal) ||
                lowerPath.Contains(@"\.sklauncher\", StringComparison.Ordinal) ||
                lowerPath.Contains(@"\mods\", StringComparison.Ordinal);

            bool isAllowAction = eventId == 1117 && actionName.Equals("Allow", StringComparison.OrdinalIgnoreCase);
            bool isHackToolThreat = lowerThreat.Contains("hacktool", StringComparison.Ordinal) ||
                                    lowerThreat.Contains("injector", StringComparison.Ordinal) ||
                                    lowerThreat.Contains("cheat", StringComparison.Ordinal) ||
                                    lowerThreat.Contains("autoclick", StringComparison.Ordinal);

            bool isHigh = cheatSig != null || memSig != null || isMinecraftFolder || isAllowAction || isHackToolThreat;
            string displayTarget = string.IsNullOrWhiteSpace(fileName) ? normalizedPath : fileName;

            return new FindingRecord
            {
                RuleId = "HIST-DEFENDER-EVENT-DETECTION",
                DetectionName = $"Defender Event {eventId}: {(cheatSig?.Name ?? memSig ?? threatName)} ({displayTarget})",
                FindingTitle = $"Defender Detection (Event {eventId}): {displayTarget}",
                Category = FindingCategory.RegistryArtifact,
                EvidenceCategory = EvidenceCategory.Historical,
                Classification = (cheatSig != null || memSig != null) ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.StrongIndicator,
                Severity = isHigh ? Severity.High : Severity.Medium,
                EvidenceStrength = isHigh ? EvidenceStrength.Strong : EvidenceStrength.Moderate,
                Confidence = ConfidenceLevel.High,
                DetectionMethod = DetectionMethod.HistoricalArtifact,
                SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                EvidenceSource = "EventLog:WindowsDefender",
                FilePath = normalizedPath,
                ProcessName = string.IsNullOrWhiteSpace(processName) ? null : processName,
                ObservedTimestamp = eventTimeUtc,
                IsInScanWindow = false,
                Interpretation = $"Windows Defender Event {eventId} flagged '{normalizedPath}' as '{threatName}'" +
                    (!string.IsNullOrWhiteSpace(actionName) ? $" (Action: {actionName})" : string.Empty) +
                    (eventTimeUtc.HasValue ? $" on {ForensicTimeFormatter.FormatIstDateTime(eventTimeUtc.Value)}." : "."),
                WhyItMatters = "Defender Operational logs retain exact file paths, threat names, and timestamps even after the user deletes the file or quarantines/allows a loader.",
                AlternativeLegitimateExplanations = "False-positive heuristic AV detection on an unsigned modding utility, crack, or third-party tool.",
                WhatIsProven = $"Windows Defender logged Event {eventId} referencing '{normalizedPath}' with threat classification '{threatName}'.",
                WhatIsNotProven = "AV detection alone does not prove active injection inside a Minecraft match unless paired with runtime/mod evidence.",
                RecommendedReview = "Cross-check the flagged path against Prefetch, USN Journal, Browser Downloads, and rotated Minecraft logs."
            };
        }

        return null;
    }

    private static string NormalizeDefenderPath(string rawPath, out string? innerEntryName)
    {
        innerEntryName = null;
        string p = rawPath.Trim();
        foreach (string prefix in new[] { "containerfile:_", "file:_", "webfile:_", "process:_", "regkey:_" })
        {
            if (p.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                p = p[prefix.Length..];
                break;
            }
        }
        int arrowIdx = p.IndexOf("->", StringComparison.Ordinal);
        if (arrowIdx > 0)
        {
            innerEntryName = p[(arrowIdx + 2)..].Trim();
            p = p[..arrowIdx].Trim();
        }
        return p;
    }

    private static string ExtractXmlDataValue(string xml, string dataName)
    {
        foreach (string needle in new[] { $"Name='{dataName}'>", $"Name=\"{dataName}\">" })
        {
            int idx = xml.IndexOf(needle, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) continue;
            int start = idx + needle.Length;
            int end = xml.IndexOf('<', start);
            if (end <= start) return string.Empty;
            return System.Net.WebUtility.HtmlDecode(xml[start..end]).Trim();
        }
        return string.Empty;
    }

    [SupportedOSPlatform("windows")]
    private static void QueryRecentEventLog(
        string logName,
        string xpath,
        string ruleId,
        string title,
        List<FindingRecord> findings,
        List<string> limitations)
    {
        try
        {
            var query = new EventLogQuery(logName, PathType.LogName, xpath) { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            int seen = 0;
            EventRecord? rec;
            while ((rec = reader.ReadEvent()) != null && seen < 5)
            {
                using (rec)
                {
                    DateTime? tc = rec.TimeCreated?.ToUniversalTime();
                    if (rec.Id == 3079)
                    {
                        DateTime approxBootUtc = DateTime.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
                        if (tc.HasValue && tc.Value <= approxBootUtc.AddMinutes(2))
                            continue;
                        string msg = rec.FormatDescription() ?? string.Empty;
                        if (msg.Contains("SearchIndexer", StringComparison.OrdinalIgnoreCase) ||
                            msg.Contains("SysMain", StringComparison.OrdinalIgnoreCase) ||
                            msg.Contains("MsMpEng", StringComparison.OrdinalIgnoreCase) ||
                            msg.Contains("WSearch", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                    }

                    seen++;
                    bool recent = tc.HasValue && tc.Value >= DateTime.UtcNow.AddDays(-14);
                    findings.Add(new FindingRecord
                    {
                        RuleId = ruleId,
                        DetectionName = title,
                        FindingTitle = title,
                        Category = FindingCategory.ExecutionArtifacts,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = recent ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                        Severity = recent ? Severity.High : Severity.Medium,
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = $"EventLog:{logName}",
                        ObservedTimestamp = tc.HasValue ? new DateTimeOffset(tc.Value, TimeSpan.Zero) : null,
                        Interpretation = $"{title} recorded at {(tc.HasValue ? ForensicTimeFormatter.FormatIstDateTime(tc.Value) : "unknown time")}.",
                        AlternativeLegitimateExplanations = "Administrative troubleshooting, disk cleanup, or log rotation maintenance.",
                        WhatIsProven = $"Windows Event Log '{logName}' contains an official record for Event ID {rec.Id}.",
                        WhatIsNotProven = "Event log clear does not identify specific cleared software entries.",
                        RecommendedReview = "Correlate event timestamp against match schedule and PowerShell history."
                    });
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add($"Event Log '{logName}' access denied without elevation.");
        }
        catch (EventLogNotFoundException)
        {
            // Log channel absent on this Windows SKU
        }
        catch (EventLogException ex) when (ex.Message.Contains("unauthorized", StringComparison.OrdinalIgnoreCase) || ex.Message.Contains("denied", StringComparison.OrdinalIgnoreCase))
        {
            limitations.Add($"Event Log '{logName}' access denied without elevation.");
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    private static void QuerySystemTimeChangeEvents(List<FindingRecord> findings, List<string> limitations)
    {
        try
        {
            var query = new EventLogQuery("Security", PathType.LogName, "*[System[(EventID=4616)]]") { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            int inspected = 0;
            EventRecord? rec;
            while ((rec = reader.ReadEvent()) != null && inspected < 40)
            {
                using (rec)
                {
                    inspected++;
                    string xml = rec.ToXml();
                    // Check process name inside 4616; ignore standard W32Time / svchost NTP updates unless delta is huge
                    if (xml.Contains("svchost.exe", StringComparison.OrdinalIgnoreCase) && !xml.Contains("tzutil", StringComparison.OrdinalIgnoreCase))
                        continue;

                    if (TryExtractXmlDataTime(xml, "PreviousTime", out var prev) &&
                        TryExtractXmlDataTime(xml, "NewTime", out var next))
                    {
                        double deltaSecs = Math.Abs((next - prev).TotalSeconds);
                        if (deltaSecs < 120) continue; // Ignore small NTP / RTC drift adjustments

                        DateTime? tc = rec.TimeCreated?.ToUniversalTime();
                        findings.Add(new FindingRecord
                        {
                            RuleId = "ANTIFORENSIC-SYSTEM-TIME-JUMP",
                            DetectionName = $"Significant System Clock Adjustment ({deltaSecs:F0}s): Event ID 4616",
                            FindingTitle = $"Significant System Clock Adjustment ({deltaSecs:F0}s): Event ID 4616",
                            Category = FindingCategory.ExecutionArtifacts,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = deltaSecs >= 600 ? FindingClassification.Suspicious : FindingClassification.NeedsReview,
                            Severity = deltaSecs >= 600 ? Severity.High : Severity.Low,
                            EvidenceStrength = EvidenceStrength.Moderate,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.HistoricalArtifact,
                            EvidenceSource = "EventLog:Security",
                            ObservedTimestamp = tc.HasValue ? new DateTimeOffset(tc.Value, TimeSpan.Zero) : null,
                            Interpretation = $"System clock shifted by {deltaSecs / 60.0:F1} minutes ({ForensicTimeFormatter.FormatIstDateTime(prev)} -> {ForensicTimeFormatter.FormatIstDateTime(next)}).",
                            AlternativeLegitimateExplanations = "Dual-boot UTC/local RTC correction, VM clock resync, or manual timezone change.",
                            WhatIsProven = "Security Event 4616 recorded a non-trivial clock change by non-W32Time process.",
                            WhatIsNotProven = "Does not establish intentional timeline manipulation without corroboration.",
                            RecommendedReview = "Check whether clock shift coincides with Prefetch/BAM timestamps."
                        });
                    }
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add("Security Event Log (ID 4616 / 1102) requires Administrator privileges.");
        }
        catch (EventLogException)
        {
            limitations.Add("Security Event Log (ID 4616 / 1102) requires Administrator privileges or audit access.");
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    internal static void CheckIfeoHooks(List<FindingRecord> findings, List<string> limitations)
    {
        try
        {
            using var ifeo = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options");
            if (ifeo == null) return;

            foreach (var exe in SuspiciousIfeoTargets)
            {
                using var targetKey = ifeo.OpenSubKey(exe);
                if (targetKey == null) continue;

                string? debugger = targetKey.GetValue("Debugger") as string;
                int? globalFlag = targetKey.GetValue("GlobalFlag") as int?;
                if (!string.IsNullOrWhiteSpace(debugger) || (globalFlag.HasValue && (globalFlag.Value & 0x200) != 0))
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "ANTIFORENSIC-IFEO-DEBUGGER",
                        DetectionName = $"Image File Execution Options (IFEO) Hook on {exe}",
                        FindingTitle = $"Image File Execution Options (IFEO) Hook on {exe}",
                        Category = FindingCategory.RegistryArtifact,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.Suspicious,
                        Severity = Severity.High,
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = "Registry:IFEO",
                        FilePath = debugger ?? exe,
                        Interpretation = !string.IsNullOrWhiteSpace(debugger)
                            ? $"IFEO Debugger hijack is registered for '{exe}' -> '{debugger}'."
                            : $"IFEO SilentProcessExit GlobalFlag (0x200) is active on '{exe}'.",
                        AlternativeLegitimateExplanations = "Process Explorer replacing Task Manager ('procexp.exe' as taskmgr Debugger) or developer GFlags diagnostic session.",
                        WhatIsProven = $"HKLM IFEO registry key configures Debugger or GlobalFlag monitoring for {exe}.",
                        WhatIsNotProven = "Does not independently prove Minecraft cheating.",
                        RecommendedReview = "Verify IFEO target binary or disable debugging hook if unauthorized."
                    });
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add("IFEO registry enumeration partially restricted.");
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    internal static void CheckRegistryRestrictions(List<FindingRecord> findings)
    {
        var checks = new (RegistryKey Hive, string SubKey, string ValueName, string Label)[]
        {
            (Registry.CurrentUser, @"Software\Policies\Microsoft\Windows\System", "DisableCMD", "CMD Prompt Policy Disabled (DisableCMD)"),
            (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableRegistryTools", "Registry Editor Disabled (DisableRegistryTools)"),
            (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableTaskMgr", "Task Manager Disabled (DisableTaskMgr)"),
            (Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableRegistryTools", "Machine Registry Editor Disabled"),
            (Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableTaskMgr", "Machine Task Manager Disabled"),
            (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoFileMru", "Explorer Recent File MRU Disabled"),
            (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoRecentDocsHistory", "Recent Docs History Disabled"),
            (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32", "NotFileMru", "Open/Save File Dialog History Disabled (NotFileMru)"),
            (Registry.CurrentUser, @"Software\Policies\Microsoft\Windows\PowerShell", "EnableScripts", "Group Policy Scripts Restriction Check"),
            (Registry.CurrentUser, @"Software\Policies\Microsoft\Windows\System", "NoFirewallPage", "Windows Firewall Policy UI Blocked"),
            (Registry.CurrentUser, @"Software\Policies\Microsoft\Windows\System", "DisallowFirewall", "Windows Firewall Blocked by Policy")
        };

        foreach (var (hive, subKey, valName, label) in checks)
        {
            try
            {
                using var k = hive.OpenSubKey(subKey);
                if (k?.GetValue(valName) is int val)
                {
                    bool flagged = valName == "EnableScripts" ? val == 0 : val != 0;
                    if (valName == "EnableScripts")
                    {
                        // Wait: EnableScripts=0 means PowerShell scripts disabled; only emit policy review if set explicitly
                        flagged = val == 0;
                    }
                    if (!flagged) continue;

                    findings.Add(new FindingRecord
                    {
                        RuleId = "ANTIFORENSIC-POLICY-RESTRICTION",
                        DetectionName = label,
                        FindingTitle = label,
                        Category = FindingCategory.RegistryArtifact,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.NeedsReview,
                        Severity = Severity.Medium,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = $"Registry:{hive.Name}",
                        Interpretation = $"{label} is active ({subKey}\\{valName} = {val}).",
                        AlternativeLegitimateExplanations = "Corporate/school managed PC GPO or Windows Privacy Optimizer tweaks.",
                        WhatIsProven = $"Registry policy value {valName}={val} is set.",
                        WhatIsNotProven = "Policy restriction does not establish cheat software possession.",
                        RecommendedReview = "Check whether restriction is enterprise-managed or locally created."
                    });
                }
            }
            catch { }
        }

        // SettingsPageVisibility (hiding Defender / Privacy / Apps pages)
        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
        {
            try
            {
                using var exp = hive.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer");
                if (exp?.GetValue("SettingsPageVisibility") is string spv && !string.IsNullOrWhiteSpace(spv))
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "ANTIFORENSIC-SETTINGS-HIDDEN",
                        DetectionName = $"Windows Settings Pages Hidden ({hive.Name}: SettingsPageVisibility)",
                        FindingTitle = $"Windows Settings Pages Hidden ({hive.Name})",
                        Category = FindingCategory.RegistryArtifact,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.NeedsReview,
                        Severity = Severity.Medium,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = $"Registry:{hive.Name}",
                        Interpretation = $"SettingsPageVisibility restricts Windows Settings visibility: {spv}.",
                        AlternativeLegitimateExplanations = "Enterprise MDM/GPO configuration or Windows hardening preset.",
                        WhatIsProven = "Registry value SettingsPageVisibility is set.",
                        WhatIsNotProven = "Does not independently establish cheat possession or anti-screenshare sabotage.",
                        RecommendedReview = "Check whether Security/Defender or USB pages are intentionally hidden."
                    });
                }

                // DisallowRun blocked executables list
                using var drKey = hive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun");
                if (drKey != null && drKey.GetValueNames().Length > 0)
                {
                    var blocked = drKey.GetValueNames()
                        .Select(vn => drKey.GetValue(vn)?.ToString())
                        .Where(v => !string.IsNullOrWhiteSpace(v))
                        .ToList();
                    if (blocked.Count > 0)
                    {
                        findings.Add(new FindingRecord
                        {
                            RuleId = "ANTIFORENSIC-DISALLOWRUN",
                            DetectionName = $"Explorer DisallowRun Executable Blocklist ({blocked.Count} entries)",
                            FindingTitle = $"Explorer DisallowRun Executable Blocklist ({blocked.Count} entries)",
                            Category = FindingCategory.RegistryArtifact,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = FindingClassification.NeedsReview,
                            Severity = Severity.Medium,
                            EvidenceStrength = EvidenceStrength.Moderate,
                            Confidence = ConfidenceLevel.Certain,
                            DetectionMethod = DetectionMethod.HistoricalArtifact,
                            EvidenceSource = $"Registry:{hive.Name}",
                            Interpretation = $"DisallowRun policy blocks execution of: {string.Join(", ", blocked.Take(12))}.",
                            AlternativeLegitimateExplanations = "Managed kiosk/school GPO.",
                            WhatIsProven = "Explorer DisallowRun contains blocked executable names.",
                            WhatIsNotProven = "Does not establish cheating.",
                            RecommendedReview = "Inspect whether forensic utilities or browsers are blocked."
                        });
                    }
                }
            }
            catch { }

            // Taskkill / Tskill in Run / RunOnce startup keys
            foreach (var runPath in new[] { @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce" })
            {
                try
                {
                    using var runKey = hive.OpenSubKey(runPath);
                    if (runKey == null) continue;
                    foreach (var vn in runKey.GetValueNames())
                    {
                        string val = runKey.GetValue(vn)?.ToString() ?? string.Empty;
                        if (val.Contains("taskkill", StringComparison.OrdinalIgnoreCase) || val.Contains("tskill", StringComparison.OrdinalIgnoreCase))
                        {
                            findings.Add(new FindingRecord
                            {
                                RuleId = "ANTIFORENSIC-TASKKILL-PERSISTENCE",
                                DetectionName = $"Startup Entry Invokes Process Termination ({vn})",
                                FindingTitle = $"Startup Entry Invokes Process Termination ({vn})",
                                Category = FindingCategory.RegistryArtifact,
                                EvidenceCategory = EvidenceCategory.Historical,
                                Classification = FindingClassification.Suspicious,
                                Severity = Severity.Medium,
                                EvidenceStrength = EvidenceStrength.Moderate,
                                Confidence = ConfidenceLevel.High,
                                DetectionMethod = DetectionMethod.HistoricalArtifact,
                                EvidenceSource = $"Registry:{hive.Name}",
                                FilePath = val,
                                Interpretation = $"Autorun entry '{vn}' in {runPath} executes process-termination command: {val}.",
                                AlternativeLegitimateExplanations = "Legacy app updater cleaning old instances before upgrade.",
                                WhatIsProven = "Startup key contains taskkill/tskill command.",
                                WhatIsNotProven = "Does not prove anti-cheat termination.",
                                RecommendedReview = "Check target process name passed to taskkill."
                            });
                        }
                    }
                }
                catch { }
            }
        }

        // Disabled Start_TrackDocs (JumpList / Recent history off)
        try
        {
            using var adv = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced");
            if (adv?.GetValue("Start_TrackDocs") is int td && td == 0)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "ANTIFORENSIC-JUMPLIST-DISABLED",
                    DetectionName = "Windows Recent Documents & JumpList Tracking Disabled (Start_TrackDocs = 0)",
                    FindingTitle = "Windows Recent Documents & JumpList Tracking Disabled",
                    Category = FindingCategory.RegistryArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.Informational,
                    Severity = Severity.Low,
                    EvidenceStrength = EvidenceStrength.Weak,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    EvidenceSource = "Registry:CurrentUser",
                    Interpretation = "Explorer Start_TrackDocs is explicitly set to 0, disabling Recent Files / JumpList recording.",
                    AlternativeLegitimateExplanations = "Common Windows privacy setting toggle in Settings -> Personalization -> Start.",
                    WhatIsProven = "Start_TrackDocs equals 0.",
                    WhatIsNotProven = "Privacy settings alone do not indicate cheating.",
                    RecommendedReview = "Context only alongside other evidence."
                });
            }
        }
        catch { }

        // Check if USBSTOR kernel storage driver was manually disabled
        try
        {
            using var usb = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\USBSTOR");
            if (usb?.GetValue("Start") is int uStart && uStart == 4)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "ANTIFORENSIC-USBSTOR-DISABLED",
                    DetectionName = "Windows USB Mass Storage Driver Disabled (USBSTOR Start = 4)",
                    FindingTitle = "Windows USB Mass Storage Driver Disabled",
                    Category = FindingCategory.UsbArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.NeedsReview,
                    Severity = Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Moderate,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    EvidenceSource = "Registry:USBSTOR",
                    Interpretation = "USBSTOR Start value is 4 (Disabled), preventing USB flash storage enumeration or blocking device plug-in tracking.",
                    AlternativeLegitimateExplanations = "Corporate endpoint DLP lock.",
                    WhatIsProven = "USBSTOR service Start type equals 4.",
                    WhatIsNotProven = "Does not establish USB cheat usage.",
                    RecommendedReview = "Check whether corporate management software applies device locks."
                });
            }
        }
        catch { }

        // Check Command Processor AutoRun hijacking
        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
        {
            try
            {
                using var cmdProc = hive.OpenSubKey(@"Software\Microsoft\Command Processor");
                string? autoRun = cmdProc?.GetValue("AutoRun") as string;
                if (!string.IsNullOrWhiteSpace(autoRun))
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "ANTIFORENSIC-CMD-AUTORUN",
                        DetectionName = $"Windows CMD AutoRun Override Configured ({hive.Name})",
                        FindingTitle = $"Windows CMD AutoRun Override Configured ({hive.Name})",
                        Category = FindingCategory.RegistryArtifact,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.Suspicious,
                        Severity = Severity.High,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = $"Registry:{hive.Name}",
                        FilePath = autoRun,
                        Interpretation = $"Command Processor AutoRun executes '{autoRun}' automatically whenever cmd.exe starts.",
                        AlternativeLegitimateExplanations = "Conda/Miniconda init, clink, or shell prompt initialization.",
                        WhatIsProven = $"AutoRun value is present under {hive.Name}\\Software\\Microsoft\\Command Processor.",
                        WhatIsNotProven = "AutoRun alone does not confirm malicious spoofing unless pointing to unexpected scripts.",
                        RecommendedReview = "Inspect AutoRun script contents."
                    });
                }
            }
            catch { }
        }
    }

    public static void CheckHostsFile(List<FindingRecord> findings, List<string> limitations, string? customHostsPath = null)
    {
        try
        {
            string hostsPath = customHostsPath ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");
            if (!File.Exists(hostsPath)) return;

            var matchedRedirects = new List<string>();
            foreach (var rawLine in File.ReadLines(hostsPath))
            {
                string line = rawLine.Trim();
                int hashIdx = line.IndexOf('#');
                if (hashIdx >= 0) line = line[..hashIdx].Trim();
                if (string.IsNullOrWhiteSpace(line)) continue;

                var parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2) continue;

                string ip = parts[0];
                if (ip != "0.0.0.0" && ip != "127.0.0.1" && ip != "::1") continue;

                for (int i = 1; i < parts.Length; i++)
                {
                    string host = parts[i].ToLowerInvariant();
                    if (WatchedHostsDomains.Any(w => host.Equals(w) || host.EndsWith("." + w)))
                    {
                        matchedRedirects.Add($"{parts[i]} -> {ip}");
                    }
                }
            }

            if (matchedRedirects.Count > 0)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "ANTIFORENSIC-HOSTS-BLOCK",
                    DetectionName = $"Security/Mod Repository Blocked in Windows Hosts File ({matchedRedirects.Count})",
                    FindingTitle = $"Security/Mod Repository Blocked in Windows Hosts File ({matchedRedirects.Count})",
                    Category = FindingCategory.NetworkAnomaly,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.Suspicious,
                    Severity = Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    EvidenceSource = "FileSystem:hosts",
                    FilePath = hostsPath,
                    Interpretation = $"Windows hosts file redirects security or mod platforms locally: {string.Join(", ", matchedRedirects.Take(10))}.",
                    AlternativeLegitimateExplanations = "Ad-blocker/Pi-hole hosts list or strict parental control software.",
                    WhatIsProven = "Local hosts file maps listed domains to loopback/sinkhole IP.",
                    WhatIsNotProven = "Does not establish user intent or cheat usage by itself.",
                    RecommendedReview = "Note that Modrinth/GitHub verification requests may fail offline or hit loopback if redirected."
                });
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add("Windows hosts file could not be read due to permissions.");
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    internal static void CheckWinRarNonArchiveHistory(List<FindingRecord> findings)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\WinRAR\ArcHistory");
            if (key == null) return;

            string[] suspiciousExts = { ".exe", ".dll", ".jar", ".ps1", ".bat", ".hta", ".vbs" };
            foreach (var valName in key.GetValueNames())
            {
                if (key.GetValue(valName) is not string entry || string.IsNullOrWhiteSpace(entry)) continue;
                string trimmed = entry.Trim();
                if (suspiciousExts.Any(ext => trimmed.EndsWith(ext, StringComparison.OrdinalIgnoreCase)))
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "REG-WINRAR-NONARCHIVE-HISTORY",
                        DetectionName = $"Executable/JAR Entry in WinRAR ArcHistory: {Path.GetFileName(trimmed)}",
                        FindingTitle = $"Executable/JAR Entry in WinRAR ArcHistory: {Path.GetFileName(trimmed)}",
                        Category = FindingCategory.RegistryArtifact,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.NeedsReview,
                        Severity = Severity.Low,
                        EvidenceStrength = EvidenceStrength.Weak,
                        Confidence = ConfidenceLevel.Medium,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = "Registry:WinRAR",
                        FilePath = trimmed,
                        Interpretation = $"WinRAR ArcHistory references non-archive executable/JAR path '{trimmed}'.",
                        AlternativeLegitimateExplanations = "Opening an executable Java JAR or self-extracting installer in WinRAR to browse assets.",
                        WhatIsProven = "WinRAR recorded this file path in user history.",
                        WhatIsNotProven = "Does not prove execution or cheat behavior.",
                        RecommendedReview = "Check whether the referenced file matches any cheat artifact."
                    });
                }
            }
        }
        catch { }
    }

    internal static void CheckDisallowedCertificates(List<FindingRecord> findings)
    {
        try
        {
            using var store = new X509Store(StoreName.Disallowed, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly);
            if (store.Certificates.Count > 0)
            {
                var subjects = store.Certificates.Cast<X509Certificate2>()
                    .Take(5)
                    .Select(c => c.GetNameInfo(X509NameType.SimpleName, false))
                    .Where(s => !string.IsNullOrWhiteSpace(s))
                    .ToList();

                findings.Add(new FindingRecord
                {
                    RuleId = "ANTIFORENSIC-DISALLOWED-CERTS",
                    DetectionName = $"Untrusted/Disallowed Certificates in CurrentUser Store ({store.Certificates.Count})",
                    FindingTitle = $"Untrusted/Disallowed Certificates in CurrentUser Store ({store.Certificates.Count})",
                    Category = FindingCategory.RegistryArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.Informational,
                    Severity = Severity.Informational,
                    EvidenceStrength = EvidenceStrength.Weak,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    EvidenceSource = "CertificateStore:Disallowed",
                    Interpretation = $"User Disallowed certificate store contains {store.Certificates.Count} revoked/blocked certificate(s): {string.Join(", ", subjects)}.",
                    AlternativeLegitimateExplanations = "Windows Update Certificate Revocation List (CTL) sync or revoked third-party software certs.",
                    WhatIsProven = "Disallowed certificates exist in CurrentUser store.",
                    WhatIsNotProven = "Does not indicate user tampering without matching specific security-tool publishers.",
                    RecommendedReview = "Informational check: confirm no screenshare tool signer certificate was manually blocked."
                });
            }
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    internal static void CheckDefenderExclusions(List<FindingRecord> findings, List<string> limitations)
    {
        try
        {
            using var excl = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths");
            if (excl == null) return;

            var userExclusions = new List<string>();
            foreach (var name in excl.GetValueNames())
            {
                if (string.IsNullOrWhiteSpace(name)) continue;
                string lower = name.ToLowerInvariant();
                if (lower.Contains(@"\users\") || lower.Contains(@"\downloads") || lower.Contains(@"\temp") ||
                    lower.Contains(@"\desktop") || lower.Contains(@".minecraft") || lower.Contains("cheat"))
                {
                    userExclusions.Add(name);
                }
            }

            if (userExclusions.Count > 0)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "ANTIFORENSIC-DEFENDER-EXCLUSION",
                    DetectionName = $"User/Staging Microsoft Defender Exclusion(s) ({userExclusions.Count})",
                    FindingTitle = $"User/Staging Microsoft Defender Exclusion(s) ({userExclusions.Count})",
                    Category = FindingCategory.RegistryArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.NeedsReview,
                    Severity = Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Weak,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    EvidenceSource = "Registry:DefenderExclusions",
                    FilePath = userExclusions[0],
                    Interpretation = $"Windows Defender path exclusions include user-writable/game directories: {string.Join("; ", userExclusions.Take(5))}.",
                    AlternativeLegitimateExplanations = "Player excluded .minecraft or modding workspace for FPS/build performance.",
                    WhatIsProven = "Listed paths are excluded from Microsoft Defender scanning.",
                    WhatIsNotProven = "Exclusions alone do not prove presence or execution of cheat binaries.",
                    RecommendedReview = "Inspect excluded directories for hidden or packed executables."
                });
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add("Windows Defender Exclusions registry key requires Administrator privileges.");
        }
        catch (System.Security.SecurityException)
        {
            limitations.Add("Windows Defender Exclusions registry key requires Administrator privileges.");
        }
        catch { }
    }

    private static bool TryExtractXmlDataTime(string xml, string dataName, out DateTime utcTime)
    {
        utcTime = default;
        string needle = $"Name='{dataName}'>";
        int idx = xml.IndexOf(needle, StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
        {
            needle = $"Name=\"{dataName}\">";
            idx = xml.IndexOf(needle, StringComparison.OrdinalIgnoreCase);
        }
        if (idx < 0) return false;
        int start = idx + needle.Length;
        int end = xml.IndexOf('<', start);
        if (end <= start) return false;
        return DateTime.TryParse(xml[start..end], null, System.Globalization.DateTimeStyles.AdjustToUniversal, out utcTime);
    }

    private static readonly IntPtr HKEY_LOCAL_MACHINE = unchecked((IntPtr)0x80000002);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegOpenKeyExW(IntPtr hKey, string lpSubKey, uint ulOptions, int samDesired, out IntPtr phkResult);

    [DllImport("advapi32.dll")]
    private static extern int RegQueryInfoKeyW(
        IntPtr hKey,
        IntPtr lpClass,
        IntPtr lpcchClass,
        IntPtr lpReserved,
        IntPtr lpcSubKeys,
        IntPtr lpcbMaxSubKeyLen,
        IntPtr lpcbMaxClassLen,
        IntPtr lpcValues,
        IntPtr lpcbMaxValueNameLen,
        IntPtr lpcbMaxValueLen,
        IntPtr lpcbSecurityDescriptor,
        out long lpftLastWriteTime);

    [DllImport("advapi32.dll")]
    private static extern int RegCloseKey(IntPtr hKey);

    private static DateTimeOffset? TryGetRegistryKeyLastWriteUtc(IntPtr rootHive, string subKey)
    {
        if (!OperatingSystem.IsWindows()) return null;
        if (RegOpenKeyExW(rootHive, subKey, 0, 0x20019 /* KEY_READ */, out IntPtr hKey) != 0)
            return null;
        try
        {
            if (RegQueryInfoKeyW(hKey, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                    IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out long ft) == 0 && ft > 0)
            {
                return DateTimeOffset.FromFileTime(ft).ToUniversalTime();
            }
            return null;
        }
        finally
        {
            _ = RegCloseKey(hKey);
        }
    }

    internal static void CheckTempFolderCleared(List<FindingRecord> findings)
    {
        try
        {
            string tempDir = Path.GetTempPath();
            if (string.IsNullOrWhiteSpace(tempDir) || !Directory.Exists(tempDir)) return;

            DateTime lastWriteUtc = Directory.GetLastWriteTimeUtc(tempDir);
            if ((DateTime.UtcNow - lastWriteUtc).TotalMinutes > 30) return;

            int entryCount = 0;
            foreach (var _ in Directory.EnumerateFileSystemEntries(tempDir))
            {
                if (++entryCount >= 5) break;
            }

            if (entryCount < 5 && Environment.TickCount64 > 1_800_000)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "ANTIFORENSIC-TEMP-CLEARED",
                    DetectionName = $"User %TEMP% Directory Recently Cleared ({entryCount} items left)",
                    FindingTitle = $"%TEMP% Folder Recently Cleared ({entryCount} items)",
                    Category = FindingCategory.ExecutionArtifacts,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.NeedsReview,
                    Severity = Severity.Low,
                    EvidenceStrength = EvidenceStrength.Weak,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    EvidenceSource = "FileSystem:Temp",
                    FilePath = tempDir,
                    ObservedTimestamp = new DateTimeOffset(lastWriteUtc, TimeSpan.Zero),
                    Interpretation = $"User %TEMP% contains only {entryCount} item(s) and was modified at {ForensicTimeFormatter.FormatIstDateTime(lastWriteUtc)}.",
                    WhyItMatters = "Injectors and loaders commonly extract temporary DLLs into %TEMP%; clearing it right before a scan can hide extracted payloads.",
                    AlternativeLegitimateExplanations = "Windows Storage Sense, Disk Cleanup, or routine manual cache clearing.",
                    WhatIsProven = $"%TEMP% currently has {entryCount} entries with a recent directory modification timestamp.",
                    WhatIsNotProven = "Clearing %TEMP% alone does not prove cheating."
                });
            }
        }
        catch { }
    }

    public static FindingRecord? EvaluateServiceRestart(
        string serviceName,
        DateTimeOffset serviceStartUtc,
        DateTimeOffset osBootUtc,
        DateTimeOffset? latestJavawStartUtc,
        DateTimeOffset scanTimeUtc)
    {
        bool isCoreService =
            serviceName.Equals("DPS", StringComparison.OrdinalIgnoreCase) ||
            serviceName.Equals("SysMain", StringComparison.OrdinalIgnoreCase) ||
            serviceName.Equals("PcaSvc", StringComparison.OrdinalIgnoreCase) ||
            serviceName.Equals("EventLog", StringComparison.OrdinalIgnoreCase);

        // Windows Fast Startup calibration: ignore boot-time starts and old restarts (>30 min before scan and before javaw)
        if (serviceStartUtc <= osBootUtc.AddMinutes(5))
            return null;

        bool restartedAfterJavaw = latestJavawStartUtc.HasValue && serviceStartUtc > latestJavawStartUtc.Value.AddSeconds(15);
        double minsBeforeScan = (scanTimeUtc - serviceStartUtc).TotalMinutes;
        bool restartedWithin30Min = minsBeforeScan <= 30.0 && minsBeforeScan >= -0.2;

        if (!restartedAfterJavaw && !restartedWithin30Min)
            return null;

        string triggerReason = restartedAfterJavaw && restartedWithin30Min
            ? "both after javaw.exe started and within 30 minutes of scan"
            : restartedAfterJavaw
                ? "after javaw.exe started"
                : $"within {Math.Max(0, minsBeforeScan):F0} minute(s) before scan";

        string svcFriendly = GetFriendlyServiceLabel(serviceName);

        if (isCoreService)
        {
            return new FindingRecord
            {
                RuleId = "ANTIFORENSIC-SERVICE-RESTARTED",
                DetectionName = $"Forensic Service Restarted Recently: {svcFriendly}",
                FindingTitle = $"Service Restarted: {svcFriendly}",
                Category = FindingCategory.ExecutionArtifacts,
                EvidenceCategory = EvidenceCategory.Historical,
                Classification = FindingClassification.StrongIndicator,
                Severity = Severity.High,
                EvidenceStrength = EvidenceStrength.Strong,
                Confidence = ConfidenceLevel.High,
                DetectionMethod = DetectionMethod.RuntimeObservation,
                EvidenceSource = "ServiceControlManager",
                ObservedTimestamp = serviceStartUtc,
                Interpretation = $"Core forensic service '{svcFriendly}' started at {ForensicTimeFormatter.FormatIstDateTime(serviceStartUtc)} ({triggerReason}; OS boot {ForensicTimeFormatter.FormatIstDateTime(osBootUtc)}). Restarting DPS/PcaSvc/SysMain/EventLog flushes in-memory execution caches.",
                WhyItMatters = "Restarting core Windows telemetry services after launching Minecraft or shortly before a screenshare clears volatile RAM traces (such as DPS and PcaSvc caches).",
                AlternativeLegitimateExplanations = "Windows Update, crash recovery, or Windows Fast Startup resume anomaly.",
                WhatIsProven = $"Service host process for '{svcFriendly}' began running at {ForensicTimeFormatter.FormatIstDateTime(serviceStartUtc)}.",
                WhatIsNotProven = "Service restart alone does not establish intentional tampering without corroborating evidence.",
                RecommendedReview = "Correlate restart timestamp with Event Log clears (104/1102), USN deletions, and PowerShell history."
            };
        }

        // Guardrail #4: DiagTrack / DusmSvc stay Low/Informational unless paired with other tampering.
        return new FindingRecord
        {
            RuleId = "ANTIFORENSIC-SECONDARY-SERVICE-RESTARTED",
            DetectionName = $"Secondary Telemetry Service Restarted: {svcFriendly}",
            FindingTitle = $"Secondary Service Restarted: {svcFriendly}",
            Category = FindingCategory.ExecutionArtifacts,
            EvidenceCategory = EvidenceCategory.Historical,
            Classification = FindingClassification.Informational,
            Severity = Severity.Low,
            EvidenceStrength = EvidenceStrength.Weak,
            Confidence = ConfidenceLevel.High,
            DetectionMethod = DetectionMethod.RuntimeObservation,
            EvidenceSource = "ServiceControlManager",
            ObservedTimestamp = serviceStartUtc,
            Interpretation = $"Secondary telemetry service '{svcFriendly}' started at {ForensicTimeFormatter.FormatIstDateTime(serviceStartUtc)} ({triggerReason}). Informational only unless paired with other tampering.",
            WhyItMatters = "Some clean-up scripts restart DiagTrack (Diagnostics & Telemetry) or DusmSvc (Data Usage Monitor) alongside core services, though Windows also restarts them routinely.",
            AlternativeLegitimateExplanations = "Normal Windows background service recycling or Fast Startup resume.",
            WhatIsProven = $"Service host process for '{svcFriendly}' began running at {ForensicTimeFormatter.FormatIstDateTime(serviceStartUtc)}.",
            WhatIsNotProven = "Does not indicate cheating or deliberate log wiping by itself."
        };
    }

    [SupportedOSPlatform("windows")]
    private static DateTimeOffset GetApproximateOsBootUtc()
    {
        try
        {
            using var searcher = new System.Management.ManagementObjectSearcher("SELECT LastBootUpTime FROM Win32_OperatingSystem");
            foreach (System.Management.ManagementObject obj in searcher.Get())
            {
                string? raw = obj["LastBootUpTime"]?.ToString();
                if (!string.IsNullOrEmpty(raw))
                {
                    DateTime dt = System.Management.ManagementDateTimeConverter.ToDateTime(raw).ToUniversalTime();
                    return new DateTimeOffset(dt, TimeSpan.Zero);
                }
            }
        }
        catch { }

        return DateTimeOffset.UtcNow.AddMilliseconds(-Environment.TickCount64);
    }

    public static string GetFriendlyServiceLabel(string svcName) => svcName.ToLowerInvariant() switch
    {
        "diagtrack" => "DiagTrack (Windows Diagnostics & Telemetry)",
        "dusmsvc" => "DusmSvc (Data Usage Monitor)",
        "dps" => "DPS (Diagnostic Policy Service)",
        "pcasvc" => "PcaSvc (Program Compatibility Assistant)",
        "sysmain" => "SysMain (Windows Prefetch / Superfetch)",
        "wsearch" => "WSearch (Windows Search Indexer)",
        "eventlog" => "EventLog (Windows Event Logging)",
        "schedule" => "Schedule (Windows Task Scheduler)",
        "appinfo" => "Appinfo (Application Information / UAC)",
        "cdpsvc" => "CDPSvc (Connected Devices Platform)",
        "dcomlaunch" => "DcomLaunch (DCOM Server Launcher)",
        "plugplay" => "PlugPlay (Plug and Play)",
        "windefend" => "WinDefend (Microsoft Defender Antivirus)",
        _ => svcName
    };

    internal static void CheckCriticalTelemetryServices(
        List<FindingRecord> findings,
        List<string> limitations,
        DateTimeOffset? latestJavawStartUtc = null)
    {
        if (!OperatingSystem.IsWindows()) return;

        string[] services =
        {
            "SysMain", "EventLog", "DPS", "PcaSvc", "DiagTrack", "DusmSvc",
            "Schedule", "Appinfo", "CDPSvc", "DcomLaunch", "PlugPlay", "wsearch", "WinDefend"
        };
        DateTimeOffset bootUtc = GetApproximateOsBootUtc();
        DateTimeOffset scanTimeUtc = DateTimeOffset.UtcNow;

        // Check BAM kernel driver registry Start type (Start = 4 means Disabled)
        try
        {
            using var bamKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\bam");
            if (bamKey?.GetValue("Start") is int bamStart && bamStart == 4)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "ANTIFORENSIC-TELEMETRY-SERVICE-STOPPED",
                    DetectionName = "Windows BAM Kernel Driver Disabled (Start = 4)",
                    FindingTitle = "BAM Driver Disabled (Start = 4)",
                    Category = FindingCategory.ExecutionArtifacts,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.StrongIndicator,
                    Severity = Severity.High,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    EvidenceSource = "Registry:Services\\bam",
                    Interpretation = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\Start equals 4 (Disabled), suppressing Background Activity Moderator execution history.",
                    AlternativeLegitimateExplanations = "Aggressive Windows privacy/debloat script.",
                    WhatIsProven = "BAM driver Start value is set to 4 (Disabled).",
                    WhatIsNotProven = "Does not independently prove cheat usage."
                });
            }
        }
        catch { }

        IntPtr scm = OpenSCManagerW(null, null, 0x0001 /* SC_MANAGER_CONNECT */);
        if (scm == IntPtr.Zero)
        {
            limitations.Add("Service Control Manager query unavailable.");
            return;
        }

        try
        {
            foreach (var svcName in services)
            {
                IntPtr hSvc = OpenServiceW(scm, svcName, 0x0004 /* SERVICE_QUERY_STATUS */);
                if (hSvc == IntPtr.Zero) continue;

                try
                {
                    int needed = 0;
                    var status = new SERVICE_STATUS_PROCESS();
                    if (QueryServiceStatusEx(hSvc, 0 /* SC_STATUS_PROCESS_INFO */, ref status, Marshal.SizeOf<SERVICE_STATUS_PROCESS>(), out needed))
                    {
                        if (status.dwCurrentState == 1 /* SERVICE_STOPPED */)
                        {
                            bool isSecondary = svcName.Equals("DiagTrack", StringComparison.OrdinalIgnoreCase) ||
                                               svcName.Equals("DusmSvc", StringComparison.OrdinalIgnoreCase) ||
                                               svcName.Equals("wsearch", StringComparison.OrdinalIgnoreCase) ||
                                               svcName.Equals("CDPSvc", StringComparison.OrdinalIgnoreCase);
                            bool criticalEvent = svcName.Equals("EventLog", StringComparison.OrdinalIgnoreCase) ||
                                                 svcName.Equals("DcomLaunch", StringComparison.OrdinalIgnoreCase);
                            bool isDefender = svcName.Equals("WinDefend", StringComparison.OrdinalIgnoreCase);
                            string svcFriendly = GetFriendlyServiceLabel(svcName);
                            findings.Add(new FindingRecord
                            {
                                RuleId = isDefender ? "ANTIFORENSIC-DEFENDER-DISABLED" : "ANTIFORENSIC-TELEMETRY-SERVICE-STOPPED",
                                DetectionName = $"Windows Service Stopped: {svcFriendly}",
                                FindingTitle = $"Windows Service Stopped: {svcFriendly}",
                                Category = FindingCategory.ExecutionArtifacts,
                                EvidenceCategory = EvidenceCategory.Historical,
                                Classification = criticalEvent ? FindingClassification.StrongIndicator : (isSecondary ? FindingClassification.Informational : FindingClassification.NeedsReview),
                                Severity = criticalEvent ? Severity.High : (isSecondary ? Severity.Low : Severity.Medium),
                                EvidenceStrength = criticalEvent ? EvidenceStrength.Strong : EvidenceStrength.Weak,
                                Confidence = ConfidenceLevel.Certain,
                                DetectionMethod = DetectionMethod.RuntimeObservation,
                                EvidenceSource = "ServiceControlManager",
                                Interpretation = $"Windows service '{svcFriendly}' is currently STOPPED (dwCurrentState=1). This service tracks Windows diagnostics, execution history, or security protections.",
                                AlternativeLegitimateExplanations = isDefender
                                    ? "Third-party antivirus software (Bitdefender, Malwarebytes, Kaspersky, etc.) normally disables Windows Defender."
                                    : "Windows privacy/debloat tools and gaming optimization presets routinely disable DiagTrack (Diagnostics & Telemetry), DusmSvc (Data Usage Monitor), SysMain (Prefetch), or WSearch (Search Indexer).",
                                WhatIsProven = $"Service '{svcName}' is in SERVICE_STOPPED state at scan time.",
                                WhatIsNotProven = "A stopped service alone does NOT prove cheat execution or deliberate tampering.",
                                RecommendedReview = "Check PowerShell history, third-party AV status, and Startup/Services start type."
                            });
                        }
                        else if (status.dwCurrentState == 4 /* SERVICE_RUNNING */ && status.dwProcessId > 0)
                        {
                            try
                            {
                                using var p = System.Diagnostics.Process.GetProcessById((int)status.dwProcessId);
                                DateTimeOffset svcStartUtc = new DateTimeOffset(p.StartTime.ToUniversalTime(), TimeSpan.Zero);
                                var restartFinding = EvaluateServiceRestart(svcName, svcStartUtc, bootUtc, latestJavawStartUtc, scanTimeUtc);
                                if (restartFinding != null)
                                    findings.Add(restartFinding);
                            }
                            catch (UnauthorizedAccessException)
                            {
                                limitations.Add($"Service '{svcName}' process start time requires Administrator privileges.");
                            }
                            catch { }
                        }
                    }
                }
                finally
                {
                    _ = CloseServiceHandle(hSvc);
                }
            }
        }
        finally
        {
            _ = CloseServiceHandle(scm);
        }
    }

    [SupportedOSPlatform("windows")]
    internal static void CheckUrlZonesAndBrowserPolicies(List<FindingRecord> findings)
    {
        // ZoneMap Restricted Domains (Zone = 4) & Enterprise Browser URLBlocklist
        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
        {
            foreach (var baseSub in new[]
            {
                @"Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains",
                @"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains"
            })
            {
                try
                {
                    using var domains = hive.OpenSubKey(baseSub);
                    if (domains == null) continue;
                    foreach (var dom in domains.GetSubKeyNames())
                    {
                        if (!WatchedHostsDomains.Any(w => dom.Equals(w, StringComparison.OrdinalIgnoreCase) || dom.EndsWith("." + w, StringComparison.OrdinalIgnoreCase)))
                            continue;
                        using var dk = domains.OpenSubKey(dom);
                        if (dk == null) continue;
                        bool isRestricted = (dk.GetValue("*") is int s && s == 4) || (dk.GetValue("https") is int hs && hs == 4);
                        if (isRestricted)
                        {
                            findings.Add(new FindingRecord
                            {
                                RuleId = "ANTIFORENSIC-ZONEMAP-BLOCK",
                                DetectionName = $"Security/Mod Domain Forced to Restricted Zone (Zone=4): {dom}",
                                FindingTitle = $"Security/Mod Domain Forced to Restricted Zone: {dom}",
                                Category = FindingCategory.NetworkAnomaly,
                                EvidenceCategory = EvidenceCategory.Historical,
                                Classification = FindingClassification.NeedsReview,
                                Severity = Severity.Medium,
                                EvidenceStrength = EvidenceStrength.Moderate,
                                Confidence = ConfidenceLevel.Certain,
                                DetectionMethod = DetectionMethod.HistoricalArtifact,
                                EvidenceSource = $"Registry:{hive.Name}",
                                FilePath = dom,
                                Interpretation = $"Windows Internet Settings ZoneMap places '{dom}' into Restricted Sites (Zone 4).",
                                AlternativeLegitimateExplanations = "Corporate IE/Windows security baseline policy.",
                                WhatIsProven = $"ZoneMap value 4 exists for {dom}.",
                                WhatIsNotProven = "Does not prove malicious intent.",
                                RecommendedReview = "Check whether downloads or verification links are blocked by local Internet Zones."
                            });
                        }
                    }
                }
                catch { }
            }
        }

        string[] browserPolicyRoots =
        {
            @"SOFTWARE\Policies\Google\Chrome\URLBlocklist",
            @"SOFTWARE\Policies\Microsoft\Edge\URLBlocklist",
            @"SOFTWARE\Policies\BraveSoftware\Brave\URLBlocklist"
        };
        foreach (var polPath in browserPolicyRoots)
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(polPath);
                if (k == null) continue;
                foreach (var vn in k.GetValueNames())
                {
                    string entry = k.GetValue(vn)?.ToString() ?? string.Empty;
                    if (WatchedHostsDomains.Any(w => entry.Contains(w, StringComparison.OrdinalIgnoreCase)))
                    {
                        findings.Add(new FindingRecord
                        {
                            RuleId = "ANTIFORENSIC-BROWSER-URLBLOCK",
                            DetectionName = $"Browser Enterprise URLBlocklist Blocks Security/Mod Domain: {entry}",
                            FindingTitle = $"Browser URLBlocklist Blocks Domain: {entry}",
                            Category = FindingCategory.NetworkAnomaly,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = FindingClassification.Suspicious,
                            Severity = Severity.Medium,
                            EvidenceStrength = EvidenceStrength.Moderate,
                            Confidence = ConfidenceLevel.Certain,
                            DetectionMethod = DetectionMethod.HistoricalArtifact,
                            EvidenceSource = "Registry:URLBlocklist",
                            FilePath = entry,
                            Interpretation = $"Browser URLBlocklist policy ({polPath}) blocks '{entry}'.",
                            AlternativeLegitimateExplanations = "Enterprise or parental browser policy.",
                            WhatIsProven = "Registry URLBlocklist contains matching domain pattern.",
                            WhatIsNotProven = "Does not establish cheating.",
                            RecommendedReview = "Confirm why security/mod domain is blocked in browser policy."
                        });
                    }
                }
            }
            catch { }
        }
    }

    internal static void CheckConsoleHostHistoryTampering(List<FindingRecord> findings)
    {
        try
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string histPath = Path.Combine(appData, @"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt");
            if (File.Exists(histPath))
            {
                var attrs = File.GetAttributes(histPath);
                if ((attrs & FileAttributes.ReadOnly) != 0 || (attrs & FileAttributes.Hidden) != 0)
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "ANTIFORENSIC-POWERSHELL-HISTORY-TAMPERING",
                        DetectionName = "PowerShell ConsoleHost_history.txt Marked ReadOnly/Hidden",
                        FindingTitle = "PowerShell ConsoleHost_history.txt Marked ReadOnly/Hidden",
                        Category = FindingCategory.ExecutionArtifacts,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.Suspicious,
                        Severity = Severity.Medium,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = "FileSystem:PSReadLine",
                        FilePath = histPath,
                        Interpretation = $"PSReadLine history file carries attributes '{attrs}', preventing new PowerShell commands from being logged or hiding history.",
                        AlternativeLegitimateExplanations = "User deliberately freezing PowerShell history for privacy.",
                        WhatIsProven = $"File attributes on ConsoleHost_history.txt include {attrs}.",
                        WhatIsNotProven = "Does not prove cheat commands were executed.",
                        RecommendedReview = "Clear ReadOnly/Hidden inspection or correlate with Event Logs."
                    });
                }
            }
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    private static void CheckLoggingAndActivityPolicies(List<FindingRecord> findings)
    {
        try
        {
            using var sbl = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging");
            if (sbl?.GetValue("EnableScriptBlockLogging") is int val && val == 0)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "ANTIFORENSIC-POLICY-RESTRICTION",
                    DetectionName = "PowerShell ScriptBlock Logging Explicitly Disabled (0)",
                    FindingTitle = "PowerShell ScriptBlock Logging Disabled",
                    Category = FindingCategory.RegistryArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.NeedsReview,
                    Severity = Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Moderate,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    EvidenceSource = "Registry:PowerShellPolicy",
                    Interpretation = "EnableScriptBlockLogging is explicitly set to 0, suppressing PowerShell Event ID 4104 logs.",
                    AlternativeLegitimateExplanations = "Default or hardened enterprise/debloat policy configuration.",
                    WhatIsProven = "HKLM PowerShell ScriptBlockLogging policy value equals 0.",
                    WhatIsNotProven = "Does not establish cheating or execution of malicious scripts."
                });
            }
        }
        catch { }

        try
        {
            using var af = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\System");
            if (af?.GetValue("EnableActivityFeed") is int val && val == 0)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "ANTIFORENSIC-POLICY-RESTRICTION",
                    DetectionName = "Windows Activity Feed / Timeline Disabled (EnableActivityFeed = 0)",
                    FindingTitle = "Windows Activity Feed Disabled",
                    Category = FindingCategory.RegistryArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.Informational,
                    Severity = Severity.Low,
                    EvidenceStrength = EvidenceStrength.Weak,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    EvidenceSource = "Registry:SystemPolicy",
                    Interpretation = "EnableActivityFeed is set to 0, disabling Windows Timeline (ActivitiesCache.db) recording.",
                    AlternativeLegitimateExplanations = "Common Windows privacy tweak or O&O ShutUp10/debloat setting.",
                    WhatIsProven = "HKLM System\\EnableActivityFeed equals 0.",
                    WhatIsNotProven = "Privacy settings alone do not indicate cheating."
                });
            }
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    private static void CheckSecureBootAndMeasuredBoot(List<FindingRecord> findings, List<string> limitations)
    {
        try
        {
            using var sb = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
            if (sb?.GetValue("UEFISecureBootEnabled") is int enabled && enabled == 0)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "KERNEL-SECUREBOOT-DISABLED",
                    DetectionName = "UEFI Secure Boot Is Disabled",
                    FindingTitle = "UEFI Secure Boot Disabled",
                    Category = FindingCategory.ProcessInjection,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.NeedsReview,
                    Severity = Severity.Low,
                    EvidenceStrength = EvidenceStrength.Weak,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    EvidenceSource = "Registry:SecureBoot",
                    Interpretation = "UEFISecureBootEnabled equals 0. Secure Boot prevents unsigned EFI bootloaders from running before Windows.",
                    AlternativeLegitimateExplanations = "Linux dual-boot setups, older BIOS/legacy installs, or custom motherboard defaults.",
                    WhatIsProven = "Windows reports UEFI Secure Boot is currently disabled.",
                    WhatIsNotProven = "Disabled Secure Boot alone does NOT prove a bootkit or kernel cheat."
                });
            }
        }
        catch { }

        try
        {
            string mbDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"Logs\MeasuredBoot");
            if (!Directory.Exists(mbDir)) return;
            var latest = Directory.EnumerateFiles(mbDir, "*.log", SearchOption.TopDirectoryOnly)
                .Select(p => { try { return new FileInfo(p); } catch { return null; } })
                .Where(fi => fi != null && fi.Length > 0 && fi.Length <= 4 * 1024 * 1024)
                .OrderByDescending(fi => fi!.LastWriteTimeUtc)
                .FirstOrDefault();
            if (latest == null) return;

            byte[] raw = File.ReadAllBytes(latest.FullName);
            string wide = System.Text.Encoding.Unicode.GetString(raw);
            bool hasBootMgfw = wide.Contains("bootmgfw.efi", StringComparison.OrdinalIgnoreCase);
            bool hasCustomEfi = System.Text.RegularExpressions.Regex.IsMatch(
                wide, @"\\EFI\\(?!Microsoft\\|Boot\\|OEM\\|ubuntu\\|fedora\\|debian\\|arch\\|systemd\\)[A-Za-z0-9_\-]+\\[A-Za-z0-9_\-]+\.efi",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            if (!hasBootMgfw || hasCustomEfi)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "KERNEL-MEASUREDBOOT-ANOMALY",
                    DetectionName = $"MeasuredBoot Log Shows Non-Standard EFI Boot Entry: {latest.Name}",
                    FindingTitle = "MeasuredBoot Non-Standard EFI Entry",
                    Category = FindingCategory.ProcessInjection,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.NeedsReview,
                    Severity = Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Moderate,
                    Confidence = ConfidenceLevel.Medium,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    EvidenceSource = "FileSystem:MeasuredBoot",
                    FilePath = latest.FullName,
                    ObservedTimestamp = latest.LastWriteTimeUtc,
                    Interpretation = $"Latest MeasuredBoot log '{latest.Name}' references an unexpected EFI path or omits standard bootmgfw.efi.",
                    AlternativeLegitimateExplanations = "Linux bootloader (GRUB/rEFInd/systemd-boot), OEM diagnostics, or backup recovery loader.",
                    WhatIsProven = "MeasuredBoot binary log differs from default Microsoft-only boot path.",
                    WhatIsNotProven = "Does not independently prove an unauthorized UEFI cheat/bootkit."
                });
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add("MeasuredBoot log inspection requires Administrator privileges.");
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    private static void QueryRecentDeviceChangeEvents(List<FindingRecord> findings, List<string> limitations)
    {
        try
        {
            var query = new EventLogQuery("Microsoft-Windows-Kernel-PnP/Configuration", PathType.LogName, "*[System[(EventID=400)]]") { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            using var rec = reader.ReadEvent();
            if (rec?.TimeCreated != null)
            {
                DateTime utc = rec.TimeCreated.Value.ToUniversalTime();
                if ((DateTime.UtcNow - utc).TotalHours <= 4.0)
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "INFO-PNP-RECENT-DEVICE",
                        DetectionName = "Recent USB / Device Configuration Event (Kernel-PnP Event 400)",
                        FindingTitle = "Recent Device Configured (Event 400)",
                        Category = FindingCategory.UsbArtifact,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.Informational,
                        Severity = Severity.Low,
                        EvidenceStrength = EvidenceStrength.Weak,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = "EventLog:Kernel-PnP/Configuration",
                        ObservedTimestamp = new DateTimeOffset(utc, TimeSpan.Zero),
                        Interpretation = $"Windows Kernel-PnP Event 400 recorded a device configuration change at {ForensicTimeFormatter.FormatIstDateTime(utc)}.",
                        AlternativeLegitimateExplanations = "Normal mouse, headset, controller, or flash-drive connection.",
                        WhatIsProven = "A PnP device was configured within the last 4 hours.",
                        WhatIsNotProven = "Does not prove a cheat USB device was attached."
                    });
                }
            }
        }
        catch { }
    }

    private static void CheckSuspendedServiceThreads(List<FindingRecord> findings, List<string> limitations)
    {
        if (!OperatingSystem.IsWindows()) return;
        string[] targetServices = { "SysMain", "PcaSvc", "DPS", "EventLog", "DusmSvc", "CDPSvc" };
        var pidToSvc = new Dictionary<int, List<string>>();
        try
        {
            using var searcher = new System.Management.ManagementObjectSearcher(
                "SELECT Name, ProcessId FROM Win32_Service WHERE State='Running'");
            foreach (System.Management.ManagementObject obj in searcher.Get())
            {
                string? name = obj["Name"]?.ToString();
                if (name == null || !targetServices.Any(s => s.Equals(name, StringComparison.OrdinalIgnoreCase))) continue;
                if (obj["ProcessId"] != null && int.TryParse(obj["ProcessId"].ToString(), out int pid) && pid > 0)
                {
                    if (!pidToSvc.TryGetValue(pid, out var list)) pidToSvc[pid] = list = new List<string>();
                    list.Add(name);
                }
            }
        }
        catch { return; }

        if (pidToSvc.Count == 0) return;

        int bufSize = 1024 * 1024;
        IntPtr buf = IntPtr.Zero;
        try
        {
            for (int attempt = 0; attempt < 4; attempt++)
            {
                buf = Marshal.AllocHGlobal(bufSize);
                int status = NtQuerySystemInformation(5 /* SystemProcessInformation */, buf, bufSize, out int needed);
                if (status == 0) break;
                Marshal.FreeHGlobal(buf);
                buf = IntPtr.Zero;
                if ((uint)status != 0xC0000004 /* STATUS_INFO_LENGTH_MISMATCH */) return;
                bufSize = Math.Max(bufSize * 2, needed + 65536);
            }
            if (buf == IntPtr.Zero) return;

            int procOffset = 0;
            while (true)
            {
                IntPtr p = buf + procOffset;
                uint nextOffset = (uint)Marshal.ReadInt32(p, 0);
                uint numThreads = (uint)Marshal.ReadInt32(p, 4);
                int pid = Marshal.ReadIntPtr(p, 80).ToInt32(); // UniqueProcessId offset on x64

                if (pidToSvc.TryGetValue(pid, out var svcNames) && numThreads > 0 && numThreads < 512)
                {
                    int suspendedCount = 0;
                    // SYSTEM_PROCESS_INFORMATION size on x64 is 256 bytes; SYSTEM_THREAD_INFORMATION is 80 bytes
                    int threadBase = 256;
                    for (uint t = 0; t < numThreads; t++)
                    {
                        int tOff = threadBase + (int)(t * 80);
                        uint threadState = (uint)Marshal.ReadInt32(p, tOff + 68);
                        uint waitReason = (uint)Marshal.ReadInt32(p, tOff + 72);
                        if (threadState == 5 /* Waiting */ && waitReason == 5 /* Suspended */)
                            suspendedCount++;
                    }

                    if (suspendedCount > 0)
                    {
                        string joined = string.Join("/", svcNames);
                        findings.Add(new FindingRecord
                        {
                            RuleId = "ANTIFORENSIC-SERVICE-THREAD-SUSPENDED",
                            DetectionName = $"Suspended Thread(s) Inside Forensic Service Host: {joined} ({suspendedCount}/{numThreads})",
                            FindingTitle = $"Suspended Service Threads: {joined} ({suspendedCount})",
                            Category = FindingCategory.ExecutionArtifacts,
                            EvidenceCategory = EvidenceCategory.RunningProcess,
                            Classification = FindingClassification.StrongIndicator,
                            Severity = Severity.High,
                            EvidenceStrength = EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.RuntimeObservation,
                            EvidenceSource = $"NtQuerySystemInformation (PID {pid})",
                            ProcessId = pid,
                            ProcessName = joined,
                            IsInScanWindow = true,
                            Interpretation = $"Service host PID {pid} ({joined}) currently has {suspendedCount} of {numThreads} thread(s) in WaitReason=Suspended. Suspending worker threads silently freezes logging while SCM still reports 'Running'.",
                            WhyItMatters = "Thread suspension bypasses Event ID 7036 (service stop) alerts while halting Prefetch, DPS, PcaSvc, or EventLog recording.",
                            AlternativeLegitimateExplanations = "Active debugger attachment or brief power-transition suspend; verify persistence in System Informer.",
                            WhatIsProven = $"Kernel process snapshot reports {suspendedCount} suspended thread(s) inside PID {pid} ({joined}).",
                            WhatIsNotProven = "Does not identify which specific tool suspended the thread without handle/Event correlation."
                        });
                    }
                }

                if (nextOffset == 0) break;
                procOffset += (int)nextOffset;
            }
        }
        catch (Exception ex)
        {
            limitations.Add($"Service thread suspension check skipped: {ex.Message}");
        }
        finally
        {
            if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
        }
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int SystemInformationClass, IntPtr SystemInformation, int SystemInformationLength, out int ReturnLength);

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(IntPtr hService, int InfoLevel, ref SERVICE_STATUS_PROCESS lpBuffer, int cbBufSize, out int pcbBytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);
}
