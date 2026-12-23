using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Versioning;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Collectors;

/// <summary>
/// Scans critical Windows Registry execution hives:
/// UserAssist (ROT13-decoded GUI execution records with execution count and last run timestamp),
/// Program Compatibility Assistant (PcaSvc), Run/RunOnce autostart keys, and RecentDocs MRU lists.
/// </summary>
public class RegistryScanner
{
    public List<RegistryEvidenceItem> ScanRegistryArtifacts(out List<FindingRecord> findings)
    {
        var records = new List<RegistryEvidenceItem>();
        findings = new List<FindingRecord>();

        if (!OperatingSystem.IsWindows())
            return records;

        try
        {
            ScanUserAssist(records, findings);
            ScanPcaSvc(records, findings);
            ScanMuiCacheAndAppCompatLayers(records, findings);
            ScanWordWheelAndRunMru(records, findings);
            ScanFeatureUsageAndDialogMru(records, findings);
            ScanShimCache(records, findings);
            ScanJumpLists(records, findings);
            ScanRecentShortcuts(records, findings);
            ScanRunKeys(records);
            ScanRecentDocs(records, findings);
            ScanTypedPathsAndSubstDrives(records, findings);
        }
        catch { /* Fallback */ }

        return records;
    }

    [SupportedOSPlatform("windows")]
    private void ScanUserAssist(List<RegistryEvidenceItem> records, List<FindingRecord> findings)
    {
        try
        {
            using var userAssist = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist");
            if (userAssist == null) return;

            foreach (string subKeyName in userAssist.GetSubKeyNames())
            {
                try
                {
                    using var countKey = userAssist.OpenSubKey($@"{subKeyName}\Count");
                    if (countKey == null) continue;

                    foreach (string valName in countKey.GetValueNames())
                    {
                        string decodedName = Rot13(valName);
                        string lower = decodedName.ToLowerInvariant();

                        var sig = CheatDetectionDatabase.MatchFileName(decodedName);
                        bool isCheatMatch = sig != null;

                        if (isCheatMatch || lower.Contains("minecraft") || lower.Contains("javaw") || lower.Contains("cheat") || lower.Contains("clicker"))
                        {
                            int runCount = 0;
                            DateTimeOffset? lastExecution = null;

                            // In Windows 7/8/10/11: UserAssist Count value is a 72-byte binary structure
                            if (countKey.GetValue(valName) is byte[] bytes && bytes.Length >= 68)
                            {
                                runCount = BitConverter.ToInt32(bytes, 4);
                                long fileTime = BitConverter.ToInt64(bytes, 60);
                                if (fileTime > 0)
                                {
                                    try { lastExecution = DateTimeOffset.FromFileTime(fileTime); } catch { }
                                }
                            }

                            string valDataDesc = $"Run Count: {runCount}" + (lastExecution.HasValue ? $", Last Executed: {ForensicTimeFormatter.FormatIstDateTime(lastExecution.Value)}" : "");

                            records.Add(new RegistryEvidenceItem
                            {
                                KeyPath = $@"HKCU\...\UserAssist\{subKeyName}\Count",
                                ValueName = decodedName,
                                ValueData = valDataDesc,
                                Significance = isCheatMatch ? $"UserAssist trace matching known cheat tool: {sig!.Name}" : "Standard GUI execution trace"
                            });

                            if (isCheatMatch)
                            {
                                bool highRiskClient = sig!.DefaultClassification == FindingClassification.ConfirmedCheatArtifact &&
                                    sig.Category is "GhostClient" or "Injection" or "HackedClient" or "Autoclicker";
                                string clusterId = "CLUSTER-" + sig.Name.ToLowerInvariant().Replace(" ", "-");
                                findings.Add(new FindingRecord
                                {
                                    RuleId = "REG-USERASSIST-CHEAT",
                                    DetectionName = $"UserAssist Execution Record: {sig.Name}",
                                    FindingTitle = $"UserAssist Execution Record: {sig.Name}",
                                    Category = FindingCategory.RegistryArtifact,
                                    EvidenceCategory = EvidenceCategory.Historical,
                                    Classification = highRiskClient ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.StrongIndicator,
                                    Severity = highRiskClient ? Severity.Critical : Severity.Medium,
                                    EvidenceStrength = EvidenceStrength.Strong,
                                    Confidence = ConfidenceLevel.High,
                                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                                    SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                                    SoftwareStateDescription = $"GUI execution artifact recorded in UserAssist (Run count: {runCount}).",
                                    EvidenceSource = "Registry (UserAssist)",
                                    FilePath = decodedName,
                                    ObservedTimestamp = lastExecution,
                                    IsInScanWindow = false,
                                    EvidenceClusterId = clusterId,
                                    Interpretation = $"Decoded UserAssist ROT13 registry entry '{decodedName}' proves GUI launch of '{sig.Name}'. Run Count: {runCount}." + (lastExecution.HasValue ? $" Last Executed: {ForensicTimeFormatter.FormatIstDateTime(lastExecution.Value)}." : ""),
                                    TechnicalExplanation = $"Decoded UserAssist ROT13 registry entry '{decodedName}' matches known cheat identifier '{sig.Name}'. " +
                                        $"Recorded Run Count: {runCount}. " + (lastExecution.HasValue ? $"Last Executed: {ForensicTimeFormatter.FormatIstDateTime(lastExecution.Value)}." : ""),
                                    WhyItMatters = "Proves this executable was launched on this Windows user account via the graphical desktop interface.",
                                    AlternativeLegitimateExplanations = "Does not prove execution during the competitive Minecraft match session unless correlated with session timestamps.",
                                    WhatIsProven = "The application was executed via Windows Explorer interface on this machine.",
                                    WhatIsNotProven = "Does not prove the cheat was active during the specific Minecraft match under investigation.",
                                    Limitations = "Historical execution record. Proves past launch on Windows; does not prove current session execution.",
                                    RecommendedReview = "Cross-reference execution timestamp with server match logs and game process start time.",
                                    EvidenceStrengtheningFinding = "Prefetch (.pf) or BAM entry with timestamp matching Minecraft gameplay.",
                                    EvidenceWeakeningFinding = "File creation/execution timestamp is months old with zero recent activity."
                                });
                            }
                        }
                    }
                }
                catch (UnauthorizedAccessException) { /* Restricted subkey */ }
                catch (Exception) { /* Skip subkey */ }
            }
        }
        catch { /* Fallback */ }
    }

    [SupportedOSPlatform("windows")]
    private void ScanPcaSvc(List<RegistryEvidenceItem> records, List<FindingRecord> findings)
    {
        try
        {
            string[] pcaPaths =
            {
                @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
                @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Persisted"
            };

            foreach (var path in pcaPaths)
            {
                using var key = Registry.CurrentUser.OpenSubKey(path);
                if (key == null) continue;

                foreach (string valName in key.GetValueNames())
                {
                    string lower = valName.ToLowerInvariant();
                    var sig = CheatDetectionDatabase.MatchFileName(valName);

                    if (sig != null || lower.Contains("cheat") || lower.Contains("autoclicker") || lower.Contains("doomsday") || lower.Contains("vape"))
                    {
                        records.Add(new RegistryEvidenceItem
                        {
                            KeyPath = $@"HKCU\{path}",
                            ValueName = valName,
                            ValueData = "Program Compatibility Assistant Execution Record",
                            Significance = sig != null ? $"PCA trace matching cheat: {sig.Name}" : "Suspicious executable PCA trace"
                        });

                        if (sig != null)
                        {
                            bool highRiskClient = sig.DefaultClassification == FindingClassification.ConfirmedCheatArtifact &&
                                sig.Category is "GhostClient" or "Injection" or "HackedClient" or "Autoclicker";
                            string clusterId = "CLUSTER-" + sig.Name.ToLowerInvariant().Replace(" ", "-");
                            findings.Add(new FindingRecord
                            {
                                RuleId = "REG-PCA-CHEAT",
                                DetectionName = $"Program Compatibility Record: {sig.Name}",
                                FindingTitle = $"Program Compatibility Record: {sig.Name}",
                                Category = FindingCategory.RegistryArtifact,
                                EvidenceCategory = EvidenceCategory.Historical,
                                Classification = highRiskClient ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.StrongIndicator,
                                Severity = highRiskClient ? Severity.Critical : Severity.Medium,
                                EvidenceStrength = EvidenceStrength.Strong,
                                Confidence = ConfidenceLevel.High,
                                DetectionMethod = DetectionMethod.HistoricalArtifact,
                                SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                                SoftwareStateDescription = "Recorded in Program Compatibility Assistant execution hive.",
                                EvidenceSource = "Registry (PcaSvc)",
                                FilePath = valName,
                                IsInScanWindow = false,
                                EvidenceClusterId = clusterId,
                                Interpretation = $"Program Compatibility Assistant recorded historical execution of known cheat '{sig.Name}' at '{valName}'.",
                                TechnicalExplanation = $"Program Compatibility Assistant recorded execution of known cheat '{sig.Name}' at '{valName}'.",
                                WhyItMatters = "PCA persists execution tracking even if files are deleted or moved.",
                                AlternativeLegitimateExplanations = "Historical artifact prior to server registration.",
                                Limitations = "PCA proves historical execution on the operating system. Does not prove execution in the active session.",
                                RecommendedReview = "Cross-reference with BAM/DAM and Prefetch timestamps."
                            });
                        }
                    }
                }
            }
        }
        catch { /* Fallback */ }
    }

    [SupportedOSPlatform("windows")]
    private void ScanRunKeys(List<RegistryEvidenceItem> records)
    {
        try
        {
            using var runKey = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run");
            if (runKey != null)
            {
                foreach (string valName in runKey.GetValueNames())
                {
                    string data = runKey.GetValue(valName)?.ToString() ?? string.Empty;
                    records.Add(new RegistryEvidenceItem
                    {
                        KeyPath = @"HKCU\...\Windows\CurrentVersion\Run",
                        ValueName = valName,
                        ValueData = data,
                        Significance = "Current user autostart entry"
                    });
                }
            }
        }
        catch { /* Non-fatal */ }
    }

    [SupportedOSPlatform("windows")]
    private void ScanRecentDocs(List<RegistryEvidenceItem> records, List<FindingRecord> findings)
    {
        string[] subKeys =
        {
            @"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\.jar",
            @"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\.exe",
            @"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\.dll",
            @"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\.ahk",
            @"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\.lua",
            @"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\.zip",
            @"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\.rar",
            @"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\.7z",
            @"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"
        };

        var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string regPath in subKeys)
        {
            try
            {
                using var recentKey = Registry.CurrentUser.OpenSubKey(regPath);
                if (recentKey == null) continue;

                foreach (string valName in recentKey.GetValueNames())
                {
                    if (valName == "MRUListEx") continue;

                    string fileName = valName;
                    if (recentKey.GetValue(valName) is byte[] bytes && bytes.Length > 2)
                    {
                        string decoded = Encoding.Unicode.GetString(bytes);
                        int nullIdx = decoded.IndexOf('\0');
                        if (nullIdx > 0)
                            fileName = decoded[..nullIdx];
                    }

                    if (string.IsNullOrWhiteSpace(fileName) || IsCrossPlatformBuildName(fileName)) continue;

                    records.Add(new RegistryEvidenceItem
                    {
                        KeyPath = $@"HKCU\...\{regPath.Split('\\')[^1]}",
                        ValueName = valName,
                        ValueData = fileName,
                        Significance = $"Recent file interaction: {fileName}"
                    });

                    var sig = CheatDetectionDatabase.MatchFileName(fileName);
                    if (sig != null && seenFiles.Add(fileName))
                    {
                        bool highRiskClient = sig.DefaultClassification == FindingClassification.ConfirmedCheatArtifact &&
                            sig.Category is "GhostClient" or "Injection" or "HackedClient" or "Autoclicker";
                        findings.Add(new FindingRecord
                        {
                            RuleId = "REG-RECENTDOCS-CHEAT",
                            DetectionName = $"Windows RecentDocs Traces Cheat File: {fileName}",
                            FindingTitle = $"Windows RecentDocs Traces Cheat File: {sig.Name} ({fileName})",
                            Category = FindingCategory.RegistryArtifact,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = highRiskClient ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.StrongIndicator,
                            Severity = highRiskClient ? Severity.Critical : Severity.Medium,
                            EvidenceStrength = highRiskClient ? EvidenceStrength.Strong : EvidenceStrength.Moderate,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.HistoricalArtifact,
                            EvidenceSource = $"Registry ({regPath.Split('\\')[^1]})",
                            FilePath = fileName,
                            IsInScanWindow = false,
                            Interpretation = $"Windows Explorer RecentDocs retains interaction record for '{fileName}' matching '{sig.Name}'.",
                            AlternativeLegitimateExplanations = "File was opened or previewed earlier in Windows Explorer.",
                            WhatIsProven = $"RecentDocs registry MRU recorded interaction with '{fileName}'.",
                            WhatIsNotProven = "RecentDocs interaction does not establish live injection during gameplay.",
                            RecommendedReview = "Correlate with USN deletions, Recycle Bin, and Recent shortcuts."
                        });
                    }
                }
            }
            catch { /* Non-fatal */ }
        }
    }

    [SupportedOSPlatform("windows")]
    private void ScanMuiCacheAndAppCompatLayers(List<RegistryEvidenceItem> records, List<FindingRecord> findings)
    {
        string[] paths =
        {
            @"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
            @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"
        };

        foreach (string regPath in paths)
        {
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(regPath);
                if (key == null) continue;

                foreach (string valName in key.GetValueNames())
                {
                    string displayVal = key.GetValue(valName)?.ToString() ?? string.Empty;
                    string exePath = valName.Split(new[] { ".FriendlyAppName", ".ApplicationCompany" }, StringSplitOptions.None)[0];
                    var sig = CheatDetectionDatabase.MatchFileName(exePath) ?? CheatDetectionDatabase.MatchFileName(displayVal);
                    string? memInd = CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(exePath + " " + displayVal);

                    if (sig != null || memInd != null)
                    {
                        string cheatLabel = sig?.Name ?? memInd!;
                        records.Add(new RegistryEvidenceItem
                        {
                            KeyPath = $@"HKCU\{regPath}",
                            ValueName = exePath,
                            ValueData = displayVal,
                            Significance = $"Windows shell/appcompat cache retains trace matching '{cheatLabel}'"
                        });

                        bool highRiskClient = sig != null && sig.DefaultClassification == FindingClassification.ConfirmedCheatArtifact &&
                            sig.Category is "GhostClient" or "Injection" or "HackedClient" or "Autoclicker";
                        findings.Add(new FindingRecord
                        {
                            RuleId = "REG-MUICACHE-CHEAT",
                            DetectionName = $"Windows Shell/AppCompat Execution Trace: {cheatLabel}",
                            FindingTitle = $"Windows Shell/AppCompat Execution Trace: {cheatLabel}",
                            Category = FindingCategory.RegistryArtifact,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = highRiskClient ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.StrongIndicator,
                            Severity = highRiskClient ? Severity.Critical : Severity.Medium,
                            EvidenceStrength = EvidenceStrength.Moderate,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.HistoricalArtifact,
                            SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                            EvidenceSource = regPath.Contains("MuiCache", StringComparison.OrdinalIgnoreCase) ? "Registry (MuiCache)" : "Registry (AppCompatFlags)",
                            FilePath = exePath,
                            IsInScanWindow = false,
                            Interpretation = $"Windows registry shell cache retains entry '{exePath}' ('{displayVal}') matching '{cheatLabel}'. These keys often survive binary deletion/self-destruct.",
                            AlternativeLegitimateExplanations = "Historical execution or installer preview prior to current game session.",
                            WhatIsProven = "Registry shell cache recorded prior path/app description matching known cheat signature.",
                            WhatIsNotProven = "Does not prove current-session execution or match-time injection without runtime correlation.",
                            RecommendedReview = "Correlate with Prefetch/BAM timestamps and file existence."
                        });
                    }
                }
            }
            catch { }
        }
    }

    [SupportedOSPlatform("windows")]
    private void ScanWordWheelAndRunMru(List<RegistryEvidenceItem> records, List<FindingRecord> findings)
    {
        try
        {
            using var wwKey = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery");
            if (wwKey != null)
            {
                foreach (string valName in wwKey.GetValueNames())
                {
                    if (valName == "MRUListEx") continue;
                    if (wwKey.GetValue(valName) is byte[] raw && raw.Length >= 4)
                    {
                        string query = Encoding.Unicode.GetString(raw).TrimEnd('\0');
                        var sig = CheatDetectionDatabase.MatchFileName(query);
                        string? memInd = CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(query);
                        if (sig != null || memInd != null)
                        {
                            string matched = sig?.Name ?? memInd!;
                            records.Add(new RegistryEvidenceItem
                            {
                                KeyPath = @"HKCU\...\Explorer\WordWheelQuery",
                                ValueName = valName,
                                ValueData = query,
                                Significance = $"Windows Explorer search query matched '{matched}'"
                            });
                            findings.Add(new FindingRecord
                            {
                                RuleId = "REG-EXPLORER-SEARCH-TRACE",
                                DetectionName = $"Windows File Search Query Trace: {matched}",
                                FindingTitle = $"Windows File Search Query Trace: {matched}",
                                Category = FindingCategory.RegistryArtifact,
                                EvidenceCategory = EvidenceCategory.Historical,
                                Classification = FindingClassification.NeedsReview,
                                Severity = Severity.Low,
                                EvidenceStrength = EvidenceStrength.Weak,
                                Confidence = ConfidenceLevel.High,
                                DetectionMethod = DetectionMethod.HistoricalArtifact,
                                SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                                EvidenceSource = "Registry (WordWheelQuery)",
                                IsInScanWindow = false,
                                Interpretation = $"Windows Explorer search history contains query '{query}' matching '{matched}'.",
                                AlternativeLegitimateExplanations = "Staff inspection or accidental text lookup.",
                                WhatIsProven = "Explorer recorded the listed local search string.",
                                WhatIsNotProven = "Searching a term does not prove file possession or execution."
                            });
                        }
                    }
                }
            }
        }
        catch { }

        try
        {
            using var runMru = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU");
            if (runMru != null)
            {
                foreach (string valName in runMru.GetValueNames())
                {
                    if (valName == "MRUList") continue;
                    string cmd = runMru.GetValue(valName)?.ToString() ?? string.Empty;
                    var sig = CheatDetectionDatabase.MatchFileName(cmd);
                    string? memInd = CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(cmd);
                    if (sig != null || memInd != null)
                    {
                        string matched = sig?.Name ?? memInd!;
                        bool highRiskClient = sig != null && sig.DefaultClassification == FindingClassification.ConfirmedCheatArtifact &&
                            sig.Category is "GhostClient" or "Injection" or "HackedClient" or "Autoclicker";
                        records.Add(new RegistryEvidenceItem
                        {
                            KeyPath = @"HKCU\...\Explorer\RunMRU",
                            ValueName = valName,
                            ValueData = cmd,
                            Significance = $"Win+R RunMRU entry matched '{matched}'"
                        });
                        findings.Add(new FindingRecord
                        {
                            RuleId = "REG-RUNMRU-CHEAT",
                            DetectionName = $"Win+R RunMRU Command References Cheat Tool: {matched}",
                            FindingTitle = $"Win+R RunMRU Command References Cheat Tool: {matched}",
                            Category = FindingCategory.RegistryArtifact,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = highRiskClient ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.StrongIndicator,
                            Severity = highRiskClient ? Severity.Critical : Severity.High,
                            EvidenceStrength = EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.HistoricalArtifact,
                            EvidenceSource = "Registry (RunMRU)",
                            IsInScanWindow = false,
                            Interpretation = $"Windows Run dialog history (Win+R) recorded command '{cmd}' matching '{matched}'.",
                            AlternativeLegitimateExplanations = "File was launched or opened outside Minecraft.",
                            WhatIsProven = $"RunMRU registry key stored command '{cmd}'.",
                            WhatIsNotProven = "Does not establish active injection into a live Minecraft process."
                        });
                    }
                    else
                    {
                        string lowerCmd = cmd.ToLowerInvariant();
                        bool isEvasionCmd = lowerCmd.Contains("fsutil usn") || lowerCmd.Contains("vssadmin") ||
                            lowerCmd.Contains("wevtutil") || lowerCmd.Contains("cipher /w") ||
                            lowerCmd.Contains("sdelete") || lowerCmd.StartsWith("subst ") ||
                            (lowerCmd.Contains("prefetch") && (lowerCmd.Contains("del ") || lowerCmd.Contains("remove-item")));
                        if (isEvasionCmd)
                        {
                            findings.Add(new FindingRecord
                            {
                                RuleId = "ANTIFORENSIC-RUNMRU-COMMAND",
                                DetectionName = "Win+R RunMRU Contains Log/Disk Cleanup or Virtual Mount Command",
                                FindingTitle = "Win+R RunMRU Contains Anti-Forensic or Virtual Mount Command",
                                Category = FindingCategory.RegistryArtifact,
                                EvidenceCategory = EvidenceCategory.Historical,
                                Classification = FindingClassification.Suspicious,
                                Severity = Severity.High,
                                EvidenceStrength = EvidenceStrength.Strong,
                                Confidence = ConfidenceLevel.High,
                                DetectionMethod = DetectionMethod.HistoricalArtifact,
                                EvidenceSource = "Registry (RunMRU)",
                                IsInScanWindow = false,
                                Interpretation = $"Windows Run history contains evasion/wiping command: '{cmd}'.",
                                AlternativeLegitimateExplanations = "Manual administrative disk cleanup or drive mapping.",
                                WhatIsProven = "Win+R RunMRU recorded the listed command string.",
                                WhatIsNotProven = "Does not prove cheat binaries were executed."
                            });
                        }
                    }
                }
            }
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    private void ScanFeatureUsageAndDialogMru(List<RegistryEvidenceItem> records, List<FindingRecord> findings)
    {
        try
        {
            using var appSwitched = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched");
            if (appSwitched != null)
            {
                foreach (string valName in appSwitched.GetValueNames())
                {
                    var sig = CheatDetectionDatabase.MatchFileName(valName);
                    string? memInd = CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(valName);
                    if (sig != null || memInd != null)
                    {
                        string label = sig?.Name ?? memInd!;
                        int switchCount = appSwitched.GetValue(valName) is int c ? c : 0;
                        records.Add(new RegistryEvidenceItem
                        {
                            KeyPath = @"HKCU\...\FeatureUsage\AppSwitched",
                            ValueName = valName,
                            ValueData = $"Foreground switches: {switchCount}",
                            Significance = $"Windows taskbar switch counter matched '{label}'"
                        });
                        findings.Add(new FindingRecord
                        {
                            RuleId = "REG-FEATUREUSAGE-CHEAT",
                            DetectionName = $"Windows Foreground App Switch Trace: {label}",
                            FindingTitle = $"Windows Foreground App Switch Trace: {label}",
                            Category = FindingCategory.RegistryArtifact,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = FindingClassification.StrongIndicator,
                            Severity = Severity.Medium,
                            EvidenceStrength = EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.HistoricalArtifact,
                            SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                            EvidenceSource = "Registry (FeatureUsage\\AppSwitched)",
                            FilePath = valName,
                            IsInScanWindow = false,
                            Interpretation = $"Windows FeatureUsage\\AppSwitched retains foreground usage count ({switchCount}) for '{valName}' matching '{label}'.",
                            AlternativeLegitimateExplanations = "Historical execution prior to self-destruct deletion.",
                            WhatIsProven = $"Windows recorded {switchCount} foreground switches to this executable path.",
                            WhatIsNotProven = "Does not independently prove match-time execution without timestamp correlation."
                        });
                    }
                }
            }
        }
        catch { }

        try
        {
            using var mruRoot = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU");
            if (mruRoot != null)
            {
                foreach (string extSub in mruRoot.GetSubKeyNames())
                {
                    if (!extSub.Equals("*", StringComparison.OrdinalIgnoreCase) &&
                        !extSub.Equals("jar", StringComparison.OrdinalIgnoreCase) &&
                        !extSub.Equals("exe", StringComparison.OrdinalIgnoreCase) &&
                        !extSub.Equals("dll", StringComparison.OrdinalIgnoreCase) &&
                        !extSub.Equals("zip", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    using var sub = mruRoot.OpenSubKey(extSub);
                    if (sub == null) continue;
                    foreach (string valName in sub.GetValueNames())
                    {
                        if (valName == "MRUListEx") continue;
                        if (sub.GetValue(valName) is byte[] pidlBytes && pidlBytes.Length >= 8)
                        {
                            string extracted = ExtractPrintableStringsFromBlob(pidlBytes);
                            var sig = CheatDetectionDatabase.MatchFileName(extracted);
                            if (sig != null)
                            {
                                records.Add(new RegistryEvidenceItem
                                {
                                    KeyPath = $@"HKCU\...\OpenSavePidlMRU\{extSub}",
                                    ValueName = valName,
                                    ValueData = extracted[..Math.Min(180, extracted.Length)],
                                    Significance = $"File dialog history matched '{sig.Name}'"
                                });
                                bool isHighRiskClient = sig.DefaultClassification == FindingClassification.ConfirmedCheatArtifact &&
                                    sig.Category is "GhostClient" or "Injection" or "HackedClient" or "Autoclicker";
                                findings.Add(new FindingRecord
                                {
                                    RuleId = "REG-DIALOG-MRU-CHEAT",
                                    DetectionName = $"File Open/Save Dialog Trace: {sig.Name}",
                                    FindingTitle = $"File Open/Save Dialog Trace: {sig.Name}",
                                    Category = FindingCategory.RegistryArtifact,
                                    EvidenceCategory = EvidenceCategory.Historical,
                                    Classification = isHighRiskClient ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.StrongIndicator,
                                    Severity = isHighRiskClient ? Severity.Critical : Severity.Medium,
                                    EvidenceStrength = isHighRiskClient ? EvidenceStrength.Strong : EvidenceStrength.Moderate,
                                    Confidence = ConfidenceLevel.High,
                                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                                    SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                                    EvidenceSource = $"Registry (OpenSavePidlMRU\\{extSub})",
                                    IsInScanWindow = false,
                                    Interpretation = $"Windows file dialog history (OpenSavePidlMRU\\{extSub}) retains reference matching '{sig.Name}'.",
                                    AlternativeLegitimateExplanations = "File was selected in a browser download or save dialog in the past.",
                                    WhatIsProven = "Common File Open/Save dialog stored a shell PIDL referencing a matching filename.",
                                    WhatIsNotProven = "Does not establish execution inside Minecraft."
                                });
                            }
                        }
                    }
                }
            }
        }
        catch { }
    }

    /// <summary>
    /// Validates Windows 10/11 AppCompatCache ("10ts") structural integrity to detect truncated,
    /// zeroed, or malformed-tail ShimCache tampering without modifying the registry.
    /// </summary>
    public static (bool IsValidHeader, int EntryCount, bool LooksTampered, string TamperReason) InspectShimCacheHealth(byte[] cacheBytes)
    {
        if (cacheBytes == null || cacheBytes.Length < 48)
            return (false, 0, cacheBytes != null && cacheBytes.Length > 0, "AppCompatCache payload is unusually tiny (<48 bytes).");

        // Win10/11 header size is typically 0x30 (48) or 0x34 (52); first entry starts with "10ts" (0x31,0x30,0x74,0x73)
        int headerSize = BitConverter.ToInt32(cacheBytes, 0);
        if (headerSize < 48 || headerSize > 128 || headerSize + 12 > cacheBytes.Length)
            return (false, 0, false, string.Empty);

        int pos = headerSize;
        if (cacheBytes[pos] != (byte)'1' || cacheBytes[pos + 1] != (byte)'0' ||
            cacheBytes[pos + 2] != (byte)'t' || cacheBytes[pos + 3] != (byte)'s')
        {
            return (false, 0, true, "AppCompatCache header does not point to a valid '10ts' entry signature (possible wipe/corruption).");
        }

        int entries = 0;
        bool malformedTail = false;
        while (pos + 12 <= cacheBytes.Length && entries < 4096)
        {
            if (cacheBytes[pos] != (byte)'1' || cacheBytes[pos + 1] != (byte)'0' ||
                cacheBytes[pos + 2] != (byte)'t' || cacheBytes[pos + 3] != (byte)'s')
            {
                malformedTail = true;
                break;
            }
            uint entryDataLen = BitConverter.ToUInt32(cacheBytes, pos + 8);
            int next = pos + 12 + (int)entryDataLen;
            if (entryDataLen == 0 || next <= pos || next > cacheBytes.Length)
            {
                malformedTail = true;
                break;
            }
            entries++;
            pos = next;
        }

        if (malformedTail)
            return (true, entries, true, $"Malformed AppCompatCache tail after {entries} valid '10ts' entry(ies).");
        if (entries > 0 && entries < 4)
            return (true, entries, true, $"Suspiciously short AppCompatCache ({entries} entries).");
        return (true, entries, false, string.Empty);
    }

    [SupportedOSPlatform("windows")]
    private void ScanShimCache(List<RegistryEvidenceItem> records, List<FindingRecord> findings)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache");
            if (key?.GetValue("AppCompatCache") is not byte[] cacheBytes || cacheBytes.Length < 16)
                return;

            var health = InspectShimCacheHealth(cacheBytes);
            if (health.LooksTampered)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "HIST-SHIMCACHE-TAMPER",
                    DetectionName = $"Windows ShimCache Integrity Anomaly: {health.TamperReason}",
                    FindingTitle = "ShimCache (AppCompatCache) Integrity Anomaly",
                    Category = FindingCategory.RegistryArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.NeedsReview,
                    Severity = Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Moderate,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    EvidenceTier = EvidenceTier.AntiForensicAnomaly,
                    EvidenceTierExplicitlySet = true,
                    EvidenceBasis = "Anti-Forensic Anomaly — AppCompatCache structural/length check.",
                    EvidenceSource = "Registry (AppCompatCache/ShimCache)",
                    Interpretation = $"AppCompatCache inspection ({cacheBytes.Length:N0} B, {health.EntryCount} parsed entries): {health.TamperReason}",
                    AlternativeLegitimateExplanations = "Fresh OS installation, Insider build schema change, or registry repair utility.",
                    WhatIsProven = health.TamperReason,
                    WhatIsNotProven = "Structural anomaly alone does not prove deliberate cheat trace wiping without corroborating Amcache/USN evidence."
                });
            }

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string pathEntry in ExtractUnicodePaths(cacheBytes))
            {
                if (findings.Count >= 40) break;
                var sig = CheatDetectionDatabase.MatchFileName(pathEntry);
                string? memInd = sig == null ? CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(pathEntry) : null;
                if (sig == null && memInd == null) continue;

                string cleanPath = pathEntry.StartsWith(@"\??\", StringComparison.Ordinal) ? pathEntry[4..] : pathEntry;
                if (!seen.Add(cleanPath)) continue;

                string label = sig?.Name ?? memInd!;
                bool existsOnDisk = File.Exists(cleanPath);
                records.Add(new RegistryEvidenceItem
                {
                    KeyPath = @"HKLM\...\AppCompatCache",
                    ValueName = Path.GetFileName(cleanPath),
                    ValueData = existsOnDisk ? cleanPath : $"{cleanPath} [DELETED]",
                    Significance = $"ShimCache retains historical path matching '{label}'"
                });

                bool isWindowsOld = cleanPath.Contains(@"\windows.old\", StringComparison.OrdinalIgnoreCase);
                findings.Add(new FindingRecord
                {
                    RuleId = "REG-SHIMCACHE-CHEAT",
                    DetectionName = isWindowsOld
                        ? $"Previous OS Install (Windows.old) ShimCache Trace: {label}"
                        : $"Windows ShimCache (AppCompatCache) Trace: {label}",
                    FindingTitle = (isWindowsOld ? "[Windows.old] " : string.Empty) +
                        $"Windows ShimCache Trace: {Path.GetFileName(cleanPath)}" + (existsOnDisk ? string.Empty : " (Deleted)"),
                    Category = FindingCategory.RegistryArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.NeedsReview,
                    Severity = isWindowsOld ? Severity.Medium : (existsOnDisk ? Severity.Medium : Severity.High),
                    EvidenceStrength = isWindowsOld ? EvidenceStrength.Weak : EvidenceStrength.Moderate,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    EvidenceTier = EvidenceTier.UnverifiedHistoricalLead,
                    EvidenceTierExplicitlySet = true,
                    EvidenceBasis = isWindowsOld
                        ? "Previous OS Install (Windows.old) — leftover path from prior Windows installation; not active in current Minecraft instance."
                        : "Unverified Historical Lead (filename/path only in ShimCache; cannot rule out a renamed benign file without Amcache SHA-1 or recovered bytes).",
                    SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                    EvidenceSource = "Registry (AppCompatCache/ShimCache)",
                    FilePath = cleanPath,
                    IsInScanWindow = false,
                    Interpretation = $"Windows kernel AppCompatCache (ShimCache) contains '{cleanPath}' matching '{label}'" +
                        (isWindowsOld ? " (inside C:\\Windows.old — previous OS install, not current active instance)." : existsOnDisk ? " (file still present)." : " (file no longer exists on disk — deleted)."),
                    AlternativeLegitimateExplanations = isWindowsOld
                        ? "Retained in Windows.old from an earlier Windows OS installation prior to upgrade/reset."
                        : "File was browsed/executed earlier or could have been a benign renamed executable.",
                    WhatIsProven = $"Path '{cleanPath}' is recorded in HKLM AppCompatCache.",
                    WhatIsNotProven = "ShimCache alone proves compatibility/presence tracking, not exact match-time execution or file content."
                });
            }
        }
        catch { }
    }

    private void ScanJumpLists(List<RegistryEvidenceItem> records, List<FindingRecord> findings)
    {
        string recentRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\Recent");
        var folders = new[]
        {
            (Dir: Path.Combine(recentRoot, "AutomaticDestinations"), Pattern: "*.automaticDestinations-ms", Source: "WindowsJumpLists (AutomaticDestinations)"),
            (Dir: Path.Combine(recentRoot, "CustomDestinations"), Pattern: "*.customDestinations-ms", Source: "WindowsJumpLists (CustomDestinations)")
        };

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (dir, pattern, sourceLabel) in folders)
        {
            try
            {
                if (!Directory.Exists(dir)) continue;

                var jumpFiles = new DirectoryInfo(dir)
                    .GetFiles(pattern, SearchOption.TopDirectoryOnly)
                    .Where(f => f.Length > 0 && f.Length <= 2 * 1024 * 1024)
                    .OrderByDescending(f => f.LastWriteTimeUtc)
                    .Take(40);

                foreach (var jf in jumpFiles)
                {
                    try
                    {
                        byte[] raw = File.ReadAllBytes(jf.FullName);
                        foreach (string pathStr in ExtractUnicodePaths(raw))
                        {
                            var sig = CheatDetectionDatabase.MatchFileName(pathStr);
                            if (sig == null || !seen.Add(pathStr)) continue;

                            records.Add(new RegistryEvidenceItem
                            {
                                KeyPath = jf.Name,
                                ValueName = Path.GetFileName(pathStr),
                                ValueData = $"{pathStr} (Modified {ForensicTimeFormatter.FormatIstDateTime(jf.LastWriteTimeUtc)})",
                                Significance = $"Windows Jump List references '{sig.Name}'"
                            });

                            findings.Add(new FindingRecord
                            {
                                RuleId = "FILE-JUMPLIST-CHEAT",
                                DetectionName = $"Windows Jump List Retains Path: {Path.GetFileName(pathStr)}",
                                FindingTitle = $"Windows Jump List Retains Path: {Path.GetFileName(pathStr)}",
                                Category = FindingCategory.RegistryArtifact,
                                EvidenceCategory = EvidenceCategory.Historical,
                                Classification = FindingClassification.NeedsReview,
                                Severity = Severity.Medium,
                                EvidenceStrength = EvidenceStrength.Moderate,
                                Confidence = ConfidenceLevel.High,
                                DetectionMethod = DetectionMethod.HistoricalArtifact,
                                EvidenceTier = EvidenceTier.UnverifiedHistoricalLead,
                                EvidenceTierExplicitlySet = true,
                                EvidenceBasis = "Unverified Historical Lead (filename/path only in Jump List; cannot rule out a renamed benign file).",
                                SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                                EvidenceSource = sourceLabel,
                                FilePath = pathStr,
                                ObservedTimestamp = jf.LastWriteTimeUtc,
                                IsInScanWindow = false,
                                Interpretation = $"Windows Jump List '{jf.Name}' (updated {ForensicTimeFormatter.FormatIstDateTime(jf.LastWriteTimeUtc)}) preserves target path '{pathStr}' matching '{sig.Name}'.",
                                AlternativeLegitimateExplanations = "Historical archive opened in Windows Explorer or WinRAR/7-Zip.",
                                WhatIsProven = $"Path '{pathStr}' is stored inside {sourceLabel} '{jf.Name}'.",
                                WhatIsNotProven = "Jump List entries prove shell interaction history, not active cheat injection or file content."
                            });
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }
    }

    private static IEnumerable<string> ExtractUnicodePaths(byte[] bytes)
    {
        var sb = new StringBuilder(128);
        for (int i = 0; i + 1 < bytes.Length; i += 2)
        {
            char c = (char)(bytes[i] | (bytes[i + 1] << 8));
            if (c >= 0x20 && c <= 0x7E)
            {
                sb.Append(c);
                if (sb.Length > 520) sb.Clear();
            }
            else
            {
                if (sb.Length >= 8)
                {
                    string s = sb.ToString();
                    if ((s.Contains(@":\", StringComparison.Ordinal) || s.StartsWith(@"\??\", StringComparison.Ordinal)) &&
                        (s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                         s.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) ||
                         s.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
                         s.EndsWith(".bat", StringComparison.OrdinalIgnoreCase) ||
                         s.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase)))
                    {
                        if (!s.StartsWith(@"\??\", StringComparison.Ordinal))
                        {
                            int colonSlash = s.IndexOf(@":\", StringComparison.Ordinal);
                            if (colonSlash > 1 && char.IsAsciiLetter(s[colonSlash - 1]))
                            {
                                s = s[(colonSlash - 1)..];
                            }
                            else if (colonSlash != 1 || !char.IsAsciiLetter(s[0]))
                            {
                                sb.Clear();
                                continue;
                            }
                        }
                        yield return s;
                    }
                }
                sb.Clear();
            }
        }
    }

    private static string ExtractPrintableStringsFromBlob(byte[] bytes)
    {
        var sb = new StringBuilder(128);
        var current = new StringBuilder(64);
        foreach (byte b in bytes)
        {
            if (b >= 0x20 && b <= 0x7E)
            {
                current.Append((char)b);
            }
            else
            {
                if (current.Length >= 4)
                {
                    sb.Append(current).Append(' ');
                }
                current.Clear();
            }
        }
        if (current.Length >= 4) sb.Append(current);
        return sb.ToString();
    }

    private void ScanRecentShortcuts(List<RegistryEvidenceItem> records, List<FindingRecord> findings)
    {
        try
        {
            string recentDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\Recent");
            ScanRecentShortcutsInDirectory(recentDir, records, findings);
        }
        catch { }
    }

    public static void ScanRecentShortcutsInDirectory(string recentDir, List<RegistryEvidenceItem> records, List<FindingRecord> findings)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(recentDir) || !Directory.Exists(recentDir)) return;

            var lnkFiles = new DirectoryInfo(recentDir)
                .GetFiles("*.lnk", SearchOption.TopDirectoryOnly)
                .OrderByDescending(f => f.LastWriteTimeUtc)
                .Take(120);

            foreach (var lnk in lnkFiles)
            {
                string baseName = Path.GetFileNameWithoutExtension(lnk.Name);
                if (IsCrossPlatformBuildName(baseName))
                    continue;
                var sig = CheatDetectionDatabase.MatchFileName(baseName);
                if (sig != null)
                {
                    records.Add(new RegistryEvidenceItem
                    {
                        KeyPath = recentDir,
                        ValueName = lnk.Name,
                        ValueData = $"Accessed: {ForensicTimeFormatter.FormatIstDateTime(lnk.LastWriteTimeUtc)}",
                        Significance = $"Recent Windows shortcut matches known cheat artifact '{sig.Name}'"
                    });
                    bool isHighRiskClient = sig.DefaultClassification == FindingClassification.ConfirmedCheatArtifact &&
                        sig.Category is "GhostClient" or "Injection" or "HackedClient" or "Autoclicker";
                    findings.Add(new FindingRecord
                    {
                        RuleId = "FILE-RECENT-LNK-CHEAT",
                        DetectionName = $"Windows Recent Shortcut References Cheat Name: {baseName}",
                        FindingTitle = $"Windows Recent Shortcut References Cheat Name: {baseName}",
                        Category = FindingCategory.RegistryArtifact,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = isHighRiskClient ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.StrongIndicator,
                        Severity = isHighRiskClient ? Severity.Critical : Severity.Medium,
                        EvidenceStrength = isHighRiskClient ? EvidenceStrength.Strong : EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                        EvidenceSource = "WindowsRecentShortcuts",
                        FilePath = lnk.FullName,
                        ObservedTimestamp = lnk.LastWriteTimeUtc,
                        IsInScanWindow = false,
                        Interpretation = $"Windows Recent shortcut '{lnk.Name}' (last accessed {ForensicTimeFormatter.FormatIstDateTime(lnk.LastWriteTimeUtc)}) matches '{sig.Name}'. Shortcuts often survive when target cheat files are deleted.",
                        AlternativeLegitimateExplanations = "Archived file opened outside Minecraft or inspected manually.",
                        WhatIsProven = $"Windows created/updated Recent shortcut '{lnk.Name}' at {ForensicTimeFormatter.FormatIstDateTime(lnk.LastWriteTimeUtc)}.",
                        WhatIsNotProven = "Shortcut existence alone does not prove active injection into Minecraft."
                    });
                }
            }
        }
        catch { }
    }

    private static bool IsCrossPlatformBuildName(string name) =>
        name.Contains("linux-", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("macos", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("darwin", StringComparison.OrdinalIgnoreCase);

    [SupportedOSPlatform("windows")]
    private void ScanTypedPathsAndSubstDrives(List<RegistryEvidenceItem> records, List<FindingRecord> findings)
    {
        try
        {
            using var tpKey = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths");
            if (tpKey != null)
            {
                foreach (string valName in tpKey.GetValueNames())
                {
                    string typed = tpKey.GetValue(valName)?.ToString() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(typed)) continue;
                    var sig = CheatDetectionDatabase.MatchFileName(typed);
                    string? memInd = sig == null ? CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(typed) : null;
                    if (sig != null || memInd != null)
                    {
                        string matched = sig?.Name ?? memInd!;
                        records.Add(new RegistryEvidenceItem
                        {
                            KeyPath = @"HKCU\...\Explorer\TypedPaths",
                            ValueName = valName,
                            ValueData = typed,
                            Significance = $"Explorer address bar typed path matched '{matched}'"
                        });
                        findings.Add(new FindingRecord
                        {
                            RuleId = "REG-TYPEDPATHS-CHEAT",
                            DetectionName = $"Explorer Address Bar Path Traces Cheat Location: {matched}",
                            FindingTitle = $"Explorer Typed Path Traces Cheat Location: {matched}",
                            Category = FindingCategory.RegistryArtifact,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = FindingClassification.StrongIndicator,
                            Severity = Severity.High,
                            EvidenceStrength = EvidenceStrength.Moderate,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.HistoricalArtifact,
                            EvidenceSource = "Registry (Explorer\\TypedPaths)",
                            FilePath = typed,
                            IsInScanWindow = false,
                            Interpretation = $"Windows File Explorer address bar history contains '{typed}' matching '{matched}'.",
                            WhatIsProven = "Explorer address bar history recorded manual navigation to the listed path.",
                            WhatIsNotProven = "Navigation history alone does not prove execution during Minecraft."
                        });
                    }
                }
            }
        }
        catch { }

        foreach (string substMapping in DiscoverSubstMappings())
        {
            records.Add(new RegistryEvidenceItem
            {
                KeyPath = "DosDevices (SUBST)",
                ValueName = substMapping.Split("=>")[0].Trim(),
                ValueData = substMapping,
                Significance = "Virtual SUBST drive letter mapped to local folder"
            });
            findings.Add(new FindingRecord
            {
                RuleId = "ANTIFORENSIC-SUBST-DRIVE",
                DetectionName = $"Virtual SUBST Drive Mapped: {substMapping.Split("=>")[0].Trim()}",
                FindingTitle = $"Virtual SUBST Drive Mapped: {substMapping}",
                Category = FindingCategory.RegistryArtifact,
                EvidenceCategory = EvidenceCategory.Disk,
                Classification = FindingClassification.NeedsReview,
                Severity = Severity.Medium,
                EvidenceStrength = EvidenceStrength.Weak,
                Confidence = ConfidenceLevel.Certain,
                DetectionMethod = DetectionMethod.MetadataRule,
                EvidenceSource = "Win32:QueryDosDevice",
                FilePath = substMapping,
                Interpretation = $"Active virtual drive mapping detected ({substMapping}). Virtual drives can obscure true folder paths from standard scanners.",
                AlternativeLegitimateExplanations = "Developer workspace shortcut mapping.",
                WhatIsProven = $"Windows DOS device table maps the virtual drive letter as shown.",
                WhatIsNotProven = "Drive mapping alone does not prove cheat storage."
            });
        }
    }

    public static List<string> DiscoverSubstDriveTargets()
    {
        var targets = new List<string>();
        foreach (string mapping in DiscoverSubstMappings())
        {
            int idx = mapping.IndexOf("=>", StringComparison.Ordinal);
            if (idx > 0)
            {
                string path = mapping[(idx + 2)..].Trim();
                if (Directory.Exists(path))
                    targets.Add(path);
            }
        }
        return targets;
    }

    private static List<string> DiscoverSubstMappings()
    {
        var results = new List<string>();
        if (!OperatingSystem.IsWindows()) return results;

        var buf = new char[512];
        for (char drive = 'A'; drive <= 'Z'; drive++)
        {
            string dev = $"{drive}:";
            try
            {
                uint len = QueryDosDeviceW(dev, buf, (uint)buf.Length);
                if (len == 0) continue;
                string target = new string(buf, 0, (int)len).Split('\0')[0];
                if (target.StartsWith(@"\??\", StringComparison.Ordinal) &&
                    !target.StartsWith(@"\??\Volume{", StringComparison.OrdinalIgnoreCase) &&
                    !target.StartsWith(@"\??\UNC\", StringComparison.OrdinalIgnoreCase))
                {
                    string cleanTarget = target[4..];
                    results.Add($"{dev} => {cleanTarget}");
                }
            }
            catch { }
        }
        return results;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDeviceW(string lpDeviceName, [Out] char[] lpTargetPath, uint ucchMax);

    private static string Rot13(string input)
    {
        if (string.IsNullOrEmpty(input)) return string.Empty;
        var chars = input.ToCharArray();
        for (int i = 0; i < chars.Length; i++)
        {
            char c = chars[i];
            if (c >= 'a' && c <= 'z')
                chars[i] = (char)('a' + (c - 'a' + 13) % 26);
            else if (c >= 'A' && c <= 'Z')
                chars[i] = (char)('A' + (c - 'A' + 13) % 26);
        }
        return new string(chars);
    }
}
