using System;
using System.Collections.Generic;
using System.Linq;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Correlation;

public sealed record CheatingLikelihoodResult(
    int ScorePercent,
    string Band,
    string Summary,
    IReadOnlyList<string> Factors);

/// <summary>
/// Computes a calibrated 0-99% cheating likelihood estimate using corroborated evidence weights.
/// Unverified benign mods, renamed verified mods, and server plugins contribute zero points,
/// preventing false inflation while keeping suspicious signals visible.
/// </summary>
public static class CheatingLikelihoodCalculator
{
    public static CheatingLikelihoodResult Evaluate(StandaloneReport report, bool hasUnavailableRequiredTelemetry)
    {
        if (report == null)
            throw new ArgumentNullException(nameof(report));

        var findings = report.Findings ?? new List<FindingRecord>();
        var factors = new List<string>();

        var primaryFactors = new List<string>();
        var contextFactors = new List<string>();

        int runtimeBucket = 0;
        int artifactBucket = 0;
        int executionBucket = 0;
        int tamperBucket = 0;
        int contextBucket = 0;

        bool hasConfirmedCheat = false;
        bool hasDirectMinecraftRuntime = false;
        bool hasActiveCheatProcess = false;
        bool hasConfirmedCheatArtifactOrProhibitedMod = false;
        bool hasConfirmedCheatBytecodeInMc = false;
        bool hasHistoricalCheatLogInMc = false;
        bool hasRecentCheatWithin10Days = false;
        bool hasExecutionHistoryHit = false;
        int corroboratingCheatSignals = 0;
        int recentHistorySignals = 0;
        DateTimeOffset referenceNow = report.ScanStartedAt != default ? report.ScanStartedAt : DateTimeOffset.UtcNow;

        var seenClusters = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var f in findings)
        {
            if (IsInformationalNonCheat(f))
                continue;

            string dedupKey = !string.IsNullOrWhiteSpace(f.EvidenceClusterId)
                ? f.EvidenceClusterId
                : $"{f.RuleId}:{f.FilePath ?? f.FindingTitle}";
            bool firstInCluster = seenClusters.Add(dedupKey);

            if (IsDirectMinecraftRuntimeCheat(f))
            {
                hasDirectMinecraftRuntime = true;
                hasConfirmedCheat = true;
                runtimeBucket += firstInCluster ? 48 : 4;
                if (firstInCluster)
                    primaryFactors.Add($"+Runtime Minecraft association ({f.RuleId}): {f.FindingTitle}");
            }
            else if (f.RuleId.Equals("PROC-CHEAT-PROCESS-RUNNING", StringComparison.OrdinalIgnoreCase))
            {
                hasActiveCheatProcess = true;
                hasConfirmedCheat = true;
                runtimeBucket += firstInCluster ? 42 : 4;
                if (firstInCluster)
                    primaryFactors.Add($"+Known cheat process running: {f.FindingTitle}");
            }
            else if (f.EvidenceCategory is EvidenceCategory.Injected or EvidenceCategory.ActiveInScanWindow or EvidenceCategory.LoadedModule or EvidenceCategory.RunningProcess &&
                     f.Classification is FindingClassification.Suspicious or FindingClassification.StrongIndicator or FindingClassification.ConfirmedCheatArtifact)
            {
                runtimeBucket += firstInCluster ? 16 : 2;
                if (firstInCluster)
                    primaryFactors.Add($"+Suspicious runtime observation ({f.RuleId}): {f.FindingTitle}");
            }

            if (IsConfirmedCheatArtifactOrDisallowedMod(f))
            {
                hasConfirmedCheatArtifactOrProhibitedMod = true;
                if (f.Classification == FindingClassification.ConfirmedCheatArtifact)
                    hasConfirmedCheat = true;

                bool inMinecraftDir = IsInsideMinecraftDirectory(f.FilePath, report.MinecraftInstallations);
                bool isHistoricalLogArchive = f.RuleId.Equals("CHEAT-LOGGZ-HISTORY", StringComparison.OrdinalIgnoreCase);
                bool isConfirmedBytecodeOrPayload =
                    f.RuleId.Equals("CHEAT-BYTECODE-CLASS", StringComparison.OrdinalIgnoreCase) ||
                    f.RuleId.Equals("RECYCLE-BIN-CHEAT-DELETED-VERIFIED", StringComparison.OrdinalIgnoreCase) ||
                    f.RuleId.Equals("MOD-EMBEDDED-EXECUTABLE", StringComparison.OrdinalIgnoreCase) ||
                    (f.RuleId.Equals("MOD-CONCEALED-IN-MODS", StringComparison.OrdinalIgnoreCase) && f.Severity >= Severity.High);

                if (inMinecraftDir && isHistoricalLogArchive && f.Severity >= Severity.High)
                {
                    hasHistoricalCheatLogInMc = true;
                }
                else if (inMinecraftDir && isConfirmedBytecodeOrPayload)
                {
                    hasConfirmedCheatBytecodeInMc = true;
                }
                if (IsRecentWithin10Days(f, referenceNow) && f.Severity >= Severity.High)
                {
                    hasRecentCheatWithin10Days = true;
                    recentHistorySignals++;
                }

                if (firstInCluster)
                {
                    int pts = inMinecraftDir
                        ? (isConfirmedBytecodeOrPayload ? 64 : (isHistoricalLogArchive ? 56 : (f.Classification == FindingClassification.ConfirmedCheatArtifact ? 36 : 26)))
                        : (isConfirmedBytecodeOrPayload ? 42 : (f.Classification == FindingClassification.ConfirmedCheatArtifact ? 24 : 16));
                    artifactBucket += pts;
                    corroboratingCheatSignals++;
                    string label = isHistoricalLogArchive
                        ? "Rotated log archive cheat trace"
                        : inMinecraftDir
                            ? "Active/instance cheat artifact"
                            : "Disk/archive cheat artifact";
                    primaryFactors.Add($"+{label} ({f.RuleId}): {f.FindingTitle}");
                }
            }
            else if (IsDisguisedOrCloakedPayload(f))
            {
                hasConfirmedCheatArtifactOrProhibitedMod = f.Severity >= Severity.High || hasConfirmedCheatArtifactOrProhibitedMod;
                if (firstInCluster)
                {
                    int pts = f.Severity >= Severity.Critical ? 24 : (f.Severity >= Severity.High ? 18 : 12);
                    artifactBucket += pts;
                    corroboratingCheatSignals++;
                    primaryFactors.Add($"+Cloaked or disguised payload ({f.RuleId}): {f.FindingTitle}");
                }
            }
            else if (IsExecutionOrMacroCheatSignal(f))
            {
                hasExecutionHistoryHit = true;
                bool isRecentCheat = IsRecentWithin10Days(f, referenceNow) &&
                    (f.Classification == FindingClassification.ConfirmedCheatArtifact ||
                     f.Severity >= Severity.High ||
                     f.RuleId is "EXEC-PREFETCH-CHEAT" or "EXEC-BAM-CHEAT" or "HIST-USN-DELETION-TRACE");
                if (isRecentCheat)
                {
                    hasRecentCheatWithin10Days = true;
                }
                if (f.Classification == FindingClassification.ConfirmedCheatArtifact || f.Severity >= Severity.High)
                {
                    hasConfirmedCheat = true;
                }
                if (firstInCluster)
                {
                    recentHistorySignals++;
                    int pts = isRecentCheat
                        ? (f.Severity >= Severity.Critical ? 46 : 40)
                        : (f.Severity >= Severity.Critical ? 24 : (f.Severity >= Severity.High ? 18 : 12));
                    executionBucket += pts;
                    corroboratingCheatSignals++;
                    primaryFactors.Add($"+{(isRecentCheat ? "Recent (<=10d) cheat trace" : "Execution/access indicator")} ({f.RuleId}): {f.FindingTitle}");
                }
            }
            else if (IsAntiForensicSignal(f))
            {
                if (firstInCluster)
                {
                    int pts = f.RuleId.Equals("KERNEL-DSE-DISABLED", StringComparison.OrdinalIgnoreCase)
                        ? 20
                        : (f.Severity >= Severity.High ? 12 : 6);
                    tamperBucket += pts;
                    primaryFactors.Add($"+Telemetry/anti-forensic anomaly ({f.RuleId}): {f.FindingTitle}");
                }
            }
            else if (f.Severity >= Severity.Low && f.Classification != FindingClassification.Informational)
            {
                if (firstInCluster && !IsBenignUnknownOrNoiseRule(f.RuleId))
                {
                    int pts = f.Severity >= Severity.Medium ? 7 : 3;
                    contextBucket += pts;
                    if (contextFactors.Count < 6)
                        contextFactors.Add($"+Contextual review signal ({f.RuleId}): {f.FindingTitle}");
                }
            }
        }

        factors.AddRange(primaryFactors);
        factors.AddRange(contextFactors);

        // Factor corroborated prohibited mods in inventory not yet reflected above
        int prohibitedModsCount = report.ModInventory.Count(m =>
            m.GameplayPolicy.StartsWith("PROHIBITED", StringComparison.OrdinalIgnoreCase));
        if (prohibitedModsCount > 0 && artifactBucket == 0)
        {
            hasConfirmedCheatArtifactOrProhibitedMod = true;
            artifactBucket += 26;
            factors.Add($"+{prohibitedModsCount} prohibited mod(s) installed in profile(s)");
        }

        runtimeBucket = Math.Min(58, runtimeBucket);
        artifactBucket = Math.Min(hasConfirmedCheatBytecodeInMc || hasHistoricalCheatLogInMc ? 82 : 36, artifactBucket);
        executionBucket = Math.Min(hasRecentCheatWithin10Days ? 72 : 28, executionBucket);
        tamperBucket = Math.Min(24, tamperBucket);
        contextBucket = Math.Min(14, contextBucket);

        int rawScore = runtimeBucket + artifactBucket + executionBucket + tamperBucket + contextBucket;

        // Treat corroborated multi-source Critical/High cheat deletion/dialog traces (e.g. USN deletion + OpenSavePidlMRU + Defender exclusions) as recent past-10d cheat evidence
        bool hasCorroboratedDeletedOrRecentCheat = hasRecentCheatWithin10Days ||
            (hasConfirmedCheat && recentHistorySignals >= 2 && findings.Any(f =>
                f.RuleId is "HIST-USN-DELETION-TRACE" or "EXEC-PREFETCH-CHEAT" or "EXEC-BAM-CHEAT" or
                    "EXEC-PCA-LOG-CHEAT" or "EXEC-AMCACHE-CHEAT" or "EXEC-PS-SCRIPTBLOCK-EVASION" or
                    "MEM-DPS-CHEAT-TRACE" or "MEM-PCASVC-CHEAT-TRACE" or "MEM-EXPLORER-CHEAT-TRACE" or "MEM-CSRSS-CHEAT-TRACE" or
                    "RECYCLE-BIN-CHEAT-DELETED-VERIFIED" or "FILE-RECENT-LNK-CHEAT" or "CHEAT-LOGGZ-HISTORY"));

        // Strict forensic calibration ceilings to prevent uncorroborated overstatement
        if (!hasDirectMinecraftRuntime && !hasActiveCheatProcess && !hasConfirmedCheatArtifactOrProhibitedMod && !hasExecutionHistoryHit)
        {
            // Only anti-forensic / browser / minor NeedsReview items
            rawScore = Math.Min(rawScore, 42);
        }
        else if (!hasDirectMinecraftRuntime && !hasActiveCheatProcess)
        {
            if (hasConfirmedCheatBytecodeInMc)
            {
                // Confirmed hack-client bytecode in an active Minecraft profile (e.g., Prestige/Doomsday JAR in mods/)
                // scores >90% even when Minecraft is currently closed, while reserving 99% for live active injection.
                int minFloor = corroboratingCheatSignals >= 2 ? 95 : 91;
                rawScore = Math.Clamp(rawScore, minFloor, 98);
            }
            else if (hasHistoricalCheatLogInMc)
            {
                // Rotated Minecraft .log.gz archive records cheat injection/class references from a prior session.
                int minFloor = corroboratingCheatSignals >= 2 ? 92 : 86;
                rawScore = Math.Clamp(rawScore, minFloor, 96);
            }
            else if (hasCorroboratedDeletedOrRecentCheat)
            {
                // Confirmed or corroborated cheat execution, deletion, or access evidence within the 10-day window (>80%)
                int minFloor = corroboratingCheatSignals >= 2 ? 86 : 82;
                rawScore = Math.Clamp(rawScore, minFloor, 94);
            }
            else
            {
                // Unverified/external disk or older historical evidence without active Minecraft process association
                int diskCeiling = hasConfirmedCheat || prohibitedModsCount > 0 ? 68 : 48;
                rawScore = Math.Min(rawScore, diskCeiling);
            }
        }
        else if (report.Verdict.OverallAssessment == InvestigationVerdict.StrongEvidenceMinecraft)
        {
            rawScore = Math.Max(rawScore, 78);
        }

        int finalScore = Math.Clamp(rawScore, 0, 99);
        string band = finalScore switch
        {
            >= 80 => "Very High",
            >= 60 => "High",
            >= 35 => "Moderate",
            >= 15 => "Low",
            _ => "Very Low"
        };

        string summary = BuildSummary(finalScore, band, hasDirectMinecraftRuntime, hasActiveCheatProcess,
            hasConfirmedCheatArtifactOrProhibitedMod, hasConfirmedCheatBytecodeInMc, hasHistoricalCheatLogInMc,
            hasCorroboratedDeletedOrRecentCheat, hasExecutionHistoryHit, hasUnavailableRequiredTelemetry);

        if (hasUnavailableRequiredTelemetry)
        {
            factors.Add("Caveat: Required collectors had limited access; restricted telemetry prevents ruling out hidden activity.");
        }

        if (factors.Count == 0)
        {
            factors.Add("No suspicious indicators or cheat artifacts matched inside inspected scope.");
        }

        return new CheatingLikelihoodResult(finalScore, band, summary, factors.Take(8).ToList());
    }

    private static string BuildSummary(
        int score,
        string band,
        bool hasDirectMcRuntime,
        bool hasCheatProcess,
        bool hasArtifactOrMod,
        bool hasConfirmedCheatBytecodeInMc,
        bool hasHistoricalCheatLogInMc,
        bool hasRecentOrDeletedCheat10Days,
        bool hasExec,
        bool incompleteTelemetry)
    {
        string baseText = (hasDirectMcRuntime, hasCheatProcess, hasConfirmedCheatBytecodeInMc, hasHistoricalCheatLogInMc, hasRecentOrDeletedCheat10Days, hasArtifactOrMod, hasExec) switch
        {
            (true, _, _, _, _, _, _) =>
                $"{score}% ({band}): Direct runtime or active session association with prohibited software was observed on Minecraft.",
            (false, true, _, _, _, _, _) =>
                $"{score}% ({band}): A known cheat/macro process was active on the system alongside scan telemetry.",
            (false, false, true, _, _, _, true) =>
                $"{score}% ({band}): Confirmed hack client bytecode was found installed in an active Minecraft profile with corroborating user-access history (not running during scan).",
            (false, false, true, _, _, _, false) =>
                $"{score}% ({band}): Confirmed hack client bytecode was found installed inside an active Minecraft profile (no active game process running during scan).",
            (false, false, false, true, _, _, true) =>
                $"{score}% ({band}): Rotated Minecraft log archive recorded cheat client injection or class references within the past 10 days with corroborating user-access history (not active during scan).",
            (false, false, false, true, _, _, false) =>
                $"{score}% ({band}): Rotated Minecraft log archive recorded cheat client injection or class references from a prior session (not active during scan).",
            (false, false, false, false, true, _, _) =>
                $"{score}% ({band}): Recent cheat client usage, deletion, or access evidence (within 10 days) was corroborated across system forensics.",
            (false, false, false, false, false, true, true) =>
                $"{score}% ({band}): Prohibited artifacts are corroborated by historical execution evidence, though active in-game use is unconfirmed.",
            (false, false, false, false, false, true, false) =>
                $"{score}% ({band}): Prohibited mod or cheat artifact was found on disk; no active runtime injection was observed during scan.",
            (false, false, false, false, false, false, true) =>
                $"{score}% ({band}): Historical execution or automation script indicators require staff verification.",
            _ => score >= 15
                ? $"{score}% ({band}): Contextual anomalies or anti-forensic changes detected without confirmed cheat binaries."
                : $"{score}% ({band}): No meaningful cheat indicators detected within the accessible scan scope."
        };

        return incompleteTelemetry
            ? baseText + " Telemetry coverage was partially restricted (incomplete checks)."
            : baseText;
    }

    private static bool IsRecentWithin10Days(FindingRecord f, DateTimeOffset referenceNow)
    {
        if (f.RuleId.Equals("HIST-USN-DELETION-TRACE", StringComparison.OrdinalIgnoreCase) && !f.ObservedTimestamp.HasValue)
            return true;

        if (!f.ObservedTimestamp.HasValue || f.ObservedTimestamp.Value <= DateTimeOffset.MinValue)
            return false;

        double ageDays = (referenceNow - f.ObservedTimestamp.Value).TotalDays;
        return ageDays <= 10.0 && ageDays >= -0.05;
    }

    private static bool IsInformationalNonCheat(FindingRecord f) =>
        f.Classification == FindingClassification.Informational ||
        f.RuleId is "INFO-RENAMED-MOD" or "MOD-LOOKALIKE-BENIGN-RENAMED" or "FILE-STAGED-ANTICHEAT-PLUGIN" or
            "INFO-CLOUD-SYNC-FOLDERS" or "INFO-PNP-RECENT-DEVICE" or "ALT-ACCOUNT-RECORD";

    private static bool IsBenignUnknownOrNoiseRule(string ruleId) =>
        ruleId.Equals("POLICY-UNLISTED-MOD", StringComparison.OrdinalIgnoreCase) ||
        ruleId.Equals("USB-NONJOURNALED-VOLUME", StringComparison.OrdinalIgnoreCase) ||
        ruleId.Equals("ANTIFORENSIC-SECONDARY-SERVICE-RESTARTED", StringComparison.OrdinalIgnoreCase);

    private static bool IsDirectMinecraftRuntimeCheat(FindingRecord f)
    {
        if (f.RuleId.Equals("PROC-CHEAT-PROCESS-RUNNING", StringComparison.OrdinalIgnoreCase))
            return false;

        bool active = f.EvidenceCategory is EvidenceCategory.Injected or EvidenceCategory.ActiveInScanWindow ||
                      (f.TargetProcessName != null &&
                       f.TargetProcessName.Contains("javaw", StringComparison.OrdinalIgnoreCase) &&
                       f.EvidenceCategory is not EvidenceCategory.Disk and not EvidenceCategory.RunningProcess);

        return active &&
               (f.Classification == FindingClassification.ConfirmedCheatArtifact ||
                f.Severity == Severity.Critical ||
                f.RuleId is "PROC-ACTIVE-EMBEDDED-DLL-INJECTION" or "PROC-OPENGL-RENDER-HOOK" or
                    "PROC-PEB-UNLINKED-DLL" or "PROC-UNBACKED-THREAD" or "PROC-MANUAL-MAPPED-PE" or
                    "PROC-INJECTED-JNI-DLL" or "PROC-ZEROED-PE-HEADER" or
                    "MAC-DYLD-INJECT" or "LINUX-MEMFD-EXEC" or "LINUX-LD-PRELOAD" or
                    "LINUX-DELETED-SO-MAPPED" or "LINUX-DELETED-EXE-RUNNING");
    }

    private static bool IsConfirmedCheatArtifactOrDisallowedMod(FindingRecord f)
    {
        if (f.RuleId is "MOD-PROHIBITED-POLICY" or "FILE-STAGED-CHEAT-JAR" or "FILE-PE-CHEAT-STRINGS" or
            "RECYCLE-BIN-CHEAT-DELETED-VERIFIED" or "MOD-LIBRARY-TAMPER" or "MOD-EMBEDDED-EXECUTABLE" or
            "CHEAT-LOGGZ-HISTORY" or "PERSIST-COM-HIJACK" or "HIST-CRASHDUMP-CHEAT" or "HIST-VHD-CHEAT-MOUNT" or
            "MOD-BEHAVIORAL-COMBAT-CLIENT" or "MOD-ACTIVE-XRAY-RESOURCEPACK")
            return f.Severity >= Severity.High;

        if (f.Classification == FindingClassification.ConfirmedCheatArtifact &&
            f.RuleId is not "REG-DIALOG-MRU-CHEAT" and not "FILE-RECENT-LNK-CHEAT")
            return true;

        if (f.RuleId.StartsWith("CHEAT-", StringComparison.OrdinalIgnoreCase) &&
            !f.RuleId.Equals("PROC-CHEAT-PROCESS-RUNNING", StringComparison.OrdinalIgnoreCase))
            return true;

        return false;
    }

    private static bool IsDisguisedOrCloakedPayload(FindingRecord f) =>
        f.RuleId is "MOD-CONCEALED-IN-MODS" or "MOD-CONCEALED-PAYLOAD" or "FILE-DISGUISED-PAYLOAD" or
            "MOD-DISGUISED-OR-POLYGLOT-ARCHIVE" or "MOD-JAVA-AGENT-ENTRYPOINT" or "MOD-MANIFEST-AGENT" or
            "FILE-HIDDEN-NTFS-ADS" or "FILE-CONCEALED-ATTRIBUTE" or "MOD-PACK-CLOAKED-PAYLOAD" or
            "MOD-RESOURCEPACK-XRAY" or "MOD-SHADERPACK-XRAY" or "MOD-SYMLINK-REDIRECT" or "FILE-TIMESTOMP-ANOMALY" or
            "FILE-NTFS-MFT-TIMESTOMP" or "FILE-UNICODE-SPOOFING" or "FILE-OBSCURE-CACHE-ARTIFACT" or
            "EXEC-PREFETCH-SPOOFED-JAR";

    private static bool IsExecutionOrMacroCheatSignal(FindingRecord f) =>
        f.RuleId.StartsWith("EXEC-", StringComparison.OrdinalIgnoreCase) ||
        f.RuleId.StartsWith("HIST-", StringComparison.OrdinalIgnoreCase) ||
        f.RuleId.StartsWith("MACRO-", StringComparison.OrdinalIgnoreCase) ||
        f.RuleId.StartsWith("MEM-", StringComparison.OrdinalIgnoreCase) ||
        f.RuleId.StartsWith("KERNEL-", StringComparison.OrdinalIgnoreCase) ||
        f.RuleId.StartsWith("SYSMON-", StringComparison.OrdinalIgnoreCase) ||
        f.RuleId.StartsWith("MAC-", StringComparison.OrdinalIgnoreCase) ||
        f.RuleId.StartsWith("LINUX-", StringComparison.OrdinalIgnoreCase) ||
        f.RuleId is "REG-DIALOG-MRU-CHEAT" or "FILE-RECENT-LNK-CHEAT" or "REG-USERASSIST-CHEAT" or "REG-PCA-CHEAT" or
            "REG-RECENTDOCS-CHEAT" or "REG-RUNMRU-CHEAT" or "REG-MUICACHE-CHEAT" or "REG-SHIMCACHE-CHEAT" or
            "REG-ARCHIVE-HISTORY-CHEAT" or "REG-SHELLBAG-CHEAT" or "REG-TYPEDPATHS-CHEAT" or
            "FILE-JUMPLIST-CHEAT" or "BROWSER-CHEAT-DOWNLOAD" or "FILE-SCRIPT-STAGER-OR-CLICKER" or
            "PROC-MACRO-RUNTIME" or "PROC-JVM-CRASHLOG-AGENT" or "LAUNCHER-JVM-AGENT-CONFIG" or
            "PERSIST-SERVICE-DLL-HIJACK" or "PERSIST-APPINIT-DLL" or "PERSIST-WINLOGON-HIJACK" or
            "PERSIST-WMI-CONSUMER" or "PERSIST-SCHEDULED-TASK";

    private static bool IsAntiForensicSignal(FindingRecord f) =>
        (f.RuleId.StartsWith("ANTIFORENSIC-", StringComparison.OrdinalIgnoreCase) &&
         !f.RuleId.Equals("ANTIFORENSIC-SECONDARY-SERVICE-RESTARTED", StringComparison.OrdinalIgnoreCase)) ||
        f.RuleId.Equals("KERNEL-DSE-DISABLED", StringComparison.OrdinalIgnoreCase) ||
        f.RuleId.Equals("HIST-USN-SCOPED-DELETION", StringComparison.OrdinalIgnoreCase) ||
        f.RuleId.Equals("EXEC-SESSION-SELF-DESTRUCT", StringComparison.OrdinalIgnoreCase) ||
        (f.RuleId.Equals("EXEC-PREFETCH-DELETED-TARGET", StringComparison.OrdinalIgnoreCase) && f.Severity >= Severity.High);

    private static bool IsInsideMinecraftDirectory(string? filePath, IReadOnlyList<MinecraftInstallationInfo>? instances)
    {
        if (string.IsNullOrWhiteSpace(filePath)) return false;
        if (instances != null)
        {
            foreach (var inst in instances)
            {
                if (!string.IsNullOrWhiteSpace(inst.RootPath) &&
                    filePath.StartsWith(inst.RootPath, StringComparison.OrdinalIgnoreCase))
                    return true;
                if (!string.IsNullOrWhiteSpace(inst.ModsPath) &&
                    filePath.StartsWith(inst.ModsPath, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }

        return filePath.Contains(@"\.minecraft\", StringComparison.OrdinalIgnoreCase) ||
               filePath.Contains(@"\mods\", StringComparison.OrdinalIgnoreCase);
    }
}
