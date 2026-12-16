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

        int runtimeBucket = 0;
        int artifactBucket = 0;
        int executionBucket = 0;
        int tamperBucket = 0;
        int contextBucket = 0;

        bool hasConfirmedCheat = false;
        bool hasDirectMinecraftRuntime = false;
        bool hasActiveCheatProcess = false;
        bool hasConfirmedCheatArtifactOrProhibitedMod = false;
        bool hasExecutionHistoryHit = false;

        var seenClusters = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var f in findings)
        {
            if (IsInformationalNonCheat(f))
                continue;

            string dedupKey = !string.IsNullOrWhiteSpace(f.EvidenceClusterId)
                ? f.EvidenceClusterId
                : $"{f.RuleId}:{f.FilePath ?? f.FindingTitle}";
            bool firstInCluster = seenClusters.Add(dedupKey);
            int clusterScale = firstInCluster ? 1 : 0; // Avoid inflating identical artifact duplicates across backups

            if (IsDirectMinecraftRuntimeCheat(f))
            {
                hasDirectMinecraftRuntime = true;
                hasConfirmedCheat = true;
                runtimeBucket += firstInCluster ? 48 : 4;
                if (firstInCluster)
                    factors.Add($"+Runtime Minecraft association ({f.RuleId}): {f.FindingTitle}");
            }
            else if (f.RuleId.Equals("PROC-CHEAT-PROCESS-RUNNING", StringComparison.OrdinalIgnoreCase))
            {
                hasActiveCheatProcess = true;
                hasConfirmedCheat = true;
                runtimeBucket += firstInCluster ? 42 : 4;
                if (firstInCluster)
                    factors.Add($"+Known cheat process running: {f.FindingTitle}");
            }
            else if (f.EvidenceCategory is EvidenceCategory.Injected or EvidenceCategory.ActiveInScanWindow or EvidenceCategory.LoadedModule or EvidenceCategory.RunningProcess &&
                     f.Classification is FindingClassification.Suspicious or FindingClassification.StrongIndicator or FindingClassification.ConfirmedCheatArtifact)
            {
                runtimeBucket += firstInCluster ? 16 : 2;
                if (firstInCluster)
                    factors.Add($"+Suspicious runtime observation ({f.RuleId}): {f.FindingTitle}");
            }

            if (IsConfirmedCheatArtifactOrDisallowedMod(f))
            {
                hasConfirmedCheatArtifactOrProhibitedMod = true;
                if (f.Classification == FindingClassification.ConfirmedCheatArtifact)
                    hasConfirmedCheat = true;

                bool inMinecraftDir = IsInsideMinecraftDirectory(f.FilePath, report.MinecraftInstallations);
                int pts = inMinecraftDir
                    ? (f.Classification == FindingClassification.ConfirmedCheatArtifact ? 34 : 26)
                    : (f.Classification == FindingClassification.ConfirmedCheatArtifact ? 24 : 16);

                if (clusterScale == 1)
                {
                    artifactBucket += pts;
                    factors.Add($"+{(inMinecraftDir ? "Active/instance" : "Disk/archive")} artifact ({f.RuleId}): {f.FindingTitle}");
                }
            }
            else if (IsDisguisedOrCloakedPayload(f))
            {
                hasConfirmedCheatArtifactOrProhibitedMod = f.Severity >= Severity.High || hasConfirmedCheatArtifactOrProhibitedMod;
                if (clusterScale == 1)
                {
                    int pts = f.Severity >= Severity.High ? 22 : 12;
                    artifactBucket += pts;
                    factors.Add($"+Cloaked or disguised payload ({f.RuleId}): {f.FindingTitle}");
                }
            }
            else if (IsExecutionOrMacroCheatSignal(f))
            {
                hasExecutionHistoryHit = true;
                if (clusterScale == 1)
                {
                    int pts = f.Severity >= Severity.High ? 20 : 12;
                    executionBucket += pts;
                    factors.Add($"+Execution/automation indicator ({f.RuleId}): {f.FindingTitle}");
                }
            }
            else if (IsAntiForensicSignal(f))
            {
                if (clusterScale == 1)
                {
                    int pts = f.Severity >= Severity.High ? 12 : 6;
                    tamperBucket += pts;
                    factors.Add($"+Telemetry/anti-forensic anomaly ({f.RuleId}): {f.FindingTitle}");
                }
            }
            else if (f.Severity >= Severity.Low && f.Classification != FindingClassification.Informational)
            {
                if (clusterScale == 1 && !IsBenignUnknownOrNoiseRule(f.RuleId))
                {
                    int pts = f.Severity >= Severity.Medium ? 7 : 3;
                    contextBucket += pts;
                    if (factors.Count < 8)
                        factors.Add($"+Contextual review signal ({f.RuleId}): {f.FindingTitle}");
                }
            }
        }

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
        artifactBucket = Math.Min(36, artifactBucket);
        executionBucket = Math.Min(24, executionBucket);
        tamperBucket = Math.Min(20, tamperBucket);
        contextBucket = Math.Min(14, contextBucket);

        int rawScore = runtimeBucket + artifactBucket + executionBucket + tamperBucket + contextBucket;

        // Strict forensic calibration ceilings to prevent uncorroborated overstatement
        if (!hasDirectMinecraftRuntime && !hasActiveCheatProcess && !hasConfirmedCheatArtifactOrProhibitedMod && !hasExecutionHistoryHit)
        {
            // Only anti-forensic / browser / minor NeedsReview items
            rawScore = Math.Min(rawScore, 42);
        }
        else if (!hasDirectMinecraftRuntime && !hasActiveCheatProcess)
        {
            // Disk, mod folder, or historical evidence without active Minecraft process association
            int diskCeiling = hasConfirmedCheat || prohibitedModsCount > 0 ? 68 : 48;
            rawScore = Math.Min(rawScore, diskCeiling);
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
            hasConfirmedCheatArtifactOrProhibitedMod, hasExecutionHistoryHit, hasUnavailableRequiredTelemetry);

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
        bool hasExec,
        bool incompleteTelemetry)
    {
        string baseText = (hasDirectMcRuntime, hasCheatProcess, hasArtifactOrMod, hasExec) switch
        {
            (true, _, _, _) =>
                $"{score}% ({band}): Direct runtime or active session association with prohibited software was observed on Minecraft.",
            (false, true, _, _) =>
                $"{score}% ({band}): A known cheat/macro process was active on the system alongside scan telemetry.",
            (false, false, true, true) =>
                $"{score}% ({band}): Prohibited artifacts are corroborated by historical execution evidence, though active in-game use is unconfirmed.",
            (false, false, true, false) =>
                $"{score}% ({band}): Prohibited mod or cheat artifact was found on disk; no active runtime injection was observed during scan.",
            (false, false, false, true) =>
                $"{score}% ({band}): Historical execution or automation script indicators require staff verification.",
            _ => score >= 15
                ? $"{score}% ({band}): Contextual anomalies or anti-forensic changes detected without confirmed cheat binaries."
                : $"{score}% ({band}): No meaningful cheat indicators detected within the accessible scan scope."
        };

        return incompleteTelemetry
            ? baseText + " Telemetry coverage was partially restricted (incomplete checks)."
            : baseText;
    }

    private static bool IsInformationalNonCheat(FindingRecord f) =>
        f.Classification == FindingClassification.Informational ||
        f.RuleId is "INFO-RENAMED-MOD" or "MOD-LOOKALIKE-BENIGN-RENAMED" or "FILE-STAGED-ANTICHEAT-PLUGIN";

    private static bool IsBenignUnknownOrNoiseRule(string ruleId) =>
        ruleId.Equals("POLICY-UNLISTED-MOD", StringComparison.OrdinalIgnoreCase);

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
                f.RuleId is "PROC-OPENGL-RENDER-HOOK" or "PROC-PEB-UNLINKED-DLL" or "PROC-UNBACKED-THREAD" or "PROC-MANUAL-MAPPED-PE" or "PROC-INJECTED-JNI-DLL");
    }

    private static bool IsConfirmedCheatArtifactOrDisallowedMod(FindingRecord f)
    {
        if (f.RuleId is "MOD-PROHIBITED-POLICY" or "FILE-STAGED-CHEAT-JAR" or "FILE-PE-CHEAT-STRINGS" or
            "RECYCLE-BIN-CHEAT-DELETED-VERIFIED" or "MOD-LIBRARY-TAMPER")
            return true;

        if (f.Classification == FindingClassification.ConfirmedCheatArtifact)
            return true;

        if (f.RuleId.StartsWith("CHEAT-", StringComparison.OrdinalIgnoreCase) &&
            !f.RuleId.Equals("PROC-CHEAT-PROCESS-RUNNING", StringComparison.OrdinalIgnoreCase))
            return true;

        return false;
    }

    private static bool IsDisguisedOrCloakedPayload(FindingRecord f) =>
        f.RuleId is "MOD-CONCEALED-IN-MODS" or "MOD-CONCEALED-PAYLOAD" or "FILE-DISGUISED-PAYLOAD" or
            "FILE-HIDDEN-NTFS-ADS" or "FILE-CONCEALED-ATTRIBUTE" or "MOD-PACK-CLOAKED-PAYLOAD" or
            "MOD-RESOURCEPACK-XRAY" or "MOD-SHADERPACK-XRAY";

    private static bool IsExecutionOrMacroCheatSignal(FindingRecord f) =>
        f.RuleId.StartsWith("EXEC-", StringComparison.OrdinalIgnoreCase) ||
        f.RuleId.StartsWith("HIST-", StringComparison.OrdinalIgnoreCase) ||
        f.RuleId.StartsWith("MACRO-", StringComparison.OrdinalIgnoreCase) ||
        f.RuleId is "FILE-SCRIPT-STAGER-OR-CLICKER" or "PROC-MACRO-RUNTIME" or "PROC-JVM-CRASHLOG-AGENT";

    private static bool IsAntiForensicSignal(FindingRecord f) =>
        f.RuleId.StartsWith("ANTIFORENSIC-", StringComparison.OrdinalIgnoreCase);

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
