using System;
using System.Collections.Generic;
using System.Linq;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Correlation;

public sealed record CheatingLikelihoodResult(
    int ScorePercent,
    string Band,
    string Summary,
    IReadOnlyList<string> Factors,
    int ActiveSessionRiskPercent = 0,
    int HistoricalExternalRiskPercent = 0,
    IReadOnlyList<string>? ScoreBreakdown = null);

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
        var scoreBreakdown = new List<string>();

        int runtimeBucket = 0;
        int artifactBucket = 0;
        int executionBucket = 0;
        int tamperBucket = 0;
        int contextBucket = 0;

        bool hasConfirmedCheat = false;
        bool hasDirectMinecraftRuntime = false;
        bool hasActiveCheatProcess = false;
        bool hasVerifiedProofInMc = false;
        bool hasVerifiedProofHistorical = false;
        bool hasVerifiedRecentProof = false;
        bool hasConfirmedCheatArtifactOrProhibitedMod = false;
        bool hasConfirmedCheatBytecodeInMc = false;
        bool hasHistoricalCheatLogInMc = false;
        bool hasRecentHistoricalLeadWithin7d = false;
        bool hasRecentCheatWithin10Days = false;
        bool hasExecutionHistoryHit = false;
        int corroboratingVerifiedSignals = 0;
        int corroboratingLeadSignals = 0;
        DateTimeOffset referenceNow = report.ScanStartedAt != default ? report.ScanStartedAt : DateTimeOffset.UtcNow;
        DateTimeOffset? javawStartUtc = report.RunningProcesses
            .Where(p => p.ProcessName.StartsWith("java", StringComparison.OrdinalIgnoreCase) && p.StartTime.HasValue)
            .Select(p => (DateTimeOffset?)p.StartTime!.Value.ToUniversalTime())
            .OrderByDescending(t => t)
            .FirstOrDefault();

        var seenClusters = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var f in findings)
        {
            if (IsInformationalNonCheat(f))
                continue;

            bool isWindowsOldLeftover = f.FindingTitle.StartsWith("[Windows.old]", StringComparison.OrdinalIgnoreCase) ||
                                      (f.FilePath?.Contains(@"\windows.old\", StringComparison.OrdinalIgnoreCase) ?? false);
            if (isWindowsOldLeftover)
            {
                if (seenClusters.Add($"WINOLD:{f.RuleId}:{f.FilePath ?? f.FindingTitle}"))
                {
                    executionBucket += 6;
                    primaryFactors.Add($"+[Previous OS Install: Windows.old] {f.RuleId}: {f.FindingTitle}");
                    scoreBreakdown.Add($"+6 pts [Windows.old Leftover] {f.RuleId}: {f.FindingTitle}");
                }
                continue;
            }

            EvidenceTierClassifier.ApplyTierAndRecency(f, referenceNow, javawStartUtc);
            double recencyMult = EvidenceTierClassifier.GetRecencyMultiplier(f.RecencyBucket);
            bool isRecent7dOrActive = f.RecencyBucket is RecencyBucket.ActiveSession or RecencyBucket.Under24Hours or RecencyBucket.Under7Days;
            bool isOver30d = f.RecencyBucket == RecencyBucket.Over30Days;

            string dedupKey = !string.IsNullOrWhiteSpace(f.EvidenceClusterId)
                ? f.EvidenceClusterId
                : $"{f.RuleId}:{f.FilePath ?? f.FindingTitle}";
            bool firstInCluster = seenClusters.Add(dedupKey);

            if (IsDirectMinecraftRuntimeCheat(f))
            {
                hasDirectMinecraftRuntime = true;
                hasConfirmedCheat = true;
                hasVerifiedRecentProof = true;
                runtimeBucket += firstInCluster ? 48 : 4;
                if (firstInCluster)
                {
                    corroboratingVerifiedSignals++;
                    primaryFactors.Add($"+[Verified Proof] Live Minecraft runtime ({f.RuleId}): {f.FindingTitle}");
                    scoreBreakdown.Add($"+{(firstInCluster ? 48 : 4)} pts [Active/Runtime] {f.RuleId}: {f.FindingTitle}");
                }
            }
            else if (f.RuleId.Equals("PROC-CHEAT-PROCESS-RUNNING", StringComparison.OrdinalIgnoreCase))
            {
                hasActiveCheatProcess = true;
                hasConfirmedCheat = true;
                hasVerifiedRecentProof = true;
                runtimeBucket += firstInCluster ? 42 : 4;
                if (firstInCluster)
                {
                    corroboratingVerifiedSignals++;
                    primaryFactors.Add($"+[Verified Proof] Known cheat process running: {f.FindingTitle}");
                }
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
                bool isVerifiedTier = f.EvidenceTier == EvidenceTier.VerifiedProof;
                if (isVerifiedTier && f.Classification == FindingClassification.ConfirmedCheatArtifact)
                    hasConfirmedCheat = true;

                bool inMinecraftDir = IsInsideMinecraftDirectory(f.FilePath, report.MinecraftInstallations);
                bool isHistoricalLogArchive = f.RuleId.Equals("CHEAT-LOGGZ-HISTORY", StringComparison.OrdinalIgnoreCase);
                bool isRecoveredProof = f.RuleId is "RECOVERED-VSS-CHEAT" or "RECOVERED-MFT-CHEAT" or "HIST-AMCACHE-SHA1-VERIFIED" or "HIST-CI-HASH-MATCH";
                bool isConfirmedBytecodeOrPayload =
                    f.RuleId is "CHEAT-BYTECODE-CLASS" or "RECYCLE-BIN-CHEAT-DELETED-VERIFIED" or
                        "MOD-SINGLE-FEATURE-REACH" or "MOD-SINGLE-FEATURE-TIMER-SPEED" or
                        "MOD-SINGLE-FEATURE-ESP" or "MOD-SINGLE-FEATURE-AUTOCLICKER" ||
                    (f.RuleId.Equals("MOD-EMBEDDED-EXECUTABLE", StringComparison.OrdinalIgnoreCase) &&
                     (f.Severity >= Severity.Critical || f.Classification == FindingClassification.ConfirmedCheatArtifact)) ||
                    isRecoveredProof ||
                    (f.RuleId.Equals("MOD-CONCEALED-IN-MODS", StringComparison.OrdinalIgnoreCase) && f.Severity >= Severity.High);

                if (inMinecraftDir && isHistoricalLogArchive && f.Severity >= Severity.High && !isOver30d)
                {
                    hasHistoricalCheatLogInMc = true;
                    hasVerifiedProofHistorical = true;
                    if (isRecent7dOrActive) hasVerifiedRecentProof = true;
                }
                else if (isVerifiedTier && (inMinecraftDir || isRecoveredProof) && isConfirmedBytecodeOrPayload)
                {
                    hasConfirmedCheatBytecodeInMc = true;
                    hasVerifiedProofInMc = true;
                    if (isRecent7dOrActive || f.RecencyBucket == RecencyBucket.Unknown)
                        hasVerifiedRecentProof = true;
                }
                else if (isVerifiedTier)
                {
                    hasVerifiedProofHistorical = true;
                    if (isRecent7dOrActive) hasVerifiedRecentProof = true;
                }

                if (isRecent7dOrActive && f.Severity >= Severity.High)
                {
                    hasRecentCheatWithin10Days = true;
                }

                if (firstInCluster)
                {
                    int basePts = inMinecraftDir || isRecoveredProof
                        ? (isConfirmedBytecodeOrPayload ? 64 : (isHistoricalLogArchive ? 56 : (f.Classification == FindingClassification.ConfirmedCheatArtifact ? 36 : 26)))
                        : (isConfirmedBytecodeOrPayload ? 42 : (f.Classification == FindingClassification.ConfirmedCheatArtifact ? 24 : 16));
                    // Disk-present active files/mods don't decay just because mtime is old or unset
                    double effMult = ((inMinecraftDir && isConfirmedBytecodeOrPayload && !isHistoricalLogArchive) ||
                                      (f.EvidenceCategory == EvidenceCategory.Disk && f.RecencyBucket == RecencyBucket.Unknown))
                        ? 1.0
                        : recencyMult;
                    artifactBucket += (int)Math.Round(basePts * effMult);
                    if (isVerifiedTier) corroboratingVerifiedSignals++; else corroboratingLeadSignals++;
                    string ageLabel = EvidenceTierClassifier.FormatBucketLabel(f.RecencyBucket);
                    string tierTag = isVerifiedTier ? "Verified Proof" : "Historical Lead";
                    primaryFactors.Add($"+[{tierTag}, {ageLabel}] {f.RuleId}: {f.FindingTitle}");
                    scoreBreakdown.Add($"+{(int)Math.Round(basePts * effMult)} pts [{(inMinecraftDir ? "Instance" : "External")}, {tierTag}, {ageLabel}] {f.RuleId}: {f.FindingTitle}");
                }
            }
            else if (IsDisguisedOrCloakedPayload(f))
            {
                hasConfirmedCheatArtifactOrProhibitedMod = f.Severity >= Severity.High || hasConfirmedCheatArtifactOrProhibitedMod;
                if (firstInCluster)
                {
                    int pts = f.Severity >= Severity.Critical ? 24 : (f.Severity >= Severity.High ? 18 : 12);
                    artifactBucket += (int)Math.Round(pts * Math.Max(0.45, recencyMult));
                    corroboratingLeadSignals++;
                    primaryFactors.Add($"+Cloaked/disguised payload ({f.RuleId}): {f.FindingTitle}");
                }
            }
            else if (!IsAntiForensicSignal(f) && IsExecutionOrMacroCheatSignal(f))
            {
                hasExecutionHistoryHit = true;
                bool isFilenameOnlyLead = f.EvidenceTier == EvidenceTier.UnverifiedHistoricalLead;
                if (isFilenameOnlyLead && isRecent7dOrActive && f.Severity >= Severity.High)
                {
                    hasRecentHistoricalLeadWithin7d = true;
                }
                if (!isFilenameOnlyLead && isRecent7dOrActive && f.Severity >= Severity.High)
                {
                    hasRecentCheatWithin10Days = true;
                    hasVerifiedRecentProof = true;
                }

                if (firstInCluster)
                {
                    int basePts = isFilenameOnlyLead
                        ? (f.Severity >= Severity.Critical ? 18 : (f.Severity >= Severity.High ? 14 : 8))
                        : (f.Severity >= Severity.Critical ? 38 : (f.Severity >= Severity.High ? 28 : 14));
                    int scaledPts = Math.Max(1, (int)Math.Round(basePts * recencyMult));
                    executionBucket += scaledPts;
                    if (f.EvidenceTier == EvidenceTier.VerifiedProof) corroboratingVerifiedSignals++;
                    else corroboratingLeadSignals++;
                    string ageLabel = EvidenceTierClassifier.FormatBucketLabel(f.RecencyBucket);
                    string tierTag = isFilenameOnlyLead ? "Filename Lead" : EvidenceTierClassifier.FormatTierLabel(f.EvidenceTier);
                    primaryFactors.Add($"+[{tierTag}, {ageLabel}] {f.RuleId}: {f.FindingTitle}");
                    scoreBreakdown.Add($"+{scaledPts} pts [History/External, {tierTag}, {ageLabel}] {f.RuleId}: {f.FindingTitle}");
                }
            }
            else if (IsAntiForensicSignal(f))
            {
                if (firstInCluster)
                {
                    int basePts = f.RuleId.Equals("KERNEL-DSE-DISABLED", StringComparison.OrdinalIgnoreCase)
                        ? 20
                        : (f.RuleId is "HIST-USN-SECURE-WIPE" or "HIST-USN-JOURNAL-RESET" or "EXEC-SESSION-SELF-DESTRUCT" ? 18 : (f.Severity >= Severity.High ? 12 : 6));
                    double effTamperMult = f.RecencyBucket == RecencyBucket.Unknown ? 1.0 : Math.Max(0.35, recencyMult);
                    tamperBucket += Math.Max(1, (int)Math.Round(basePts * effTamperMult));
                    primaryFactors.Add($"+[Anti-Forensic, {EvidenceTierClassifier.FormatBucketLabel(f.RecencyBucket)}] {f.RuleId}: {f.FindingTitle}");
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
            hasVerifiedProofInMc = true;
            artifactBucket += 26;
            factors.Add($"+{prohibitedModsCount} prohibited mod(s) installed in profile(s)");
        }

        runtimeBucket = Math.Min(58, runtimeBucket);
        artifactBucket = Math.Min(hasConfirmedCheatBytecodeInMc || hasHistoricalCheatLogInMc ? 82 : 36, artifactBucket);
        executionBucket = Math.Min(hasVerifiedRecentProof ? 64 : (hasRecentHistoricalLeadWithin7d ? 36 : 22), executionBucket);
        tamperBucket = Math.Min(26, tamperBucket);
        contextBucket = Math.Min(14, contextBucket);

        int rawScore = runtimeBucket + artifactBucket + executionBucket + tamperBucket + contextBucket;

        bool hasCorroboratedDeletedOrRecentCheat = hasVerifiedRecentProof || hasRecentCheatWithin10Days;
        bool hasAnyVerifiedProof = hasDirectMinecraftRuntime || hasActiveCheatProcess || hasConfirmedCheatBytecodeInMc ||
                                   hasHistoricalCheatLogInMc || hasVerifiedProofInMc || hasVerifiedProofHistorical || hasVerifiedRecentProof;
        bool hasHighConfidenceAntiForensic = tamperBucket >= 18 ||
            findings.Any(f => !IsInformationalNonCheat(f) && IsAntiForensicSignal(f) && f.Severity >= Severity.High);

        // Also record exact bucket subtotals if scoreBreakdown is sparse
        if (scoreBreakdown.Count == 0 && rawScore > 0)
        {
            if (runtimeBucket > 0) scoreBreakdown.Add($"+{runtimeBucket} pts [Active Runtime]");
            if (artifactBucket > 0) scoreBreakdown.Add($"+{artifactBucket} pts [Artifacts/Mods]");
            if (executionBucket > 0) scoreBreakdown.Add($"+{executionBucket} pts [Execution/History]");
            if (tamperBucket > 0) scoreBreakdown.Add($"+{tamperBucket} pts [Anti-Forensic]");
            if (contextBucket > 0) scoreBreakdown.Add($"+{contextBucket} pts [Contextual Review]");
        }

        // Strict v5.0.0 corroboration-based scoring:
        // - Uncorroborated weak/circumstantial signals (filename-only MRU/LNK/USN/Prefetch/ShimCache,
        //   unverified clean-bytecode mods, deleted non-MC temp EXEs, audit tools) are HARD-CAPPED at 29% (<30%).
        // - Only Verified Proof (hash/bytecode/JVM/Metaspace/session log/active injection) or high-confidence
        //   anti-forensic tampering on MC/OS telemetry pushes above Medium.
        if (!hasDirectMinecraftRuntime && !hasActiveCheatProcess && !hasConfirmedCheatArtifactOrProhibitedMod && !hasExecutionHistoryHit)
        {
            rawScore = hasHighConfidenceAntiForensic ? Math.Min(rawScore, 42) : Math.Min(rawScore, 29);
        }
        else if (!hasDirectMinecraftRuntime && !hasActiveCheatProcess)
        {
            if (hasConfirmedCheatBytecodeInMc)
            {
                int minFloor = corroboratingVerifiedSignals >= 2 ? 95 : 91;
                rawScore = Math.Clamp(rawScore, minFloor, 98);
            }
            else if (hasHistoricalCheatLogInMc)
            {
                int minFloor = corroboratingVerifiedSignals >= 2 ? 90 : 82;
                rawScore = Math.Clamp(rawScore, minFloor, 96);
            }
            else if (hasCorroboratedDeletedOrRecentCheat && hasAnyVerifiedProof)
            {
                int minFloor = corroboratingVerifiedSignals >= 2 ? 84 : 76;
                rawScore = Math.Clamp(rawScore, minFloor, 93);
            }
            else if (!hasAnyVerifiedProof)
            {
                // Hard <30% cap on uncorroborated circumstantial/filename-only evidence (never High/Very High)
                rawScore = hasHighConfidenceAntiForensic ? Math.Min(rawScore, 45) : Math.Min(rawScore, 29);
            }
            else
            {
                // Older (>30d) verified proof outside active MC dir
                int diskCeiling = hasConfirmedCheat || prohibitedModsCount > 0 ? 68 : 48;
                rawScore = Math.Min(rawScore, diskCeiling);
            }
        }
        else if (hasDirectMinecraftRuntime || report.Verdict.OverallAssessment == InvestigationVerdict.StrongEvidenceMinecraft)
        {
            int runtimeFloor = hasDirectMinecraftRuntime && hasConfirmedCheat ? 90 : (hasDirectMinecraftRuntime ? 84 : 78);
            rawScore = Math.Max(rawScore, runtimeFloor);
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
            hasCorroboratedDeletedOrRecentCheat, hasAnyVerifiedProof, hasExecutionHistoryHit, hasUnavailableRequiredTelemetry);

        if (hasUnavailableRequiredTelemetry)
        {
            factors.Add("Caveat: Required collectors had limited access; restricted telemetry prevents ruling out hidden activity.");
        }

        if (factors.Count == 0)
        {
            factors.Add("No suspicious indicators or cheat artifacts matched inside inspected scope.");
        }

        int activeRiskPct = Math.Clamp(runtimeBucket + (hasConfirmedCheatBytecodeInMc ? Math.Min(artifactBucket, 60) : 0), 0, 99);
        int histExternalPct = Math.Clamp(executionBucket + tamperBucket + contextBucket + (hasConfirmedCheatBytecodeInMc ? 0 : artifactBucket), 0, 99);
        if (!hasAnyVerifiedProof && !hasHighConfidenceAntiForensic)
        {
            activeRiskPct = Math.Min(activeRiskPct, 29);
            histExternalPct = Math.Min(histExternalPct, 29);
        }

        return new CheatingLikelihoodResult(
            finalScore,
            band,
            summary,
            factors.Take(8).ToList(),
            activeRiskPct,
            histExternalPct,
            scoreBreakdown.Take(12).ToList());
    }

    private static string BuildSummary(
        int score,
        string band,
        bool hasDirectMcRuntime,
        bool hasCheatProcess,
        bool hasArtifactOrMod,
        bool hasConfirmedCheatBytecodeInMc,
        bool hasHistoricalCheatLogInMc,
        bool hasRecentVerifiedProof,
        bool hasAnyVerifiedProof,
        bool hasExec,
        bool incompleteTelemetry)
    {
        string baseText = (hasDirectMcRuntime, hasCheatProcess, hasConfirmedCheatBytecodeInMc, hasHistoricalCheatLogInMc, hasRecentVerifiedProof, hasAnyVerifiedProof, hasArtifactOrMod, hasExec) switch
        {
            (true, _, _, _, _, _, _, _) =>
                $"{score}% ({band}): Verified live runtime or Metaspace/memory association with prohibited software was observed on Minecraft.",
            (false, true, _, _, _, _, _, _) =>
                $"{score}% ({band}): A known cheat/macro process was active on the system alongside scan telemetry.",
            (false, false, true, _, _, _, _, true) =>
                $"{score}% ({band}): Verified cheat bytecode/payload (on disk or recovered from VSS/MFT) with corroborating history (not running during scan).",
            (false, false, true, _, _, _, _, false) =>
                $"{score}% ({band}): Verified cheat bytecode/payload found inside an active Minecraft profile or recovered from VSS/MFT (no active game process during scan).",
            (false, false, false, true, _, _, _, true) =>
                $"{score}% ({band}): Recent Minecraft .log.gz archive recorded cheat injection/class references with corroborating traces.",
            (false, false, false, true, _, _, _, false) =>
                $"{score}% ({band}): Recent Minecraft .log.gz archive recorded cheat injection/class references from a prior session.",
            (false, false, false, false, true, true, _, _) =>
                $"{score}% ({band}): Recent verified proof (Amcache SHA-1, Defender/CI hash, or SRUM/content trace) corroborated cheat activity.",
            (false, false, false, false, _, false, _, true) =>
                $"{score}% ({band}): Filename/metadata-only historical leads found without surviving file content or hash; staff review required (cannot rule out renamed benign files).",
            (false, false, false, false, false, true, true, true) =>
                $"{score}% ({band}): Older verified artifact corroborated by historical execution evidence; active session use is unconfirmed.",
            (false, false, false, false, false, true, true, false) =>
                $"{score}% ({band}): Verified prohibited artifact found on disk; no active runtime injection observed during scan.",
            (false, false, false, false, false, _, false, true) =>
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
                    "PROC-METASPACE-ORPHAN-CLASS" or "PROC-COW-TEXT-PATCH" or "PROC-HANDLE-STRIPPING" or
                    "MAC-DYLD-INJECT" or "LINUX-MEMFD-EXEC" or "LINUX-LD-PRELOAD" or
                    "LINUX-DELETED-SO-MAPPED" or "LINUX-DELETED-EXE-RUNNING");
    }

    private static bool IsConfirmedCheatArtifactOrDisallowedMod(FindingRecord f)
    {
        if (f.RuleId.Equals("MOD-EMBEDDED-EXECUTABLE", StringComparison.OrdinalIgnoreCase))
            return f.Severity >= Severity.Critical || f.Classification == FindingClassification.ConfirmedCheatArtifact;

        if (f.RuleId is "MOD-PROHIBITED-POLICY" or "FILE-STAGED-CHEAT-JAR" or "FILE-PE-CHEAT-STRINGS" or
            "RECYCLE-BIN-CHEAT-DELETED-VERIFIED" or "MOD-LIBRARY-TAMPER" or
            "CHEAT-LOGGZ-HISTORY" or "CHEAT-LOG-LATEST-MATCH" or "PERSIST-COM-HIJACK" or "HIST-CRASHDUMP-CHEAT" or "HIST-VHD-CHEAT-MOUNT" or
            "MOD-BEHAVIORAL-COMBAT-CLIENT" or "MOD-SINGLE-FEATURE-REACH" or "MOD-SINGLE-FEATURE-TIMER-SPEED" or
            "MOD-SINGLE-FEATURE-ESP" or "MOD-SINGLE-FEATURE-AUTOCLICKER" or
            "MOD-ACTIVE-XRAY-RESOURCEPACK" or "RECOVERED-VSS-CHEAT" or "RECOVERED-MFT-CHEAT" or
            "HIST-AMCACHE-SHA1-VERIFIED" or "HIST-CI-HASH-MATCH")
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
            "MOD-REFLECTION-OBFUSCATED" or "MOD-HIGH-ENTROPY-PADDING" or "MOD-LOOKALIKE-PACKAGE" or "MOD-DUAL-ENTRYPOINT" or
            "FILE-HIDDEN-NTFS-ADS" or "FILE-CONCEALED-ATTRIBUTE" or "MOD-PACK-CLOAKED-PAYLOAD" or
            "MOD-RESOURCEPACK-XRAY" or "MOD-SHADERPACK-XRAY" or "MOD-SYMLINK-REDIRECT" or "FILE-TIMESTOMP-ANOMALY" or
            "FILE-NTFS-MFT-TIMESTOMP" or "FILE-UNICODE-SPOOFING" or "FILE-OBSCURE-CACHE-ARTIFACT" or
            "EXEC-PREFETCH-SPOOFED-JAR";

    private static bool IsExecutionOrMacroCheatSignal(FindingRecord f) =>
        (f.RuleId.StartsWith("EXEC-", StringComparison.OrdinalIgnoreCase) &&
         !f.RuleId.Equals("EXEC-ANTIFORENSIC-TOOL-RUN", StringComparison.OrdinalIgnoreCase)) ||
        (f.RuleId.StartsWith("HIST-", StringComparison.OrdinalIgnoreCase) &&
         !f.RuleId.Equals("HIST-SEARCHINDEX-HIT", StringComparison.OrdinalIgnoreCase) &&
         !f.RuleId.Equals("HIST-WER-FAULT-MODULE", StringComparison.OrdinalIgnoreCase) &&
         !f.RuleId.Equals("HIST-ACTIVITY-TIMELINE", StringComparison.OrdinalIgnoreCase)) ||
        (f.RuleId.StartsWith("MACRO-", StringComparison.OrdinalIgnoreCase) &&
         !f.RuleId.Equals("MACRO-PERIPHERAL-CONFIG", StringComparison.OrdinalIgnoreCase)) ||
        f.RuleId.StartsWith("MEM-", StringComparison.OrdinalIgnoreCase) ||
        (f.RuleId.StartsWith("KERNEL-", StringComparison.OrdinalIgnoreCase) &&
         !f.RuleId.Equals("KERNEL-SECUREBOOT-DISABLED", StringComparison.OrdinalIgnoreCase) &&
         !f.RuleId.Equals("KERNEL-MEASUREDBOOT-ANOMALY", StringComparison.OrdinalIgnoreCase)) ||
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
        f.RuleId is "HIST-USN-SCOPED-DELETION" or "HIST-USN-SECURE-WIPE" or "HIST-USN-JOURNAL-RESET" or
            "HIST-SHIMCACHE-TAMPER" or "HIST-LOGGZ-GAP" or "HIST-CMDLINE-WIPE" or
            "EXEC-SESSION-SELF-DESTRUCT" or "EXEC-ANTIFORENSIC-TOOL-RUN" ||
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
