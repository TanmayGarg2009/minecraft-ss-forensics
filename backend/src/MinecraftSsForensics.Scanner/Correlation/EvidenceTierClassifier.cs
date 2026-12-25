using System;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Correlation;

/// <summary>
/// Strictly separates Verified Proof (content/hash/bytecode/VSS/MFT/Amcache SHA-1/runtime memory)
/// from Unverified Historical Leads (filename/metadata-only traces) and Anti-Forensic Anomalies,
/// and assigns scan-anchored RecencyBucket values.
/// </summary>
public static class EvidenceTierClassifier
{
    public static void ApplyTierAndRecency(FindingRecord finding, DateTimeOffset referenceNowUtc, DateTimeOffset? javawStartUtc = null)
    {
        if (finding == null) return;

        finding.RecencyBucket = ComputeRecencyBucket(finding, referenceNowUtc, javawStartUtc);

        if (!finding.EvidenceTierExplicitlySet)
        {
            var (tier, basis) = ClassifyDefault(finding);
            finding.EvidenceTier = tier;
            if (string.IsNullOrWhiteSpace(finding.EvidenceBasis))
                finding.EvidenceBasis = basis;
        }
        else if (string.IsNullOrWhiteSpace(finding.EvidenceBasis))
        {
            finding.EvidenceBasis = DefaultBasisFor(finding.EvidenceTier);
        }
    }

    public static RecencyBucket ComputeRecencyBucket(FindingRecord f, DateTimeOffset referenceNowUtc, DateTimeOffset? javawStartUtc = null)
    {
        if (f.IsInScanWindow ||
            f.EvidenceCategory is EvidenceCategory.ActiveInScanWindow or EvidenceCategory.Injected)
        {
            return RecencyBucket.ActiveSession;
        }

        if (!f.ObservedTimestamp.HasValue || f.ObservedTimestamp.Value <= DateTimeOffset.MinValue)
            return RecencyBucket.Unknown;

        var ts = f.ObservedTimestamp.Value.ToUniversalTime();
        if (javawStartUtc.HasValue && ts >= javawStartUtc.Value.ToUniversalTime().AddMinutes(-5))
            return RecencyBucket.ActiveSession;

        double ageHours = (referenceNowUtc.ToUniversalTime() - ts).TotalHours;
        if (ageHours < -1.0) return RecencyBucket.Unknown;
        if (ageHours <= 24.0) return RecencyBucket.Under24Hours;
        if (ageHours <= 24.0 * 7.0) return RecencyBucket.Under7Days;
        if (ageHours <= 24.0 * 30.0) return RecencyBucket.Under30Days;
        return RecencyBucket.Over30Days;
    }

    public static (EvidenceTier Tier, string Basis) ClassifyDefault(FindingRecord f)
    {
        string rule = f.RuleId ?? string.Empty;

        // 1. Live runtime / bytecode / hash / recovered bytes / verified kernel telemetry
        if (rule is "CHEAT-BYTECODE-CLASS" or "PROC-ACTIVE-EMBEDDED-DLL-INJECTION" or
                "PROC-METASPACE-ORPHAN-CLASS" or "PROC-COW-TEXT-PATCH" or
                "PROC-HANDLE-STRIPPING" or "PROC-MANUAL-MAPPED-PE" or "PROC-ZEROED-PE-HEADER" or
                "PROC-PEB-UNLINKED-DLL" or "PROC-UNBACKED-THREAD" or "PROC-INJECTED-JNI-DLL" or
                "PROC-OPENGL-RENDER-HOOK" or "RECOVERED-VSS-CHEAT" or "RECOVERED-MFT-CHEAT" or
                "MOD-EMBEDDED-EXECUTABLE" or "MOD-BEHAVIORAL-COMBAT-CLIENT" or
                "MOD-SINGLE-FEATURE-REACH" or "MOD-SINGLE-FEATURE-TIMER-SPEED" or
                "MOD-SINGLE-FEATURE-ESP" or "MOD-SINGLE-FEATURE-AUTOCLICKER" or
                "MOD-ACTIVE-XRAY-RESOURCEPACK" or "HIST-AMCACHE-SHA1-VERIFIED" or
                "HIST-DEFENDER-EVENT-DETECTION" or "HIST-CI-HASH-MATCH" or
                "KERNEL-CODEINTEGRITY-DRIVER-BLOCK" or "KERNEL-CODEINTEGRITY-POLICY-BLOCK" or
                "MAC-DYLD-INJECT" or "LINUX-MEMFD-EXEC" or "LINUX-LD-PRELOAD" or
                "LINUX-DELETED-SO-MAPPED" or "LINUX-DELETED-EXE-RUNNING" or
                "RECYCLE-BIN-CHEAT-DELETED-VERIFIED" ||
            (!string.IsNullOrWhiteSpace(f.FileSha256) &&
             f.DetectionMethod is DetectionMethod.HashMatch or DetectionMethod.BytecodeStructure or DetectionMethod.ExactSignature &&
             f.Classification == FindingClassification.ConfirmedCheatArtifact))
        {
            return (EvidenceTier.VerifiedProof,
                "Verified Proof — backed by file content, bytecode/Mixin structure, cryptographic hash, recovered bytes, or live javaw.exe memory.");
        }

        // Rotated .log.gz cheat class references are content inside real Minecraft session logs (higher than filename-only)
        if (rule is "CHEAT-LOGGZ-HISTORY" or "HIST-CRASHDUMP-CHEAT")
        {
            return (EvidenceTier.VerifiedProof,
                "Verified Proof — direct session log or crash-dump content recorded runtime class or module references.");
        }

        // 2. Anti-forensic tampering & secure-wipe indicators
        if (rule.StartsWith("ANTIFORENSIC-", StringComparison.OrdinalIgnoreCase) ||
            rule.StartsWith("KERNEL-", StringComparison.OrdinalIgnoreCase) ||
            rule is "HIST-USN-SECURE-WIPE" or "HIST-USN-JOURNAL-RESET" or
                "HIST-USN-SCOPED-DELETION" or "EXEC-SESSION-SELF-DESTRUCT" or
                "EXEC-POWERSHELL-TAMPER" or "EXEC-PS-SCRIPTBLOCK-EVASION" or
                "EXEC-ANTIFORENSIC-TOOL-RUN" or "HIST-SHIMCACHE-TAMPER" or
                "HIST-LOGGZ-GAP" or "HIST-CMDLINE-WIPE" or "FILE-NTFS-MFT-TIMESTOMP" ||
            (rule == "EXEC-PREFETCH-DELETED-TARGET" && f.Severity >= Severity.High))
        {
            if (rule is "ANTIFORENSIC-SECONDARY-SERVICE-RESTARTED" or "ANTIFORENSIC-TEMP-CLEARED")
                return (EvidenceTier.ContextualReview, "Contextual signal — common benign OS maintenance can produce this event.");

            return (EvidenceTier.AntiForensicAnomaly,
                "Anti-Forensic Anomaly — indicates log/artifact clearing, secure-wipe sequence, timestomping, or telemetry disruption.");
        }

        // 3. Unverified Historical Leads (filename/metadata-only traces with no surviving content/hash)
        if (rule is "HIST-USN-DELETION-TRACE" or "FILE-RECENT-LNK-CHEAT" or
                "REG-DIALOG-MRU-CHEAT" or "REG-RECENTDOCS-CHEAT" or "REG-USERASSIST-CHEAT" or
                "REG-PCA-CHEAT" or "REG-MUICACHE-CHEAT" or "REG-SHIMCACHE-CHEAT" or
                "REG-RUNMRU-CHEAT" or "REG-SHELLBAG-CHEAT" or "REG-TYPEDPATHS-CHEAT" or
                "REG-ARCHIVE-HISTORY-CHEAT" or "FILE-JUMPLIST-CHEAT" or "EXEC-PREFETCH-CHEAT" or
                "EXEC-BAM-CHEAT" or "EXEC-PCA-LOG-CHEAT" or "EXEC-AMCACHE-CHEAT" or
                "EXEC-PREFETCH-DELETED-TARGET" or "EXEC-PREFETCH-SPOOFED-JAR" or
                "RECOVERED-MFT-METADATA-ONLY" or "BROWSER-CHEAT-DOWNLOAD" or
                "HIST-ACTIVITY-TIMELINE" or "HIST-SEARCHINDEX-HIT" or "HIST-WER-FAULT-MODULE" or
                "HIST-SRUM-DELETED-EXE")
        {
            return (EvidenceTier.UnverifiedHistoricalLead,
                "Unverified Historical Lead (filename/metadata only) — no surviving file content or hash exists; cannot rule out a renamed benign file without corroboration.");
        }

        // 4. Contextual / Needs Review
        return (EvidenceTier.ContextualReview,
            "Contextual Review — noteworthy artifact or configuration requiring staff context.");
    }

    public static string DefaultBasisFor(EvidenceTier tier) => tier switch
    {
        EvidenceTier.VerifiedProof => "Verified Proof (content, hash, recovered bytes, or live runtime evidence).",
        EvidenceTier.UnverifiedHistoricalLead => "Unverified Historical Lead (filename/metadata only; cannot rule out a renamed benign file).",
        EvidenceTier.AntiForensicAnomaly => "Anti-Forensic Anomaly (tampering, wiping, or telemetry disruption signal).",
        _ => "Contextual Review (requires staff context)."
    };

    public static double GetRecencyMultiplier(RecencyBucket bucket) => bucket switch
    {
        RecencyBucket.ActiveSession => 1.00,
        RecencyBucket.Under24Hours => 1.00,
        RecencyBucket.Under7Days => 0.85,
        RecencyBucket.Under30Days => 0.55,
        RecencyBucket.Over30Days => 0.20,
        _ => 0.45
    };

    public static string FormatBucketLabel(RecencyBucket bucket) => bucket switch
    {
        RecencyBucket.ActiveSession => "Active Session",
        RecencyBucket.Under24Hours => "< 24h",
        RecencyBucket.Under7Days => "< 7d",
        RecencyBucket.Under30Days => "< 30d",
        RecencyBucket.Over30Days => "> 30d (Old)",
        _ => "Unknown Age"
    };

    public static string FormatTierLabel(EvidenceTier tier) => tier switch
    {
        EvidenceTier.VerifiedProof => "Verified Proof",
        EvidenceTier.UnverifiedHistoricalLead => "Historical Lead (Filename Only)",
        EvidenceTier.AntiForensicAnomaly => "Anti-Forensic Anomaly",
        _ => "Contextual Review"
    };
}
