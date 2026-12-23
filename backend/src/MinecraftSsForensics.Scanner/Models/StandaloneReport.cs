using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;
using MinecraftSsForensics.Scanner.Collectors;
using MinecraftSsForensics.Scanner.Correlation;
using MinecraftSsForensics.Scanner.Graph;
using MinecraftSsForensics.Scanner.Observations;

namespace MinecraftSsForensics.Scanner.Models;

/// <summary>
/// Portable, self-contained standalone forensic report (Schema v2.0).
/// Strictly internal consistent with complete evidence structures.
/// </summary>
public class StandaloneReport
{
    // 1. Report metadata
    public string ReportId { get; set; } = $"rep_{Guid.NewGuid():N}"[..16];
    public string SchemaVersion { get; set; } = "2.0.0";
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public string ReportIntegrityHash { get; set; } = string.Empty;

    // 2. Scanner version and build
    public string ScannerVersion { get; set; } = "2.0.0-standalone";
    public string ScannerBuild { get; set; } = "Standalone-Win-x64-Release";

    // 3. Operating system information
    public TargetSystemInfo TargetSystem { get; set; } = new();

    // 4. Scan start and completion times
    public DateTimeOffset ScanStartedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ScanCompletedAt { get; set; } = DateTimeOffset.UtcNow;
    public long ScanDurationMs { get; set; }
    public string ScanMode { get; set; } = "QUICK"; // QUICK or FULL

    // 5. Consent and selected audit categories
    public ConsentScopeConfig Consent { get; set; } = new();

    // 6. Minecraft installation information
    public List<MinecraftInstallationInfo> MinecraftInstallations { get; set; } = new();
    public List<string> DetectedMinecraftVersions { get; set; } = new();
    public List<string> DetectedLoaders { get; set; } = new();

    // 7. Java runtime information
    public JavaRuntimeInfo JavaRuntime { get; set; } = new();

    // 8. Complete mod inventory
    public List<DiscoveredModItem> ModInventory { get; set; } = new();

    // 9. Mod authenticity verification
    public List<ModAuthenticityItem> AuthenticityVerifications { get; set; } = new();

    // 10. Gameplay-policy evaluation
    public PolicyEvaluationSummary PolicyEvaluation { get; set; } = new();

    // 11. Known cheat artifact detections
    public List<CheatDetectionItem> CheatDetections { get; set; } = new();

    // 12. Running process information
    public List<ProcessTelemetryItem> RunningProcesses { get; set; } = new();

    // 13. Loaded module information
    public List<LoadedModuleItem> LoadedModules { get; set; } = new();

    // 14. Relevant execution history
    public List<ExecutionHistoryItem> ExecutionHistory { get; set; } = new();

    // 15. Relevant registry evidence
    public List<RegistryEvidenceItem> RegistryEvidence { get; set; } = new();

    // 16. Relevant USB evidence, if selected
    public List<UsbDeviceItem> UsbEvidence { get; set; } = new();

    // 17. Relevant browser evidence, if selected
    public List<BrowserHistoryItem> BrowserEvidence { get; set; } = new();

    // 18. File discovery metadata and hashes
    public List<DiscoveredFileItem> FileDiscoveries { get; set; } = new();

    // 18b. Services and drivers
    public List<ServiceOrDriverRecord> ServicesAndDrivers { get; set; } = new();

    // 18b2. Discovered Minecraft accounts (usernames/UUIDs/types/launchers only; zero tokens)
    public List<AltAccountRecord> AltAccounts { get; set; } = new();

    // 18b3. v5.0.0 Deep Evidence Sections (strictly additive schema fields)
    public List<SessionLogSummaryRecord> SessionLogCorrelations { get; set; } = new();
    public List<MetaspaceProcessAuditRecord> MetaspaceAudits { get; set; } = new();
    public List<RecoveredDeletedArtifactRecord> RecoveredArtifacts { get; set; } = new();
    public List<AmcacheEntryRecord> AmcacheEntries { get; set; } = new();
    public List<SrumEntryRecord> SrumEntries { get; set; } = new();

    // 18c. Correlated software assessments
    public List<CorrelatedSoftwareAssessment> CorrelatedAssessments { get; set; } = new();

    // 19. Detailed findings
    public List<FindingRecord> Findings { get; set; } = new();

    // 20. Evidence references & timeline
    public List<TimelineEventRecord> TimelineEvents { get; set; } = new();
    public List<EvidenceReferenceItem> EvidenceItems { get; set; } = new();

    // 21. Summary counts & confidence assessments
    public ReportSummaryCounts SummaryCounts { get; set; } = new();

    // 22-25. Collection diagnostics & technical limitations
    public List<DiagnosticCheckItem> DiagnosticChecks { get; set; } = new();
    public List<string> TechnicalLimitations { get; set; } = new();

    // 26. Final investigation summary
    public InvestigationVerdict Verdict { get; set; } = new();

    // 27. Directed Attributed Evidence Graph (Serialized and protected under SHA256-CANONICAL-V2 integrity seal)
    public EvidenceGraph? EvidenceGraph { get; set; }

    [JsonIgnore]
    public List<IObservation> RawObservations { get; set; } = new();

    /// <summary>
    /// Per-collector coverage and failure status included in portable exports so reviewers can
    /// distinguish a completed empty collection from unavailable or excluded telemetry.
    /// </summary>
    public List<CollectionOutcome> CollectionOutcomes { get; set; } = new();

    /// <summary>
    /// Recalculates and enforces mathematical internal consistency between checks, findings, and summaries.
    /// All severity and evidence category totals are strictly derived from normalized findings.
    /// </summary>
    public void RecomputeSummaryCounts()
    {
        SummaryCounts.TotalChecks = DiagnosticChecks.Count;
        SummaryCounts.PassedChecks = DiagnosticChecks.Count(c => c.Status == CheckStatus.PASSED);
        SummaryCounts.FlaggedChecks = DiagnosticChecks.Count(c => c.Status == CheckStatus.FLAGGED);
        SummaryCounts.SkippedChecks = DiagnosticChecks.Count(c => c.Status == CheckStatus.SKIPPED);
        SummaryCounts.UnavailableChecks = DiagnosticChecks.Count(c => c.Status == CheckStatus.UNAVAILABLE);
        SummaryCounts.ErrorChecks = DiagnosticChecks.Count(c => c.Status == CheckStatus.ERROR);
        SummaryCounts.IncompleteOrFailedChecks = DiagnosticChecks.Count(c => c.Status == CheckStatus.UNAVAILABLE || c.Status == CheckStatus.ERROR);

        SummaryCounts.TotalFindings = Findings.Count;
        SummaryCounts.Critical = Findings.Count(f => f.Severity == Severity.Critical);
        SummaryCounts.High = Findings.Count(f => f.Severity == Severity.High);
        SummaryCounts.Medium = Findings.Count(f => f.Severity == Severity.Medium);
        SummaryCounts.Low = Findings.Count(f => f.Severity == Severity.Low);

        SummaryCounts.ConfirmedCheats = Findings.Count(f => f.Classification == FindingClassification.ConfirmedCheatArtifact);
        SummaryCounts.StrongIndicators = Findings.Count(f => f.Classification == FindingClassification.StrongIndicator);
        SummaryCounts.Suspicious = Findings.Count(f => f.Classification == FindingClassification.Suspicious);
        SummaryCounts.NeedsReview = Findings.Count(f => f.Classification == FindingClassification.NeedsReview);
        SummaryCounts.Informational = Findings.Count(f => f.Classification == FindingClassification.Informational);

        SummaryCounts.ConfirmedSignatures = Findings.Count(f =>
            f.Classification == FindingClassification.ConfirmedCheatArtifact ||
            f.DetectionMethod == DetectionMethod.ExactSignature);

        SummaryCounts.RuntimeObservations = Findings.Count(f =>
            f.EvidenceCategory == EvidenceCategory.RunningProcess ||
            f.EvidenceCategory == EvidenceCategory.LoadedModule ||
            f.EvidenceCategory == EvidenceCategory.Injected ||
            f.EvidenceCategory == EvidenceCategory.ActiveInScanWindow);

        SummaryCounts.DiskOnlyObservations = Findings.Count(f =>
            f.EvidenceCategory == EvidenceCategory.Disk);

        SummaryCounts.VerifiedMods = ModInventory.Count(m => m.Verified);
        SummaryCounts.UnverifiedMods = ModInventory.Count(m => !m.Verified);
        SummaryCounts.ProhibitedMods = ModInventory.Count(m => m.GameplayPolicy != null && m.GameplayPolicy.StartsWith("PROHIBITED", StringComparison.OrdinalIgnoreCase));

        DateTimeOffset refNow = ScanStartedAt != default ? ScanStartedAt : DateTimeOffset.UtcNow;
        DateTimeOffset? javawStart = RunningProcesses
            .Where(p => p.ProcessName.StartsWith("java", StringComparison.OrdinalIgnoreCase) && p.StartTime.HasValue)
            .Select(p => (DateTimeOffset?)p.StartTime!.Value.ToUniversalTime())
            .OrderByDescending(t => t)
            .FirstOrDefault();

        foreach (var f in Findings)
        {
            EvidenceTierClassifier.ApplyTierAndRecency(f, refNow, javawStart);
        }

        SummaryCounts.VerifiedProofFindings = Findings.Count(f => f.EvidenceTier == EvidenceTier.VerifiedProof);
        SummaryCounts.HistoricalLeadFindings = Findings.Count(f => f.EvidenceTier == EvidenceTier.UnverifiedHistoricalLead);
        SummaryCounts.AntiForensicAnomalyFindings = Findings.Count(f => f.EvidenceTier == EvidenceTier.AntiForensicAnomaly);
        SummaryCounts.ContextualReviewFindings = Findings.Count(f => f.EvidenceTier == EvidenceTier.ContextualReview);
        SummaryCounts.RecoveredDeletedCount = RecoveredArtifacts.Count;
        SummaryCounts.MetaspaceOrphanClassCount = MetaspaceAudits.Sum(a => a.OrphanGameClasses.Count);
    }
}

public class TargetSystemInfo
{
    public string OsName { get; set; } = "Microsoft Windows";
    public string OsVersion { get; set; } = Environment.OSVersion.VersionString;
    public string Architecture { get; set; } = Environment.Is64BitOperatingSystem ? "X64" : "X86";
    public string MachineIdentifier { get; set; } = Environment.MachineName;
    public string UserIdentifier { get; set; } = Environment.UserName;
}

public class MinecraftInstallationInfo
{
    public string InstanceId { get; set; } = string.Empty;
    public int FindingsCount { get; set; }
    public int ModsInspected { get; set; }
    public string Name { get; set; } = string.Empty;
    public string LauncherType { get; set; } = string.Empty;
    public string RootPath { get; set; } = string.Empty;
    public string ModsPath { get; set; } = string.Empty;
    public string ConfigPath { get; set; } = string.Empty;
    public string LogsPath { get; set; } = string.Empty;
    public string? GameVersion { get; set; }
    public string? Loader { get; set; }
    public string? LoaderVersion { get; set; }
    public string DiscoverySource { get; set; } = string.Empty;
    public string DiscoveryConfidence { get; set; } = "Medium";
    public bool Exists { get; set; }
    public bool IsAccessible { get; set; }
    public string? AvailabilityNote { get; set; }
    public string InspectionStatus { get; set; } = "Pending";
    public bool IsActiveProcessInstance { get; set; }
    public int? ActiveProcessId { get; set; }
    public int VerifiedModsCount { get; set; }
    public int UnverifiedModsCount { get; set; }
    public int ProhibitedModsCount { get; set; }
    public string HackLoadedStatus { get; set; } = "UNVERIFIED - INCOMPLETE";
    public string HackLoadedReason { get; set; } = "Scan pending.";
}

public class JavaRuntimeInfo
{
    public string? JavaHome { get; set; }
    public string? JavaExecutablePath { get; set; }
    public string? JavaVendor { get; set; }
    public string? JavaVersion { get; set; }
    public string? RawJvmArguments { get; set; }
    public List<string> SanitizedJvmFlags { get; set; } = new();
}

public class DiscoveredModItem
{
    public string MinecraftInstanceId { get; set; } = string.Empty;
    public string MinecraftInstanceName { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string FileName { get; set; } = string.Empty;
    public string FullPath { get; set; } = string.Empty;
    public long FileSizeBytes { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public string ModId { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string Loader { get; set; } = string.Empty;
    public bool Verified { get; set; }
    public string VerificationState { get; set; } = "UNKNOWN";
    public string VerificationProvider { get; set; } = string.Empty;
    public string? ProjectUrl { get; set; }
    public long? DownloadCount { get; set; }
    public List<string> FlagsSummary { get; set; } = new();
    public string GameplayPolicy { get; set; } = "UNKNOWN";
    public string BehaviorCategory { get; set; } = "None";
    public string PolicyReason { get; set; } = string.Empty;
    public bool HasConflictingSignals { get; set; }
    public string? ConflictDetails { get; set; }
}

public class ModAuthenticityItem
{
    public string FileName { get; set; } = string.Empty;
    public string Sha256 { get; set; } = string.Empty;
    public string State { get; set; } = string.Empty;
    public string Provider { get; set; } = string.Empty;
    public string Explanation { get; set; } = string.Empty;
    public string? OfficialProjectUrl { get; set; }
}

public class PolicyEvaluationSummary
{
    public string AppliedGamemode { get; set; } = "Standard PvP";
    public string AppliedPolicyName { get; set; } = "Standard Ruleset";
    public string AppliedPolicyVersion { get; set; } = "2.0.0";
    public string RulesDocumentationUrl { get; set; } = string.Empty;
    public int AllowedCount { get; set; }
    public int ProhibitedCount { get; set; }
    public int RestrictedCount { get; set; }
    public int NeedsReviewCount { get; set; }
}

public class CheatDetectionItem
{
    public string CheatName { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public FindingClassification Classification { get; set; }
    public string MatchDetails { get; set; } = string.Empty;
    public string MatchedSignature { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
}

public class ProcessTelemetryItem
{
    public int ProcessId { get; set; }
    public string? MinecraftInstanceId { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string? ExecutablePath { get; set; }
    public string? ImageSha256 { get; set; }
    public string? ProcessInstanceId { get; set; }
    public int? ParentProcessId { get; set; }
    public string? ParentProcessName { get; set; }
    public string? SanitizedCommandLine { get; set; }
    public DateTimeOffset? StartTime { get; set; }
    public DateTimeOffset CollectionTimeUtc { get; set; } = DateTimeOffset.UtcNow;
    public string? Architecture { get; set; }
    public bool HasStartTime => StartTime.HasValue;
    public ModuleEnumerationStatus ModuleStatus { get; set; } = ModuleEnumerationStatus.Complete;
    public string? ModuleStatusNote { get; set; }
    public string? AmbiguityReason { get; set; }
}

public class LoadedModuleItem
{
    public int ProcessId { get; set; }
    public string? ProcessInstanceId { get; set; }
    public string? ModuleInstanceId { get; set; }
    public string ModuleName { get; set; } = string.Empty;
    public string ModulePath { get; set; } = string.Empty;
    public string FilePath { get => ModulePath; set => ModulePath = value; }
    public string? BaseAddressHex { get; set; }
    public string? Sha256 { get; set; }
    public long? FileSizeBytes { get; set; }
    public DateTimeOffset CollectionTimeUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastWriteTimeUtc { get; set; }
    public bool IsSigned { get; set; }
    public bool IsTrustedSignature { get; set; }
    public string? SignerSubject { get; set; }
    public string? TrustStatusExplanation { get; set; }
    public bool IsInTempDirectory { get; set; }
    public bool IsRecognizedJavaNativeLibrary { get; set; }
    public string ProvenanceAssessment { get; set; } = "Normal System Module";
    public ModuleEnumerationStatus EnumerationStatus { get; set; } = ModuleEnumerationStatus.Complete;
    public string? EnumerationNote { get; set; }
}

public class ExecutionHistoryItem
{
    public string Source { get; set; } = string.Empty; // Prefetch, BAM, PCA, PowerShell
    public string ApplicationName { get; set; } = string.Empty;
    public string ApplicationPath { get; set; } = string.Empty;
    public DateTimeOffset? LastExecutionTime { get; set; }
    public DateTimeOffset CollectionTimeUtc { get; set; } = DateTimeOffset.UtcNow;
    public int? ExecutionCount { get; set; }
    public bool IsSuspiciousLocation { get; set; }
    public string Details { get; set; } = string.Empty;
    public bool IsCorruptOrMalformed { get; set; }
    public string? ParseFailureReason { get; set; }
}

public class RegistryEvidenceItem
{
    public string KeyPath { get; set; } = string.Empty;
    public string ValueName { get; set; } = string.Empty;
    public string ValueData { get; set; } = string.Empty;
    public string Significance { get; set; } = string.Empty;
}

public class UsbDeviceItem
{
    public string DeviceName { get; set; } = string.Empty;
    public string DeviceDescription { get => DeviceName; set => DeviceName = value; }
    public string SerialNumber { get; set; } = string.Empty;
    public string HardwareId { get => SerialNumber; set => SerialNumber = value; }
    public DateTimeOffset? LastConnectedTime { get; set; }
    public DateTimeOffset? LastConnectedTimestamp { get => LastConnectedTime; set => LastConnectedTime = value; }
    public DateTimeOffset? DisconnectedTime { get; set; }
    public string MountLocation { get; set; } = string.Empty;
}

public class BrowserHistoryItem
{
    public string BrowserName { get; set; } = string.Empty;
    public string Domain { get; set; } = string.Empty;
    public string Url { get => Domain; set => Domain = value; }
    public string MatchedCheatCategory { get; set; } = string.Empty;
    public DateTimeOffset? VisitTime { get; set; }
    public int VisitCount { get; set; }
}

public class DiscoveredFileItem
{
    public string FileName { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public long FileSizeBytes { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public DateTimeOffset LastModified { get; set; }
    public string SuspicionReason { get; set; } = string.Empty;
    public string DiscoveryCategory { get => SuspicionReason; set => SuspicionReason = value; }
}

public class TimelineEventRecord
{
    public DateTimeOffset Timestamp { get; set; }
    public string Source { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public ConfidenceLevel Confidence { get; set; } = ConfidenceLevel.Medium;
}

public class EvidenceReferenceItem
{
    public string EvidenceId { get; set; } = $"EVD-{Guid.NewGuid():N}"[..12];
    public EvidenceType Type { get; set; }
    public string EvidenceCategory { get; set; } = "Artifact";
    public string SourceArtifact { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public DateTimeOffset CollectionTimestamp { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? OriginalEventTimestamp { get; set; }
    public string? FilePath { get; set; }
    public string? ProcessIdentity { get; set; }
    public string? Sha256 { get; set; }
    public string CollectionMethod { get; set; } = "Static Analysis";
    public EvidenceState State { get; set; } = EvidenceState.CONFIRMED;
    public ConfidenceLevel Confidence { get; set; } = ConfidenceLevel.Medium;
    public string Limitations { get; set; } = string.Empty;
    public List<string> RelatedEvidenceIds { get; set; } = new();
    public bool IsAvailable { get; set; } = true;
    public string? DiagnosticMessage { get; set; }
    public DateTimeOffset CapturedAt { get => CollectionTimestamp; set => CollectionTimestamp = value; }
    public object? StructuredData { get; set; }
}

public class ReportSummaryCounts
{
    // Diagnostic check metrics
    public int TotalChecks { get; set; }
    public int PassedChecks { get; set; }
    public int FlaggedChecks { get; set; }
    public int SkippedChecks { get; set; }
    public int UnavailableChecks { get; set; }
    public int ErrorChecks { get; set; }
    public int IncompleteOrFailedChecks { get; set; }

    // Reconciled findings severity breakdown (sums to TotalFindings)
    public int TotalFindings { get; set; }
    public int Critical { get; set; }
    public int High { get; set; }
    public int Medium { get; set; }
    public int Low { get; set; }
    public int Informational { get; set; }

    // Findings classification breakdown
    public int ConfirmedCheats { get; set; }
    public int StrongIndicators { get; set; }
    public int Suspicious { get; set; }
    public int NeedsReview { get; set; }

    // Reconciled core forensic categories
    public int ConfirmedSignatures { get; set; }
    public int RuntimeObservations { get; set; }
    public int DiskOnlyObservations { get; set; }
    public int DiskOnly { get => DiskOnlyObservations; set => DiskOnlyObservations = value; }

    // Mod inventory metrics
    public int VerifiedMods { get; set; }
    public int UnverifiedMods { get; set; }
    public int ProhibitedMods { get; set; }

    // v5.0.0 two-tier evidence & deep telemetry metrics
    public int VerifiedProofFindings { get; set; }
    public int HistoricalLeadFindings { get; set; }
    public int AntiForensicAnomalyFindings { get; set; }
    public int ContextualReviewFindings { get; set; }
    public int RecoveredDeletedCount { get; set; }
    public int MetaspaceOrphanClassCount { get; set; }
}

public class InvestigationVerdict
{
    public const string StrongEvidenceMinecraft = "Strong evidence of a known prohibited artifact associated with the Minecraft process";
    public const string SuspiciousRuntimeReview = "Suspicious runtime evidence requires review";
    public const string ProhibitedArtifactNotActive = "Known prohibited artifact identified; runtime activity not established";
    public const string InconclusiveTelemetry = "Inconclusive because required telemetry was unavailable";
    public const string NoProhibitedIndicators = "No known prohibited indicators detected within the scanner's tested coverage";

    public string OverallAssessment { get; set; } = NoProhibitedIndicators;
    public int LikelihoodScorePercent { get; set; } = 0;
    public int ActiveSessionRiskPercent { get; set; } = 0;
    public int HistoricalExternalRiskPercent { get; set; } = 0;
    public string LikelihoodBand { get; set; } = "Very Low";
    public string LikelihoodSummary { get; set; } = string.Empty;
    public List<string> LikelihoodFactors { get; set; } = new();
    public List<string> ScoreBreakdown { get; set; } = new();
    public string Recommendation { get; set; } = "No known prohibited indicators detected within the scanner's tested coverage.";
    public List<string> KeyTakeaways { get; set; } = new();
    public List<string> UnansweredQuestions { get; set; } = new();
}
