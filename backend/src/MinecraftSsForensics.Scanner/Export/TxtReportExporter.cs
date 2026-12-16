using System;
using System.IO;
using System.Linq;
using System.Text;
using MinecraftSsForensics.Scanner.Models;
using MinecraftSsForensics.Scanner.Process;

namespace MinecraftSsForensics.Scanner.Export;

/// <summary>
/// Exports a privacy-sanitized StandaloneReport into clean plain-text (.txt) format
/// optimized for command-line review and portable ticket attachments without requiring HTML/GUI viewers.
/// </summary>
public static class TxtReportExporter
{
    public static string ExportToText(StandaloneReport report)
    {
        report = PrivacyBoundary.CreateSanitizedCopy(report);
        report.RecomputeSummaryCounts();

        var sb = new StringBuilder();
        sb.AppendLine("========================================================================");
        sb.AppendLine(" MINECRAFT SS FORENSICS - TERMINAL FORENSIC REPORT");
        sb.AppendLine("========================================================================");
        sb.AppendLine($"Report ID        : {report.ReportId}");
        sb.AppendLine($"Schema Version   : {report.SchemaVersion} | Scanner: {report.ScannerVersion}");
        sb.AppendLine($"OS / Arch        : {report.TargetSystem.OsName} ({report.TargetSystem.Architecture})");
        sb.AppendLine($"Started (IST)    : {ForensicTimeFormatter.FormatIstDateTime(report.ScanStartedAt)}");
        sb.AppendLine($"Completed (IST)  : {ForensicTimeFormatter.FormatIstDateTime(report.ScanCompletedAt)} ({report.ScanDurationMs} ms)");
        sb.AppendLine($"Policy           : {report.PolicyEvaluation.AppliedGamemode} ({report.PolicyEvaluation.AppliedPolicyName} v{report.PolicyEvaluation.AppliedPolicyVersion})");
        sb.AppendLine($"Integrity Seal   : {report.ReportIntegrityHash}");
        sb.AppendLine();

        sb.AppendLine("------------------------------------------------------------------------");
        sb.AppendLine(" 1. INVESTIGATION VERDICT");
        sb.AppendLine("------------------------------------------------------------------------");
        sb.AppendLine($"Assessment       : {report.Verdict.OverallAssessment}");
        sb.AppendLine($"Cheat Likelihood : {report.Verdict.LikelihoodScorePercent}% ({report.Verdict.LikelihoodBand})");
        if (!string.IsNullOrWhiteSpace(report.Verdict.LikelihoodSummary))
            sb.AppendLine($"Likelihood Basis : {report.Verdict.LikelihoodSummary}");
        sb.AppendLine($"Recommendation   : {report.Verdict.Recommendation}");
        foreach (var tk in report.Verdict.KeyTakeaways)
            sb.AppendLine($"  * {tk}");
        foreach (var q in report.Verdict.UnansweredQuestions)
            sb.AppendLine($"  ? {q}");
        sb.AppendLine();

        sb.AppendLine("------------------------------------------------------------------------");
        sb.AppendLine(" 2. SUMMARY COUNTS");
        sb.AppendLine("------------------------------------------------------------------------");
        sb.AppendLine($"Total Findings   : {report.SummaryCounts.TotalFindings} (Critical: {report.SummaryCounts.Critical}, High: {report.SummaryCounts.High}, Medium: {report.SummaryCounts.Medium}, Low: {report.SummaryCounts.Low}, Info: {report.SummaryCounts.Informational})");
        sb.AppendLine($"Mods Inspected   : {report.ModInventory.Count} (Verified: {report.SummaryCounts.VerifiedMods}, Unverified: {report.SummaryCounts.UnverifiedMods}, Prohibited: {report.SummaryCounts.ProhibitedMods})");
        sb.AppendLine($"Processes Audited: {report.RunningProcesses.Count} | Modules: {report.LoadedModules.Count}");
        sb.AppendLine($"Incomplete Checks: {report.SummaryCounts.IncompleteOrFailedChecks} of {report.SummaryCounts.TotalChecks}");
        sb.AppendLine();

        sb.AppendLine("------------------------------------------------------------------------");
        sb.AppendLine(" 3. FINDINGS DETAILS");
        sb.AppendLine("------------------------------------------------------------------------");
        if (report.Findings.Count == 0)
        {
            sb.AppendLine("No suspicious indicators or policy violations recorded within inspected scope.");
        }
        else
        {
            int idx = 1;
            foreach (var f in report.Findings.OrderByDescending(x => x.Severity))
            {
                sb.AppendLine($"[{idx++}] [{f.Severity.ToString().ToUpperInvariant()}] [{f.Classification}] {f.FindingTitle}");
                sb.AppendLine($"    Rule ID          : {f.RuleId}");
                sb.AppendLine($"    Source           : {f.EvidenceSource} | State: {f.SoftwareState} | Confidence: {f.Confidence}");
                if (!string.IsNullOrWhiteSpace(f.FilePath))
                    sb.AppendLine($"    Path             : {f.FilePath}");
                if (!string.IsNullOrWhiteSpace(f.FileSha256))
                    sb.AppendLine($"    SHA-256          : {f.FileSha256}");
                if (f.ProcessId.HasValue)
                    sb.AppendLine($"    Process          : {f.ProcessName ?? "unknown"} (PID {f.ProcessId})");
                if (f.ObservedTimestamp.HasValue)
                    sb.AppendLine($"    Timestamp (IST)  : {ForensicTimeFormatter.FormatIstDateTime(f.ObservedTimestamp.Value)}");
                if (!string.IsNullOrWhiteSpace(f.Interpretation))
                    sb.AppendLine($"    What Was Found   : {f.Interpretation}");
                if (!string.IsNullOrWhiteSpace(f.WhatIsProven))
                    sb.AppendLine($"    Proven           : {f.WhatIsProven}");
                if (!string.IsNullOrWhiteSpace(f.WhatIsNotProven))
                    sb.AppendLine($"    NOT Proven       : {f.WhatIsNotProven}");
                if (!string.IsNullOrWhiteSpace(f.Limitations))
                    sb.AppendLine($"    Limitations      : {f.Limitations}");
                sb.AppendLine();
            }
        }

        sb.AppendLine("------------------------------------------------------------------------");
        sb.AppendLine(" 4. MINECRAFT INSTALLATIONS & MOD INVENTORY");
        sb.AppendLine("------------------------------------------------------------------------");
        foreach (var inst in report.MinecraftInstallations)
            sb.AppendLine($"  - [{inst.LauncherType}] {inst.Name} | Version: {inst.GameVersion ?? "?"} | Status: {inst.InspectionStatus} | Path: {inst.RootPath}");
        sb.AppendLine();
        foreach (var mod in report.ModInventory)
        {
            string tag = mod.Verified ? "VERIFIED" : (mod.GameplayPolicy.StartsWith("PROHIBITED", StringComparison.OrdinalIgnoreCase) ? "PROHIBITED" : "UNKNOWN");
            sb.AppendLine($"  [{tag,-10}] {mod.FileName} (ModId: {mod.ModId}, {mod.Loader} {mod.Version}) | Policy: {mod.GameplayPolicy} | SHA256: {(string.IsNullOrEmpty(mod.Sha256) ? "N/A" : mod.Sha256[..Math.Min(16, mod.Sha256.Length)])}...");
        }
        sb.AppendLine();

        sb.AppendLine("------------------------------------------------------------------------");
        sb.AppendLine(" 5. COLLECTION COVERAGE & TECHNICAL LIMITATIONS");
        sb.AppendLine("------------------------------------------------------------------------");
        foreach (var outcome in report.CollectionOutcomes)
            sb.AppendLine($"  - {outcome.CollectorName,-26}: {outcome.Status,-14} ({outcome.ItemsCollected} items) {outcome.Reason}");
        if (report.TechnicalLimitations.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("Limitations:");
            foreach (var lim in report.TechnicalLimitations.Distinct())
                sb.AppendLine($"  ! {lim}");
        }

        return sb.ToString();
    }

    public static void SaveToFile(StandaloneReport report, string path)
    {
        File.WriteAllText(path, ExportToText(report), Encoding.UTF8);
    }

    public static ReportExportResult Export(StandaloneReport report)
    {
        string content = ExportToText(report);
        return new ReportExportResult
        {
            Content = content,
            Format = ReportExportFormat.Text,
            MimeType = "text/plain; charset=utf-8",
            SuggestedFileName = $"MinecraftSsForensics_{report.ReportId}.txt",
            ExportedAtUtc = DateTimeOffset.UtcNow
        };
    }
}
