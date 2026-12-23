using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using MinecraftSsForensics.Scanner.Correlation;
using MinecraftSsForensics.Scanner.KnowledgeBase;
using MinecraftSsForensics.Scanner.Models;
using MinecraftSsForensics.Scanner.Observations;
using MinecraftSsForensics.Scanner.Process;

namespace MinecraftSsForensics.Scanner.Export;

/// <summary>
/// Generates a self-contained, zero-CDN interactive forensic dashboard HTML report.
/// All untrusted evidence fields pass through PrivacyBoundary and WebUtility.HtmlEncode
/// to prevent XSS and accidental PII disclosure.
/// </summary>
public static class StandaloneHtmlExporter
{
    public static string ExportToHtml(StandaloneReport report)
    {
        report = PrivacyBoundary.CreateSanitizedCopy(report);
        report.RecomputeSummaryCounts();

        var sb = new StringBuilder(65_536);
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("  <meta charset=\"UTF-8\">");
        sb.AppendLine("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">");
        sb.AppendLine($"  <title>Minecraft SS Forensics — {E(report.ReportId)}</title>");
        sb.AppendLine("  <style>");
        sb.AppendLine(GetEmbeddedCss());
        sb.AppendLine("  </style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");

        bool incompleteCoverage = report.SummaryCounts.IncompleteOrFailedChecks > 0 ||
                                  report.CollectionOutcomes.Any(o => o.Status is not (CollectionStatus.Success or CollectionStatus.PartialSuccess));

        AppendTopBar(sb, report);

        sb.AppendLine("  <div class=\"workbench\">");
        AppendSideNav(sb, report, incompleteCoverage);
        sb.AppendLine("    <main class=\"workspace\">");

        AppendHomeTab(sb, report, incompleteCoverage);
        AppendInstancesAndModsTab(sb, report);
        AppendFindingsTab(sb, report);
        AppendRuntimeTab(sb, report);
        AppendHistoryAndFilesTab(sb, report);
        AppendAltAccountsTab(sb, report);
        AppendKnowledgeBaseTab(sb);
        AppendCorrelationAndDiagnosticsTab(sb, report);

        sb.AppendLine("    </main>");
        sb.AppendLine("  </div>");

        sb.AppendLine("  <script>");
        sb.AppendLine(GetEmbeddedJs());
        sb.AppendLine("  </script>");
        sb.AppendLine("</body>");
        sb.AppendLine("</html>");

        return sb.ToString();
    }

    public static void SaveToFile(StandaloneReport report, string filePath)
    {
        string html = ExportToHtml(report);
        File.WriteAllText(filePath, html, Encoding.UTF8);
    }

    private static void AppendTopBar(StringBuilder sb, StandaloneReport report)
    {
        string riskClass = GetRiskToneClass(report.Verdict.LikelihoodScorePercent);
        sb.AppendLine("  <header class=\"topbar\">");
        sb.AppendLine("    <div class=\"topbar-left\">");
        sb.AppendLine("      <div class=\"brand-mark\" aria-hidden=\"true\">");
        sb.AppendLine("        <svg width=\"20\" height=\"20\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"M12 2L4 5v6c0 5.55 3.84 10.74 8 12 4.16-1.26 8-6.45 8-12V5l-8-3z\"/><path d=\"M9 12l2 2 4-4\"/></svg>");
        sb.AppendLine("      </div>");
        sb.AppendLine("      <div>");
        sb.AppendLine("        <div class=\"brand-name\">Minecraft SS Forensics</div>");
        sb.AppendLine($"        <div class=\"brand-sub mono\">Report {E(report.ReportId)} &middot; v{E(report.ScannerVersion)} &middot; {E(ForensicTimeFormatter.FormatIstDateTime(report.ScanStartedAt))}</div>");
        sb.AppendLine("      </div>");
        sb.AppendLine("    </div>");
        sb.AppendLine("    <div class=\"topbar-right no-print\">");
        sb.AppendLine($"      <span class=\"pill {riskClass} mono\">Cheat Risk: {report.Verdict.LikelihoodScorePercent}% ({E(report.Verdict.LikelihoodBand)})</span>");
        sb.AppendLine($"      <span class=\"pill pill-muted\">{E(report.PolicyEvaluation.AppliedGamemode)}</span>");
        sb.AppendLine("      <button type=\"button\" class=\"btn\" onclick=\"window.print()\">Print / Save PDF</button>");
        sb.AppendLine("    </div>");
        sb.AppendLine("  </header>");
    }

    private static void AppendSideNav(StringBuilder sb, StandaloneReport report, bool incompleteCoverage)
    {
        sb.AppendLine("    <aside class=\"sidebar no-print\">");
        sb.AppendLine("      <nav class=\"nav-list\" aria-label=\"Report sections\">");
        sb.AppendLine("        <button type=\"button\" class=\"nav-btn active\" onclick=\"switchTab('tab-home', this)\">");
        sb.AppendLine("          <span>Overview</span>");
        sb.AppendLine($"          <span class=\"nav-count mono\">{report.Verdict.LikelihoodScorePercent}%</span>");
        sb.AppendLine("        </button>");
        sb.AppendLine("        <button type=\"button\" class=\"nav-btn\" onclick=\"switchTab('tab-mods', this)\">");
        sb.AppendLine("          <span>Instances &amp; Mods</span>");
        sb.AppendLine($"          <span class=\"nav-count mono\">{report.MinecraftInstallations.Count} / {report.ModInventory.Count}</span>");
        sb.AppendLine("        </button>");
        sb.AppendLine("        <button type=\"button\" class=\"nav-btn\" onclick=\"switchTab('tab-findings', this)\">");
        sb.AppendLine("          <span>All Findings</span>");
        sb.AppendLine($"          <span class=\"nav-count mono {(report.SummaryCounts.Critical + report.SummaryCounts.High > 0 ? "text-red" : "")}\">{report.Findings.Count}</span>");
        sb.AppendLine("        </button>");
        sb.AppendLine("        <button type=\"button\" class=\"nav-btn\" onclick=\"switchTab('tab-runtime', this)\">");
        sb.AppendLine("          <span>Processes &amp; DLLs</span>");
        sb.AppendLine($"          <span class=\"nav-count mono\">{report.RunningProcesses.Count}</span>");
        sb.AppendLine("        </button>");
        sb.AppendLine("        <button type=\"button\" class=\"nav-btn\" onclick=\"switchTab('tab-history', this)\">");
        sb.AppendLine("          <span>History &amp; Files</span>");
        sb.AppendLine($"          <span class=\"nav-count mono\">{report.ExecutionHistory.Count + report.FileDiscoveries.Count}</span>");
        sb.AppendLine("        </button>");
        sb.AppendLine("        <button type=\"button\" class=\"nav-btn\" onclick=\"switchTab('tab-alts', this)\">");
        sb.AppendLine("          <span>Alt Accounts</span>");
        sb.AppendLine($"          <span class=\"nav-count mono\">{report.AltAccounts.Count}</span>");
        sb.AppendLine("        </button>");
        sb.AppendLine("        <button type=\"button\" class=\"nav-btn\" onclick=\"switchTab('tab-kb', this)\">");
        sb.AppendLine("          <span>Knowledge Base</span>");
        sb.AppendLine($"          <span class=\"nav-count mono\">{KnowledgeBaseLoader.Bundle.Bypasses.Entries.Count}</span>");
        sb.AppendLine("        </button>");
        sb.AppendLine("        <button type=\"button\" class=\"nav-btn\" onclick=\"switchTab('tab-diagnostics', this)\">");
        sb.AppendLine("          <span>Correlation &amp; Scope</span>");
        sb.AppendLine($"          <span class=\"nav-count mono {(incompleteCoverage ? "text-amber" : "text-emerald")}\">{report.CollectionOutcomes.Count}</span>");
        sb.AppendLine("        </button>");
        sb.AppendLine("      </nav>");

        sb.AppendLine("      <div class=\"sidebar-meta\">");
        sb.AppendLine("        <div class=\"meta-row\"><span class=\"meta-k\">Duration</span><span class=\"mono\">" + report.ScanDurationMs + " ms</span></div>");
        sb.AppendLine("        <div class=\"meta-row\"><span class=\"meta-k\">Platform</span><span>" + E(report.TargetSystem.Architecture) + "</span></div>");
        sb.AppendLine("        <div class=\"meta-row\"><span class=\"meta-k\">Browser Audit</span><span>" + (report.Consent.InspectBrowserHistory ? "Enabled" : "Off") + "</span></div>");
        sb.AppendLine("        <div class=\"meta-row\"><span class=\"meta-k\">Online Hashes</span><span>" + (report.Consent.PerformOnlineVerification ? "Modrinth" : "Offline") + "</span></div>");
        sb.AppendLine("        <div class=\"seal-box\">");
        sb.AppendLine("          <div class=\"meta-k\">SHA-256 Digest</div>");
        sb.AppendLine($"          <code class=\"mono seal-hash\">{E(report.ReportIntegrityHash)}</code>");
        sb.AppendLine("        </div>");
        sb.AppendLine("      </div>");
        sb.AppendLine("    </aside>");
    }

    private static void AppendHomeTab(StringBuilder sb, StandaloneReport report, bool incompleteCoverage)
    {
        int score = Math.Clamp(report.Verdict.LikelihoodScorePercent, 0, 100);
        string riskClass = GetRiskToneClass(score);
        string verdictTone = GetVerdictToneClass(report, incompleteCoverage);

        // SVG circle math (r=48 => circumference = 301.59)
        const double circum = 301.59;
        double dashOffset = circum - (circum * score / 100.0);

        sb.AppendLine("      <section id=\"tab-home\" class=\"tab-pane active\">");

        // 1. Hero likelihood & verdict split
        sb.AppendLine("        <div class=\"hero-grid\">");
        sb.AppendLine($"          <div class=\"panel gauge-panel {riskClass}\">");
        sb.AppendLine("            <div class=\"gauge-wrap\">");
        sb.AppendLine("              <svg class=\"gauge-svg\" viewBox=\"0 0 120 120\" role=\"img\" aria-label=\"Cheating likelihood percentage\">");
        sb.AppendLine("                <circle class=\"gauge-track\" cx=\"60\" cy=\"60\" r=\"48\" />");
        sb.AppendLine($"                <circle class=\"gauge-fill\" cx=\"60\" cy=\"60\" r=\"48\" stroke-dasharray=\"{circum:F2}\" stroke-dashoffset=\"{dashOffset:F2}\" />");
        sb.AppendLine("              </svg>");
        sb.AppendLine("              <div class=\"gauge-center\">");
        sb.AppendLine($"                <div class=\"gauge-pct mono\">{score}%</div>");
        sb.AppendLine($"                <div class=\"gauge-band\">{E(report.Verdict.LikelihoodBand)}</div>");
        sb.AppendLine("              </div>");
        sb.AppendLine("            </div>");
        sb.AppendLine("            <div class=\"gauge-info\">");
        sb.AppendLine("              <h2 class=\"panel-title\">Cheating Likelihood Estimate</h2>");
        sb.AppendLine($"              <p class=\"panel-sub\">{E(!string.IsNullOrWhiteSpace(report.Verdict.LikelihoodSummary) ? report.Verdict.LikelihoodSummary : report.Verdict.Recommendation)}</p>");
        sb.AppendLine($"              <p class=\"panel-sub mono\" style=\"margin-top:6px\">Active Instance Risk: <strong>{report.Verdict.ActiveSessionRiskPercent}%</strong> &middot; Historical / External Risk: <strong>{report.Verdict.HistoricalExternalRiskPercent}%</strong></p>");
        if (report.Verdict.LikelihoodFactors.Count > 0)
        {
            sb.AppendLine("              <ul class=\"factor-list\">");
            foreach (var factor in report.Verdict.LikelihoodFactors)
                sb.AppendLine($"                <li>{E(factor)}</li>");
            sb.AppendLine("              </ul>");
        }
        if (report.Verdict.ScoreBreakdown.Count > 0)
        {
            sb.AppendLine("              <details style=\"margin-top:8px\"><summary style=\"cursor:pointer;font-size:12px;color:#93c5fd\">Why this score? Exact point breakdown</summary><ul class=\"factor-list\" style=\"margin-top:6px\">");
            foreach (var b in report.Verdict.ScoreBreakdown)
                sb.AppendLine($"                <li class=\"mono\">{E(b)}</li>");
            sb.AppendLine("              </ul></details>");
        }
        sb.AppendLine("            </div>");
        sb.AppendLine("          </div>");

        sb.AppendLine($"          <div class=\"panel verdict-panel {verdictTone}\">");
        sb.AppendLine("            <div class=\"panel-label\">Forensic Verdict</div>");
        sb.AppendLine($"            <h1 class=\"verdict-heading\">{E(report.Verdict.OverallAssessment)}</h1>");
        sb.AppendLine($"            <p class=\"verdict-rec\">{E(report.Verdict.Recommendation)}</p>");
        if (report.Verdict.KeyTakeaways.Count > 0)
        {
            sb.AppendLine("            <ul class=\"takeaway-list\">");
            foreach (var t in report.Verdict.KeyTakeaways)
                sb.AppendLine($"              <li>{E(t)}</li>");
            sb.AppendLine("            </ul>");
        }
        if (incompleteCoverage)
        {
            sb.AppendLine($"            <div class=\"notice-warn\">Collection notice: {report.SummaryCounts.IncompleteOrFailedChecks} check(s) had restricted permissions or incomplete telemetry. Missing coverage is never treated as clean.</div>");
        }
        sb.AppendLine("          </div>");
        sb.AppendLine("        </div>");

        // 2. Metrics strip
        sb.AppendLine("        <div class=\"kpi-row\">");
        AppendKpiTile(sb, "Findings", report.SummaryCounts.TotalFindings.ToString(), report.SummaryCounts.TotalFindings > 0 ? "text-amber" : "");
        AppendKpiTile(sb, "Critical / High", (report.SummaryCounts.Critical + report.SummaryCounts.High).ToString(), (report.SummaryCounts.Critical + report.SummaryCounts.High) > 0 ? "text-red" : "text-emerald");
        AppendKpiTile(sb, "Instances", report.MinecraftInstallations.Count.ToString(), "");
        AppendKpiTile(sb, "Mods (Verified / Prohibited)", $"{report.SummaryCounts.VerifiedMods} / {report.SummaryCounts.ProhibitedMods}", report.SummaryCounts.ProhibitedMods > 0 ? "text-red" : "");
        AppendKpiTile(sb, "Processes / DLLs", $"{report.RunningProcesses.Count} / {report.LoadedModules.Count}", "");
        AppendKpiTile(sb, "Restricted Checks", report.SummaryCounts.IncompleteOrFailedChecks.ToString(), report.SummaryCounts.IncompleteOrFailedChecks > 0 ? "text-amber" : "text-emerald");
        sb.AppendLine("        </div>");

        // 2a. v5.0.0 Two-Tier Evidence Grading strip (Verified Proof vs. Filename-Only Historical Leads)
        sb.AppendLine("        <div class=\"kpi-row\" style=\"margin-top:-4px\">");
        AppendKpiTile(sb, "Verified Proof", report.SummaryCounts.VerifiedProofFindings.ToString(), report.SummaryCounts.VerifiedProofFindings > 0 ? "text-red" : "text-emerald");
        AppendKpiTile(sb, "Historical Leads (Name Only)", report.SummaryCounts.HistoricalLeadFindings.ToString(), report.SummaryCounts.HistoricalLeadFindings > 0 ? "text-amber" : "");
        AppendKpiTile(sb, "Anti-Forensic Anomalies", report.SummaryCounts.AntiForensicAnomalyFindings.ToString(), report.SummaryCounts.AntiForensicAnomalyFindings > 0 ? "text-amber" : "text-emerald");
        AppendKpiTile(sb, "Recovered (VSS / MFT)", report.SummaryCounts.RecoveredDeletedCount.ToString(), report.SummaryCounts.RecoveredDeletedCount > 0 ? "text-amber" : "");
        AppendKpiTile(sb, "Metaspace Orphans", report.SummaryCounts.MetaspaceOrphanClassCount.ToString(), report.SummaryCounts.MetaspaceOrphanClassCount > 0 ? "text-red" : "text-emerald");
        AppendKpiTile(sb, "Session Logs (.log.gz)", report.SessionLogCorrelations.Count.ToString(), "");
        sb.AppendLine("        </div>");

        // 2b. Per-Instance "Did a Hack Load in This Instance?" Verdict Table
        sb.AppendLine("        <div class=\"panel\" style=\"margin-bottom:16px\">");
        sb.AppendLine("          <div class=\"panel-head\">");
        sb.AppendLine($"            <div><h2 class=\"panel-title\">Did a Hack Load in Each Instance? ({report.MinecraftInstallations.Count})</h2><p class=\"panel-sub\">Separates cheats actually loaded in a Minecraft instance from external downloads or previous Windows installs (e.g., Windows.old)</p></div>");
        sb.AppendLine("            <button type=\"button\" class=\"btn-link no-print\" onclick=\"jumpTab('tab-mods')\">Inspect mods &rarr;</button>");
        sb.AppendLine("          </div>");
        if (report.MinecraftInstallations.Count == 0)
        {
            sb.AppendLine("          <div class=\"empty-state\">No Minecraft instances were detected in known launcher roots or running processes.</div>");
        }
        else
        {
            sb.AppendLine("          <div class=\"table-scroll\"><table class=\"tbl\"><thead><tr><th>Instance</th><th>Loader / Version</th><th>Mods (Total / Verified)</th><th>Active?</th><th>Hack Loaded?</th><th>Evidence Summary</th></tr></thead><tbody>");
            foreach (var inst in report.MinecraftInstallations)
            {
                string loadedPill = inst.HackLoadedStatus.StartsWith("YES", StringComparison.OrdinalIgnoreCase)
                    ? "pill-danger"
                    : inst.HackLoadedStatus.StartsWith("POSSIBLE", StringComparison.OrdinalIgnoreCase)
                        ? "pill-warn"
                        : inst.HackLoadedStatus.StartsWith("UNVERIFIED", StringComparison.OrdinalIgnoreCase)
                            ? "pill-muted"
                            : "pill-ok";
                string verLabel = $"{inst.Loader ?? "Unknown"} {inst.GameVersion ?? ""}".Trim();
                string activeLabel = inst.IsActiveProcessInstance ? $"YES (PID {inst.ActiveProcessId})" : "No";
                sb.AppendLine("            <tr>");
                sb.AppendLine($"              <td><strong>{E(inst.Name)}</strong><br/><span class=\"mono text-muted\">{E(inst.LauncherType)}</span></td>");
                sb.AppendLine($"              <td class=\"mono\">{E(verLabel)}</td>");
                sb.AppendLine($"              <td class=\"mono\">{inst.ModsInspected} / {inst.VerifiedModsCount}</td>");
                sb.AppendLine($"              <td><span class=\"pill {(inst.IsActiveProcessInstance ? "pill-ok" : "pill-muted")}\">{E(activeLabel)}</span></td>");
                sb.AppendLine($"              <td><span class=\"pill {loadedPill}\">{E(inst.HackLoadedStatus)}</span></td>");
                sb.AppendLine($"              <td>{E(inst.HackLoadedReason)}</td>");
                sb.AppendLine("            </tr>");
            }
            sb.AppendLine("          </tbody></table></div>");
        }
        sb.AppendLine("        </div>");

        // 2c. Key Critical / High Alerts right on Overview when detected
        var topAlerts = report.Findings
            .Where(f => f.Severity >= Severity.High && f.Classification != FindingClassification.Informational)
            .OrderByDescending(f => f.Severity)
            .Take(8)
            .ToList();
        if (topAlerts.Count > 0)
        {
            sb.AppendLine("        <div class=\"panel\" style=\"margin-bottom:16px;border-color:rgba(239,68,68,.45)\">");
            sb.AppendLine("          <div class=\"panel-head\">");
            sb.AppendLine($"            <div><h2 class=\"panel-title text-red\">Key Cheat &amp; Security Alerts ({topAlerts.Count})</h2><p class=\"panel-sub\">Highest-severity items across inspected mods, processes, and Windows history</p></div>");
            sb.AppendLine("            <button type=\"button\" class=\"btn-link no-print\" onclick=\"jumpTab('tab-findings')\">View all findings &rarr;</button>");
            sb.AppendLine("          </div>");
            sb.AppendLine("          <div class=\"table-scroll\"><table class=\"tbl\"><thead><tr><th>Severity</th><th>Finding</th><th>Location / Source</th></tr></thead><tbody>");
            foreach (var f in topAlerts)
            {
                string pill = f.Severity >= Severity.High ? "pill-danger" : "pill-warn";
                string loc = !string.IsNullOrWhiteSpace(f.FilePath) ? f.GetRedactedPath() : f.EvidenceSource;
                sb.AppendLine($"            <tr><td><span class=\"pill {pill}\">{f.Severity}</span></td><td><strong>{E(f.FindingTitle)}</strong><br/><span class=\"text-muted\">{E(Truncate(f.Interpretation, 140))}</span></td><td><code class=\"mono path-code\">{E(loc)}</code></td></tr>");
            }
            sb.AppendLine("          </tbody></table></div>");
            sb.AppendLine("        </div>");
        }

        // 3. Running processes right on Home page (shows where running processes live!)
        sb.AppendLine("        <div class=\"panel\">");
        sb.AppendLine("          <div class=\"panel-head\">");
        sb.AppendLine("            <div><h2 class=\"panel-title\">Running Minecraft &amp; Related Processes</h2><p class=\"panel-sub\">Active executables and working game locations observed during the scan</p></div>");
        sb.AppendLine("            <button type=\"button\" class=\"btn-link no-print\" onclick=\"jumpTab('tab-runtime')\">Inspect DLLs &rarr;</button>");
        sb.AppendLine("          </div>");
        if (report.RunningProcesses.Count == 0)
        {
            sb.AppendLine("          <div class=\"empty-state\">No active Minecraft or launcher processes were running at scan time.</div>");
        }
        else
        {
            sb.AppendLine("          <div class=\"table-scroll\">");
            sb.AppendLine("            <table class=\"tbl\">");
            sb.AppendLine("              <thead><tr><th>PID</th><th>Process</th><th>Start Time (IST)</th><th>Executable Location</th><th>Command / Game Path</th><th>Modules</th></tr></thead>");
            sb.AppendLine("              <tbody>");
            foreach (var p in report.RunningProcesses)
            {
                string startStr = ForensicTimeFormatter.FormatIstDateTime(p.StartTime, "Unavailable");
                sb.AppendLine("                <tr>");
                sb.AppendLine($"                  <td class=\"mono\">{p.ProcessId}</td>");
                sb.AppendLine($"                  <td><strong>{E(p.ProcessName)}</strong></td>");
                sb.AppendLine($"                  <td class=\"mono\">{E(startStr)}</td>");
                sb.AppendLine($"                  <td><code class=\"mono path-code\">{E(p.ExecutablePath)}</code></td>");
                sb.AppendLine($"                  <td><code class=\"mono path-code\">{E(Truncate(p.SanitizedCommandLine, 120))}</code></td>");
                sb.AppendLine($"                  <td><span class=\"pill {(p.ModuleStatus == ModuleEnumerationStatus.Complete ? "pill-ok" : "pill-warn")}\">{p.ModuleStatus}</span></td>");
                sb.AppendLine("                </tr>");
            }
            sb.AppendLine("              </tbody>");
            sb.AppendLine("            </table>");
            sb.AppendLine("          </div>");
        }
        sb.AppendLine("        </div>");

        // 4. Category summary cards (one click opens that category view!)
        int procFindings = report.Findings.Count(f => f.Category is FindingCategory.ProcessInjection or FindingCategory.JvmEnvironment || f.EvidenceCategory is EvidenceCategory.Injected or EvidenceCategory.RunningProcess or EvidenceCategory.LoadedModule);
        int modFindings = report.Findings.Count(f => f.Category is FindingCategory.ModIntegrity or FindingCategory.PolicyViolation);
        int fileMacroFindings = report.Findings.Count(f => f.Category is FindingCategory.CheatArtifact or FindingCategory.FileDeletion && f.EvidenceCategory is EvidenceCategory.Disk or EvidenceCategory.FileDeletion);
        int historyFindings = report.Findings.Count(f => f.Category is FindingCategory.ExecutionArtifacts or FindingCategory.RegistryArtifact or FindingCategory.UsbArtifact);
        int netBrowserFindings = report.Findings.Count(f => f.Category is FindingCategory.BrowserHistory or FindingCategory.NetworkAnomaly || f.RuleId.StartsWith("DRV-", StringComparison.OrdinalIgnoreCase));

        sb.AppendLine("        <div class=\"cat-grid\">");
        AppendCategoryCard(sb, "Instances &amp; Mods", $"{report.MinecraftInstallations.Count} profiles · {report.ModInventory.Count} mods", $"{modFindings} mod/policy finding(s), {report.SummaryCounts.UnverifiedMods} unverified", modFindings > 0 || report.SummaryCounts.ProhibitedMods > 0, "tab-mods");
        AppendCategoryCard(sb, "Processes &amp; Runtime", $"{report.RunningProcesses.Count} active process(es) · {report.LoadedModules.Count} DLLs", $"{procFindings} runtime / hook / thread finding(s)", procFindings > 0, "tab-runtime");
        AppendCategoryCard(sb, "Staged Files, Macros &amp; Bin", $"{report.FileDiscoveries.Count} staged or deleted item(s)", $"{fileMacroFindings} disk / disguised / macro finding(s)", fileMacroFindings > 0, "tab-history");
        AppendCategoryCard(sb, "Execution &amp; Registry", $"{report.ExecutionHistory.Count} history record(s)", $"{historyFindings} Prefetch, BAM, PowerShell or anti-forensic hit(s)", historyFindings > 0, "tab-history");
        AppendCategoryCard(sb, "Browser, DNS &amp; Drivers", $"{report.BrowserEvidence.Count} browser match(es) · {report.ServicesAndDrivers.Count} drivers", $"{netBrowserFindings} domain, host or driver flag(s)", netBrowserFindings > 0, "tab-history");
        AppendCategoryCard(sb, "Forensic Correlation", $"{report.CorrelatedAssessments.Count} software state(s)", $"{report.CollectionOutcomes.Count} collector status report(s)", incompleteCoverage, "tab-diagnostics");
        sb.AppendLine("        </div>");

        // 5. Recent chronological timeline + quick instance path list
        sb.AppendLine("        <div class=\"split-2\">");
        sb.AppendLine("          <div class=\"panel\">");
        sb.AppendLine("            <div class=\"panel-head\"><h2 class=\"panel-title\">Discovered Minecraft Roots</h2><button type=\"button\" class=\"btn-link no-print\" onclick=\"jumpTab('tab-mods')\">Open all &rarr;</button></div>");
        if (report.MinecraftInstallations.Count == 0)
        {
            sb.AppendLine("            <div class=\"empty-state\">No Minecraft installations found in standard directories.</div>");
        }
        else
        {
            sb.AppendLine("            <ul class=\"inst-quick-list\">");
            foreach (var inst in report.MinecraftInstallations)
            {
                int count = report.ModInventory.Count(m => string.Equals(m.MinecraftInstanceId, inst.InstanceId, StringComparison.OrdinalIgnoreCase));
                sb.AppendLine("              <li>");
                sb.AppendLine($"                <div class=\"inst-quick-top\"><strong>{E(inst.Name)}</strong><span class=\"pill pill-muted\">{E(inst.LauncherType)} &middot; {count} mods</span></div>");
                sb.AppendLine($"                <div class=\"mono path-muted\">{E(inst.RootPath)}</div>");
                sb.AppendLine("              </li>");
            }
            sb.AppendLine("            </ul>");
        }
        sb.AppendLine("          </div>");

        sb.AppendLine("          <div class=\"panel\">");
        sb.AppendLine("            <div class=\"panel-head\"><h2 class=\"panel-title\">Recent Timeline Events (IST)</h2></div>");
        if (report.TimelineEvents.Count == 0)
        {
            sb.AppendLine("            <div class=\"empty-state\">No timestamped timeline events captured.</div>");
        }
        else
        {
            DateTimeOffset? javawStartUtc = report.RunningProcesses
                .Where(p => p.ProcessName.StartsWith("java", StringComparison.OrdinalIgnoreCase) && p.StartTime.HasValue)
                .Select(p => (DateTimeOffset?)p.StartTime!.Value.ToUniversalTime())
                .OrderByDescending(t => t)
                .FirstOrDefault();

            sb.AppendLine("            <ul class=\"timeline-list\">");
            foreach (var ev in report.TimelineEvents.Take(20))
            {
                string rel = Correlation.FindingCategoryMapper.FormatSessionRelativeOffset(ev.Timestamp, javawStartUtc, report.ScanStartedAt);
                sb.AppendLine("              <li>");
                sb.AppendLine($"                <span class=\"mono tl-time\">{E(ForensicTimeFormatter.FormatIstCompact(ev.Timestamp))}<br/><small class=\"text-muted\">{E(rel)}</small></span>");
                sb.AppendLine($"                <span class=\"tl-body\"><span class=\"pill pill-muted\">{E(ev.Source)}</span> {E(ev.Description)}</span>");
                sb.AppendLine("              </li>");
            }
            sb.AppendLine("            </ul>");
        }
        sb.AppendLine("          </div>");
        sb.AppendLine("        </div>");

        sb.AppendLine("      </section>");
    }

    private static void AppendInstancesAndModsTab(StringBuilder sb, StandaloneReport report)
    {
        sb.AppendLine("      <section id=\"tab-mods\" class=\"tab-pane\">");
        sb.AppendLine("        <div class=\"toolbar no-print\">");
        sb.AppendLine("          <div class=\"filter-row\">");
        sb.AppendLine("            <button type=\"button\" class=\"filter-btn active\" onclick=\"filterMods('all', this)\">All Mods (" + report.ModInventory.Count + ")</button>");
        sb.AppendLine("            <button type=\"button\" class=\"filter-btn\" onclick=\"filterMods('flagged', this)\">Prohibited / Flagged (" + report.ModInventory.Count(m => m.GameplayPolicy.StartsWith("PROHIBITED", StringComparison.OrdinalIgnoreCase) || m.FlagsSummary.Count > 0 || m.HasConflictingSignals) + ")</button>");
        sb.AppendLine("            <button type=\"button\" class=\"filter-btn\" onclick=\"filterMods('verified', this)\">Verified (" + report.SummaryCounts.VerifiedMods + ")</button>");
        sb.AppendLine("            <button type=\"button\" class=\"filter-btn\" onclick=\"filterMods('unverified', this)\">Unverified (" + report.SummaryCounts.UnverifiedMods + ")</button>");
        sb.AppendLine("          </div>");
        sb.AppendLine("          <input type=\"text\" id=\"modSearch\" class=\"search-box\" placeholder=\"Filter mods by name, file, mod ID, hash...\" oninput=\"searchMods()\" />");
        sb.AppendLine("        </div>");

        if (report.MinecraftInstallations.Count == 0 && report.ModInventory.Count == 0)
        {
            sb.AppendLine("        <div class=\"panel\"><div class=\"empty-state\">No Minecraft profiles or mod JARs discovered.</div></div>");
        }
        else
        {
            var matchedModRefs = new HashSet<DiscoveredModItem>();
            foreach (var inst in report.MinecraftInstallations)
            {
                var instMods = report.ModInventory
                    .Where(m => string.Equals(m.MinecraftInstanceId, inst.InstanceId, StringComparison.OrdinalIgnoreCase))
                    .ToList();
                foreach (var m in instMods) matchedModRefs.Add(m);

                AppendInstanceModsCard(sb, inst.Name, inst.LauncherType, inst.RootPath, inst.ModsPath, inst.GameVersion, inst.Loader, inst.InspectionStatus, instMods);
            }

            var unassignedMods = report.ModInventory.Where(m => !matchedModRefs.Contains(m)).ToList();
            if (unassignedMods.Count > 0)
            {
                AppendInstanceModsCard(sb, "Other / Unassigned Mods", "Standalone", "", "", null, null, "Inspected", unassignedMods);
            }
        }
        sb.AppendLine("      </section>");
    }

    private static void AppendInstanceModsCard(
        StringBuilder sb,
        string name,
        string launcher,
        string rootPath,
        string modsPath,
        string? gameVersion,
        string? loader,
        string status,
        List<DiscoveredModItem> mods)
    {
        int prohibited = mods.Count(m => m.GameplayPolicy.StartsWith("PROHIBITED", StringComparison.OrdinalIgnoreCase));
        int verified = mods.Count(m => m.Verified);
        string openAttr = mods.Count > 0 ? " open" : string.Empty;

        sb.AppendLine($"        <details class=\"panel instance-card\"{openAttr}>");
        sb.AppendLine("          <summary class=\"instance-summary\">");
        sb.AppendLine("            <div class=\"inst-title-group\">");
        sb.AppendLine($"              <span class=\"pill pill-muted\">{E(launcher)}</span>");
        sb.AppendLine($"              <strong class=\"inst-name\">{E(name)}</strong>");
        if (!string.IsNullOrWhiteSpace(gameVersion) || !string.IsNullOrWhiteSpace(loader))
            sb.AppendLine($"              <span class=\"mono text-muted\">{E($"{loader ?? ""} {gameVersion ?? ""}".Trim())}</span>");
        sb.AppendLine("            </div>");
        sb.AppendLine("            <div class=\"inst-badges\">");
        sb.AppendLine($"              <span class=\"pill pill-muted mono\">{mods.Count} mods</span>");
        if (verified > 0)
            sb.AppendLine($"              <span class=\"pill pill-ok mono\">{verified} verified</span>");
        if (prohibited > 0)
            sb.AppendLine($"              <span class=\"pill pill-danger mono\">{prohibited} prohibited</span>");
        sb.AppendLine($"              <span class=\"pill pill-muted\">{E(status)}</span>");
        sb.AppendLine("            </div>");
        sb.AppendLine("          </summary>");

        sb.AppendLine("          <div class=\"inst-paths\">");
        if (!string.IsNullOrWhiteSpace(rootPath))
            sb.AppendLine($"            <div><span class=\"meta-k\">Root Location:</span> <code class=\"mono path-code\">{E(rootPath)}</code></div>");
        if (!string.IsNullOrWhiteSpace(modsPath))
            sb.AppendLine($"            <div><span class=\"meta-k\">Mods Folder:</span> <code class=\"mono path-code\">{E(modsPath)}</code></div>");
        sb.AppendLine("          </div>");

        if (mods.Count == 0)
        {
            sb.AppendLine("          <div class=\"empty-state\">No JAR archives inside this profile's mods folder.</div>");
        }
        else
        {
            sb.AppendLine("          <div class=\"table-scroll\">");
            sb.AppendLine("            <table class=\"tbl\">");
            sb.AppendLine("              <thead><tr><th>Mod Name / ID</th><th>File</th><th>Verification</th><th>Policy</th><th>Flags &amp; Notes</th><th>SHA-256</th></tr></thead>");
            sb.AppendLine("              <tbody>");
            foreach (var m in mods.OrderByDescending(x => x.GameplayPolicy.StartsWith("PROHIBITED", StringComparison.OrdinalIgnoreCase)).ThenBy(x => x.FileName, StringComparer.OrdinalIgnoreCase))
            {
                bool isFlagged = m.GameplayPolicy.StartsWith("PROHIBITED", StringComparison.OrdinalIgnoreCase) || m.FlagsSummary.Count > 0 || m.HasConflictingSignals;
                string tags = $"{(m.Verified ? "verified" : "unverified")} {(isFlagged ? "flagged" : "")}".Trim();
                string verBadge = m.Verified ? "pill-ok" : "pill-warn";
                string polBadge = m.GameplayPolicy.StartsWith("PROHIBITED", StringComparison.OrdinalIgnoreCase) ? "pill-danger" :
                                  m.GameplayPolicy == "ALLOWED" ? "pill-ok" : "pill-muted";
                string dlText = m.DownloadCount.HasValue ? $" ({m.DownloadCount.Value.ToString("N0", System.Globalization.CultureInfo.InvariantCulture)} downloads)" : string.Empty;
                string flagsText = m.FlagsSummary.Count > 0 ? string.Join(", ", m.FlagsSummary) : m.ConflictDetails ?? m.PolicyReason;

                sb.AppendLine($"                <tr class=\"mod-row\" data-mod-tags=\"{tags}\">");
                sb.AppendLine($"                  <td><strong>{E(m.Name)}</strong><br/><span class=\"mono text-muted\">{E(m.ModId)} &middot; {E(m.Loader)} {E(m.Version)}</span></td>");
                sb.AppendLine($"                  <td class=\"mono\">{E(m.FileName)}</td>");
                sb.AppendLine($"                  <td><span class=\"pill {verBadge}\">{E(m.VerificationState)}</span><br/><span class=\"text-muted\">{E(m.VerificationProvider)}{E(dlText)}</span></td>");
                sb.AppendLine($"                  <td><span class=\"pill {polBadge}\">{E(m.GameplayPolicy)}</span></td>");
                sb.AppendLine($"                  <td>{E(Truncate(flagsText, 140))}</td>");
                sb.AppendLine($"                  <td><code class=\"mono\" title=\"{E(m.Sha256)}\">{(m.Sha256.Length >= 12 ? E(m.Sha256[..12]) + "..." : E(m.Sha256))}</code></td>");
                sb.AppendLine("                </tr>");
            }
            sb.AppendLine("              </tbody>");
            sb.AppendLine("            </table>");
            sb.AppendLine("          </div>");
        }
        sb.AppendLine("        </details>");
    }

    private static void AppendFindingsTab(StringBuilder sb, StandaloneReport report)
    {
        sb.AppendLine("      <section id=\"tab-findings\" class=\"tab-pane\">");
        sb.AppendLine("        <div class=\"toolbar no-print\">");
        sb.AppendLine("          <div class=\"filter-row\">");
        sb.AppendLine("            <button type=\"button\" class=\"filter-btn active\" onclick=\"filterFindings('all', this)\">All</button>");
        sb.AppendLine("            <button type=\"button\" class=\"filter-btn\" onclick=\"filterFindings('critical', this)\">Critical</button>");
        sb.AppendLine("            <button type=\"button\" class=\"filter-btn\" onclick=\"filterFindings('high', this)\">High</button>");
        sb.AppendLine("            <button type=\"button\" class=\"filter-btn\" onclick=\"filterFindings('medium', this)\">Medium</button>");
        sb.AppendLine("            <button type=\"button\" class=\"filter-btn\" onclick=\"filterFindings('low', this)\">Low</button>");
        sb.AppendLine("            <button type=\"button\" class=\"filter-btn\" onclick=\"filterFindings('informational', this)\">Info</button>");
        sb.AppendLine("          </div>");
        sb.AppendLine("          <input type=\"text\" id=\"findingSearch\" class=\"search-box\" placeholder=\"Search findings, paths, rule IDs, processes...\" oninput=\"searchFindings()\" />");
        sb.AppendLine("        </div>");

        if (report.Findings.Count == 0)
        {
            sb.AppendLine("        <div class=\"panel\"><div class=\"empty-state\">No suspicious indicators or cheat artifacts recorded within the audited scope.</div></div>");
        }
        else
        {
            foreach (var f in report.Findings.OrderByDescending(x => x.Severity))
            {
                string sevTag = f.Severity.ToString().ToLowerInvariant();
                string bucket = Correlation.FindingCategoryMapper.Classify(f);
                string bucketPill = bucket switch
                {
                    Correlation.FindingCategoryMapper.ActiveInjection => "pill-danger",
                    Correlation.FindingCategoryMapper.ConfirmedCheat => "pill-danger",
                    Correlation.FindingCategoryMapper.AntiForensicTampering => "pill-warn",
                    _ => "pill-muted"
                };
                string sevPill = f.Severity is Severity.Critical or Severity.High ? "pill-danger" :
                                 f.Severity == Severity.Medium ? "pill-warn" :
                                 f.Severity == Severity.Low ? "pill-muted" : "pill-muted";

                string tierPill = f.EvidenceTier switch
                {
                    EvidenceTier.VerifiedProof => "pill-danger",
                    EvidenceTier.UnverifiedHistoricalLead => "pill-warn",
                    EvidenceTier.AntiForensicAnomaly => "pill-warn",
                    _ => "pill-muted"
                };
                string tierLabel = EvidenceTierClassifier.FormatTierLabel(f.EvidenceTier);
                string ageLabel = EvidenceTierClassifier.FormatBucketLabel(f.RecencyBucket);

                sb.AppendLine($"        <article class=\"panel finding-card finding-{sevTag}\">");
                sb.AppendLine("          <div class=\"finding-head\">");
                sb.AppendLine("            <div class=\"finding-badges\">");
                sb.AppendLine($"              <span class=\"pill {sevPill}\">{f.Severity}</span>");
                sb.AppendLine($"              <span class=\"pill {tierPill}\">{E(tierLabel)}</span>");
                sb.AppendLine($"              <span class=\"pill pill-muted\">{E(ageLabel)}</span>");
                sb.AppendLine($"              <span class=\"pill {bucketPill}\">{E(bucket)}</span>");
                sb.AppendLine($"              <span class=\"pill pill-muted\">{f.EvidenceCategory}</span>");
                sb.AppendLine($"              <span class=\"pill pill-muted mono\">{E(f.RuleId)}</span>");
                if (f.IsInScanWindow)
                    sb.AppendLine("              <span class=\"pill pill-warn\">Active Session</span>");
                sb.AppendLine("            </div>");
                sb.AppendLine($"            <h3 class=\"finding-title\">{E(f.FindingTitle)}</h3>");
                sb.AppendLine($"            <div class=\"finding-meta mono\">Source: {E(f.EvidenceSource)} &middot; Confidence: {f.Confidence} &middot; State: {f.SoftwareState}</div>");
                if (!string.IsNullOrWhiteSpace(f.EvidenceBasis))
                    sb.AppendLine($"            <div class=\"finding-meta\" style=\"margin-top:4px\"><strong>Basis:</strong> {E(f.EvidenceBasis)}</div>");
                sb.AppendLine("          </div>");

                if (!string.IsNullOrWhiteSpace(f.FilePath))
                    sb.AppendLine($"          <div class=\"finding-kv\"><span class=\"meta-k\">Location:</span> <code class=\"mono path-code\">{E(f.GetRedactedPath())}</code></div>");
                if (!string.IsNullOrWhiteSpace(f.FileSha256))
                    sb.AppendLine($"          <div class=\"finding-kv\"><span class=\"meta-k\">SHA-256:</span> <code class=\"mono\">{E(f.FileSha256)}</code></div>");
                if (f.TargetProcessId.HasValue)
                    sb.AppendLine($"          <div class=\"finding-kv\"><span class=\"meta-k\">Process:</span> <span class=\"mono\">PID {f.TargetProcessId} ({E(f.TargetProcessName ?? "javaw")})</span></div>");

                sb.AppendLine($"          <p class=\"finding-body\">{E(!string.IsNullOrWhiteSpace(f.Interpretation) ? f.Interpretation : f.TechnicalExplanation)}</p>");
                if (!string.IsNullOrWhiteSpace(f.WhyItMatters))
                    sb.AppendLine($"          <div class=\"finding-kv\"><span class=\"meta-k\">Why It Matters:</span> {E(f.WhyItMatters)}</div>");

                sb.AppendLine("          <div class=\"evidence-pair\">");
                sb.AppendLine($"            <div class=\"ev-box ev-proven\"><div class=\"ev-lbl\">What This Proves</div><div>{E(!string.IsNullOrWhiteSpace(f.WhatIsProven) ? f.WhatIsProven : f.Interpretation)}</div></div>");
                sb.AppendLine($"            <div class=\"ev-box ev-limit\"><div class=\"ev-lbl\">Limitations &amp; Not Proven</div><div>{E(!string.IsNullOrWhiteSpace(f.WhatIsNotProven) ? f.WhatIsNotProven : f.Limitations)}</div></div>");
                sb.AppendLine("          </div>");
                if (!string.IsNullOrWhiteSpace(f.AlternativeLegitimateExplanations) || !string.IsNullOrWhiteSpace(f.RecommendedReview))
                {
                    sb.AppendLine($"          <div class=\"finding-foot\"><strong>Alt Explanation:</strong> {E(f.AlternativeLegitimateExplanations)} &middot; <strong>Review:</strong> {E(f.RecommendedReview)}</div>");
                }
                var kb = KnowledgeBaseLoader.ResolveForRule(f.RuleId);
                if (kb != null)
                {
                    sb.AppendLine("          <details class=\"kb-drawer\">");
                    sb.AppendLine($"            <summary>How This Works &amp; Manual Verification <span class=\"mono text-muted\">({E(kb.Id)} · {E(kb.Category)})</span></summary>");
                    sb.AppendLine("            <div class=\"kb-drawer-body\">");
                    if (!string.IsNullOrWhiteSpace(kb.HowItWorks))
                        sb.AppendLine($"              <p><strong>Technique:</strong> {E(kb.HowItWorks)}</p>");
                    if (kb.ManualVerification.Count > 0)
                    {
                        sb.AppendLine("              <div><strong>Manual Verification Steps:</strong><ul class=\"kb-steps\">");
                        foreach (var step in kb.ManualVerification)
                            sb.AppendLine($"                <li>{E(step)}</li>");
                        sb.AppendLine("              </ul></div>");
                    }
                    if (!string.IsNullOrWhiteSpace(kb.FalsePositiveNotes))
                        sb.AppendLine($"              <p class=\"text-muted\"><strong>False-Positive Notes:</strong> {E(kb.FalsePositiveNotes)}</p>");
                    sb.AppendLine("            </div>");
                    sb.AppendLine("          </details>");
                }
                sb.AppendLine("        </article>");
            }
        }
        sb.AppendLine("      </section>");
    }

    private static void AppendRuntimeTab(StringBuilder sb, StandaloneReport report)
    {
        sb.AppendLine("      <section id=\"tab-runtime\" class=\"tab-pane\">");
        sb.AppendLine("        <div class=\"panel\">");
        sb.AppendLine("          <h2 class=\"panel-title\">Running Target Processes</h2>");
        if (report.RunningProcesses.Count == 0)
        {
            sb.AppendLine("          <div class=\"empty-state\">No active target processes captured.</div>");
        }
        else
        {
            sb.AppendLine("          <div class=\"table-scroll\"><table class=\"tbl\">");
            sb.AppendLine("            <thead><tr><th>PID</th><th>Name</th><th>Parent</th><th>Start (IST)</th><th>Executable &amp; Redacted Command Line</th></tr></thead>");
            sb.AppendLine("            <tbody>");
            foreach (var p in report.RunningProcesses)
            {
                sb.AppendLine("              <tr>");
                sb.AppendLine($"                <td class=\"mono\">{p.ProcessId}</td>");
                sb.AppendLine($"                <td><strong>{E(p.ProcessName)}</strong></td>");
                sb.AppendLine($"                <td class=\"mono\">{E(p.ParentProcessName)} ({p.ParentProcessId?.ToString() ?? "?"})</td>");
                sb.AppendLine($"                <td class=\"mono\">{E(ForensicTimeFormatter.FormatIstDateTime(p.StartTime, "?"))}</td>");
                sb.AppendLine($"                <td><code class=\"mono path-code\">{E(p.ExecutablePath)}</code><br/><small class=\"mono text-muted\">{E(p.SanitizedCommandLine)}</small></td>");
                sb.AppendLine("              </tr>");
            }
            sb.AppendLine("            </tbody></table></div>");
        }
        sb.AppendLine("        </div>");

        sb.AppendLine("        <div class=\"panel\">");
        sb.AppendLine("          <div class=\"panel-head\">");
        sb.AppendLine($"            <div><h2 class=\"panel-title\">Loaded Modules ({report.LoadedModules.Count})</h2><p class=\"panel-sub\">Showing up to 250 modules inspected inside target JVM processes</p></div>");
        sb.AppendLine("            <input type=\"text\" id=\"moduleSearch\" class=\"search-box no-print\" placeholder=\"Filter DLL name or signer...\" oninput=\"searchModules()\" />");
        sb.AppendLine("          </div>");
        if (report.LoadedModules.Count == 0)
        {
            sb.AppendLine("          <div class=\"empty-state\">No loaded modules recorded.</div>");
        }
        else
        {
            sb.AppendLine("          <div class=\"table-scroll\"><table class=\"tbl\">");
            sb.AppendLine("            <thead><tr><th>Module</th><th>Trust / Signer</th><th>Location Path</th><th>Provenance Assessment</th></tr></thead>");
            sb.AppendLine("            <tbody>");
            foreach (var m in report.LoadedModules
                .OrderByDescending(x => x.IsInTempDirectory || !x.IsTrustedSignature)
                .Take(250))
            {
                string signPill = m.IsTrustedSignature ? "pill-ok" : "pill-warn";
                sb.AppendLine("              <tr class=\"module-row\">");
                sb.AppendLine($"                <td class=\"mono\"><strong>{E(m.ModuleName)}</strong></td>");
                sb.AppendLine($"                <td><span class=\"pill {signPill}\">{(m.IsTrustedSignature ? "Trusted" : "Unsigned/Unverified")}</span><br/><small class=\"text-muted\">{E(m.SignerSubject)}</small></td>");
                sb.AppendLine($"                <td><code class=\"mono path-code\">{E(m.FilePath)}</code></td>");
                sb.AppendLine($"                <td>{E(m.ProvenanceAssessment)}</td>");
                sb.AppendLine("              </tr>");
            }
            sb.AppendLine("            </tbody></table></div>");
        }
        sb.AppendLine("        </div>");
        sb.AppendLine("        <div class=\"panel\">");
        sb.AppendLine($"          <h2 class=\"panel-title\">Live HotSpot Metaspace &amp; CoW (.text) Audit ({report.MetaspaceAudits.Count})</h2>");
        sb.AppendLine("          <p class=\"panel-sub\">Dynamic gHotSpotVMStructs class diff against verified disk JARs (immune to -XX:+DisableAttachMechanism) and QueryWorkingSetEx MEM_IMAGE CoW scar check (JIT CodeCache excluded).</p>");
        if (report.MetaspaceAudits.Count == 0)
        {
            sb.AppendLine("          <div class=\"empty-state\">No live javaw.exe HotSpot process audited during this scan.</div>");
        }
        else
        {
            sb.AppendLine("          <div class=\"table-scroll\"><table class=\"tbl\"><thead><tr><th>PID</th><th>Status</th><th>Classes / Verified / Orphans</th><th>CoW .text / Handle Notes</th><th>Details</th></tr></thead><tbody>");
            foreach (var ma in report.MetaspaceAudits)
            {
                string stPill = ma.OrphanGameClasses.Count > 0 || ma.CowModifiedImagePages.Count > 0 ? "pill-warn" : (ma.Status == "Complete" ? "pill-ok" : "pill-muted");
                string cowStr = ma.CowModifiedImagePages.Count > 0 ? string.Join(", ", ma.CowModifiedImagePages.Take(6)) : "None";
                if (ma.HandleDiscrepancyJars.Count > 0) cowStr += " | " + string.Join("; ", ma.HandleDiscrepancyJars);
                string orphanSample = ma.OrphanGameClasses.Count > 0 ? $" • Orphans: {string.Join(", ", ma.OrphanGameClasses.Take(6))}" : string.Empty;
                sb.AppendLine($"            <tr><td class=\"mono\">{ma.ProcessId} ({E(ma.ProcessName)})</td><td><span class=\"pill {stPill}\">{E(ma.Status)}</span></td><td class=\"mono\">{ma.TotalClassesEnumerated} / {ma.VerifiedDiskClassesMatched} / {ma.OrphanGameClasses.Count}</td><td>{E(cowStr)}</td><td>{E(ma.DiagnosticNote + orphanSample)}</td></tr>");
            }
            sb.AppendLine("          </tbody></table></div>");
        }
        sb.AppendLine("        </div>");

        sb.AppendLine("      </section>");
    }

    private static void AppendHistoryAndFilesTab(StringBuilder sb, StandaloneReport report)
    {
        sb.AppendLine("      <section id=\"tab-history\" class=\"tab-pane\">");

        // v5.0.0: Recovered Deleted Artifacts (VSS + Raw $MFT / TRIM)
        sb.AppendLine("        <div class=\"panel\">");
        sb.AppendLine($"          <h2 class=\"panel-title\">Recovered Deleted Artifacts — VSS &amp; Raw $MFT ({report.RecoveredArtifacts.Count})</h2>");
        if (report.RecoveredArtifacts.Count == 0)
        {
            sb.AppendLine("          <div class=\"empty-state\">No deleted game/staging artifacts recovered from existing Volume Shadow Copies or raw $MFT records.</div>");
        }
        else
        {
            sb.AppendLine("          <div class=\"table-scroll\"><table class=\"tbl\"><thead><tr><th>Source</th><th>Path</th><th>Size</th><th>Bytes / TRIM</th><th>SHA-256 / Verification</th></tr></thead><tbody>");
            foreach (var ra in report.RecoveredArtifacts.Take(120))
            {
                string recoveryState = ra.BytesRecovered ? "Recovered" : (ra.VolumeTrimEnabled ? "Metadata Only (TRIM On)" : "Metadata Only");
                sb.AppendLine($"            <tr><td><span class=\"pill {(ra.MatchedCheatOrBehavior != null ? "pill-danger" : "pill-muted")}\">{E(ra.Source)}</span></td><td><code class=\"mono path-code\">{E(ra.OriginalPath)}</code></td><td class=\"mono\">{ra.FileSizeBytes:N0} B</td><td>{E(recoveryState)}</td><td><code class=\"mono\">{E(ra.Sha256 ?? "—")}</code><br/><small class=\"text-muted\">{E(ra.VerificationSummary)}</small></td></tr>");
            }
            sb.AppendLine("          </tbody></table></div>");
        }
        sb.AppendLine("        </div>");

        // v5.0.0: Compressed Session Log Correlator (.log.gz + latest.log)
        sb.AppendLine("        <div class=\"panel\">");
        sb.AppendLine($"          <h2 class=\"panel-title\">Minecraft Session Logs Correlated (.log.gz + latest.log) ({report.SessionLogCorrelations.Count})</h2>");
        if (report.SessionLogCorrelations.Count == 0)
        {
            sb.AppendLine("          <div class=\"empty-state\">No readable Minecraft session logs found.</div>");
        }
        else
        {
            sb.AppendLine("          <div class=\"table-scroll\"><table class=\"tbl\"><thead><tr><th>Instance</th><th>Log File</th><th>Loader / MC</th><th>Duration</th><th>Mods / MP Joins</th><th>Traces</th></tr></thead><tbody>");
            foreach (var sl in report.SessionLogCorrelations.Take(80))
            {
                string mpTxt = sl.JoinedMultiplayer ? $"MP: {string.Join(", ", sl.ServerJoinEvents.Take(2))}" : "SP/Menu";
                string traceTxt = sl.SuspiciousTraceLines.Count > 0 ? string.Join("; ", sl.SuspiciousTraceLines.Take(2)) : (sl.IsCorruptOrTruncated ? "Corrupt/Truncated" : "Clean");
                sb.AppendLine($"            <tr><td>{E(sl.InstanceName)}</td><td class=\"mono\">{E(sl.LogFileName)}</td><td class=\"mono\">{E(sl.Loader ?? "?")} / {E(sl.MinecraftVersion ?? "?")}</td><td class=\"mono\">{(sl.EstimatedDurationMinutes.HasValue ? sl.EstimatedDurationMinutes.Value.ToString("F0") + "m" : "—")}</td><td>{sl.LoadedModIds.Count} mod(s) &middot; {E(mpTxt)}</td><td>{E(traceTxt)}</td></tr>");
            }
            sb.AppendLine("          </tbody></table></div>");
        }
        sb.AppendLine("        </div>");

        // v5.0.0: Amcache SHA-1 & SRUM Proof
        if (report.AmcacheEntries.Count > 0 || report.SrumEntries.Count > 0)
        {
            sb.AppendLine("        <div class=\"panel\">");
            sb.AppendLine($"          <h2 class=\"panel-title\">Amcache SHA-1 ({report.AmcacheEntries.Count}) &amp; SRUM Execution/Network ({report.SrumEntries.Count})</h2>");
            if (report.AmcacheEntries.Count > 0)
            {
                sb.AppendLine("          <div class=\"table-scroll\"><table class=\"tbl\"><thead><tr><th>Table</th><th>File</th><th>SHA-1 (FileId)</th><th>PCA / Disk</th></tr></thead><tbody>");
                foreach (var ac in report.AmcacheEntries.OrderByDescending(x => x.IsSuspicious).Take(80))
                {
                    string shaNote = (ac.Sha1 ?? "—") + (ac.Sha1CappedAt30MiB ? " (first 30 MiB only)" : string.Empty);
                    sb.AppendLine($"            <tr><td class=\"mono\">{E(ac.TableName)}</td><td><code class=\"mono path-code\">{E(ac.FilePath)}</code></td><td class=\"mono\">{E(shaNote)}</td><td>{(ac.MatchedPcaLog ? "PCA✓" : "—")} / {(ac.ExistsOnDisk ? "On Disk" : "Deleted")}</td></tr>");
                }
                sb.AppendLine("          </tbody></table></div>");
            }
            if (report.SrumEntries.Count > 0)
            {
                sb.AppendLine("          <div class=\"table-scroll\" style=\"margin-top:12px\"><table class=\"tbl\"><thead><tr><th>SRUM Table</th><th>App Path</th><th>Timestamp (IST)</th><th>Sent / Recv</th><th>CPU / Disk</th></tr></thead><tbody>");
                foreach (var sr in report.SrumEntries.OrderByDescending(x => x.IsSuspicious).Take(80))
                {
                    sb.AppendLine($"            <tr><td class=\"mono\">{E(sr.TableType)}</td><td><code class=\"mono path-code\">{E(sr.AppPath)}</code></td><td class=\"mono\">{E(ForensicTimeFormatter.FormatIstDateTime(sr.TimestampUtc, "—"))}</td><td class=\"mono\">{sr.BytesSent:N0} / {sr.BytesReceived:N0} B</td><td class=\"mono\">{(sr.ExistsOnDisk ? "On Disk" : "Deleted")}</td></tr>");
                }
                sb.AppendLine("          </tbody></table></div>");
            }
            sb.AppendLine("        </div>");
        }

        sb.AppendLine("        <div class=\"panel\">");
        sb.AppendLine($"          <h2 class=\"panel-title\">Discovered Staging &amp; Deleted Files ({report.FileDiscoveries.Count})</h2>");
        if (report.FileDiscoveries.Count == 0)
        {
            sb.AppendLine("          <div class=\"empty-state\">No flagged files discovered in Downloads, Desktop, Startup, Temp, or Recycle Bin.</div>");
        }
        else
        {
            sb.AppendLine("          <div class=\"table-scroll\"><table class=\"tbl\">");
            sb.AppendLine("            <thead><tr><th>File</th><th>Path</th><th>Size</th><th>Modified (IST)</th><th>Reason</th></tr></thead>");
            sb.AppendLine("            <tbody>");
            foreach (var f in report.FileDiscoveries)
            {
                sb.AppendLine($"              <tr><td><strong>{E(f.FileName)}</strong></td><td><code class=\"mono path-code\">{E(f.FilePath)}</code></td><td class=\"mono\">{f.FileSizeBytes:N0} B</td><td class=\"mono\">{E(ForensicTimeFormatter.FormatIstDateTime(f.LastModified))}</td><td>{E(f.SuspicionReason)}</td></tr>");
            }
            sb.AppendLine("            </tbody></table></div>");
        }
        sb.AppendLine("        </div>");

        sb.AppendLine("        <div class=\"panel\">");
        sb.AppendLine($"          <h2 class=\"panel-title\">Execution History ({report.ExecutionHistory.Count})</h2>");
        if (report.ExecutionHistory.Count == 0)
        {
            sb.AppendLine("          <div class=\"empty-state\">No relevant Prefetch, BAM, WER, USN, or PowerShell entries extracted.</div>");
        }
        else
        {
            sb.AppendLine("          <div class=\"table-scroll\"><table class=\"tbl\">");
            sb.AppendLine("            <thead><tr><th>Source</th><th>Application</th><th>Timestamp (IST)</th><th>Details</th></tr></thead>");
            sb.AppendLine("            <tbody>");
            foreach (var h in report.ExecutionHistory.Take(150))
            {
                sb.AppendLine($"              <tr><td><span class=\"pill pill-muted\">{E(h.Source)}</span></td><td class=\"mono\">{E(h.ApplicationName)}</td><td class=\"mono\">{E(ForensicTimeFormatter.FormatIstDateTime(h.LastExecutionTime, "Unavailable"))}</td><td>{E(h.Details)}</td></tr>");
            }
            sb.AppendLine("            </tbody></table></div>");
        }
        sb.AppendLine("        </div>");

        sb.AppendLine("        <div class=\"split-2\">");
        sb.AppendLine("          <div class=\"panel\">");
        sb.AppendLine($"            <h2 class=\"panel-title\">Browser Cheat-Domain Hits ({report.BrowserEvidence.Count})</h2>");
        if (report.BrowserEvidence.Count == 0)
        {
            sb.AppendLine("            <div class=\"empty-state\">No matching cheat domain visits found across audited browser profiles.</div>");
        }
        else
        {
            sb.AppendLine("            <div class=\"table-scroll\"><table class=\"tbl\">");
            sb.AppendLine("              <thead><tr><th>Browser</th><th>Domain</th><th>Visits</th><th>Last Visit (IST)</th></tr></thead><tbody>");
            foreach (var b in report.BrowserEvidence)
                sb.AppendLine($"                <tr><td>{E(b.BrowserName)}</td><td class=\"mono\">{E(b.Domain)}</td><td class=\"mono\">{b.VisitCount}</td><td class=\"mono\">{E(ForensicTimeFormatter.FormatIstDateTime(b.VisitTime, "Unknown"))}</td></tr>");
            sb.AppendLine("              </tbody></table></div>");
        }
        sb.AppendLine("          </div>");

        sb.AppendLine("          <div class=\"panel\">");
        sb.AppendLine($"            <h2 class=\"panel-title\">Notable Services &amp; Drivers ({report.ServicesAndDrivers.Count})</h2>");
        if (report.ServicesAndDrivers.Count == 0)
        {
            sb.AppendLine("            <div class=\"empty-state\">No unusual third-party services or BYOVD/macro drivers flagged.</div>");
        }
        else
        {
            sb.AppendLine("            <div class=\"table-scroll\"><table class=\"tbl\">");
            sb.AppendLine("              <thead><tr><th>Name</th><th>Type</th><th>Signature</th><th>Image Path</th></tr></thead><tbody>");
            foreach (var s in report.ServicesAndDrivers.Take(80))
                sb.AppendLine($"                <tr><td><strong>{E(s.Name)}</strong></td><td>{(s.IsDriver ? "Driver" : "Service")}</td><td><span class=\"pill {(s.IsTrustedSignature ? "pill-ok" : "pill-warn")}\">{(s.IsTrustedSignature ? "Trusted" : "Untrusted")}</span></td><td><code class=\"mono path-code\">{E(s.ImagePath)}</code></td></tr>");
            sb.AppendLine("              </tbody></table></div>");
        }
        sb.AppendLine("          </div>");
        sb.AppendLine("        </div>");

        sb.AppendLine("      </section>");
    }

    private static void AppendAltAccountsTab(StringBuilder sb, StandaloneReport report)
    {
        sb.AppendLine("      <section id=\"tab-alts\" class=\"tab-pane\">");
        sb.AppendLine("        <div class=\"panel\">");
        sb.AppendLine("          <div class=\"panel-head\">");
        sb.AppendLine($"            <div><h2 class=\"panel-title\">Discovered Minecraft Accounts ({report.AltAccounts.Count})</h2><p class=\"panel-sub\">Reads usernames, UUIDs, account types, launcher names, and last-used timestamps only. OAuth, access, and refresh tokens are never accessed or stored.</p></div>");
        sb.AppendLine("          </div>");
        if (report.AltAccounts.Count == 0)
        {
            sb.AppendLine("          <div class=\"empty-state\">No launcher account metadata or usercache records found.</div>");
        }
        else
        {
            sb.AppendLine("          <div class=\"table-scroll\"><table class=\"tbl\">");
            sb.AppendLine("            <thead><tr><th>Username</th><th>UUID</th><th>Account Type</th><th>Launcher</th><th>Last Used (IST)</th><th>Source</th></tr></thead>");
            sb.AppendLine("            <tbody>");
            foreach (var acc in report.AltAccounts)
            {
                sb.AppendLine("              <tr>");
                sb.AppendLine($"                <td><strong>{E(acc.Username)}</strong></td>");
                sb.AppendLine($"                <td><code class=\"mono\">{E(string.IsNullOrWhiteSpace(acc.Uuid) ? "—" : acc.Uuid)}</code></td>");
                sb.AppendLine($"                <td><span class=\"pill pill-muted\">{E(acc.AccountType)}</span></td>");
                sb.AppendLine($"                <td>{E(acc.LauncherSource)}</td>");
                sb.AppendLine($"                <td class=\"mono\">{E(ForensicTimeFormatter.FormatIstDateTime(acc.LastUsedUtc, "Unknown"))}</td>");
                sb.AppendLine($"                <td class=\"mono text-muted\">{E(acc.SourceFileName)}</td>");
                sb.AppendLine("              </tr>");
            }
            sb.AppendLine("            </tbody></table></div>");
        }
        sb.AppendLine("        </div>");
        sb.AppendLine("      </section>");
    }

    private static void AppendKnowledgeBaseTab(StringBuilder sb)
    {
        var bundle = KnowledgeBaseLoader.Bundle;
        sb.AppendLine("      <section id=\"tab-kb\" class=\"tab-pane\">");
        sb.AppendLine("        <div class=\"toolbar no-print\">");
        sb.AppendLine("          <div class=\"filter-row\">");
        sb.AppendLine($"            <button type=\"button\" class=\"filter-btn active\" onclick=\"filterKb('all', this)\">All ({bundle.Bypasses.Entries.Count + bundle.Cheats.Families.Count + bundle.OsGuides.Guides.Count + bundle.Tools.Tools.Count})</button>");
        sb.AppendLine($"            <button type=\"button\" class=\"filter-btn\" onclick=\"filterKb('bypass', this)\">Bypasses ({bundle.Bypasses.Entries.Count})</button>");
        sb.AppendLine($"            <button type=\"button\" class=\"filter-btn\" onclick=\"filterKb('cheat', this)\">Cheat Families ({bundle.Cheats.Families.Count})</button>");
        sb.AppendLine($"            <button type=\"button\" class=\"filter-btn\" onclick=\"filterKb('guide', this)\">OS Guides ({bundle.OsGuides.Guides.Count})</button>");
        sb.AppendLine($"            <button type=\"button\" class=\"filter-btn\" onclick=\"filterKb('tool', this)\">Read-Only Tools ({bundle.Tools.Tools.Count})</button>");
        sb.AppendLine("          </div>");
        sb.AppendLine("          <input type=\"text\" id=\"kbSearch\" class=\"search-box\" placeholder=\"Search techniques, OS, rule IDs, tools...\" oninput=\"searchKb()\" />");
        sb.AppendLine("        </div>");

        foreach (var b in bundle.Bypasses.Entries)
        {
            string osText = string.Join(" · ", b.Os);
            sb.AppendLine("        <details class=\"panel kb-card\" data-kb-kind=\"bypass\">");
            sb.AppendLine($"          <summary class=\"instance-summary\"><div class=\"inst-title-group\"><span class=\"pill pill-muted\">{E(b.Category)}</span><strong>{E(b.Title)}</strong></div><div class=\"inst-badges\"><span class=\"pill pill-muted mono\">{E(osText)}</span><span class=\"pill pill-warn\">{E(b.RiskLevel)}</span></div></summary>");
            sb.AppendLine("          <div class=\"kb-drawer-body\">");
            sb.AppendLine($"            <p>{E(b.Summary)}</p>");
            sb.AppendLine($"            <p><strong>How It Works:</strong> {E(b.HowItWorks)}</p>");
            if (b.ManualVerification.Count > 0)
            {
                sb.AppendLine("            <div><strong>Manual Verification:</strong><ul class=\"kb-steps\">");
                foreach (var s in b.ManualVerification) sb.AppendLine($"              <li>{E(s)}</li>");
                sb.AppendLine("            </ul></div>");
            }
            if (!string.IsNullOrWhiteSpace(b.FalsePositiveNotes))
                sb.AppendLine($"            <p class=\"text-muted\"><strong>False-Positive Notes:</strong> {E(b.FalsePositiveNotes)}</p>");
            if (b.RelatedRuleIds.Count > 0)
                sb.AppendLine($"            <div class=\"mono text-muted\">Rules: {E(string.Join(", ", b.RelatedRuleIds))}</div>");
            sb.AppendLine("          </div>");
            sb.AppendLine("        </details>");
        }

        foreach (var c in bundle.Cheats.Families)
        {
            sb.AppendLine("        <details class=\"panel kb-card\" data-kb-kind=\"cheat\">");
            sb.AppendLine($"          <summary class=\"instance-summary\"><div class=\"inst-title-group\"><span class=\"pill pill-danger\">Cheat Family</span><strong>{E(c.Name)}</strong></div><div class=\"inst-badges\"><span class=\"pill pill-muted mono\">{E(c.Vector)}</span><span class=\"pill pill-muted mono\">{E(string.Join(" · ", c.Os))}</span></div></summary>");
            sb.AppendLine("          <div class=\"kb-drawer-body\">");
            sb.AppendLine($"            <p>{E(c.Summary)}</p>");
            if (c.BehavioralSignals.Count > 0)
            {
                sb.AppendLine("            <div><strong>Behavioral Signals:</strong><ul class=\"kb-steps\">");
                foreach (var sig in c.BehavioralSignals) sb.AppendLine($"              <li>{E(sig)}</li>");
                sb.AppendLine("            </ul></div>");
            }
            if (c.ArtifactsLeft.Count > 0)
            {
                sb.AppendLine("            <div><strong>Artifacts Left:</strong><ul class=\"kb-steps\">");
                foreach (var a in c.ArtifactsLeft) sb.AppendLine($"              <li>{E(a)}</li>");
                sb.AppendLine("            </ul></div>");
            }
            sb.AppendLine("          </div>");
            sb.AppendLine("        </details>");
        }

        foreach (var g in bundle.OsGuides.Guides)
        {
            sb.AppendLine("        <details class=\"panel kb-card\" data-kb-kind=\"guide\">");
            sb.AppendLine($"          <summary class=\"instance-summary\"><div class=\"inst-title-group\"><span class=\"pill pill-ok\">OS Guide</span><strong>{E(g.Title)}</strong></div><span class=\"pill pill-muted mono\">{E(g.Platform)}</span></summary>");
            sb.AppendLine("          <div class=\"kb-drawer-body\">");
            sb.AppendLine($"            <p>{E(g.Summary)}</p>");
            foreach (var st in g.Steps)
            {
                sb.AppendLine($"            <div><strong>Phase {st.Phase}: {E(st.Title)}</strong><br/><span class=\"text-muted\">{E(st.Details)}</span>");
                foreach (var cmd in st.Commands)
                    sb.AppendLine($"              <div class=\"kb-cmd mono\">{E(cmd)}</div>");
                sb.AppendLine("            </div>");
            }
            sb.AppendLine("          </div>");
            sb.AppendLine("        </details>");
        }

        foreach (var t in bundle.Tools.Tools)
        {
            bool safeUrl = !string.IsNullOrWhiteSpace(t.Url) && t.Url.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
            sb.AppendLine("        <article class=\"panel kb-card\" data-kb-kind=\"tool\">");
            sb.AppendLine($"          <div class=\"inst-title-group\"><span class=\"pill pill-muted\">{E(t.Category)}</span><strong>{E(t.Name)}</strong><span class=\"pill pill-muted mono\">{E(string.Join(" · ", t.Os))}</span></div>");
            sb.AppendLine($"          <p class=\"finding-body\" style=\"margin:6px 0\">{E(t.Purpose)}</p>");
            sb.AppendLine($"          <div class=\"text-muted\">Author: {E(t.Author)} · {E(t.UsageNotes)}" +
                (safeUrl ? $" · <a class=\"kb-link\" href=\"{E(t.Url)}\" target=\"_blank\" rel=\"noopener noreferrer\">Official Link</a>" : string.Empty) +
                "</div>");
            sb.AppendLine("        </article>");
        }

        sb.AppendLine("      </section>");
    }

    private static void AppendCorrelationAndDiagnosticsTab(StringBuilder sb, StandaloneReport report)
    {
        sb.AppendLine("      <section id=\"tab-diagnostics\" class=\"tab-pane\">");

        sb.AppendLine("        <div class=\"panel\">");
        sb.AppendLine($"          <h2 class=\"panel-title\">Evidence Correlation States ({report.CorrelatedAssessments.Count})</h2>");
        sb.AppendLine("          <p class=\"panel-sub\">Separates passive disk presence from confirmed execution, active session loading, and direct Minecraft process association.</p>");
        if (report.CorrelatedAssessments.Count == 0)
        {
            sb.AppendLine("          <div class=\"empty-state\">No correlated software assessments recorded.</div>");
        }
        else
        {
            sb.AppendLine("          <div class=\"table-scroll\"><table class=\"tbl\">");
            sb.AppendLine("            <thead><tr><th>Software</th><th>State</th><th>Policy</th><th>What Is Proven</th><th>What Is Not Proven</th></tr></thead>");
            sb.AppendLine("            <tbody>");
            foreach (var a in report.CorrelatedAssessments)
            {
                sb.AppendLine($"              <tr><td><strong>{E(a.SoftwareName)}</strong></td><td><span class=\"pill pill-muted\">{a.State}</span></td><td><span class=\"pill {(a.IsPolicyViolation ? "pill-danger" : "pill-ok")}\">{a.Policy}</span></td><td>{E(a.WhatIsProven)}</td><td>{E(a.WhatIsNotProven)}</td></tr>");
            }
            sb.AppendLine("            </tbody></table></div>");
        }
        sb.AppendLine("        </div>");

        sb.AppendLine("        <div class=\"panel\">");
        sb.AppendLine($"          <h2 class=\"panel-title\">Collector Coverage &amp; Access Status ({report.CollectionOutcomes.Count})</h2>");
        sb.AppendLine("          <div class=\"table-scroll\"><table class=\"tbl\">");
        sb.AppendLine("            <thead><tr><th>Collector</th><th>Status</th><th>Items</th><th>Time</th><th>Notes</th></tr></thead>");
        sb.AppendLine("            <tbody>");
        foreach (var o in report.CollectionOutcomes)
        {
            string stClass = o.Status == CollectionStatus.Success ? "pill-ok" : "pill-warn";
            sb.AppendLine($"              <tr><td><strong>{E(o.CollectorName)}</strong></td><td><span class=\"pill {stClass}\">{o.Status}</span></td><td class=\"mono\">{o.ItemsCollected}</td><td class=\"mono\">{o.Duration.TotalMilliseconds:F0} ms</td><td>{E(o.Reason)}</td></tr>");
        }
        sb.AppendLine("            </tbody></table></div>");
        sb.AppendLine("        </div>");

        sb.AppendLine("        <div class=\"panel\">");
        sb.AppendLine($"          <h2 class=\"panel-title\">Diagnostic Checks ({report.DiagnosticChecks.Count})</h2>");
        sb.AppendLine("          <div class=\"table-scroll\"><table class=\"tbl\">");
        sb.AppendLine("            <thead><tr><th>Check</th><th>Source</th><th>Status</th><th>Details</th></tr></thead>");
        sb.AppendLine("            <tbody>");
        foreach (var d in report.DiagnosticChecks)
        {
            string pill = d.Status == CheckStatus.PASSED ? "pill-ok" :
                          d.Status == CheckStatus.FLAGGED ? "pill-danger" : "pill-muted";
            sb.AppendLine($"              <tr><td><strong>{E(d.CheckName)}</strong></td><td class=\"mono\">{E(d.Source)}</td><td><span class=\"pill {pill}\">{d.Status}</span></td><td>{E(d.Reason)}</td></tr>");
        }
        sb.AppendLine("            </tbody></table></div>");
        sb.AppendLine("        </div>");

        sb.AppendLine("      </section>");
    }

    private static void AppendKpiTile(StringBuilder sb, string label, string value, string toneClass)
    {
        sb.AppendLine("          <div class=\"kpi-tile\">");
        sb.AppendLine($"            <div class=\"kpi-val mono {toneClass}\">{E(value)}</div>");
        sb.AppendLine($"            <div class=\"kpi-lbl\">{E(label)}</div>");
        sb.AppendLine("          </div>");
    }

    private static void AppendCategoryCard(StringBuilder sb, string title, string primary, string secondary, bool hasAttention, string targetTab)
    {
        sb.AppendLine($"          <button type=\"button\" class=\"cat-card {(hasAttention ? "cat-alert" : "")}\" onclick=\"jumpTab('{targetTab}')\">");
        sb.AppendLine($"            <div class=\"cat-title\">{title}</div>");
        sb.AppendLine($"            <div class=\"cat-primary mono\">{E(primary)}</div>");
        sb.AppendLine($"            <div class=\"cat-secondary\">{E(secondary)}</div>");
        sb.AppendLine("          </button>");
    }

    private static string GetRiskToneClass(int pct) => pct switch
    {
        >= 80 => "risk-critical",
        >= 60 => "risk-high",
        >= 35 => "risk-medium",
        >= 15 => "risk-low",
        _ => "risk-clean"
    };

    private static string GetVerdictToneClass(StandaloneReport report, bool incompleteCoverage)
    {
        if (report.Verdict.OverallAssessment == InvestigationVerdict.StrongEvidenceMinecraft)
            return "verdict-critical";
        if (incompleteCoverage || report.Verdict.OverallAssessment == InvestigationVerdict.InconclusiveTelemetry)
            return "verdict-warn";
        if (report.SummaryCounts.Critical + report.SummaryCounts.High > 0)
            return "verdict-high";
        if (report.SummaryCounts.Medium > 0)
            return "verdict-warn";
        return "verdict-clean";
    }

    private static string Truncate(string? value, int maxLen)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;
        return value.Length <= maxLen ? value : value[..maxLen] + "...";
    }

    private static string E(string? input)
    {
        if (string.IsNullOrEmpty(input)) return string.Empty;
        return WebUtility.HtmlEncode(input);
    }

    private static string GetEmbeddedCss()
    {
        return @"
:root {
  --bg: #0c0f14;
  --surface: #131821;
  --surface-2: #19202c;
  --border: #252f40;
  --text: #e6edf3;
  --muted: #93a1b5;
  --dim: #68778c;
  --accent: #38bdf8;
  --danger: #ef4444;
  --warn: #f59e0b;
  --ok: #10b981;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  font-family: 'Inter', 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
  font-size: 14px;
}
.mono { font-family: 'JetBrains Mono', 'Cascadia Mono', Consolas, ui-monospace, monospace; font-variant-numeric: tabular-nums; }
.text-red { color: #f87171; }
.text-amber { color: #fbbf24; }
.text-emerald { color: #34d399; }
.text-muted { color: var(--muted); font-size: 12px; }

.topbar {
  position: sticky; top: 0; z-index: 40;
  display: flex; justify-content: space-between; align-items: center; gap: 16px;
  padding: 12px 24px;
  background: #10151d;
  border-bottom: 1px solid var(--border);
}
.topbar-left { display: flex; align-items: center; gap: 12px; }
.brand-mark {
  width: 34px; height: 34px; border-radius: 8px;
  background: #172536; border: 1px solid #29415c; color: var(--accent);
  display: grid; place-items: center;
}
.brand-name { font-size: 15px; font-weight: 700; letter-spacing: -0.01em; }
.brand-sub { font-size: 11px; color: var(--muted); }
.topbar-right { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }

.btn {
  background: var(--surface-2); color: var(--text);
  border: 1px solid var(--border); border-radius: 6px;
  padding: 6px 12px; font-size: 12px; font-weight: 600; cursor: pointer;
}
.btn:hover { background: #222b3a; }
.btn-link { background: none; border: none; color: var(--accent); font-size: 12px; font-weight: 600; cursor: pointer; }
.btn-link:hover { text-decoration: underline; }

.workbench { display: grid; grid-template-columns: 248px minmax(0, 1fr); min-height: calc(100vh - 59px); }
.sidebar {
  background: #10141c; border-right: 1px solid var(--border);
  padding: 16px 12px; display: flex; flex-direction: column; justify-content: space-between; gap: 20px;
}
.nav-list { display: flex; flex-direction: column; gap: 4px; }
.nav-btn {
  display: flex; justify-content: space-between; align-items: center;
  width: 100%; padding: 9px 12px; border-radius: 7px; border: 1px solid transparent;
  background: transparent; color: var(--muted); font-size: 13px; font-weight: 600; cursor: pointer; text-align: left;
}
.nav-btn:hover { background: var(--surface); color: var(--text); }
.nav-btn.active { background: var(--surface-2); border-color: #2e3d54; color: var(--text); }
.nav-count { font-size: 11px; color: var(--dim); }

.sidebar-meta { border-top: 1px solid var(--border); padding-top: 14px; font-size: 12px; display: flex; flex-direction: column; gap: 6px; }
.meta-row { display: flex; justify-content: space-between; gap: 8px; }
.meta-k { color: var(--dim); font-size: 11px; font-weight: 600; }
.seal-box { margin-top: 8px; padding: 8px; background: var(--surface); border: 1px solid var(--border); border-radius: 6px; }
.seal-hash { display: block; margin-top: 4px; font-size: 10px; color: var(--accent); word-break: break-all; }

.workspace { padding: 24px; max-width: 1440px; }
.tab-pane { display: none; }
.tab-pane.active { display: block; }

.panel {
  background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
  padding: 18px; margin-bottom: 16px;
}
.panel-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 12px; flex-wrap: wrap; }
.panel-title { font-size: 15px; font-weight: 700; color: var(--text); }
.panel-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
.panel-label { font-size: 11px; font-weight: 700; color: var(--dim); margin-bottom: 4px; }

.hero-grid { display: grid; grid-template-columns: minmax(320px, 1.05fr) minmax(320px, 1fr); gap: 16px; margin-bottom: 16px; }
.gauge-panel { display: flex; align-items: center; gap: 20px; border-left: 4px solid var(--ok); }
.gauge-wrap { position: relative; width: 120px; height: 120px; flex-shrink: 0; }
.gauge-svg { width: 120px; height: 120px; transform: rotate(-90deg); }
.gauge-track { fill: none; stroke: #222b3a; stroke-width: 10; }
.gauge-fill { fill: none; stroke: var(--ok); stroke-width: 10; stroke-linecap: round; transition: stroke-dashoffset 0.5s ease; }
.risk-critical { border-left-color: #ef4444; }
.risk-critical .gauge-fill { stroke: #ef4444; }
.risk-high { border-left-color: #f97316; }
.risk-high .gauge-fill { stroke: #f97316; }
.risk-medium { border-left-color: #f59e0b; }
.risk-medium .gauge-fill { stroke: #f59e0b; }
.risk-low { border-left-color: #38bdf8; }
.risk-low .gauge-fill { stroke: #38bdf8; }
.risk-clean .gauge-fill { stroke: #10b981; }

.gauge-center { position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; }
.gauge-pct { font-size: 24px; font-weight: 800; line-height: 1.1; }
.gauge-band { font-size: 11px; color: var(--muted); font-weight: 600; }
.factor-list { margin-top: 10px; padding-left: 16px; font-size: 12px; color: var(--muted); display: flex; flex-direction: column; gap: 3px; }

.verdict-panel { border-left: 4px solid var(--ok); }
.verdict-critical { border-left-color: var(--danger); }
.verdict-high { border-left-color: #f87171; }
.verdict-warn { border-left-color: var(--warn); }
.verdict-heading { font-size: 17px; font-weight: 700; margin-bottom: 6px; }
.verdict-rec { font-size: 13px; color: var(--muted); }
.takeaway-list { margin-top: 10px; padding-left: 16px; font-size: 12px; color: var(--muted); }
.notice-warn { margin-top: 10px; padding: 8px 10px; border-radius: 6px; background: rgba(245,158,11,0.1); border: 1px solid rgba(245,158,11,0.35); color: #fcd34d; font-size: 12px; }

.kpi-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 16px; }
.kpi-tile { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }
.kpi-val { font-size: 20px; font-weight: 700; }
.kpi-lbl { font-size: 11px; color: var(--muted); margin-top: 2px; }

.cat-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 12px; margin-bottom: 16px; }
.cat-card {
  text-align: left; cursor: pointer;
  background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 14px;
  color: var(--text); transition: border-color 0.15s;
}
.cat-card:hover { border-color: var(--accent); }
.cat-alert { border-left: 3px solid var(--warn); }
.cat-title { font-size: 13px; font-weight: 700; margin-bottom: 4px; }
.cat-primary { font-size: 13px; color: var(--accent); margin-bottom: 3px; }
.cat-secondary { font-size: 12px; color: var(--muted); }

.split-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 16px; }
.inst-quick-list, .timeline-list { list-style: none; display: flex; flex-direction: column; gap: 10px; }
.inst-quick-list li { padding-bottom: 8px; border-bottom: 1px solid #1e2634; }
.inst-quick-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 3px; }
.path-muted { font-size: 11px; color: var(--muted); word-break: break-all; }
.timeline-list li { display: flex; gap: 10px; align-items: baseline; font-size: 12px; padding-bottom: 6px; border-bottom: 1px solid #1e2634; }
.tl-time { color: var(--dim); font-size: 11px; flex-shrink: 0; }
.tl-body { color: var(--text); }

.toolbar { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 14px; flex-wrap: wrap; }
.filter-row { display: flex; gap: 6px; flex-wrap: wrap; }
.filter-btn { background: var(--surface); border: 1px solid var(--border); color: var(--muted); padding: 6px 11px; border-radius: 6px; font-size: 12px; font-weight: 600; cursor: pointer; }
.filter-btn.active { background: #1c3147; border-color: var(--accent); color: var(--text); }
.search-box { background: #0d1118; border: 1px solid var(--border); color: var(--text); padding: 7px 12px; border-radius: 6px; font-size: 12px; min-width: 260px; }

.instance-summary { list-style: none; display: flex; justify-content: space-between; align-items: center; gap: 12px; cursor: pointer; flex-wrap: wrap; }
.instance-summary::-webkit-details-marker { display: none; }
.inst-title-group { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.inst-name { font-size: 14px; }
.inst-badges { display: flex; gap: 6px; flex-wrap: wrap; }
.inst-paths { margin: 12px 0; padding: 10px 12px; background: var(--surface-2); border-radius: 6px; font-size: 12px; display: flex; flex-direction: column; gap: 4px; }
.path-code { word-break: break-all; font-size: 12px; color: #c7d4e6; }

.pill { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; }
.pill-muted { background: #1d2635; color: #a9b7cc; border: 1px solid #2b374b; }
.pill-ok { background: rgba(16,185,129,0.12); color: #34d399; border: 1px solid rgba(16,185,129,0.3); }
.pill-warn { background: rgba(245,158,11,0.12); color: #fbbf24; border: 1px solid rgba(245,158,11,0.35); }
.pill-danger { background: rgba(239,68,68,0.14); color: #f87171; border: 1px solid rgba(239,68,68,0.35); }

.finding-card { border-left: 4px solid var(--border); }
.finding-critical, .finding-high { border-left-color: var(--danger); }
.finding-medium { border-left-color: var(--warn); }
.finding-head { margin-bottom: 10px; }
.finding-badges { display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 6px; }
.finding-title { font-size: 15px; font-weight: 700; margin-bottom: 2px; }
.finding-meta { font-size: 11px; color: var(--muted); }
.finding-kv { font-size: 12px; margin-bottom: 4px; }
.finding-body { font-size: 13px; color: #d5dfec; margin: 10px 0; }
.evidence-pair { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px; margin-top: 8px; }
.ev-box { padding: 10px 12px; border-radius: 6px; font-size: 12px; border: 1px solid var(--border); background: #0f141d; }
.ev-proven { border-color: rgba(16,185,129,0.3); }
.ev-limit { border-color: rgba(245,158,11,0.3); }
.ev-lbl { font-size: 11px; font-weight: 700; color: var(--muted); margin-bottom: 4px; }
.finding-foot { margin-top: 10px; font-size: 12px; color: var(--muted); }
.kb-drawer { margin-top: 10px; border-top: 1px solid var(--border); padding-top: 8px; }
.kb-drawer summary { cursor: pointer; font-size: 12px; font-weight: 600; color: var(--accent); }
.kb-drawer-body { margin-top: 8px; font-size: 12px; color: #d5dfec; display: flex; flex-direction: column; gap: 6px; }
.kb-steps { padding-left: 18px; display: flex; flex-direction: column; gap: 3px; }
.kb-card { padding: 14px 16px; margin-bottom: 10px; }
.kb-cmd { background: #0a0e14; border: 1px solid var(--border); border-radius: 5px; padding: 6px 9px; margin-top: 4px; font-size: 11px; color: #93c5fd; word-break: break-all; }
.kb-link { color: var(--accent); text-decoration: none; }
.kb-link:hover { text-decoration: underline; }

.table-scroll { overflow-x: auto; margin-top: 8px; }
.tbl { width: 100%; border-collapse: collapse; font-size: 12px; text-align: left; }
.tbl th { padding: 9px 10px; background: #0f141c; color: var(--muted); font-weight: 600; border-bottom: 1px solid var(--border); white-space: nowrap; }
.tbl td { padding: 9px 10px; border-bottom: 1px solid #1d2534; vertical-align: top; }
.empty-state { padding: 24px; text-align: center; color: var(--dim); font-size: 13px; }

@media (max-width: 960px) {
  .workbench { grid-template-columns: 1fr; }
  .sidebar { border-right: none; border-bottom: 1px solid var(--border); }
  .nav-list { flex-direction: row; overflow-x: auto; }
  .nav-btn { width: auto; white-space: nowrap; gap: 8px; }
  .sidebar-meta { display: none; }
  .hero-grid { grid-template-columns: 1fr; }
}
@media (prefers-reduced-motion: reduce) {
  .gauge-fill, .cat-card { transition: none; }
}
@media print {
  .no-print { display: none !important; }
  .workbench { display: block; }
  .tab-pane { display: block !important; margin-bottom: 24px; }
  body { background: #fff; color: #111; }
  .panel { border-color: #ccc; background: #fff; break-inside: avoid; }
}
";
    }

    private static string GetEmbeddedJs()
    {
        return @"
function switchTab(tabId, btnEl) {
  document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
  if (btnEl) btnEl.classList.add('active');
  const pane = document.getElementById(tabId);
  if (pane) pane.classList.add('active');
}

function jumpTab(tabId) {
  const buttons = document.querySelectorAll('.nav-btn');
  for (const btn of buttons) {
    if (btn.getAttribute('onclick')?.includes(""'"" + tabId + ""'"")) {
      switchTab(tabId, btn);
      window.scrollTo({ top: 0, behavior: 'auto' });
      return;
    }
  }
}

function filterFindings(sev, btnEl) {
  const row = btnEl ? btnEl.closest('.filter-row') : null;
  if (row) row.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  if (btnEl) btnEl.classList.add('active');
  const q = (document.getElementById('findingSearch')?.value || '').toLowerCase();
  document.querySelectorAll('.finding-card').forEach(c => {
    const matchSev = sev === 'all' || c.classList.contains('finding-' + sev);
    const matchText = !q || c.innerText.toLowerCase().includes(q);
    c.style.display = (matchSev && matchText) ? 'block' : 'none';
  });
}

function searchFindings() {
  const activeBtn = document.querySelector('#tab-findings .filter-btn.active');
  const m = activeBtn?.getAttribute('onclick')?.match(/filterFindings\('([^']+)'/);
  filterFindings(m ? m[1] : 'all', activeBtn);
}

function filterMods(tag, btnEl) {
  const row = btnEl ? btnEl.closest('.filter-row') : null;
  if (row) row.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  if (btnEl) btnEl.classList.add('active');
  const q = (document.getElementById('modSearch')?.value || '').toLowerCase();
  document.querySelectorAll('.mod-row').forEach(r => {
    const tags = (r.getAttribute('data-mod-tags') || '').split(' ');
    const matchTag = tag === 'all' || tags.includes(tag);
    const matchText = !q || r.innerText.toLowerCase().includes(q);
    r.style.display = (matchTag && matchText) ? '' : 'none';
  });
}

function searchMods() {
  const activeBtn = document.querySelector('#tab-mods .filter-btn.active');
  const m = activeBtn?.getAttribute('onclick')?.match(/filterMods\('([^']+)'/);
  filterMods(m ? m[1] : 'all', activeBtn);
}

function searchModules() {
  const q = (document.getElementById('moduleSearch')?.value || '').toLowerCase();
  document.querySelectorAll('.module-row').forEach(r => {
    r.style.display = (!q || r.innerText.toLowerCase().includes(q)) ? '' : 'none';
  });
}

function filterKb(kind, btnEl) {
  const row = btnEl ? btnEl.closest('.filter-row') : null;
  if (row) row.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  if (btnEl) btnEl.classList.add('active');
  const q = (document.getElementById('kbSearch')?.value || '').toLowerCase();
  document.querySelectorAll('.kb-card').forEach(c => {
    const matchKind = kind === 'all' || c.getAttribute('data-kb-kind') === kind;
    const matchText = !q || c.innerText.toLowerCase().includes(q);
    c.style.display = (matchKind && matchText) ? '' : 'none';
  });
}

function searchKb() {
  const activeBtn = document.querySelector('#tab-kb .filter-btn.active');
  const m = activeBtn?.getAttribute('onclick')?.match(/filterKb\('([^']+)'/);
  filterKb(m ? m[1] : 'all', activeBtn);
}
";
    }
}
