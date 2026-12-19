using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;
using MinecraftSsForensics.Scanner.Process;

namespace MinecraftSsForensics.Scanner.Collectors;

public class ServiceOrDriverRecord
{
    public string Name { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string ImagePath { get; set; } = string.Empty;
    public int ServiceType { get; set; } // 1=Kernel Driver, 2=FileSystem Driver, 16=Own Process, 32=Share Process
    public int StartType { get; set; }   // 0=Boot, 1=System, 2=Auto, 3=Demand, 4=Disabled
    public bool IsDriver => ServiceType == 1 || ServiceType == 2;
    public bool IsInUserDirectory { get; set; }
    public bool IsSigned { get; set; }
    public bool IsTrustedSignature { get; set; }
    public string? SignerSubject { get; set; }
    public string? TrustStatusExplanation { get; set; }
    public DateTimeOffset? InstalledTimestamp { get; set; }
    public string Source { get; set; } = "Registry:Services";
}

/// <summary>
/// User-mode collector for Windows services, third-party kernel drivers, Event ID 7045, and SetupAPI logs.
/// Strictly non-invasive: does not install kernel components or persistent agents.
/// Transparently documents that user-mode inspection cannot guarantee detection of kernel-hidden rootkits.
/// </summary>
public class ServiceAndDriverScanner
{
    public List<ServiceOrDriverRecord> ScanServicesAndDrivers(out List<FindingRecord> findings, out DiagnosticCheckItem diagnostic)
    {
        var records = new List<ServiceOrDriverRecord>();
        findings = new List<FindingRecord>();

        diagnostic = new DiagnosticCheckItem
        {
            CheckId = "CHK-SERVICES-DRIVERS",
            CheckName = "Windows Services & Driver Audit",
            Source = "ServiceAndDriverScanner",
            Status = CheckStatus.PASSED,
            Reason = "Audited registered services, drivers, and recent installation history (Event ID 7045)."
        };

        if (!OperatingSystem.IsWindows())
        {
            diagnostic.Status = CheckStatus.SKIPPED;
            diagnostic.Reason = "Service and driver auditing requires Microsoft Windows.";
            return records;
        }

        try
        {
            // 1. Audit Registry Services
            ScanRegistryServices(records, findings);

            // 2. Audit System Event Log 7045 (New Service Installed)
            ScanEventId7045(records, findings);
        }
        catch (Exception ex)
        {
            diagnostic = new DiagnosticCheckItem
            {
                CheckId = "CHK-SERVICES-DRIVERS",
                CheckName = "Windows Services & Driver Audit",
                Source = "ServiceAndDriverScanner",
                Status = CheckStatus.UNAVAILABLE,
                Reason = $"Service and driver audit encountered an error: {ex.Message}"
            };
        }

        return records;
    }

    [SupportedOSPlatform("windows")]
    private static void ScanRegistryServices(List<ServiceOrDriverRecord> records, List<FindingRecord> findings)
    {
        try
        {
            using var servicesKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (servicesKey == null) return;

            string[] userWritablePatterns = { @"\temp\", @"\appdata\", @"\users\", @"\downloads\", @"\desktop\", @"\$recycle.bin\" };

            foreach (string subKeyName in servicesKey.GetSubKeyNames())
            {
                try
                {
                    using var subKey = servicesKey.OpenSubKey(subKeyName);
                    if (subKey == null) continue;

                    string? imagePath = subKey.GetValue("ImagePath") as string;
                    if (string.IsNullOrWhiteSpace(imagePath)) continue;

                    int serviceType = subKey.GetValue("Type") is int t ? t : 0;
                    int startType = subKey.GetValue("Start") is int s ? s : 0;
                    string displayName = subKey.GetValue("DisplayName") as string ?? subKeyName;

                    string cleanPath = imagePath.Trim().Trim('"');
                    if (cleanPath.StartsWith(@"\??\")) cleanPath = cleanPath[4..];
                    if (cleanPath.StartsWith(@"\\?\")) cleanPath = cleanPath[4..];
                    if (cleanPath.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase) ||
                        cleanPath.StartsWith(@"SysWOW64\", StringComparison.OrdinalIgnoreCase))
                    {
                        cleanPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), cleanPath);
                    }
                    else if (cleanPath.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
                    {
                        cleanPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), cleanPath[@"\SystemRoot\".Length..]);
                    }

                    // Check if service executable resides in a user-writable directory
                    string lowerPath = cleanPath.ToLowerInvariant();
                    string lowerKey = subKeyName.ToLowerInvariant();
                    string lowerBase = Path.GetFileNameWithoutExtension(lowerPath);
                    bool isUserDir = userWritablePatterns.Any(p => lowerPath.Contains(p));

                    var reviewDrv = CheatDetectionDatabase.KnownReviewDrivers.FirstOrDefault(d =>
                        lowerKey.Equals(d.Token, StringComparison.OrdinalIgnoreCase) ||
                        lowerBase.Equals(d.Token, StringComparison.OrdinalIgnoreCase) ||
                        lowerBase.StartsWith(d.Token, StringComparison.OrdinalIgnoreCase) ||
                        lowerKey.StartsWith(d.Token, StringComparison.OrdinalIgnoreCase));

                    if (isUserDir || reviewDrv.Token != null)
                    {
                        var record = new ServiceOrDriverRecord
                        {
                            Name = subKeyName,
                            DisplayName = displayName,
                            ImagePath = cleanPath,
                            ServiceType = serviceType,
                            StartType = startType,
                            IsInUserDirectory = isUserDir,
                            Source = "Registry:Services"
                        };

                        // Verify Authenticode digital signature
                        bool binaryExists = File.Exists(cleanPath);
                        if (binaryExists)
                        {
                            var trust = AuthenticodeTrustValidator.VerifyFileTrust(cleanPath);
                            record.IsSigned = trust.IsSigned;
                            record.IsTrustedSignature = trust.IsTrusted;
                            record.SignerSubject = trust.SignerSubject;
                            record.TrustStatusExplanation = trust.StatusExplanation;
                        }

                        records.Add(record);

                        // If a service or driver is registered in a user directory, distinguish live unsigned binaries from stale missing temp drivers (e.g. HWiNFO)
                        if (isUserDir && !record.IsTrustedSignature)
                        {
                            findings.Add(new FindingRecord
                            {
                                RuleId = "DRV-SUSP-USERDIR-SERVICE",
                                DetectionName = binaryExists
                                    ? $"Unsigned / Untrusted Service or Driver in User Directory: {subKeyName}"
                                    : $"Stale Service/Driver Entry Pointing to Missing Temp File: {subKeyName}",
                                FindingTitle = binaryExists
                                    ? $"Unsigned / Untrusted Service or Driver in User Directory: {subKeyName}"
                                    : $"Stale Service/Driver Entry Pointing to Missing Temp File: {subKeyName}",
                                Category = binaryExists ? FindingCategory.ProcessInjection : FindingCategory.RegistryArtifact,
                                EvidenceCategory = binaryExists ? EvidenceCategory.RunningProcess : EvidenceCategory.Historical,
                                Classification = binaryExists ? FindingClassification.Suspicious : FindingClassification.NeedsReview,
                                Severity = binaryExists ? Severity.Medium : Severity.Low,
                                EvidenceStrength = binaryExists ? EvidenceStrength.Moderate : EvidenceStrength.Weak,
                                Confidence = binaryExists ? ConfidenceLevel.High : ConfidenceLevel.Low,
                                DetectionMethod = DetectionMethod.MetadataRule,
                                EvidenceSource = "Registry:Services",
                                FilePath = cleanPath,
                                IsInScanWindow = false,
                                EvidenceClusterId = "CLUSTER-SVC-" + subKeyName.ToLowerInvariant(),
                                Interpretation = binaryExists
                                    ? $"Service '{subKeyName}' is registered pointing to file '{cleanPath}' without trusted signature."
                                    : $"Service/driver key '{subKeyName}' points to '{cleanPath}', which no longer exists on disk (common leftover from temporary hardware monitors or uninstalled tools).",
                                TechnicalExplanation = $"Service '{subKeyName}' (Type {serviceType}) has ImagePath pointing to user directory: '{cleanPath}'. {(binaryExists ? $"Digital signature verification: {record.TrustStatusExplanation ?? "Unsigned"}." : "Target binary does not exist on disk.")}",
                                WhyItMatters = "Temporary kernel drivers in %TEMP% can belong to either benign hardware monitors (HWiNFO/CPU-Z) or custom BYOVD loaders.",
                                AlternativeLegitimateExplanations = "Hardware diagnostic tools (e.g., HWiNFO, GPU-Z, Corsair/Razer updaters) that extract and delete temporary drivers on exit.",
                                WhatIsProven = $"Service '{subKeyName}' is registered in HKLM Services pointing to a user-writable path{(binaryExists ? "." : ", though the target file is currently absent.")}",
                                WhatIsNotProven = "Does not prove the service or driver interacted with Minecraft or ran unsigned code without a live binary.",
                                Limitations = binaryExists
                                    ? "Service registry configuration. Does not establish active memory interaction with javaw.exe."
                                    : "Binary missing on disk; digital signature could not be evaluated.",
                                RecommendedReview = binaryExists ? "Examine binary exports and driver certificate." : "Confirm whether the key belongs to a benign monitoring utility."
                            });
                        }

                        bool isInboxMicrosoft = record.IsTrustedSignature &&
                            (record.SignerSubject?.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) ?? false);

                        bool isMountOrRamDiskDriver =
                            subKeyName.Contains("imdisk", StringComparison.OrdinalIgnoreCase) ||
                            subKeyName.Contains("osfmount", StringComparison.OrdinalIgnoreCase) ||
                            subKeyName.Contains("spvve", StringComparison.OrdinalIgnoreCase) ||
                            subKeyName.Contains("aim_ll", StringComparison.OrdinalIgnoreCase) ||
                            subKeyName.Contains("veracrypt", StringComparison.OrdinalIgnoreCase) ||
                            cleanPath.Contains("imdisk", StringComparison.OrdinalIgnoreCase) ||
                            cleanPath.Contains("osfmount", StringComparison.OrdinalIgnoreCase) ||
                            cleanPath.Contains("veracrypt", StringComparison.OrdinalIgnoreCase);

                        if (isMountOrRamDiskDriver && !isInboxMicrosoft)
                        {
                            findings.Add(new FindingRecord
                            {
                                RuleId = "DRV-RAMDISK-OR-MOUNT-DRIVER",
                                DetectionName = $"Virtual Disk / RAMDisk / Encrypted Mount Driver: {subKeyName}",
                                FindingTitle = $"Virtual Disk / RAMDisk / Encrypted Mount Driver: {subKeyName}",
                                Category = FindingCategory.ProcessInjection,
                                EvidenceCategory = EvidenceCategory.Historical,
                                Classification = FindingClassification.NeedsReview,
                                Severity = Severity.Medium,
                                EvidenceStrength = EvidenceStrength.Weak,
                                Confidence = ConfidenceLevel.High,
                                DetectionMethod = DetectionMethod.MetadataRule,
                                EvidenceSource = "Registry:Services",
                                FilePath = cleanPath,
                                Interpretation = $"Registered driver '{subKeyName}' ({cleanPath}) supports volatile RAMDisks, virtual ISO/VHD mounts, or encrypted containers.",
                                AlternativeLegitimateExplanations = "Legitimate disk encryption privacy (VeraCrypt) or ISO image mounting software.",
                                WhatIsProven = $"Mount/RAMDisk driver service '{subKeyName}' is registered in HKLM\\Services.",
                                WhatIsNotProven = "Driver presence does not prove cheats were mounted unless combined with active virtual drives or Prefetch/USN artifacts.",
                                RecommendedReview = "Inspect mounted drive letters, RecentDocs, and Prefetch entries."
                            });
                        }

                        if (reviewDrv.Token != null && !isInboxMicrosoft)
                        {
                            findings.Add(new FindingRecord
                            {
                                RuleId = reviewDrv.IsByovd ? "DRV-KNOWN-BYOVD-DRIVER" : "DRV-INPUT-MACRO-DRIVER",
                                DetectionName = $"{(reviewDrv.IsByovd ? "Potentially Vulnerable (BYOVD) Driver" : "Virtual/Filter Input Driver")} Registered: {subKeyName}",
                                FindingTitle = $"{(reviewDrv.IsByovd ? "Potentially Vulnerable (BYOVD) Driver" : "Virtual/Filter Input Driver")} Registered: {subKeyName}",
                                Category = FindingCategory.ProcessInjection,
                                EvidenceCategory = EvidenceCategory.Historical,
                                Classification = reviewDrv.IsByovd ? FindingClassification.Suspicious : FindingClassification.NeedsReview,
                                Severity = reviewDrv.IsByovd ? Severity.Medium : Severity.Low,
                                EvidenceStrength = EvidenceStrength.Weak,
                                Confidence = ConfidenceLevel.High,
                                DetectionMethod = DetectionMethod.MetadataRule,
                                EvidenceSource = "Registry:Services",
                                FilePath = cleanPath,
                                Interpretation = $"Registered service/driver '{subKeyName}' matched known driver review profile: {reviewDrv.Description}. Signed={record.IsTrustedSignature}.",
                                TechnicalExplanation = $"Service ImagePath='{cleanPath}', Signer='{record.SignerSubject ?? "None"}', StartType={startType}.",
                                AlternativeLegitimateExplanations = reviewDrv.IsByovd
                                    ? "Official hardware monitoring, RGB software, or OEM BIOS update utility (e.g., MSI Afterburner, FanControl, Gigabyte Control Center)."
                                    : "Standard gamepad remapper (DS4Windows/ViGEm), multi-keyboard tool, or accessibility software.",
                                WhatIsProven = $"Service '{subKeyName}' is registered in Windows Service Control Manager.",
                                WhatIsNotProven = "Driver registration on Windows does NOT prove malicious exploitation or Minecraft macro/cheat usage.",
                                RecommendedReview = "Verify whether legitimate peripheral or hardware monitoring utility explains this driver."
                            });
                        }
                    }
                }
                catch { /* Access denied or missing key */ }
            }
        }
        catch { /* Fallback */ }
    }

    [SupportedOSPlatform("windows")]
    private static void ScanEventId7045(List<ServiceOrDriverRecord> records, List<FindingRecord> findings)
    {
        try
        {
            string query = "*[System[(EventID=7045)]]";
            var eventsQuery = new EventLogQuery("System", PathType.LogName, query) { ReverseDirection = true };
            using var reader = new EventLogReader(eventsQuery);

            int eventCount = 0;
            EventRecord? record;
            while ((record = reader.ReadEvent()) != null && eventCount < 200)
            {
                using (record)
                {
                    eventCount++;
                    string? xml = record.ToXml();
                    if (string.IsNullOrEmpty(xml)) continue;

                    string serviceName = ExtractXmlValue(xml, "ServiceName");
                    string imagePath = ExtractXmlValue(xml, "ImagePath");
                    string serviceType = ExtractXmlValue(xml, "ServiceType");
                    string startType = ExtractXmlValue(xml, "StartType");

                    string lower = imagePath.ToLowerInvariant();
                    if (lower.Contains(@"\temp\") || lower.Contains(@"\appdata\") || lower.Contains(@"\downloads\"))
                    {
                        var entry = new ServiceOrDriverRecord
                        {
                            Name = serviceName,
                            DisplayName = serviceName,
                            ImagePath = imagePath,
                            InstalledTimestamp = record.TimeCreated.HasValue ? new DateTimeOffset(record.TimeCreated.Value) : null,
                            IsInUserDirectory = true,
                            Source = "EventLog:System-7045"
                        };
                        records.Add(entry);

                        findings.Add(new FindingRecord
                        {
                            RuleId = "EVENT-7045-SERVICE-INSTALLED",
                            DetectionName = $"Service Installed from User Path (Event ID 7045): {serviceName}",
                            FindingTitle = $"Service Installed from User Path (Event ID 7045): {serviceName}",
                            Category = FindingCategory.ProcessInjection,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = FindingClassification.Suspicious,
                            Severity = Severity.Medium,
                            EvidenceStrength = EvidenceStrength.Moderate,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.HistoricalArtifact,
                            EvidenceSource = "System Event Log (ID 7045)",
                            FilePath = imagePath,
                            ObservedTimestamp = entry.InstalledTimestamp,
                            IsInScanWindow = false,
                            EvidenceClusterId = "CLUSTER-EVENT7045-" + serviceName.ToLowerInvariant(),
                            Interpretation = $"Windows Event Log recorded service installation for '{serviceName}' from user directory '{imagePath}'.",
                            TechnicalExplanation = $"Event ID 7045 indicates a new service or driver '{serviceName}' was installed pointing to user directory: '{imagePath}' at {entry.InstalledTimestamp}.",
                            WhyItMatters = "Transient services installed immediately prior to a match indicate possible kernel cheat loading.",
                            AlternativeLegitimateExplanations = "Software installation or updater running from temporary extract directory.",
                            WhatIsProven = "Service installation event was logged in Windows System Event Log.",
                            WhatIsNotProven = "Does not prove active execution during match without process lifetime correlation.",
                            Limitations = "Historical event log entry. Does not establish active cheat usage during game match.",
                            RecommendedReview = "Review event timestamp against player match timeline."
                        });
                    }
                }
            }
        }
        catch { /* Event log access restricted in user mode */ }
    }

    private static string ExtractXmlValue(string xml, string nodeName)
    {
        var match = Regex.Match(xml, $@"<{nodeName}>(.*?)</{nodeName}>", RegexOptions.IgnoreCase);
        if (match.Success)
            return match.Groups[1].Value.Trim();

        var dataMatch = Regex.Match(xml, $@"<Data Name=""{nodeName}"">(.*?)</Data>", RegexOptions.IgnoreCase);
        if (dataMatch.Success)
            return dataMatch.Groups[1].Value.Trim();

        return string.Empty;
    }
}
