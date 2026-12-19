using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Collectors;

/// <summary>
/// Audits USB storage device connection history via USBSTOR registry and SetupAPI device installation logs.
/// Associates devices with their authentic connection timestamps and serial numbers.
/// </summary>
public class UsbHistoryScanner
{
    private static readonly Regex SetupApiSectionRegex = new(
        @"^>>>\s+\[Device Install .*? - (.*?)\]",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex SetupApiTimeRegex = new(
        @"^>>>\s+Section start\s+(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public List<UsbDeviceItem> ScanUsbStorageDevices(out List<FindingRecord> findings)
    {
        var devices = new List<UsbDeviceItem>();
        findings = new List<FindingRecord>();

        if (!OperatingSystem.IsWindows())
            return devices;

        // Parse setupapi.dev.log timestamps first for fast correlation
        var setupApiTimestamps = ParseSetupApiLog();

        try
        {
            using var usbstor = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\USBSTOR");
            if (usbstor == null) return devices;

            foreach (string deviceSubKey in usbstor.GetSubKeyNames())
            {
                using var devKey = usbstor.OpenSubKey(deviceSubKey);
                if (devKey == null) continue;

                foreach (string instanceKey in devKey.GetSubKeyNames())
                {
                    using var inst = devKey.OpenSubKey(instanceKey);
                    if (inst == null) continue;

                    string friendlyName = inst.GetValue("FriendlyName")?.ToString() ?? deviceSubKey;
                    string hardwareId = inst.GetValue("HardwareID") is string[] hids && hids.Length > 0 ? hids[0] : string.Empty;

                    // Correlate with SetupAPI log
                    DateTimeOffset? lastConnected = null;
                    foreach (var kvp in setupApiTimestamps)
                    {
                        if (kvp.Key.Contains(instanceKey, StringComparison.OrdinalIgnoreCase) ||
                            (!string.IsNullOrEmpty(hardwareId) && kvp.Key.Contains(hardwareId, StringComparison.OrdinalIgnoreCase)))
                        {
                            lastConnected = kvp.Value;
                            break;
                        }
                    }

                    var item = new UsbDeviceItem
                    {
                        DeviceName = friendlyName,
                        SerialNumber = instanceKey,
                        MountLocation = hardwareId,
                        LastConnectedTime = lastConnected
                    };

                    devices.Add(item);
                }
            }

            if (devices.Count > 0)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "INFO-USBSTOR-DEVICES",
                    DetectionName = $"USB Storage Devices Identified ({devices.Count} found)",
                    FindingTitle = $"USB Storage Devices Identified ({devices.Count} found)",
                    Category = FindingCategory.UsbArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.Informational,
                    Severity = Severity.Informational,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    EvidenceSource = "Registry (USBSTOR) & SetupAPI",
                    IsInScanWindow = false,
                    EvidenceClusterId = "CLUSTER-USB-HISTORY",
                    Interpretation = $"Enumerated {devices.Count} historically connected USB storage device(s) via Windows USBSTOR registry and SetupAPI logs.",
                    TechnicalExplanation = $"Enumerated {devices.Count} historically connected USB storage device(s) via Windows USBSTOR registry and SetupAPI logs.",
                    WhyItMatters = "In competitive screensharing, flash drives may be used to execute cheat programs without leaving permanent files on the main drive.",
                    AlternativeLegitimateExplanations = "Standard personal USB flash drives, backup drives, or external storage peripherals.",
                    WhatIsProven = "The enumerated USB storage devices were physically connected to this computer.",
                    WhatIsNotProven = "Does not prove a cheat was executed from the USB device without correlated Prefetch, BAM, or USN journal entries.",
                    Limitations = "Historical hardware connection records only. Does not prove software execution from USB.",
                    RecommendedReview = "Check drive letters and Prefetch records for executables launched from removable media."
                });
            }
        }
        catch { /* Fallback */ }

        ScanVirtualDiskAndVhdHistory(devices, findings);
        ScanNonJournaledRemovableVolumes(findings);
        ScanCloudSyncFolderContext(findings);

        return devices;
    }

    private static void ScanNonJournaledRemovableVolumes(List<FindingRecord> findings)
    {
        try
        {
            var nonJournaled = new List<string>();
            foreach (var d in DriveInfo.GetDrives())
            {
                if (!d.IsReady || d.DriveType != DriveType.Removable) continue;
                string fmt = d.DriveFormat ?? string.Empty;
                if (fmt.Equals("FAT32", StringComparison.OrdinalIgnoreCase) ||
                    fmt.Equals("exFAT", StringComparison.OrdinalIgnoreCase) ||
                    fmt.Equals("FAT", StringComparison.OrdinalIgnoreCase))
                {
                    nonJournaled.Add($"{d.Name} ({fmt})");
                }
            }

            if (nonJournaled.Count > 0)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "USB-NONJOURNALED-VOLUME",
                    DetectionName = $"Connected Non-Journaling Removable Drive(s): {string.Join(", ", nonJournaled)}",
                    FindingTitle = $"Removable FAT32/exFAT Volume Connected ({nonJournaled.Count})",
                    Category = FindingCategory.UsbArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.NeedsReview,
                    Severity = Severity.Low,
                    EvidenceStrength = EvidenceStrength.Weak,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.RuntimeObservation,
                    EvidenceSource = "FileSystem:DriveInfo",
                    Interpretation = $"Connected removable drive(s) formatted without NTFS USN journaling: {string.Join(", ", nonJournaled)}. Files deleted from FAT32/exFAT volumes do not leave NTFS USN deletion records.",
                    WhyItMatters = "External flash drives using FAT32/exFAT have no USN Change Journal, so screenshare review relies more heavily on Prefetch/BAM/RecentDocs for execution history.",
                    AlternativeLegitimateExplanations = "Standard USB flash drives, SD cards, and camera/portable storage are routinely formatted FAT32 or exFAT.",
                    WhatIsProven = $"Removable volume(s) {string.Join(", ", nonJournaled)} are currently mounted.",
                    WhatIsNotProven = "Mounting a FAT32/exFAT drive does NOT prove cheat storage or execution.",
                    RecommendedReview = "Correlate drive letters with BAM/Prefetch/RecentDocs execution traces."
                });
            }
        }
        catch { }
    }

    private static void ScanCloudSyncFolderContext(List<FindingRecord> findings)
    {
        try
        {
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var activeSync = new List<string>();
            foreach (string candidate in new[] { "OneDrive", "Google Drive", "Dropbox" })
            {
                string full = Path.Combine(profile, candidate);
                if (Directory.Exists(full)) activeSync.Add(candidate);
            }

            if (activeSync.Count > 0)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "INFO-CLOUD-SYNC-FOLDERS",
                    DetectionName = $"Cloud-Synced Folder(s) Present: {string.Join(", ", activeSync)}",
                    FindingTitle = $"Cloud Sync Folders Present ({string.Join(", ", activeSync)})",
                    Category = FindingCategory.UsbArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.Informational,
                    Severity = Severity.Informational,
                    EvidenceStrength = EvidenceStrength.Weak,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    EvidenceSource = "FileSystem:CloudSync",
                    Interpretation = $"Detected local cloud-sync folder(s): {string.Join(", ", activeSync)}. Note that files stored in cloud-synced directories can be modified or removed remotely.",
                    AlternativeLegitimateExplanations = "OneDrive, Google Drive, and Dropbox are standard personal backup services enabled by default on many PCs.",
                    WhatIsProven = "Listed cloud-sync folder paths exist in the user profile.",
                    WhatIsNotProven = "Presence of cloud sync software does not indicate cheating."
                });
            }
        }
        catch { }
    }

    [SupportedOSPlatform("windows")]
    private static void ScanVirtualDiskAndVhdHistory(List<UsbDeviceItem> devices, List<FindingRecord> findings)
    {
        var vhdEntries = new List<string>();
        var cheatVhdHits = new List<string>();

        // 1. SCSI Enum Virtual Disk entries
        try
        {
            using var scsi = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\SCSI");
            if (scsi != null)
            {
                foreach (string dev in scsi.GetSubKeyNames())
                {
                    if (!dev.Contains("Virtual_Disk", StringComparison.OrdinalIgnoreCase) &&
                        !dev.Contains("VHD", StringComparison.OrdinalIgnoreCase))
                        continue;

                    using var devKey = scsi.OpenSubKey(dev);
                    if (devKey == null) continue;
                    foreach (string inst in devKey.GetSubKeyNames())
                    {
                        using var ik = devKey.OpenSubKey(inst);
                        string friendly = ik?.GetValue("FriendlyName")?.ToString() ?? dev;
                        vhdEntries.Add($"{friendly} ({inst})");
                        devices.Add(new UsbDeviceItem
                        {
                            DeviceName = $"[Virtual Disk] {friendly}",
                            SerialNumber = inst,
                            MountLocation = dev
                        });
                    }
                }
            }
        }
        catch { }

        // 2. MountedDevices count/markers for removable/VHD GUID mounts
        try
        {
            using var md = Registry.LocalMachine.OpenSubKey(@"SYSTEM\MountedDevices");
            if (md != null)
            {
                int dosMounted = 0;
                foreach (string val in md.GetValueNames())
                {
                    if (!val.StartsWith(@"\DosDevices\", StringComparison.OrdinalIgnoreCase)) continue;
                    if (md.GetValue(val) is byte[] raw && raw.Length >= 8)
                    {
                        string text = System.Text.Encoding.Unicode.GetString(raw);
                        if (text.Contains("USBSTOR", StringComparison.OrdinalIgnoreCase) ||
                            text.Contains("Virtual_Disk", StringComparison.OrdinalIgnoreCase))
                        {
                            dosMounted++;
                        }
                    }
                }
                if (dosMounted > 0)
                    vhdEntries.Add($"MountedDevices references {dosMounted} removable/virtual drive letter mapping(s)");
            }
        }
        catch { }

        // 3. Microsoft-Windows-VHDMP/Operational Event Log (last 10 days)
        try
        {
            const string channel = "Microsoft-Windows-VHDMP/Operational";
            const string xpath = "*[System[(EventID=1 or EventID=2 or EventID=12)]]";
            var query = new EventLogQuery(channel, PathType.LogName, xpath) { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            DateTime cutoff = DateTime.UtcNow.AddDays(-10);
            int inspected = 0;
            EventRecord? rec;
            while ((rec = reader.ReadEvent()) != null && inspected++ < 40)
            {
                using (rec)
                {
                    DateTime? tc = rec.TimeCreated?.ToUniversalTime();
                    if (tc.HasValue && tc.Value < cutoff) break;
                    string xml = string.Empty;
                    try { xml = rec.ToXml(); } catch { continue; }
                    var m = Regex.Match(xml, @"<Data[^>]*Name=['""](?:VhdFile|FileName)['""][^>]*>(.*?)</Data>", RegexOptions.IgnoreCase);
                    if (!m.Success) continue;
                    string vhdPath = System.Net.WebUtility.HtmlDecode(m.Groups[1].Value).Trim();
                    if (string.IsNullOrWhiteSpace(vhdPath)) continue;

                    string label = $"{vhdPath} (Event {rec.Id}" +
                                   (tc.HasValue ? $" @ {ForensicTimeFormatter.FormatIstDateTime(tc.Value)}" : string.Empty) + ")";
                    if (!vhdEntries.Contains(label, StringComparer.OrdinalIgnoreCase))
                        vhdEntries.Add(label);

                    if (CheatDetectionDatabase.MatchFileName(Path.GetFileName(vhdPath)) != null)
                        cheatVhdHits.Add(label);
                }
            }
        }
        catch { }

        if (vhdEntries.Count == 0) return;

        bool hasCheatVhd = cheatVhdHits.Count > 0;
        findings.Add(new FindingRecord
        {
            RuleId = hasCheatVhd ? "HIST-VHD-CHEAT-MOUNT" : "INFO-VIRTUAL-DISK-HISTORY",
            DetectionName = hasCheatVhd
                ? $"Virtual Disk (VHD/VHDX) Mount Matches Cheat Name ({cheatVhdHits.Count})"
                : $"Virtual Disk / VHD Mount History Observed ({vhdEntries.Count} record(s))",
            FindingTitle = hasCheatVhd
                ? "Cheat-Named VHD/VHDX Mount Observed"
                : $"Virtual Disk / VHD Mount History ({vhdEntries.Count})",
            Category = FindingCategory.UsbArtifact,
            EvidenceCategory = EvidenceCategory.Historical,
            Classification = hasCheatVhd ? FindingClassification.StrongIndicator : FindingClassification.Informational,
            Severity = hasCheatVhd ? Severity.High : Severity.Low,
            EvidenceStrength = hasCheatVhd ? EvidenceStrength.Strong : EvidenceStrength.Weak,
            Confidence = ConfidenceLevel.High,
            DetectionMethod = DetectionMethod.HistoricalArtifact,
            EvidenceSource = "Registry:SCSI/MountedDevices & EventLog:VHDMP",
            IsInScanWindow = false,
            EvidenceClusterId = "CLUSTER-VHD-HISTORY",
            Interpretation = $"Detected virtual disk mount history: {string.Join("; ", (hasCheatVhd ? cheatVhdHits : vhdEntries).Take(6))}.",
            WhyItMatters = "Players sometimes store and execute cheats from mounted VHD/VHDX images so unplugging/unmounting hides the files from standard disk scans.",
            AlternativeLegitimateExplanations = "WSL2, Docker Desktop, Hyper-V, Windows Sandbox, or backup images legitimately mount VHDX virtual disks.",
            WhatIsProven = "Windows recorded virtual disk device or VHDMP mount records listed above.",
            WhatIsNotProven = "Does not establish Minecraft cheat execution unless correlated with Prefetch, BAM, or runtime telemetry.",
            RecommendedReview = "Check whether any non-WSL/Docker VHDX files were mounted around the Minecraft session start time."
        });
    }

    private static Dictionary<string, DateTimeOffset> ParseSetupApiLog()
    {
        var timestamps = new Dictionary<string, DateTimeOffset>(StringComparer.OrdinalIgnoreCase);

        try
        {
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string logPath = Path.Combine(winDir, @"inf\setupapi.dev.log");

            if (!File.Exists(logPath)) return timestamps;

            using var fs = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(fs);

            string? currentDevice = null;
            string? line;

            while ((line = reader.ReadLine()) != null)
            {
                var matchSection = SetupApiSectionRegex.Match(line);
                if (matchSection.Success)
                {
                    currentDevice = matchSection.Groups[1].Value.Trim();
                    continue;
                }

                if (currentDevice != null)
                {
                    var matchTime = SetupApiTimeRegex.Match(line);
                    if (matchTime.Success && DateTimeOffset.TryParse(matchTime.Groups[1].Value, out var dt))
                    {
                        timestamps[currentDevice] = dt;
                        currentDevice = null;
                    }
                }
            }
        }
        catch { /* Non-fatal */ }

        return timestamps;
    }
}
