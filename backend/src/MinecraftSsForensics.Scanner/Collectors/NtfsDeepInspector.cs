using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Collectors;

public sealed record MftTimestampComparison(
    DateTimeOffset? SiCreatedUtc,
    DateTimeOffset? SiModifiedUtc,
    DateTimeOffset? FnCreatedUtc,
    DateTimeOffset? FnModifiedUtc,
    bool IsTimestomped,
    string Reason);

/// <summary>
/// Scoped, strictly read-only NTFS deep artifact inspector:
/// - Raw MFT $STANDARD_INFORMATION (0x10) vs $FILE_NAME (0x30) timestomp check via FSCTL_GET_NTFS_FILE_RECORD
///   (admin-gated, bounded strictly to high-value game/staging directories).
/// - Unicode RTLO (U+202E), invisible/zero-width character, and mixed Latin+Cyrillic homoglyph filename spoofing.
/// - Scoped NTFS Alternate Data Stream (ADS) scan for Minecraft/mods/launcher roots.
/// - Checks obscure cheat-log hiding directory (\Windows\Help\OEM\IndexStore\Cache).
/// </summary>
public static class NtfsDeepInspector
{
    private const uint FSCTL_GET_NTFS_FILE_RECORD = 0x00090068;
    private const uint GENERIC_READ = 0x80000000;
    private const uint FILE_SHARE_ALL = 0x00000007;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;

    public static void RunScopedChecks(
        IEnumerable<string> minecraftAndModRoots,
        List<FindingRecord> findings,
        List<string> limitations)
    {
        if (!OperatingSystem.IsWindows())
            return;

        var sw = Stopwatch.StartNew();
        var targets = new List<string>();
        var seenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string dir in minecraftAndModRoots)
        {
            if (string.IsNullOrWhiteSpace(dir)) continue;
            try
            {
                string full = Path.GetFullPath(dir);
                if (Directory.Exists(full) && seenDirs.Add(full))
                    targets.Add(full);
            }
            catch { }
        }

        string tempDir = Path.GetTempPath();
        if (!string.IsNullOrWhiteSpace(tempDir) && Directory.Exists(tempDir) && seenDirs.Add(Path.GetFullPath(tempDir)))
            targets.Add(Path.GetFullPath(tempDir));

        string downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        if (Directory.Exists(downloads) && seenDirs.Add(Path.GetFullPath(downloads)))
            targets.Add(Path.GetFullPath(downloads));

        // 1. Check obscure log/config hiding path referenced in SS guides
        try
        {
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string oemCache = Path.Combine(winDir, @"Help\OEM\IndexStore\Cache");
            if (Directory.Exists(oemCache))
            {
                var recent = Directory.EnumerateFiles(oemCache, "*", SearchOption.TopDirectoryOnly)
                    .Select(p => { try { return new FileInfo(p); } catch { return null; } })
                    .Where(fi => fi != null && fi.Length > 0 && (DateTime.UtcNow - fi.LastWriteTimeUtc).TotalDays <= 14)
                    .Take(5)
                    .ToList();
                if (recent.Count > 0)
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "FILE-OBSCURE-CACHE-ARTIFACT",
                        DetectionName = $"Recent File(s) in Obscure OEM Cache Path ({recent.Count})",
                        FindingTitle = $"Recent Files in Help\\OEM\\IndexStore\\Cache ({recent.Count})",
                        Category = FindingCategory.CheatArtifact,
                        EvidenceCategory = EvidenceCategory.Disk,
                        Classification = FindingClassification.NeedsReview,
                        Severity = Severity.Medium,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.MetadataRule,
                        EvidenceSource = "FileSystem:OemIndexCache",
                        FilePath = recent[0]!.FullName,
                        ObservedTimestamp = recent[0]!.LastWriteTimeUtc,
                        Interpretation = $"Found {recent.Count} recently written file(s) inside Windows\\Help\\OEM\\IndexStore\\Cache: {string.Join(", ", recent.Select(r => r!.Name))}.",
                        WhyItMatters = "Certain cheat loaders/bypasses store logs or configs inside rarely inspected Windows Help cache directories.",
                        AlternativeLegitimateExplanations = "OEM support tool or Windows Help index maintenance.",
                        WhatIsProven = "Files exist inside the listed Windows Help cache path with recent modification timestamps.",
                        WhatIsNotProven = "Does not independently prove cheat usage without inspecting file contents."
                    });
                }
            }
        }
        catch { }

        // 2. Scoped Unicode/RTLO/homoglyph spoofing + ADS + targeted MFT $SI vs $FN timestomp check
        var candidateFiles = new List<FileInfo>();
        DateTime recentCutoffUtc = DateTime.UtcNow.AddDays(-14);
        foreach (string dir in targets)
        {
            if (sw.ElapsedMilliseconds > 2500) break;
            bool isStaging = dir.Equals(tempDir, StringComparison.OrdinalIgnoreCase) ||
                             dir.EndsWith(@"\Downloads", StringComparison.OrdinalIgnoreCase);
            try
            {
                foreach (string fp in Directory.EnumerateFiles(dir, "*.*", SearchOption.TopDirectoryOnly))
                {
                    if (sw.ElapsedMilliseconds > 2500 || candidateFiles.Count >= 180) break;
                    string name = Path.GetFileName(fp);
                    if (string.IsNullOrEmpty(name)) continue;

                    // Check Unicode/RTLO/homoglyph spoofing across all files in high-value dirs
                    var spoof = DetectUnicodeFilenameSpoofing(name);
                    if (spoof.IsSuspicious)
                    {
                        findings.Add(new FindingRecord
                        {
                            RuleId = "FILE-UNICODE-SPOOFING",
                            DetectionName = $"Suspicious Unicode/RTLO Filename Spoofing: {name}",
                            FindingTitle = $"Unicode / RTLO Filename Spoofing ({spoof.Reason})",
                            Category = FindingCategory.CheatArtifact,
                            EvidenceCategory = EvidenceCategory.Disk,
                            Classification = spoof.IsHighRisk ? FindingClassification.Suspicious : FindingClassification.NeedsReview,
                            Severity = spoof.IsHighRisk ? Severity.High : Severity.Medium,
                            EvidenceStrength = spoof.IsHighRisk ? EvidenceStrength.Strong : EvidenceStrength.Moderate,
                            Confidence = ConfidenceLevel.Certain,
                            DetectionMethod = DetectionMethod.MetadataRule,
                            EvidenceSource = "FileSystem:UnicodeAudit",
                            FilePath = fp,
                            Interpretation = $"Filename inside '{dir}' contains {spoof.Reason}. Invisible, bidi override (RTLO), or mixed Latin+Cyrillic characters can disguise extensions and evade text filters.",
                            WhyItMatters = "Bidi overrides (U+202E) visually reverse extensions (e.g., 'gpj.exe' displayed as 'exe.jpg'), and zero-width/homoglyph characters break USN/string matching.",
                            AlternativeLegitimateExplanations = "Internationalized file names, localized resource packs, or unusual Unicode characters in user documents.",
                            WhatIsProven = $"Exact UTF-16 filename contains {spoof.Reason}.",
                            WhatIsNotProven = "Unicode characters alone do not prove the file is a cheat without inspecting its magic bytes or content."
                        });
                    }

                    string ext = Path.GetExtension(name).ToLowerInvariant();
                    bool relevantExt = ext is ".jar" or ".dll" or ".exe" or ".zip" or ".ps1" or ".bat" or ".ahk";
                    if (!relevantExt) continue;

                    try
                    {
                        var fi = new FileInfo(fp);
                        if (isStaging && fi.LastWriteTimeUtc < recentCutoffUtc)
                            continue;
                        candidateFiles.Add(fi);

                        // Scoped ADS check on mods/launcher folders (FileDiscoveryScanner covers Downloads/Temp/Desktop)
                        if (!isStaging)
                            FileDiscoveryScanner.InspectHiddenAlternateDataStreams(fi, findings);
                    }
                    catch { }
                }
            }
            catch { }
        }

        // 3. Targeted raw MFT $SI vs $FN timestomp check (requires admin volume handle; graceful skip)
        CheckMftTimestompingBatch(candidateFiles.Take(60).ToList(), findings, limitations, sw);
    }

    public static (bool IsSuspicious, bool IsHighRisk, string Reason) DetectUnicodeFilenameSpoofing(string fileName)
    {
        if (string.IsNullOrEmpty(fileName))
            return (false, false, string.Empty);

        bool hasBidiOverride = false;
        bool hasInvisible = false;
        bool hasLatin = false;
        bool hasCyrillicOrGreek = false;

        foreach (char c in fileName)
        {
            if (c is '\u202A' or '\u202B' or '\u202C' or '\u202D' or '\u202E' or
                '\u2066' or '\u2067' or '\u2068' or '\u2069')
            {
                hasBidiOverride = true;
            }
            else if (c is '\u200B' or '\u200C' or '\u200D' or '\u200E' or '\u200F' or '\uFEFF' or '\u00AD' or '\u2060')
            {
                hasInvisible = true;
            }
            else if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
            {
                hasLatin = true;
            }
            else if ((c >= '\u0400' && c <= '\u04FF') || (c >= '\u0370' && c <= '\u03FF'))
            {
                hasCyrillicOrGreek = true;
            }
        }

        if (hasBidiOverride)
            return (true, true, "bidirectional override control character (RTLO/LRO)");
        if (hasInvisible)
            return (true, true, "invisible/zero-width Unicode character");
        if (hasLatin && hasCyrillicOrGreek)
            return (true, false, "mixed Latin and Cyrillic/Greek homoglyph characters");

        return (false, false, string.Empty);
    }

    /// <summary>
    /// Pure parser for a raw NTFS MFT FILE record returned by FSCTL_GET_NTFS_FILE_RECORD.
    /// Compares $STANDARD_INFORMATION (type 0x10) vs $FILE_NAME (type 0x30) timestamps to detect timestomping.
    /// </summary>
    public static MftTimestampComparison? ParseMftRecordTimestamps(ReadOnlySpan<byte> record)
    {
        if (record.Length < 64) return null;
        // Magic "FILE" (0x454C4946)
        if (record[0] != (byte)'F' || record[1] != (byte)'I' || record[2] != (byte)'L' || record[3] != (byte)'E')
            return null;

        ushort firstAttrOffset = BitConverter.ToUInt16(record.Slice(20, 2));
        uint bytesInUse = BitConverter.ToUInt32(record.Slice(24, 4));
        int limit = Math.Min(record.Length, bytesInUse > 0 ? (int)bytesInUse : record.Length);

        DateTimeOffset? siCreated = null, siModified = null;
        DateTimeOffset? fnCreated = null, fnModified = null;
        int offset = firstAttrOffset;

        while (offset + 16 <= limit)
        {
            uint attrType = BitConverter.ToUInt32(record.Slice(offset, 4));
            if (attrType == 0xFFFFFFFF || attrType == 0) break;

            uint attrLen = BitConverter.ToUInt32(record.Slice(offset + 4, 4));
            if (attrLen < 16 || offset + attrLen > record.Length) break;

            byte nonResident = record[offset + 8];
            if (nonResident == 0 && offset + 24 <= record.Length)
            {
                uint contentLen = BitConverter.ToUInt32(record.Slice(offset + 16, 4));
                ushort contentOff = BitConverter.ToUInt16(record.Slice(offset + 20, 2));
                int cStart = offset + contentOff;

                if (attrType == 0x10 && contentLen >= 32 && cStart + 32 <= record.Length)
                {
                    siCreated = TryFileTimeUtc(BitConverter.ToInt64(record.Slice(cStart, 8)));
                    siModified = TryFileTimeUtc(BitConverter.ToInt64(record.Slice(cStart + 8, 8)));
                }
                else if (attrType == 0x30 && contentLen >= 66 && cStart + 66 <= record.Length)
                {
                    byte nameSpace = record[cStart + 65];
                    // Prefer Win32/POSIX namespaces (0, 1, 3) over DOS 8.3 (2)
                    if (nameSpace != 2 || !fnCreated.HasValue)
                    {
                        fnCreated = TryFileTimeUtc(BitConverter.ToInt64(record.Slice(cStart + 8, 8)));
                        fnModified = TryFileTimeUtc(BitConverter.ToInt64(record.Slice(cStart + 16, 8)));
                    }
                }
            }

            offset += (int)attrLen;
        }

        if (!siCreated.HasValue || !fnCreated.HasValue)
            return new MftTimestampComparison(siCreated, siModified, fnCreated, fnModified, false, string.Empty);

        // Strong timestomp indicator: $SI Created is backdated significantly (>24h) before kernel-maintained $FN Created
        // or $SI Created has exact zero sub-second ticks while $FN does not.
        bool siBackdated = (fnCreated.Value - siCreated.Value).TotalHours > 24.0;
        bool zeroedSubSecond = (siCreated.Value.Ticks % TimeSpan.TicksPerSecond == 0) &&
                               (fnCreated.Value.Ticks % TimeSpan.TicksPerSecond != 0);

        if (siBackdated && zeroedSubSecond)
        {
            return new MftTimestampComparison(siCreated, siModified, fnCreated, fnModified, true,
                $"$STANDARD_INFORMATION Created ({siCreated.Value:u}) is backdated >24h before $FILE_NAME Created ({fnCreated.Value:u}) with zeroed sub-second precision");
        }
        if (siBackdated)
        {
            return new MftTimestampComparison(siCreated, siModified, fnCreated, fnModified, true,
                $"$STANDARD_INFORMATION Created ({siCreated.Value:u}) predates kernel-maintained $FILE_NAME Created ({fnCreated.Value:u}) by {(fnCreated.Value - siCreated.Value).TotalDays:F1} day(s)");
        }

        return new MftTimestampComparison(siCreated, siModified, fnCreated, fnModified, false, string.Empty);
    }

    private static void CheckMftTimestompingBatch(
        List<FileInfo> files,
        List<FindingRecord> findings,
        List<string> limitations,
        Stopwatch sw)
    {
        if (files.Count == 0) return;

        var volHandles = new Dictionary<string, IntPtr>(StringComparer.OrdinalIgnoreCase);
        bool accessDeniedLogged = false;
        int flagged = 0;

        try
        {
            foreach (var fi in files)
            {
                if (sw.ElapsedMilliseconds > 3800 || flagged >= 8) break;
                string? drive = Path.GetPathRoot(fi.FullName)?.TrimEnd('\\');
                if (string.IsNullOrEmpty(drive) || drive.Length != 2 || drive[1] != ':') continue;

                if (!volHandles.TryGetValue(drive, out IntPtr hVol))
                {
                    hVol = CreateFileW(@"\\.\" + drive, GENERIC_READ, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
                    volHandles[drive] = hVol;
                    if (hVol == IntPtr.Zero || hVol == new IntPtr(-1))
                    {
                        if (!accessDeniedLogged && Marshal.GetLastWin32Error() == 5)
                        {
                            accessDeniedLogged = true;
                            limitations.Add("NTFS MFT $SI/$FN timestomp inspection requires Administrator privileges.");
                        }
                        continue;
                    }
                }
                if (hVol == IntPtr.Zero || hVol == new IntPtr(-1)) continue;

                if (!TryGetFileReferenceNumber(fi.FullName, out ulong fileRef)) continue;
                var raw = ReadNtfsFileRecord(hVol, fileRef);
                if (raw == null) continue;

                var cmp = ParseMftRecordTimestamps(raw);
                if (cmp == null || !cmp.IsTimestomped) continue;

                flagged++;
                findings.Add(new FindingRecord
                {
                    RuleId = "FILE-NTFS-MFT-TIMESTOMP",
                    DetectionName = $"NTFS MFT Timestamp Mismatch ($SI vs $FN): {fi.Name}",
                    FindingTitle = $"NTFS Timestomp Anomaly: {fi.Name}",
                    Category = FindingCategory.CheatArtifact,
                    EvidenceCategory = EvidenceCategory.Disk,
                    Classification = FindingClassification.NeedsReview,
                    Severity = Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Moderate,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    EvidenceSource = "NTFS:MFT ($SI vs $FN)",
                    FilePath = fi.FullName,
                    FileSizeBytes = fi.Length,
                    ObservedTimestamp = cmp.FnCreatedUtc ?? cmp.SiCreatedUtc,
                    Interpretation = $"Raw NTFS MFT comparison on '{fi.Name}': {cmp.Reason}.",
                    WhyItMatters = "User-mode timestomping modifies $STANDARD_INFORMATION timestamps to hide when a cheat was added, while kernel-maintained $FILE_NAME retains the real creation time.",
                    AlternativeLegitimateExplanations = "Copying files across drives, restoring from backups, or extracting ZIP archives can legitimately preserve older $SI timestamps than destination $FN creation time.",
                    WhatIsProven = $"MFT record attributes disagree: $SI Created={cmp.SiCreatedUtc:u}, $FN Created={cmp.FnCreatedUtc:u}.",
                    WhatIsNotProven = "A $SI/$FN mismatch alone does not prove deliberate tampering or malicious file contents without corroborating evidence."
                });
            }
        }
        finally
        {
            foreach (var h in volHandles.Values)
            {
                if (h != IntPtr.Zero && h != new IntPtr(-1))
                    CloseHandle(h);
            }
        }
    }

    private static bool TryGetFileReferenceNumber(string path, out ulong frn)
    {
        frn = 0;
        IntPtr hFile = CreateFileW(path, 0x0080 /* FILE_READ_ATTRIBUTES */, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
        if (hFile == IntPtr.Zero || hFile == new IntPtr(-1)) return false;
        try
        {
            if (GetFileInformationByHandle(hFile, out BY_HANDLE_FILE_INFORMATION info))
            {
                // Lower 48 bits are the MFT record index
                ulong fullId = ((ulong)info.FileIndexHigh << 32) | info.FileIndexLow;
                frn = fullId & 0x0000FFFFFFFFFFFFUL;
                return frn > 0;
            }
            return false;
        }
        finally
        {
            CloseHandle(hFile);
        }
    }

    private static byte[]? ReadNtfsFileRecord(IntPtr hVol, ulong frn)
    {
        const int outBufSize = 4096 + 16;
        IntPtr inPtr = Marshal.AllocHGlobal(8);
        IntPtr outPtr = Marshal.AllocHGlobal(outBufSize);
        try
        {
            Marshal.WriteInt64(inPtr, unchecked((long)frn));
            if (!DeviceIoControl(hVol, FSCTL_GET_NTFS_FILE_RECORD, inPtr, 8, outPtr, outBufSize, out int bytesRet, IntPtr.Zero))
                return null;
            if (bytesRet < 12 + 64) return null;

            uint recordLen = (uint)Marshal.ReadInt32(outPtr, 8);
            if (recordLen < 64 || recordLen > outBufSize - 12 || 12 + recordLen > bytesRet) return null;

            byte[] buf = new byte[recordLen];
            Marshal.Copy(outPtr + 12, buf, 0, (int)recordLen);
            return buf;
        }
        finally
        {
            Marshal.FreeHGlobal(inPtr);
            Marshal.FreeHGlobal(outPtr);
        }
    }

    private static DateTimeOffset? TryFileTimeUtc(long fileTime)
    {
        if (fileTime <= 0) return null;
        try { return DateTimeOffset.FromFileTime(fileTime).ToUniversalTime(); }
        catch { return null; }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION
    {
        public uint FileAttributes;
        public uint CreationTimeLow, CreationTimeHigh;
        public uint LastAccessTimeLow, LastAccessTimeHigh;
        public uint LastWriteTimeLow, LastWriteTimeHigh;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh, FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh, FileIndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(IntPtr hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(IntPtr hDevice, uint dwIoControlCode, IntPtr lpInBuffer, int nInBufferSize, IntPtr lpOutBuffer, int nOutBufferSize, out int lpBytesReturned, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
