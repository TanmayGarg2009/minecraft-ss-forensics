using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using MinecraftSsForensics.Scanner.Archive;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Collectors;

public sealed record RawMftRecordInfo(
    ulong RecordNumber,
    ulong ParentRecordNumber,
    string FileName,
    long LogicalSizeBytes,
    DateTimeOffset? SiCreatedUtc,
    DateTimeOffset? SiModifiedUtc,
    DateTimeOffset? FnCreatedUtc,
    DateTimeOffset? FnModifiedUtc,
    bool IsDirectory,
    bool IsInUse,
    bool HasResidentData,
    byte[]? ResidentData,
    List<(long Lcn, long ClusterCount)> NonResidentDataRuns);

/// <summary>
/// Pure cross-platform NTFS $MFT record/data-run parser and strictly read-only Windows raw volume
/// scanner for deleted artifact recovery (SSD TRIM-aware) and locked-file extent reading.
/// </summary>
public static class RawMftScanner
{
    private const int MaxResidentDataBytes = 4096;
    private const int MaxDataRunsPerRecord = 65536;
    private const int MaxDirMapEntries = 250_000;
    private const int MaxDeletedCandidates = 5_000;
    private const int MaxNonResidentRecoveries = 12;
    private const int MaxMetadataOnlyRecords = 50;
    private const long MaxCarveFileBytes = 16L * 1024 * 1024;
    private const int MaxBinaryProbeBytes = 4 * 1024 * 1024;
    private const int MftStreamChunkBytes = 1024 * 1024;

    private const uint GENERIC_READ = 0x80000000;
    private const uint FILE_READ_ATTRIBUTES = 0x00000080;
    private const uint FILE_SHARE_ALL = 0x00000007;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;
    private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;

    private const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;
    private const uint FSCTL_GET_RETRIEVAL_POINTERS = 0x00090073;
    private const int ERROR_ACCESS_DENIED = 5;
    private const int ERROR_HANDLE_EOF = 38;
    private const int ERROR_MORE_DATA = 234;
    private const int StorageDeviceSeekPenaltyProperty = 7;
    private const int PropertyStandardQuery = 0;

    private static readonly HashSet<string> TargetExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".jar", ".exe", ".dll", ".ps1", ".bat"
    };

    private static readonly string[] HighValueDirectoryTokens =
    {
        "mods", ".minecraft", ".sklauncher", "prism", "modrinth", "lunar", "feather", "temp", "downloads"
    };

    /// <summary>
    /// Parses a single raw NTFS MFT FILE record with bounds-checked USA fixup array application,
    /// $STANDARD_INFORMATION (0x10), $FILE_NAME (0x30), and unnamed $DATA (0x80) extraction.
    /// </summary>
    public static RawMftRecordInfo? ParseMftFileRecord(ReadOnlySpan<byte> record, ulong recordNumber)
    {
        if (record.Length < 48)
            return null;

        if (record[0] != (byte)'F' || record[1] != (byte)'I' || record[2] != (byte)'L' || record[3] != (byte)'E')
            return null;

        byte[] work = record.ToArray();

        // Apply NTFS Update Sequence Array (USA) fixup safely if present.
        ushort usaOffset = BinaryPrimitives.ReadUInt16LittleEndian(work.AsSpan(4, 2));
        ushort usaCount = BinaryPrimitives.ReadUInt16LittleEndian(work.AsSpan(6, 2));
        if (usaCount >= 2)
        {
            long usaEnd = (long)usaOffset + (long)usaCount * 2L;
            if (usaOffset < 42 || usaEnd > work.Length)
                return null;

            ushort usn = BinaryPrimitives.ReadUInt16LittleEndian(work.AsSpan(usaOffset, 2));
            for (int i = 1; i < usaCount; i++)
            {
                int sectorEndPos = i * 512 - 2;
                if (sectorEndPos < 0 || sectorEndPos + 2 > work.Length)
                    break;

                ushort tail = BinaryPrimitives.ReadUInt16LittleEndian(work.AsSpan(sectorEndPos, 2));
                if (tail != usn)
                    return null; // Torn/corrupt multi-sector record.

                int replacementPos = usaOffset + i * 2;
                work[sectorEndPos] = work[replacementPos];
                work[sectorEndPos + 1] = work[replacementPos + 1];
            }
        }

        ushort firstAttrOffset = BinaryPrimitives.ReadUInt16LittleEndian(work.AsSpan(20, 2));
        ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(work.AsSpan(22, 2));
        uint bytesInUse = BinaryPrimitives.ReadUInt32LittleEndian(work.AsSpan(24, 4));

        bool isInUse = (flags & 0x0001) != 0;
        bool isDirectory = (flags & 0x0002) != 0;

        int limit = bytesInUse >= firstAttrOffset && bytesInUse <= (uint)work.Length
            ? (int)bytesInUse
            : work.Length;

        if (firstAttrOffset < 42 || firstAttrOffset >= limit)
            return null;

        ulong parentRecordNumber = 0;
        string fileName = string.Empty;
        bool hasPreferredFileName = false;
        long fnLogicalSize = 0;
        long dataLogicalSize = 0;
        bool hasDataRealSize = false;
        DateTimeOffset? siCreatedUtc = null;
        DateTimeOffset? siModifiedUtc = null;
        DateTimeOffset? fnCreatedUtc = null;
        DateTimeOffset? fnModifiedUtc = null;
        bool hasResidentData = false;
        byte[]? residentData = null;
        var nonResidentRuns = new List<(long Lcn, long ClusterCount)>();

        int offset = firstAttrOffset;
        while (offset + 16 <= limit)
        {
            uint attrType = BinaryPrimitives.ReadUInt32LittleEndian(work.AsSpan(offset, 4));
            if (attrType == 0xFFFFFFFF || attrType == 0)
                break;

            uint attrLen = BinaryPrimitives.ReadUInt32LittleEndian(work.AsSpan(offset + 4, 4));
            if (attrLen < 16 || attrLen > (uint)(limit - offset))
                break;

            byte nonResident = work[offset + 8];
            byte attrNameLenChars = work[offset + 9];

            if (attrType == 0x10 && nonResident == 0 && offset + 24 <= limit)
            {
                uint contentLen = BinaryPrimitives.ReadUInt32LittleEndian(work.AsSpan(offset + 16, 4));
                ushort contentOff = BinaryPrimitives.ReadUInt16LittleEndian(work.AsSpan(offset + 20, 2));
                if (contentLen >= 32 && (long)contentOff + contentLen <= attrLen)
                {
                    int cStart = offset + contentOff;
                    siCreatedUtc = TryFileTimeUtc(BinaryPrimitives.ReadInt64LittleEndian(work.AsSpan(cStart, 8)));
                    siModifiedUtc = TryFileTimeUtc(BinaryPrimitives.ReadInt64LittleEndian(work.AsSpan(cStart + 8, 8)));
                }
            }
            else if (attrType == 0x30 && nonResident == 0 && offset + 24 <= limit)
            {
                uint contentLen = BinaryPrimitives.ReadUInt32LittleEndian(work.AsSpan(offset + 16, 4));
                ushort contentOff = BinaryPrimitives.ReadUInt16LittleEndian(work.AsSpan(offset + 20, 2));
                if (contentLen >= 66 && (long)contentOff + contentLen <= attrLen)
                {
                    int cStart = offset + contentOff;
                    byte nameLenChars = work[cStart + 64];
                    byte nameSpace = work[cStart + 65];
                    int nameBytes = nameLenChars * 2;

                    if (66 + nameBytes <= contentLen)
                    {
                        bool shouldTake = !hasPreferredFileName || nameSpace != 2;
                        if (shouldTake)
                        {
                            ulong parentRef = BinaryPrimitives.ReadUInt64LittleEndian(work.AsSpan(cStart, 8));
                            parentRecordNumber = parentRef & 0x0000FFFFFFFFFFFFUL;
                            fnCreatedUtc = TryFileTimeUtc(BinaryPrimitives.ReadInt64LittleEndian(work.AsSpan(cStart + 8, 8)));
                            fnModifiedUtc = TryFileTimeUtc(BinaryPrimitives.ReadInt64LittleEndian(work.AsSpan(cStart + 16, 8)));
                            long realSize = BinaryPrimitives.ReadInt64LittleEndian(work.AsSpan(cStart + 48, 8));
                            if (realSize >= 0)
                                fnLogicalSize = realSize;
                            if (nameBytes > 0)
                                fileName = Encoding.Unicode.GetString(work, cStart + 66, nameBytes);
                            if (nameSpace != 2)
                                hasPreferredFileName = true;
                        }
                    }
                }
            }
            else if (attrType == 0x80 && attrNameLenChars == 0)
            {
                if (nonResident == 0 && offset + 24 <= limit)
                {
                    uint contentLen = BinaryPrimitives.ReadUInt32LittleEndian(work.AsSpan(offset + 16, 4));
                    ushort contentOff = BinaryPrimitives.ReadUInt16LittleEndian(work.AsSpan(offset + 20, 2));
                    if ((long)contentOff + contentLen <= attrLen)
                    {
                        hasResidentData = true;
                        dataLogicalSize = contentLen;
                        hasDataRealSize = true;
                        int copyLen = (int)Math.Min(contentLen, MaxResidentDataBytes);
                        residentData = work.AsSpan(offset + contentOff, copyLen).ToArray();
                    }
                }
                else if (nonResident == 1 && attrLen >= 56 && offset + 56 <= limit)
                {
                    long startingVcn = BinaryPrimitives.ReadInt64LittleEndian(work.AsSpan(offset + 16, 8));
                    ushort runOffset = BinaryPrimitives.ReadUInt16LittleEndian(work.AsSpan(offset + 32, 2));
                    long realSize = BinaryPrimitives.ReadInt64LittleEndian(work.AsSpan(offset + 48, 8));

                    if (startingVcn == 0 && realSize >= 0)
                    {
                        dataLogicalSize = realSize;
                        hasDataRealSize = true;
                    }

                    if (runOffset >= 34 && runOffset < attrLen)
                    {
                        List<(long Lcn, long ClusterCount)> parsed =
                            ParseDataRuns(work.AsSpan(offset + runOffset, (int)attrLen - runOffset));
                        if (parsed.Count > 0)
                            nonResidentRuns.AddRange(parsed);
                    }
                }
            }

            offset += (int)attrLen;
        }

        long logicalSize = hasDataRealSize ? Math.Max(0, dataLogicalSize) : Math.Max(0, fnLogicalSize);

        return new RawMftRecordInfo(
            recordNumber,
            parentRecordNumber,
            fileName,
            logicalSize,
            siCreatedUtc,
            siModifiedUtc,
            fnCreatedUtc,
            fnModifiedUtc,
            isDirectory,
            isInUse,
            hasResidentData,
            residentData,
            nonResidentRuns);
    }

    /// <summary>
    /// Decodes NTFS non-resident attribute data runs with signed relative LCN deltas,
    /// sparse run handling (Lcn == -1), and strict overflow/bounds validation.
    /// </summary>
    public static List<(long Lcn, long ClusterCount)> ParseDataRuns(ReadOnlySpan<byte> runBytes)
    {
        var runs = new List<(long Lcn, long ClusterCount)>();
        int pos = 0;
        long currentLcn = 0;

        while (pos < runBytes.Length && runs.Count < MaxDataRunsPerRecord)
        {
            byte header = runBytes[pos++];
            if (header == 0)
                break;

            int lenSize = header & 0x0F;
            int offSize = (header >> 4) & 0x0F;

            if (lenSize < 1 || lenSize > 8 || offSize > 8)
                break;
            if (pos + lenSize + offSize > runBytes.Length)
                break;

            ulong countRaw = 0;
            for (int i = 0; i < lenSize; i++)
                countRaw |= (ulong)runBytes[pos + i] << (8 * i);
            pos += lenSize;

            if (countRaw == 0 || countRaw > long.MaxValue)
                break;
            long clusterCount = (long)countRaw;

            if (offSize == 0)
            {
                runs.Add((-1L, clusterCount));
                continue;
            }

            ulong deltaRaw = 0;
            for (int i = 0; i < offSize; i++)
                deltaRaw |= (ulong)runBytes[pos + i] << (8 * i);
            pos += offSize;

            // Sign-extend from the highest bit of offSize bytes.
            int signBitShift = offSize * 8 - 1;
            if (offSize < 8 && ((deltaRaw >> signBitShift) & 1UL) != 0)
            {
                ulong signMask = ~((1UL << (offSize * 8)) - 1UL);
                deltaRaw |= signMask;
            }

            long delta = unchecked((long)deltaRaw);
            long nextLcn;
            try
            {
                nextLcn = checked(currentLcn + delta);
            }
            catch (OverflowException)
            {
                break;
            }

            if (nextLcn < 0)
                break;

            currentLcn = nextLcn;
            runs.Add((currentLcn, clusterCount));
        }

        return runs;
    }

    /// <summary>
    /// Returns true ONLY on HDDs (!isSsd) or when SSD TRIM is explicitly disabled (DisableDeleteNotify == 1).
    /// On TRIM-enabled or unknown-TRIM SSDs, returns false to avoid unreliable unallocated cluster carving.
    /// </summary>
    public static bool ShouldRecoverNonResidentClusters(bool isSsd, bool? trimDisableDeleteNotify) =>
        !isSsd || trimDisableDeleteNotify == true;

    public static List<RecoveredDeletedArtifactRecord> ScanVolumesForDeletedArtifacts(
        IEnumerable<string> targetDirectories,
        List<FindingRecord> findings,
        List<string> limitations,
        int maxBudgetMs = 35000)
    {
        var recovered = new List<RecoveredDeletedArtifactRecord>();
        if (!OperatingSystem.IsWindows() || maxBudgetMs <= 0)
            return recovered;

        var sw = Stopwatch.StartNew();
        var targetList = targetDirectories
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .Select(d => d.Trim().TrimEnd('\\', '/'))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var driveLetters = new HashSet<char>();
        foreach (string dir in targetList)
        {
            if (dir.Length >= 2 && char.IsAsciiLetter(dir[0]) && dir[1] == ':')
                driveLetters.Add(char.ToUpperInvariant(dir[0]));
        }

        if (driveLetters.Count == 0)
            return recovered;

        bool? trimDisabled = QueryDisableDeleteNotify();

        foreach (char drive in driveLetters)
        {
            if (sw.ElapsedMilliseconds >= maxBudgetMs)
            {
                limitations.Add($"Raw $MFT scan stopped after reaching its {maxBudgetMs} ms wall-clock budget.");
                break;
            }

            ScanSingleVolume(drive, targetList, trimDisabled, recovered, findings, limitations, sw, maxBudgetMs);
        }

        return recovered;
    }

    /// <summary>
    /// Strictly read-only helper that resolves a live (even exclusively locked) file's NTFS cluster extents
    /// via FSCTL_GET_RETRIEVAL_POINTERS and reads them directly from \\.\&lt;drive&gt;: using 64-bit aligned seeks.
    /// Returns null gracefully when non-Admin, non-NTFS, resident, oversized, or unsupported.
    /// </summary>
    public static byte[]? TryReadRawFileClusters(string fullPath, long maxBytes = 64L * 1024 * 1024)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(fullPath) || maxBytes <= 0)
            return null;

        try
        {
            if (fullPath.Length < 4 || !char.IsAsciiLetter(fullPath[0]) || fullPath[1] != ':')
                return null;

            char drive = char.ToUpperInvariant(fullPath[0]);
            string root = $"{drive}:\\";

            if (!GetDiskFreeSpaceW(root, out uint sectorsPerCluster, out uint bytesPerSector, out _, out _))
                return null;

            if (sectorsPerCluster == 0 || bytesPerSector == 0 || (bytesPerSector & (bytesPerSector - 1)) != 0)
                return null;

            long clusterSize = (long)sectorsPerCluster * bytesPerSector;

            using SafeFileHandle fileHandle = OpenFileForExtents(fullPath);
            if (fileHandle.IsInvalid)
                return null;

            if (!GetFileSizeEx(fileHandle, out long fileSize) || fileSize <= 0 || fileSize > maxBytes)
                return null;

            List<(long StartVcn, long ClusterCount, long Lcn)>? extents = QueryRetrievalPointers(fileHandle);
            if (extents == null || extents.Count == 0)
                return null;

            using SafeFileHandle volHandle = CreateFileW(
                $@"\\.\{drive}:",
                GENERIC_READ,
                FILE_SHARE_ALL,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                IntPtr.Zero);
            if (volHandle.IsInvalid)
                return null;

            byte[] output = new byte[fileSize];
            byte[] scratch = new byte[Math.Max((int)bytesPerSector, 65536)];
            long bytesFilled = 0;

            foreach (var (startVcn, clusterCount, lcn) in extents)
            {
                if (startVcn < 0 || clusterCount <= 0)
                    continue;

                long extentOffset = checked(startVcn * clusterSize);
                long extentLength = checked(clusterCount * clusterSize);
                if (extentOffset >= fileSize)
                    break;

                long toCopy = Math.Min(extentLength, fileSize - extentOffset);
                if (lcn < 0)
                {
                    // Sparse region remains zero-filled.
                    bytesFilled = Math.Max(bytesFilled, extentOffset + toCopy);
                    continue;
                }

                long diskByteOffset = checked(lcn * clusterSize);
                long remaining = toCopy;
                long destPos = extentOffset;

                while (remaining > 0)
                {
                    int ask = (int)Math.Min(remaining, scratch.Length);
                    int alignedAsk = AlignUp(ask, (int)bytesPerSector);
                    if (alignedAsk > scratch.Length)
                        scratch = new byte[alignedAsk];

                    int read = ReadVolumeAligned(volHandle, diskByteOffset, scratch, alignedAsk, (int)bytesPerSector);
                    if (read <= 0)
                        return null;

                    int copyNow = (int)Math.Min(remaining, read);
                    Buffer.BlockCopy(scratch, 0, output, (int)destPos, copyNow);
                    diskByteOffset += copyNow;
                    destPos += copyNow;
                    remaining -= copyNow;
                    bytesFilled = Math.Max(bytesFilled, destPos);
                }
            }

            return bytesFilled > 0 ? output : null;
        }
        catch
        {
            return null;
        }
    }

    [SupportedOSPlatform("windows")]
    private static void ScanSingleVolume(
        char drive,
        List<string> targetDirectories,
        bool? trimDisabled,
        List<RecoveredDeletedArtifactRecord> recovered,
        List<FindingRecord> findings,
        List<string> limitations,
        Stopwatch sw,
        int maxBudgetMs)
    {
        string volumePath = $@"\\.\{drive}:";
        using SafeFileHandle volHandle = CreateFileW(
            volumePath,
            GENERIC_READ,
            FILE_SHARE_ALL,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            IntPtr.Zero);

        if (volHandle.IsInvalid)
        {
            int err = Marshal.GetLastWin32Error();
            if (err == ERROR_ACCESS_DENIED)
                limitations.Add($"Raw $MFT inspection on volume {drive}: requires Administrator privileges.");
            else
                limitations.Add($"Raw $MFT inspection could not open volume {drive}: (Win32 error {err}).");
            return;
        }

        bool isSsd = QueryIsSsdViaSeekPenalty(volHandle);
        bool allowNonResidentCarving = ShouldRecoverNonResidentClusters(isSsd, trimDisabled);
        bool volumeTrimEnabled = isSsd && trimDisabled != true;

        // Read NTFS boot sector (512 bytes).
        byte[] boot = new byte[512];
        if (ReadVolumeAligned(volHandle, 0, boot, 512, 512) < 512)
        {
            limitations.Add($"Raw $MFT scan skipped {drive}: (failed to read boot sector).");
            return;
        }

        if (!Encoding.ASCII.GetString(boot, 3, 8).Equals("NTFS    ", StringComparison.Ordinal))
        {
            limitations.Add($"Raw $MFT scan skipped {drive}: (non-NTFS filesystem).");
            return;
        }

        int bytesPerSector = BinaryPrimitives.ReadUInt16LittleEndian(boot.AsSpan(11, 2));
        if (bytesPerSector < 512 || bytesPerSector > 4096 || (bytesPerSector & (bytesPerSector - 1)) != 0)
            return;

        byte rawSectorsPerCluster = boot[13];
        if (rawSectorsPerCluster == 0)
            return;

        long sectorsPerCluster = rawSectorsPerCluster <= 128
            ? rawSectorsPerCluster
            : 1L << (256 - rawSectorsPerCluster);
        long clusterSize = bytesPerSector * sectorsPerCluster;
        long mftCluster = BinaryPrimitives.ReadInt64LittleEndian(boot.AsSpan(48, 8));
        if (mftCluster <= 0 || clusterSize <= 0)
            return;

        sbyte rawClustersPerRecord = unchecked((sbyte)boot[64]);
        long recordSizeLong = rawClustersPerRecord > 0
            ? rawClustersPerRecord * clusterSize
            : 1L << (-rawClustersPerRecord);
        if (recordSizeLong < 512 || recordSizeLong > 4096)
            return;

        int recordSize = (int)recordSizeLong;
        int readRecordBufSize = AlignUp(recordSize, bytesPerSector);
        byte[] rec0Buf = new byte[readRecordBufSize];
        long mftByteOffset;
        try
        {
            mftByteOffset = checked(mftCluster * clusterSize);
        }
        catch (OverflowException)
        {
            return;
        }

        if (ReadVolumeAligned(volHandle, mftByteOffset, rec0Buf, readRecordBufSize, bytesPerSector) < recordSize)
        {
            limitations.Add($"Raw $MFT scan could not read $MFT record 0 on volume {drive}:.");
            return;
        }

        RawMftRecordInfo? mftSelf = ParseMftFileRecord(rec0Buf.AsSpan(0, recordSize), 0);
        if (mftSelf == null || mftSelf.NonResidentDataRuns.Count == 0)
        {
            limitations.Add($"Raw $MFT scan could not parse $MFT data runs on volume {drive}:.");
            return;
        }

        var dirMap = new Dictionary<ulong, (ulong ParentFrn, string Name)>(16384);
        var deletedCandidates = new List<RawMftRecordInfo>();

        int chunkSize = AlignDown(MftStreamChunkBytes, Math.Max(recordSize, bytesPerSector));
        if (chunkSize < recordSize) chunkSize = AlignUp(recordSize, bytesPerSector);
        byte[] chunkBuf = new byte[chunkSize];
        ulong currentRecordNum = 0;

        foreach (var (lcn, clusterCount) in mftSelf.NonResidentDataRuns)
        {
            if (sw.ElapsedMilliseconds >= maxBudgetMs)
            {
                limitations.Add($"Raw $MFT scan on {drive}: reached its {maxBudgetMs} ms budget at record #{currentRecordNum:N0}.");
                break;
            }

            if (clusterCount <= 0)
                continue;

            long runTotalBytes;
            try
            {
                runTotalBytes = checked(clusterCount * clusterSize);
            }
            catch (OverflowException)
            {
                break;
            }

            if (lcn < 0)
            {
                currentRecordNum += (ulong)(runTotalBytes / recordSize);
                continue;
            }

            long runDiskOffset;
            try
            {
                runDiskOffset = checked(lcn * clusterSize);
            }
            catch (OverflowException)
            {
                break;
            }

            long offsetInRun = 0;
            while (offsetInRun < runTotalBytes && sw.ElapsedMilliseconds < maxBudgetMs)
            {
                long remaining = runTotalBytes - offsetInRun;
                int ask = (int)Math.Min(remaining, chunkBuf.Length);
                ask = AlignDown(ask, recordSize);
                if (ask < recordSize)
                    break;

                int alignedAsk = AlignUp(ask, bytesPerSector);
                if (alignedAsk > chunkBuf.Length)
                    break;

                int read = ReadVolumeAligned(volHandle, runDiskOffset + offsetInRun, chunkBuf, alignedAsk, bytesPerSector);
                if (read < recordSize)
                    break;

                int usable = AlignDown(Math.Min(read, ask), recordSize);
                for (int rOff = 0; rOff < usable; rOff += recordSize)
                {
                    RawMftRecordInfo? parsed = ParseMftFileRecord(chunkBuf.AsSpan(rOff, recordSize), currentRecordNum);
                    currentRecordNum++;
                    if (parsed == null || string.IsNullOrEmpty(parsed.FileName))
                        continue;

                    if (parsed.IsDirectory)
                    {
                        if (parsed.IsInUse || !dirMap.ContainsKey(parsed.RecordNumber))
                        {
                            if (dirMap.Count < MaxDirMapEntries || dirMap.ContainsKey(parsed.RecordNumber))
                                dirMap[parsed.RecordNumber] = (parsed.ParentRecordNumber, parsed.FileName);
                        }
                        continue;
                    }

                    if (!parsed.IsInUse && deletedCandidates.Count < MaxDeletedCandidates)
                    {
                        string ext = Path.GetExtension(parsed.FileName);
                        if (TargetExtensions.Contains(ext))
                            deletedCandidates.Add(parsed);
                    }
                }

                offsetInRun += usable;
            }
        }

        var targetDirsOnDrive = targetDirectories
            .Where(d => d.Length >= 2 && char.ToUpperInvariant(d[0]) == drive && d[1] == ':')
            .ToList();

        int nonResidentRecoveredCount = 0;
        int metadataOnlyEmitted = 0;
        int benignResidentEmitted = 0;

        // Prioritize candidates whose filenames match known cheat signatures so caps never drop high-value leads.
        foreach (RawMftRecordInfo rec in deletedCandidates.OrderByDescending(c => CheatDetectionDatabase.MatchFileName(c.FileName) != null))
        {
            if (sw.ElapsedMilliseconds >= maxBudgetMs)
                break;

            string fullPath = ResolveFullPath(drive, rec, dirMap);
            if (!IsHighValuePath(fullPath, targetDirsOnDrive))
                continue;

            // Avoid false-positive [TIMESTOMP] floods on normal Windows file copies / OS upgrades (e.g. Windows.old)
            // where $FN Created reflects copy/upgrade date while $SI Created preserves the original timestamp.
            bool inMinecraftFolder = fullPath.Contains(@"\mods\", StringComparison.OrdinalIgnoreCase) ||
                                     fullPath.Contains(@"\.minecraft\", StringComparison.OrdinalIgnoreCase) ||
                                     fullPath.Contains(@"\clusters\", StringComparison.OrdinalIgnoreCase) ||
                                     fullPath.Contains(@"\instances\", StringComparison.OrdinalIgnoreCase);
            bool zeroedSubSecond = rec.SiCreatedUtc.HasValue && (rec.SiCreatedUtc.Value.UtcTicks % TimeSpan.TicksPerSecond) == 0;
            bool modifiedBeforeCreated = rec.SiModifiedUtc.HasValue && rec.SiCreatedUtc.HasValue &&
                                         rec.SiModifiedUtc.Value < rec.SiCreatedUtc.Value.AddMinutes(-5);
            bool mcSiPredatesFn = inMinecraftFolder && rec.SiCreatedUtc.HasValue && rec.FnCreatedUtc.HasValue &&
                                  (rec.FnCreatedUtc.Value - rec.SiCreatedUtc.Value).TotalHours > 24.0;
            bool isTimestomped = zeroedSubSecond || modifiedBeforeCreated || mcSiPredatesFn;
            string timestompNote = isTimestomped
                ? $" [TIMESTOMP ANOMALY: {(zeroedSubSecond ? "zeroed sub-second $SI" : modifiedBeforeCreated ? "$SI Modified predates $SI Created" : "$SI Created predates $FN Created in MC folder")}]"
                : string.Empty;

            CheatSignature? cheatNameSig = CheatDetectionDatabase.MatchFileName(rec.FileName);
            DateTimeOffset? observedUtc = rec.FnModifiedUtc ?? rec.SiModifiedUtc ?? rec.FnCreatedUtc ?? rec.SiCreatedUtc;
            string ext = Path.GetExtension(rec.FileName);

            // 1. Resident $DATA (tiny scripts/configs/stubs stored directly inside the 1 KB MFT record).
            if (rec.HasResidentData && rec.ResidentData is { Length: > 0 })
            {
                (string sha256, string sha512) = HashBytes(rec.ResidentData);
                var (isCheat, matched, detail) = InspectRecoveredBytes(rec.ResidentData, ext, isResident: true);

                if (isCheat || cheatNameSig != null || isTimestomped || benignResidentEmitted < 25)
                {
                    if (!isCheat && cheatNameSig == null && !isTimestomped)
                        benignResidentEmitted++;

                    recovered.Add(new RecoveredDeletedArtifactRecord
                    {
                        Source = "RawMFT-Resident",
                        OriginalPath = fullPath,
                        FileName = rec.FileName,
                        FileSizeBytes = rec.LogicalSizeBytes,
                        BytesRecovered = true,
                        VolumeTrimEnabled = volumeTrimEnabled,
                        Sha256 = sha256,
                        Sha512 = sha512,
                        DeletedOrModifiedUtc = observedUtc,
                        VerificationSummary = $"Recovered resident $DATA ({rec.ResidentData.Length} B) from $MFT record #{rec.RecordNumber}. {detail}{timestompNote}",
                        MatchedCheatOrBehavior = matched ?? cheatNameSig?.Name,
                        IsVerifiedOnModCatalog = false
                    });
                }

                if (isCheat)
                {
                    EmitRecoveredCheatFinding(
                        "RECOVERED-MFT-CHEAT",
                        fullPath,
                        rec.FileName,
                        rec.LogicalSizeBytes,
                        sha256,
                        observedUtc,
                        "RawMFT:ResidentData",
                        matched!,
                        $"Recovered resident $MFT bytes for deleted '{rec.FileName}' matched: {matched}. {detail}{timestompNote}",
                        isCritical: true,
                        findings);
                }
                continue;
            }

            // 2. Non-resident $DATA carving (ONLY on HDD or SSD with TRIM explicitly disabled).
            if (allowNonResidentCarving &&
                rec.LogicalSizeBytes > 0 &&
                rec.LogicalSizeBytes <= MaxCarveFileBytes &&
                nonResidentRecoveredCount < MaxNonResidentRecoveries &&
                rec.NonResidentDataRuns.Count > 0)
            {
                byte[]? carved = TryCarveDataRuns(volHandle, rec.NonResidentDataRuns, rec.LogicalSizeBytes, clusterSize, bytesPerSector);
                if (carved != null && carved.Length > 0)
                {
                    nonResidentRecoveredCount++;
                    (string sha256, string sha512) = HashBytes(carved);
                    var (isCheat, matched, detail, intactFormat) = InspectRecoveredCarvedContent(carved, ext);

                    recovered.Add(new RecoveredDeletedArtifactRecord
                    {
                        Source = "RawMFT-NonResident",
                        OriginalPath = fullPath,
                        FileName = rec.FileName,
                        FileSizeBytes = rec.LogicalSizeBytes,
                        BytesRecovered = intactFormat,
                        VolumeTrimEnabled = volumeTrimEnabled,
                        Sha256 = intactFormat ? sha256 : null,
                        Sha512 = intactFormat ? sha512 : null,
                        DeletedOrModifiedUtc = observedUtc,
                        VerificationSummary = (intactFormat
                            ? $"Carved {carved.Length:N0} B from unallocated clusters via $MFT record #{rec.RecordNumber} (HDD or TRIM disabled). {detail}"
                            : $"Attempted cluster carve ({carved.Length:N0} B) from $MFT record #{rec.RecordNumber}, but file header/structure appears overwritten. {detail}") + timestompNote,
                        MatchedCheatOrBehavior = matched ?? cheatNameSig?.Name,
                        IsVerifiedOnModCatalog = false
                    });

                    if (isCheat && intactFormat)
                    {
                        EmitRecoveredCheatFinding(
                            "RECOVERED-MFT-CHEAT",
                            fullPath,
                            rec.FileName,
                            rec.LogicalSizeBytes,
                            sha256,
                            observedUtc,
                            "RawMFT:NonResidentCarve",
                            matched!,
                            $"Carved deleted artifact '{rec.FileName}' from unallocated NTFS clusters matched: {matched}. {detail}{timestompNote}",
                            isCritical: true,
                            findings);
                    }
                    else if (cheatNameSig != null && metadataOnlyEmitted < MaxMetadataOnlyRecords)
                    {
                        metadataOnlyEmitted++;
                        EmitMetadataOnlyLead(fullPath, rec, cheatNameSig, volumeTrimEnabled, observedUtc, timestompNote, findings);
                    }
                    continue;
                }
            }

            // 3. Metadata-only record (e.g., TRIM-enabled SSD, oversized, or carving budget reached).
            if (cheatNameSig != null || metadataOnlyEmitted < MaxMetadataOnlyRecords)
            {
                if (cheatNameSig == null)
                    metadataOnlyEmitted++;

                string trimNote = volumeTrimEnabled
                    ? "SSD TRIM is enabled; unallocated cluster carving skipped safely (RawMFT-MetadataOnly)."
                    : "Cluster bytes were not carved (size/budget/run limit); metadata only.";

                recovered.Add(new RecoveredDeletedArtifactRecord
                {
                    Source = "RawMFT-MetadataOnly",
                    OriginalPath = fullPath,
                    FileName = rec.FileName,
                    FileSizeBytes = rec.LogicalSizeBytes,
                    BytesRecovered = false,
                    VolumeTrimEnabled = volumeTrimEnabled,
                    Sha256 = null,
                    Sha512 = null,
                    DeletedOrModifiedUtc = observedUtc,
                    VerificationSummary = $"Deleted $MFT record #{rec.RecordNumber} ({rec.LogicalSizeBytes:N0} B). {trimNote}{timestompNote}",
                    MatchedCheatOrBehavior = cheatNameSig?.Name,
                    IsVerifiedOnModCatalog = false
                });

                if (cheatNameSig != null)
                {
                    EmitMetadataOnlyLead(fullPath, rec, cheatNameSig, volumeTrimEnabled, observedUtc, timestompNote, findings);
                }
            }
        }
    }

    private static void EmitRecoveredCheatFinding(
        string ruleId,
        string fullPath,
        string fileName,
        long sizeBytes,
        string sha256,
        DateTimeOffset? observedUtc,
        string evidenceSource,
        string matchedLabel,
        string interpretation,
        bool isCritical,
        List<FindingRecord> findings)
    {
        findings.Add(new FindingRecord
        {
            RuleId = ruleId,
            DetectionName = $"Raw $MFT Recovered Cheat Artifact: {fileName}",
            FindingTitle = $"Recovered Deleted Cheat from $MFT: {fileName}",
            Category = FindingCategory.CheatArtifact,
            EvidenceCategory = EvidenceCategory.FileDeletion,
            Classification = FindingClassification.ConfirmedCheatArtifact,
            Severity = isCritical ? Severity.Critical : Severity.High,
            EvidenceStrength = EvidenceStrength.Strong,
            Confidence = ConfidenceLevel.Certain,
            DetectionMethod = DetectionMethod.BytecodeStructure,
            EvidenceTier = EvidenceTier.VerifiedProof,
            EvidenceTierExplicitlySet = true,
            RecencyBucket = ComputeRecencyBucket(observedUtc),
            EvidenceBasis = "Read-only raw NTFS $MFT content recovery with cryptographic hash and static inspection",
            EvidenceSource = evidenceSource,
            FilePath = fullPath,
            FileSizeBytes = sizeBytes,
            FileSha256 = sha256,
            ObservedTimestamp = observedUtc,
            Interpretation = interpretation,
            TechnicalExplanation = "Surviving file bytes were read strictly read-only from the NTFS $MFT resident $DATA attribute or unallocated cluster runs (on HDD/non-TRIM volume) without modifying disk state or executing the payload.",
            AlternativeLegitimateExplanations = "Security research sample or dual-use diagnostic utility; verify exact matched signature and hash.",
            WhatIsProven = $"Deleted file '{fileName}' (SHA-256: {sha256}) retained intact bytes matching '{matchedLabel}'.",
            WhatIsNotProven = "Deleted file recovery proves prior disk presence and content; correlate with Prefetch/Amcache/logs to prove execution.",
            RecommendedReview = "Correlate $FN/$SI timestamps against session logs, USN deletion journal, and execution artifacts."
        });
    }

    private static void EmitMetadataOnlyLead(
        string fullPath,
        RawMftRecordInfo rec,
        CheatSignature sig,
        bool volumeTrimEnabled,
        DateTimeOffset? observedUtc,
        string timestompNote,
        List<FindingRecord> findings)
    {
        findings.Add(new FindingRecord
        {
            RuleId = "RECOVERED-MFT-METADATA-ONLY",
            DetectionName = $"Deleted $MFT Entry Matches Cheat Name (Metadata Only): {rec.FileName}",
            FindingTitle = $"Deleted $MFT Cheat-Name Lead: {rec.FileName}",
            Category = FindingCategory.FileDeletion,
            EvidenceCategory = EvidenceCategory.FileDeletion,
            Classification = FindingClassification.StrongIndicator,
            Severity = Severity.Medium,
            EvidenceStrength = EvidenceStrength.Weak,
            Confidence = ConfidenceLevel.Medium,
            DetectionMethod = DetectionMethod.HistoricalArtifact,
            EvidenceTier = EvidenceTier.UnverifiedHistoricalLead,
            EvidenceTierExplicitlySet = true,
            RecencyBucket = ComputeRecencyBucket(observedUtc),
            EvidenceBasis = "Deleted NTFS $MFT metadata only (no surviving file bytes or content hash)",
            EvidenceSource = "RawMFT:MetadataOnly",
            FilePath = fullPath,
            FileSizeBytes = rec.LogicalSizeBytes,
            ObservedTimestamp = observedUtc,
            Interpretation = $"Deleted $MFT record #{rec.RecordNumber} at '{fullPath}' ({rec.LogicalSizeBytes:N0} B) matched cheat filename signature '{sig.Name}'. " +
                (volumeTrimEnabled ? "Volume is a TRIM-enabled SSD, so unallocated cluster bytes were NOT carved." : "Surviving cluster bytes were unavailable or overwritten.") +
                timestompNote,
            AlternativeLegitimateExplanations = "Renamed benign file, mod with similar name, or previously deleted file unrelated to the active session.",
            WhatIsProven = $"An NTFS file record named '{rec.FileName}' previously existed at '{fullPath}' and was marked deleted.",
            WhatIsNotProven = "Without surviving file bytes or a content hash, this lead cannot rule out a renamed benign file or prove execution.",
            RecommendedReview = "Correlate with Amcache SHA-1, VSS shadow copies, Defender detections, and session logs."
        });
    }

    private static (bool IsCheat, string? Matched, string Detail) InspectRecoveredBytes(
        byte[] bytes,
        string ext,
        bool isResident)
    {
        if (ext.Equals(".ps1", StringComparison.OrdinalIgnoreCase) || ext.Equals(".bat", StringComparison.OrdinalIgnoreCase))
        {
            string text = Encoding.UTF8.GetString(bytes);
            if (KernelAndPersistenceScanner.IsSuspiciousScriptBlock(text, out string reason))
                return (true, reason, "Script matched evasion/wiper or cheat indicator.");
            return (false, null, "No suspicious script indicators found in resident bytes.");
        }

        string? hit = ProbeBufferForCheatIndicator(bytes);
        if (hit != null)
            return (true, hit, $"Matched high-specificity indicator '{hit}' in {(isResident ? "resident" : "carved")} bytes.");

        return (false, null, "No high-specificity cheat indicators found in resident bytes.");
    }

    private static (bool IsCheat, string? Matched, string Detail, bool IntactFormat) InspectRecoveredCarvedContent(
        byte[] carved,
        string ext)
    {
        if (ext.Equals(".jar", StringComparison.OrdinalIgnoreCase))
        {
            bool isZipMagic = carved.Length >= 4 && carved[0] == 0x50 && carved[1] == 0x4B && carved[2] == 0x03 && carved[3] == 0x04;
            if (!isZipMagic)
                return (false, null, "Missing PK ZIP header (clusters likely reused/zeroed).", false);

            try
            {
                using var ms = new MemoryStream(carved, writable: false);
                using var zip = new ZipArchive(ms, ZipArchiveMode.Read, leaveOpen: false);
                BytecodeAnalysisResult bc = StaticBytecodeAnalyzer.AnalyzeArchive(zip);
                if (bc.MatchedCheatStrings.Count > 0)
                    return (true, bc.MatchedCheatStrings[0], $"Bytecode matched cheat string(s): {string.Join(", ", bc.MatchedCheatStrings.Take(3))}.", true);

                foreach (ZipArchiveEntry entry in zip.Entries.Take(10000))
                {
                    if (entry.FullName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                        entry.FullName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
                        entry.FullName.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase) ||
                        entry.FullName.EndsWith(".bat", StringComparison.OrdinalIgnoreCase))
                    {
                        return (true, $"Embedded executable: {entry.FullName}", $"Carved JAR contains embedded executable '{entry.FullName}'.", true);
                    }
                    if (entry.FullName.EndsWith(".class", StringComparison.OrdinalIgnoreCase))
                    {
                        CheatSignature? clsSig = CheatDetectionDatabase.MatchClassOrPackage(entry.FullName);
                        if (clsSig != null)
                            return (true, clsSig.Name, $"Carved JAR contains known cheat class '{entry.FullName}'.", true);
                    }
                }

                bool hasStrongSingleFeature = bc.SingleFeatureRuleHits
                    .Any(h => !string.Equals(h.RuleId, "MOD-LOOKALIKE-PACKAGE", StringComparison.OrdinalIgnoreCase));
                bool hasStrongObfuscation = bc.MatchedObfuscators.Count > 0 || bc.DeepObfuscatedPathClassCount >= 3;
                if (hasStrongSingleFeature || (bc.HasAutomationCapabilities && bc.CombatMixinTargetHits.Count > 0 && hasStrongObfuscation))
                {
                    string reason = hasStrongSingleFeature
                        ? string.Join(", ", bc.SingleFeatureRuleHits.Select(h => h.RuleId).Distinct().Take(3))
                        : "Obfuscated automation/combat bytecode capability";
                    return (true, reason, $"Carved JAR triggered bytecode rule: {reason}.", true);
                }

                return (false, null, $"Carved intact JAR ({bc.TotalClassesAnalyzed} classes analyzed); no cheat indicators matched.", true);
            }
            catch
            {
                return (false, null, "PK header found but ZIP central directory appears corrupted/overwritten.", false);
            }
        }

        if (ext.Equals(".ps1", StringComparison.OrdinalIgnoreCase) || ext.Equals(".bat", StringComparison.OrdinalIgnoreCase))
        {
            string text = Encoding.UTF8.GetString(carved, 0, Math.Min(carved.Length, 256 * 1024));
            bool looksPrintable = text.Length > 0 && text.Count(c => c == '\0' || char.IsControl(c) && c is not '\r' and not '\n' and not '\t') * 10 < text.Length;
            if (!looksPrintable)
                return (false, null, "Carved script clusters appear overwritten with binary data.", false);

            if (KernelAndPersistenceScanner.IsSuspiciousScriptBlock(text, out string reason))
                return (true, reason, "Carved script matched evasion/wiper or cheat indicator.", true);
            return (false, null, "Carved script text contained no suspicious indicators.", true);
        }

        bool isPe = carved.Length >= 2 && carved[0] == 0x4D && carved[1] == 0x5A;
        if (!isPe)
            return (false, null, "Missing MZ PE header (clusters likely reused/zeroed).", false);

        string? hit = ProbeBufferForCheatIndicator(carved);
        if (hit != null)
            return (true, hit, $"Carved PE matched high-specificity indicator '{hit}'.", true);

        return (false, null, "Carved intact PE binary; no high-specificity cheat indicators matched.", true);
    }

    private static string? ProbeBufferForCheatIndicator(byte[] data)
    {
        int len = Math.Min(data.Length, MaxBinaryProbeBytes);
        if (len < 6)
            return null;

        char[] ascii = new char[len];
        for (int i = 0; i < len; i++)
        {
            byte b = data[i];
            if (b >= 0x41 && b <= 0x5A) ascii[i] = (char)(b + 32);
            else if (b >= 0x20 && b <= 0x7E) ascii[i] = (char)b;
            else ascii[i] = '\n';
        }
        string asciiStr = new(ascii);
        foreach (string indicator in CheatDetectionDatabase.HighSpecificityMemoryIndicators)
        {
            if (asciiStr.Contains(indicator, StringComparison.Ordinal))
                return indicator;
        }

        int u16Len = len / 2;
        char[] u16 = new char[u16Len];
        for (int i = 0; i < u16Len; i++)
        {
            byte lo = data[i * 2];
            byte hi = data[i * 2 + 1];
            if (hi == 0 && lo >= 0x41 && lo <= 0x5A) u16[i] = (char)(lo + 32);
            else if (hi == 0 && lo >= 0x20 && lo <= 0x7E) u16[i] = (char)lo;
            else u16[i] = '\n';
        }
        string u16Str = new(u16);
        foreach (string indicator in CheatDetectionDatabase.HighSpecificityMemoryIndicators)
        {
            if (u16Str.Contains(indicator, StringComparison.Ordinal))
                return indicator;
        }

        return null;
    }

    [SupportedOSPlatform("windows")]
    private static byte[]? TryCarveDataRuns(
        SafeFileHandle volHandle,
        List<(long Lcn, long ClusterCount)> runs,
        long logicalSize,
        long clusterSize,
        int bytesPerSector)
    {
        if (logicalSize <= 0 || logicalSize > MaxCarveFileBytes)
            return null;

        byte[] output = new byte[logicalSize];
        byte[] scratch = new byte[Math.Max(bytesPerSector, 65536)];
        long destPos = 0;

        foreach (var (lcn, clusterCount) in runs)
        {
            if (destPos >= logicalSize)
                break;
            if (clusterCount <= 0)
                continue;

            long runBytes;
            try
            {
                runBytes = checked(clusterCount * clusterSize);
            }
            catch (OverflowException)
            {
                return null;
            }

            long toCopy = Math.Min(runBytes, logicalSize - destPos);
            if (lcn < 0)
            {
                // Sparse run stays zeroed.
                destPos += toCopy;
                continue;
            }

            long diskOffset;
            try
            {
                diskOffset = checked(lcn * clusterSize);
            }
            catch (OverflowException)
            {
                return null;
            }

            long remaining = toCopy;
            while (remaining > 0)
            {
                int ask = (int)Math.Min(remaining, scratch.Length);
                int alignedAsk = AlignUp(ask, bytesPerSector);
                if (alignedAsk > scratch.Length)
                    scratch = new byte[alignedAsk];

                int read = ReadVolumeAligned(volHandle, diskOffset, scratch, alignedAsk, bytesPerSector);
                if (read <= 0)
                    return null;

                int copyNow = (int)Math.Min(remaining, read);
                Buffer.BlockCopy(scratch, 0, output, (int)destPos, copyNow);
                diskOffset += copyNow;
                destPos += copyNow;
                remaining -= copyNow;
            }
        }

        return destPos > 0 ? output : null;
    }

    private static string ResolveFullPath(
        char drive,
        RawMftRecordInfo rec,
        Dictionary<ulong, (ulong ParentFrn, string Name)> dirMap)
    {
        var segments = new List<string> { rec.FileName };
        var visited = new HashSet<ulong> { rec.RecordNumber };
        ulong curParent = rec.ParentRecordNumber;

        for (int depth = 0; depth < 64; depth++)
        {
            // NTFS root directory is always record 5.
            if (curParent == 5 || curParent == 0 || !visited.Add(curParent))
                break;

            if (!dirMap.TryGetValue(curParent, out var parentInfo))
                break;

            if (!string.IsNullOrEmpty(parentInfo.Name) && parentInfo.Name != ".")
                segments.Add(parentInfo.Name);

            curParent = parentInfo.ParentFrn;
        }

        segments.Reverse();
        return $"{drive}:\\{string.Join("\\", segments)}";
    }

    private static bool IsHighValuePath(string fullPath, List<string> targetDirsOnDrive)
    {
        foreach (string dir in targetDirsOnDrive)
        {
            if (fullPath.StartsWith(dir + "\\", StringComparison.OrdinalIgnoreCase))
                return true;
        }

        string[] segments = fullPath.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        foreach (string seg in segments)
        {
            foreach (string token in HighValueDirectoryTokens)
            {
                if (seg.Equals(token, StringComparison.OrdinalIgnoreCase) ||
                    (token.Length >= 5 && seg.Contains(token, StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }
            }
        }

        return false;
    }

    [SupportedOSPlatform("windows")]
    private static bool? QueryDisableDeleteNotify()
    {
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\FileSystem");
            object? val = key?.GetValue("DisableDeleteNotify");
            if (val is int intVal)
            {
                if (intVal == 0) return false; // TRIM enabled.
                if (intVal == 1) return true;  // TRIM explicitly disabled.
            }
        }
        catch { }

        return null;
    }

    [SupportedOSPlatform("windows")]
    private static bool QueryIsSsdViaSeekPenalty(SafeFileHandle volHandle)
    {
        try
        {
            var query = new STORAGE_PROPERTY_QUERY
            {
                PropertyId = StorageDeviceSeekPenaltyProperty,
                QueryType = PropertyStandardQuery
            };

            int qSize = Marshal.SizeOf<STORAGE_PROPERTY_QUERY>();
            int rSize = Marshal.SizeOf<DEVICE_SEEK_PENALTY_DESCRIPTOR>();
            IntPtr inPtr = Marshal.AllocHGlobal(qSize);
            IntPtr outPtr = Marshal.AllocHGlobal(rSize);
            try
            {
                Marshal.StructureToPtr(query, inPtr, false);
                bool ok = DeviceIoControl(
                    volHandle,
                    IOCTL_STORAGE_QUERY_PROPERTY,
                    inPtr,
                    (uint)qSize,
                    outPtr,
                    (uint)rSize,
                    out uint returned,
                    IntPtr.Zero);

                if (ok && returned >= (uint)rSize)
                {
                    var desc = Marshal.PtrToStructure<DEVICE_SEEK_PENALTY_DESCRIPTOR>(outPtr);
                    return desc.IncursSeekPenalty == 0;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(inPtr);
                Marshal.FreeHGlobal(outPtr);
            }
        }
        catch { }

        // Conservative default when seek penalty cannot be queried: treat as SSD so TRIM-aware guard prevents carving noise.
        return true;
    }

    [SupportedOSPlatform("windows")]
    private static SafeFileHandle OpenFileForExtents(string fullPath)
    {
        SafeFileHandle h = CreateFileW(
            fullPath,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_ALL,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            IntPtr.Zero);
        if (!h.IsInvalid)
            return h;

        h.Dispose();
        return CreateFileW(
            fullPath,
            GENERIC_READ,
            FILE_SHARE_ALL,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            IntPtr.Zero);
    }

    [SupportedOSPlatform("windows")]
    private static List<(long StartVcn, long ClusterCount, long Lcn)>? QueryRetrievalPointers(SafeFileHandle fileHandle)
    {
        var extents = new List<(long StartVcn, long ClusterCount, long Lcn)>();
        byte[] inBuf = new byte[8];
        byte[] outBuf = new byte[64 * 1024];
        long startingVcn = 0;

        for (int iter = 0; iter < 128; iter++)
        {
            BinaryPrimitives.WriteInt64LittleEndian(inBuf, startingVcn);
            bool ok = DeviceIoControl(
                fileHandle,
                FSCTL_GET_RETRIEVAL_POINTERS,
                inBuf,
                (uint)inBuf.Length,
                outBuf,
                (uint)outBuf.Length,
                out uint bytesReturned,
                IntPtr.Zero);

            int err = ok ? 0 : Marshal.GetLastWin32Error();
            if (!ok && err != ERROR_MORE_DATA)
            {
                if (err == ERROR_HANDLE_EOF)
                    break;
                return null;
            }

            if (bytesReturned < 16)
                break;

            uint extentCount = BinaryPrimitives.ReadUInt32LittleEndian(outBuf.AsSpan(0, 4));
            long curVcn = BinaryPrimitives.ReadInt64LittleEndian(outBuf.AsSpan(8, 8));
            int maxPossible = (int)((bytesReturned - 16) / 16);
            int toParse = (int)Math.Min(extentCount, (uint)Math.Max(0, maxPossible));
            if (toParse == 0)
                break;

            for (int i = 0; i < toParse; i++)
            {
                int pos = 16 + i * 16;
                long nextVcn = BinaryPrimitives.ReadInt64LittleEndian(outBuf.AsSpan(pos, 8));
                long lcn = BinaryPrimitives.ReadInt64LittleEndian(outBuf.AsSpan(pos + 8, 8));
                long count = nextVcn - curVcn;
                if (count > 0)
                    extents.Add((curVcn, count, lcn));
                curVcn = nextVcn;
            }

            startingVcn = curVcn;
            if (ok)
                break;
        }

        return extents;
    }

    [SupportedOSPlatform("windows")]
    private static int ReadVolumeAligned(
        SafeFileHandle volHandle,
        long byteOffset,
        byte[] buffer,
        int alignedLength,
        int bytesPerSector)
    {
        if (byteOffset < 0 || alignedLength <= 0 || alignedLength > buffer.Length)
            return 0;

        long alignedOffset = byteOffset - (byteOffset % bytesPerSector);
        int delta = (int)(byteOffset - alignedOffset);
        if (delta == 0)
        {
            if (!SetFilePointerEx(volHandle, alignedOffset, out _, 0))
                return 0;

            return ReadFile(volHandle, buffer, (uint)alignedLength, out uint read, IntPtr.Zero)
                ? (int)read
                : 0;
        }

        // Unaligned offset fallback: expand read to sector boundaries and slice back.
        int totalAsk = AlignUp(delta + alignedLength, bytesPerSector);
        byte[] temp = new byte[totalAsk];
        if (!SetFilePointerEx(volHandle, alignedOffset, out _, 0))
            return 0;

        if (!ReadFile(volHandle, temp, (uint)totalAsk, out uint rawRead, IntPtr.Zero) || rawRead <= (uint)delta)
            return 0;

        int usable = (int)Math.Min((long)alignedLength, rawRead - delta);
        Buffer.BlockCopy(temp, delta, buffer, 0, usable);
        return usable;
    }

    private static (string Sha256, string Sha512) HashBytes(byte[] data)
    {
        string sha256 = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        string sha512 = Convert.ToHexString(SHA512.HashData(data)).ToLowerInvariant();
        return (sha256, sha512);
    }

    private static DateTimeOffset? TryFileTimeUtc(long fileTime)
    {
        // Valid NTFS FILETIME range: 1970-01-01 .. 2100-01-01.
        if (fileTime < 116444736000000000L || fileTime > 157469184000000000L)
            return null;
        try
        {
            return DateTimeOffset.FromFileTime(fileTime).ToUniversalTime();
        }
        catch
        {
            return null;
        }
    }

    private static RecencyBucket ComputeRecencyBucket(DateTimeOffset? timestampUtc)
    {
        if (!timestampUtc.HasValue)
            return RecencyBucket.Unknown;

        double hours = (DateTimeOffset.UtcNow - timestampUtc.Value).TotalHours;
        if (hours <= 24.0) return RecencyBucket.Under24Hours;
        if (hours <= 24.0 * 7.0) return RecencyBucket.Under7Days;
        if (hours <= 24.0 * 30.0) return RecencyBucket.Under30Days;
        return RecencyBucket.Over30Days;
    }

    private static int AlignUp(int value, int alignment)
    {
        int rem = value % alignment;
        return rem == 0 ? value : value + (alignment - rem);
    }

    private static int AlignDown(int value, int alignment) =>
        value - (value % alignment);

    [StructLayout(LayoutKind.Sequential)]
    private struct STORAGE_PROPERTY_QUERY
    {
        public int PropertyId;
        public int QueryType;
        public byte AdditionalParameters;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DEVICE_SEEK_PENALTY_DESCRIPTOR
    {
        public uint Version;
        public uint Size;
        public byte IncursSeekPenalty;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadFile(
        SafeFileHandle hFile,
        [Out] byte[] lpBuffer,
        uint nNumberOfBytesToRead,
        out uint lpNumberOfBytesRead,
        IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFilePointerEx(
        SafeFileHandle hFile,
        long liDistanceToMove,
        out long lpNewFilePointer,
        uint dwMoveMethod);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        IntPtr lpInBuffer,
        uint nInBufferSize,
        IntPtr lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        byte[] lpInBuffer,
        uint nInBufferSize,
        byte[] lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileSizeEx(SafeFileHandle hFile, out long lpFileSize);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetDiskFreeSpaceW(
        string lpRootPathName,
        out uint lpSectorsPerCluster,
        out uint lpBytesPerSector,
        out uint lpNumberOfFreeClusters,
        out uint lpTotalNumberOfClusters);
}
