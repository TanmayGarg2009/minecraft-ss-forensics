using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Collectors;

/// <summary>
/// Strictly read-only Windows SRUM (<c>SRUDB.dat</c>) collector using built-in <c>esent.dll</c> P/Invoke
/// exclusively against a temporary copy in <see cref="Path.GetTempPath()"/> (deleted in <c>finally</c>).
/// Never opens the live <c>SRUDB.dat</c> with ESENT and skips cleanly if dirty-log recovery is required.
/// </summary>
public static class SrumParser
{
    private const string IdMapTableName = "SruDbIdMapTable";
    private const string AppResourceTableName = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}";
    private const string NetworkUsageTableName = "{973F5D5C-1D90-4944-BE8E-B2E99266FA89}";

    private const long MaxSrumCopyBytes = 256L * 1024 * 1024;
    private const int MaxRowsPerTable = 15_000;
    private const int MaxReturnedEntries = 300;
    private const int MaxCheatFindings = 50;
    private const int MaxDeletedStagingFindings = 25;
    private const long MaxScanMilliseconds = 8_000;
    private const double FindingRecencyDays = 60.0;

    // ESENT constants
    private const uint JET_paramSystemPath = 0;
    private const uint JET_paramTempPath = 1;
    private const uint JET_paramLogFilePath = 2;
    private const uint JET_paramRecovery = 34;
    private const uint JET_paramEnableIndexChecking = 45;
    private const uint JET_paramNoInformationEvent = 50;

    private const uint JET_bitDbReadOnly = 0x00000001;
    private const uint JET_bitTableReadOnly = 0x00000004;
    private const uint JET_bitTableSequential = 0x00008000;

    private const int JET_MoveFirst = int.MinValue; // 0x80000000
    private const int JET_MoveNext = 1;
    private const uint JET_ColInfo = 0;

    private const int JET_wrnColumnNull = 1004;
    private const int JET_wrnBufferTruncated = 1006;

    // Dirty / recovery / integrity error codes returned by JetAttachDatabaseW
    private const int JET_errLogFileCorrupt = -501;
    private const int JET_errRequiredLogFilesMissing = -528;
    private const int JET_errMissingLogFile = -529;
    private const int JET_errInvalidLogSequence = -543;
    private const int JET_errDatabaseLogSetMismatch = -546;
    private const int JET_errDatabaseDirtyShutdown = -550;
    private const int JET_errDatabaseRecoveryFailed = -551;
    private const int JET_errDatabaseCorrupted = -1206;

    /// <summary>
    /// Converts a Windows OLE Automation date (<c>double</c>) stored in SRUM tables to UTC <see cref="DateTimeOffset"/>.
    /// Pure cross-platform helper suitable for unit testing.
    /// </summary>
    public static DateTimeOffset? OleDateToUtc(double oaDate)
    {
        if (double.IsNaN(oaDate) || double.IsInfinity(oaDate) || oaDate <= 0.0 || oaDate > 100_000.0)
            return null;

        try
        {
            DateTime dt = DateTime.FromOADate(oaDate);
            return new DateTimeOffset(DateTime.SpecifyKind(dt, DateTimeKind.Utc));
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Copies <c>SRUDB.dat</c> to a unique temporary directory (via read-only stream or existing VSS snapshot),
    /// reads Application Resource Usage and Network Data Usage via <c>esent.dll</c> in read-only mode with recovery off,
    /// emits <c>HIST-SRUM-DELETED-EXE</c> findings, and always deletes the temporary copy in <c>finally</c>.
    /// </summary>
    public static List<SrumEntryRecord> CollectAndEvaluate(
        List<FindingRecord> findings,
        List<string> limitations,
        DateTimeOffset? latestJavawStartUtc = null)
    {
        if (!OperatingSystem.IsWindows())
            return new List<SrumEntryRecord>();

        return CollectAndEvaluateWindows(findings, limitations, latestJavawStartUtc);
    }

    [SupportedOSPlatform("windows")]
    private static List<SrumEntryRecord> CollectAndEvaluateWindows(
        List<FindingRecord> findings,
        List<string> limitations,
        DateTimeOffset? latestJavawStartUtc)
    {
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(winDir))
        {
            limitations.Add("SRUDB.dat location could not be determined (%SystemRoot% unavailable).");
            return new List<SrumEntryRecord>();
        }

        string liveSrumPath = Path.Combine(winDir, "System32", "sru", "SRUDB.dat");
        string tempDir = Path.Combine(Path.GetTempPath(), "mcssf_srum_" + Guid.NewGuid().ToString("N"));
        string tempDbPath = Path.Combine(tempDir, "SRUDB.dat");

        try
        {
            Directory.CreateDirectory(tempDir);

            if (!CopySrumReadOnly(liveSrumPath, tempDbPath, out string? copySource, out string? copyError))
            {
                limitations.Add(copyError ?? "SRUDB.dat could not be copied read-only (locked or insufficient privileges, and no accessible VSS snapshot contained it).");
                return new List<SrumEntryRecord>();
            }

            if (copySource == "VSS")
            {
                limitations.Add("SRUDB.dat was locked on the live volume; copied read-only from an existing Volume Shadow Copy into a temporary folder.");
            }

            var rawEntries = ReadSrumFromTempCopy(tempDir, tempDbPath, limitations);
            if (rawEntries.Count == 0)
                return rawEntries;

            return EvaluateAndFilter(rawEntries, findings, latestJavawStartUtc);
        }
        catch (Exception ex)
        {
            limitations.Add($"SRUDB.dat inspection skipped cleanly due to unexpected error: {ex.Message}");
            return new List<SrumEntryRecord>();
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir))
                    Directory.Delete(tempDir, recursive: true);
            }
            catch
            {
                // Best-effort cleanup of temp directory.
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool CopySrumReadOnly(
        string livePath,
        string tempDbPath,
        out string? source,
        out string? errorNote)
    {
        source = null;
        errorNote = null;

        // Attempt 1: direct read-only shared stream copy (never opens live DB with ESENT).
        try
        {
            using var src = new FileStream(livePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (src.Length <= 0)
            {
                errorNote = "SRUDB.dat is empty; skipped.";
                return false;
            }
            if (src.Length > MaxSrumCopyBytes)
            {
                errorNote = $"SRUDB.dat exceeds safe temporary copy limit ({MaxSrumCopyBytes / (1024 * 1024)} MiB); skipped.";
                return false;
            }

            using var dst = new FileStream(tempDbPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            src.CopyTo(dst);
            source = "LiveCopy";
            return true;
        }
        catch (FileNotFoundException)
        {
            errorNote = "SRUDB.dat was not found on this system.";
            return false;
        }
        catch (DirectoryNotFoundException)
        {
            errorNote = "SRUM directory (System32\\sru) was not found on this system.";
            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Fall through to existing VSS snapshot copy.
        }

        // Attempt 2: copy from an existing Volume Shadow Copy (zero snapshot creation).
        string? root = Path.GetPathRoot(livePath);
        if (string.IsNullOrEmpty(root) || livePath.Length <= root.Length)
        {
            errorNote = "SRUDB.dat is locked and its relative path could not be derived for VSS lookup.";
            return false;
        }

        string relativePath = livePath.Substring(root.Length);
        foreach (string deviceObj in AmcacheParser.EnumerateExistingShadowCopyDevices())
        {
            string shadowPath = deviceObj.TrimEnd('\\') + "\\" + relativePath;
            try
            {
                using var src = new FileStream(shadowPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                if (src.Length <= 0 || src.Length > MaxSrumCopyBytes)
                    continue;

                using var dst = new FileStream(tempDbPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                src.CopyTo(dst);
                source = "VSS";
                return true;
            }
            catch
            {
                // Try next existing shadow copy.
            }
        }

        errorNote = "SRUDB.dat is locked or requires elevated privileges, and no accessible existing VSS snapshot contained a readable copy.";
        return false;
    }

    [SupportedOSPlatform("windows")]
    private static List<SrumEntryRecord> ReadSrumFromTempCopy(
        string tempDir,
        string tempDbPath,
        List<string> limitations)
    {
        var results = new List<SrumEntryRecord>();
        IntPtr instance = IntPtr.Zero;
        IntPtr sesid = IntPtr.Zero;
        uint dbid = 0;
        bool initialized = false;
        bool attached = false;
        bool dbOpened = false;

        try
        {
            string instanceName = "mcssf_srum_" + Guid.NewGuid().ToString("N").Substring(0, 12);
            int err = JetCreateInstanceW(out instance, instanceName);
            if (err < 0 || instance == IntPtr.Zero)
            {
                limitations.Add($"SRUDB.dat skipped: ESENT JetCreateInstanceW failed (code {err}).");
                return results;
            }

            string dirWithSlash = tempDir.EndsWith(Path.DirectorySeparatorChar)
                ? tempDir
                : tempDir + Path.DirectorySeparatorChar;

            JetSetSystemParameterW(ref instance, IntPtr.Zero, JET_paramSystemPath, IntPtr.Zero, dirWithSlash);
            JetSetSystemParameterW(ref instance, IntPtr.Zero, JET_paramTempPath, IntPtr.Zero, dirWithSlash);
            JetSetSystemParameterW(ref instance, IntPtr.Zero, JET_paramLogFilePath, IntPtr.Zero, dirWithSlash);
            JetSetSystemParameterW(ref instance, IntPtr.Zero, JET_paramRecovery, IntPtr.Zero, "Off");
            JetSetSystemParameterW(ref instance, IntPtr.Zero, JET_paramEnableIndexChecking, IntPtr.Zero, null);
            JetSetSystemParameterW(ref instance, IntPtr.Zero, JET_paramNoInformationEvent, new IntPtr(1), null);

            err = JetInit(ref instance);
            if (err < 0)
            {
                limitations.Add($"SRUDB.dat skipped: ESENT JetInit failed (code {err}).");
                return results;
            }
            initialized = true;

            err = JetBeginSession(instance, out sesid, null, null);
            if (err < 0 || sesid == IntPtr.Zero)
            {
                limitations.Add($"SRUDB.dat skipped: ESENT JetBeginSession failed (code {err}).");
                return results;
            }

            err = JetAttachDatabaseW(sesid, tempDbPath, JET_bitDbReadOnly);
            if (IsDirtyOrRecoveryError(err))
            {
                limitations.Add("SRUDB.dat copy requires dirty-log recovery; skipped cleanly without modifying live database.");
                return results;
            }
            if (err < 0)
            {
                limitations.Add($"SRUDB.dat copy could not be attached read-only (ESENT code {err}); skipped cleanly.");
                return results;
            }
            attached = true;

            err = JetOpenDatabaseW(sesid, tempDbPath, null, out dbid, JET_bitDbReadOnly);
            if (err < 0)
            {
                limitations.Add($"SRUDB.dat copy could not be opened read-only (ESENT code {err}); skipped cleanly.");
                return results;
            }
            dbOpened = true;

            var sw = Stopwatch.StartNew();
            var deviceMap = BuildVolumeDeviceMap();
            var idMap = ReadIdMapTable(sesid, dbid, deviceMap, sw);

            ReadAppResourceUsageTable(sesid, dbid, idMap, sw, results, limitations);
            ReadNetworkUsageTable(sesid, dbid, idMap, sw, results, limitations);
        }
        finally
        {
            if (dbOpened)
            {
                try { JetCloseDatabase(sesid, dbid, 0); } catch { }
            }
            if (attached)
            {
                try { JetDetachDatabaseW(sesid, tempDbPath); } catch { }
            }
            if (sesid != IntPtr.Zero)
            {
                try { JetEndSession(sesid, 0); } catch { }
            }
            if (initialized && instance != IntPtr.Zero)
            {
                try { JetTerm(instance); } catch { }
            }
        }

        return results;
    }

    private static bool IsDirtyOrRecoveryError(int err)
    {
        return err is JET_errDatabaseDirtyShutdown
            or JET_errDatabaseCorrupted
            or JET_errRequiredLogFilesMissing
            or JET_errMissingLogFile
            or JET_errDatabaseLogSetMismatch
            or JET_errInvalidLogSequence
            or JET_errDatabaseRecoveryFailed
            or JET_errLogFileCorrupt;
    }

    [SupportedOSPlatform("windows")]
    private static Dictionary<int, string> ReadIdMapTable(
        IntPtr sesid,
        uint dbid,
        Dictionary<string, string> deviceMap,
        Stopwatch sw)
    {
        var map = new Dictionary<int, string>();
        IntPtr tableid = IntPtr.Zero;

        try
        {
            if (JetOpenTableW(sesid, dbid, IdMapTableName, IntPtr.Zero, 0, JET_bitTableReadOnly | JET_bitTableSequential, out tableid) < 0)
                return map;

            if (!TryGetColumnId(sesid, dbid, tableid, IdMapTableName, "IdType", out uint colIdType) ||
                !TryGetColumnId(sesid, dbid, tableid, IdMapTableName, "IdIndex", out uint colIdIndex) ||
                !TryGetColumnId(sesid, dbid, tableid, IdMapTableName, "IdBlob", out uint colIdBlob))
            {
                return map;
            }

            int moveErr = JetMove(sesid, tableid, JET_MoveFirst, 0);
            byte[] smallBuf = new byte[16];
            byte[] blobBuf = new byte[4096];
            int rows = 0;

            while (moveErr >= 0 && rows < MaxRowsPerTable && sw.ElapsedMilliseconds < MaxScanMilliseconds)
            {
                rows++;
                int idType = ReadInt32Column(sesid, tableid, colIdType, smallBuf, -1);
                if (idType >= 0 && idType <= 2)
                {
                    int idIndex = ReadInt32Column(sesid, tableid, colIdIndex, smallBuf, int.MinValue);
                    byte[]? blob = ReadBinaryColumn(sesid, tableid, colIdBlob, blobBuf, 65536);
                    if (idIndex != int.MinValue && blob != null && blob.Length >= 2)
                    {
                        string decoded = DecodeUtf16TrimNull(blob);
                        if (!string.IsNullOrWhiteSpace(decoded))
                        {
                            map[idIndex] = ResolveDevicePathConservatively(decoded, deviceMap);
                        }
                    }
                }

                moveErr = JetMove(sesid, tableid, JET_MoveNext, 0);
            }
        }
        finally
        {
            if (tableid != IntPtr.Zero)
            {
                try { JetCloseTable(sesid, tableid); } catch { }
            }
        }

        return map;
    }

    [SupportedOSPlatform("windows")]
    private static void ReadAppResourceUsageTable(
        IntPtr sesid,
        uint dbid,
        Dictionary<int, string> idMap,
        Stopwatch sw,
        List<SrumEntryRecord> results,
        List<string> limitations)
    {
        IntPtr tableid = IntPtr.Zero;
        try
        {
            if (JetOpenTableW(sesid, dbid, AppResourceTableName, IntPtr.Zero, 0, JET_bitTableReadOnly | JET_bitTableSequential, out tableid) < 0)
                return;

            TryGetColumnId(sesid, dbid, tableid, AppResourceTableName, "TimeStamp", out uint colTs);
            TryGetColumnId(sesid, dbid, tableid, AppResourceTableName, "AppId", out uint colAppId);
            TryGetColumnId(sesid, dbid, tableid, AppResourceTableName, "ForegroundCycleTime", out uint colFgCycle);
            TryGetColumnId(sesid, dbid, tableid, AppResourceTableName, "BackgroundCycleTime", out uint colBgCycle);
            TryGetColumnId(sesid, dbid, tableid, AppResourceTableName, "BytesRead", out uint colRead);
            TryGetColumnId(sesid, dbid, tableid, AppResourceTableName, "BytesWritten", out uint colWritten);

            if (colTs == 0 || colAppId == 0)
                return;

            byte[] buf = new byte[16];
            int moveErr = JetMove(sesid, tableid, JET_MoveFirst, 0);
            int rows = 0;

            while (moveErr >= 0 && rows < MaxRowsPerTable && sw.ElapsedMilliseconds < MaxScanMilliseconds)
            {
                rows++;
                int appId = ReadInt32Column(sesid, tableid, colAppId, buf, int.MinValue);
                if (idMap.TryGetValue(appId, out string? appPath) && !string.IsNullOrWhiteSpace(appPath))
                {
                    DateTimeOffset? ts = OleDateToUtc(ReadDoubleColumn(sesid, tableid, colTs, buf));
                    long fg = colFgCycle != 0 ? ReadInt64Column(sesid, tableid, colFgCycle, buf) : 0;
                    long bg = colBgCycle != 0 ? ReadInt64Column(sesid, tableid, colBgCycle, buf) : 0;
                    long bytesRead = colRead != 0 ? ReadInt64Column(sesid, tableid, colRead, buf) : 0;
                    long bytesWritten = colWritten != 0 ? ReadInt64Column(sesid, tableid, colWritten, buf) : 0;

                    results.Add(new SrumEntryRecord
                    {
                        TableType = "AppResourceUsage",
                        AppPath = appPath,
                        TimestampUtc = ts,
                        ForegroundCycleTime = fg,
                        BackgroundCycleTime = bg,
                        BytesRead = bytesRead,
                        BytesWritten = bytesWritten
                    });
                }

                moveErr = JetMove(sesid, tableid, JET_MoveNext, 0);
            }

            if (rows >= MaxRowsPerTable || sw.ElapsedMilliseconds >= MaxScanMilliseconds)
            {
                limitations.Add("SRUM AppResourceUsage enumeration reached safety bound (max 15,000 rows or 8s); results represent a partial window.");
            }
        }
        finally
        {
            if (tableid != IntPtr.Zero)
            {
                try { JetCloseTable(sesid, tableid); } catch { }
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static void ReadNetworkUsageTable(
        IntPtr sesid,
        uint dbid,
        Dictionary<int, string> idMap,
        Stopwatch sw,
        List<SrumEntryRecord> results,
        List<string> limitations)
    {
        IntPtr tableid = IntPtr.Zero;
        try
        {
            if (JetOpenTableW(sesid, dbid, NetworkUsageTableName, IntPtr.Zero, 0, JET_bitTableReadOnly | JET_bitTableSequential, out tableid) < 0)
                return;

            TryGetColumnId(sesid, dbid, tableid, NetworkUsageTableName, "TimeStamp", out uint colTs);
            TryGetColumnId(sesid, dbid, tableid, NetworkUsageTableName, "AppId", out uint colAppId);
            TryGetColumnId(sesid, dbid, tableid, NetworkUsageTableName, "BytesSent", out uint colSent);
            TryGetColumnId(sesid, dbid, tableid, NetworkUsageTableName, "BytesRecvd", out uint colRecvd);

            if (colTs == 0 || colAppId == 0)
                return;

            byte[] buf = new byte[16];
            int moveErr = JetMove(sesid, tableid, JET_MoveFirst, 0);
            int rows = 0;

            while (moveErr >= 0 && rows < MaxRowsPerTable && sw.ElapsedMilliseconds < MaxScanMilliseconds)
            {
                rows++;
                int appId = ReadInt32Column(sesid, tableid, colAppId, buf, int.MinValue);
                if (idMap.TryGetValue(appId, out string? appPath) && !string.IsNullOrWhiteSpace(appPath))
                {
                    DateTimeOffset? ts = OleDateToUtc(ReadDoubleColumn(sesid, tableid, colTs, buf));
                    long sent = colSent != 0 ? ReadInt64Column(sesid, tableid, colSent, buf) : 0;
                    long recvd = colRecvd != 0 ? ReadInt64Column(sesid, tableid, colRecvd, buf) : 0;

                    results.Add(new SrumEntryRecord
                    {
                        TableType = "NetworkDataUsage",
                        AppPath = appPath,
                        TimestampUtc = ts,
                        BytesSent = sent,
                        BytesReceived = recvd
                    });
                }

                moveErr = JetMove(sesid, tableid, JET_MoveNext, 0);
            }

            if (rows >= MaxRowsPerTable || sw.ElapsedMilliseconds >= MaxScanMilliseconds)
            {
                limitations.Add("SRUM NetworkDataUsage enumeration reached safety bound (max 15,000 rows or 8s); results represent a partial window.");
            }
        }
        finally
        {
            if (tableid != IntPtr.Zero)
            {
                try { JetCloseTable(sesid, tableid); } catch { }
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static List<SrumEntryRecord> EvaluateAndFilter(
        List<SrumEntryRecord> rawEntries,
        List<FindingRecord> findings,
        DateTimeOffset? latestJavawStartUtc = null)
    {
        var existsCache = new Dictionary<string, (bool Exists, bool CanVerify)>(StringComparer.OrdinalIgnoreCase);
        var relevant = new List<SrumEntryRecord>();
        var findingAggregates = new Dictionary<string, SrumFindingAggregate>(StringComparer.OrdinalIgnoreCase);
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;

        foreach (var entry in rawEntries)
        {
            string fileName = ExtractFileName(entry.AppPath);
            var (exists, canVerify) = CheckPathExistsCached(entry.AppPath, existsCache);
            entry.ExistsOnDisk = exists;

            var cheatSig = CheatDetectionDatabase.MatchFileName(fileName);
            bool isStagingPath = IsStagingOrGamePath(entry.AppPath);
            bool isMinecraftRelated = IsMinecraftOrLauncher(entry.AppPath);
            bool isExe = fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
            bool isDeletedExe = canVerify && !exists && isExe;
            bool hasActivity = entry.ForegroundCycleTime > 0 || entry.BackgroundCycleTime > 0 ||
                               entry.BytesRead > 0 || entry.BytesWritten > 0 ||
                               entry.BytesSent > 0 || entry.BytesReceived > 0;

            if (cheatSig != null || (isDeletedExe && isStagingPath))
                entry.IsSuspicious = true;

            if (!entry.IsSuspicious && !isMinecraftRelated && !isDeletedExe)
                continue;

            relevant.Add(entry);

            bool isRecent = entry.TimestampUtc.HasValue &&
                            (nowUtc - entry.TimestampUtc.Value).TotalDays <= FindingRecencyDays &&
                            (nowUtc - entry.TimestampUtc.Value).TotalDays >= -2.0;

            bool qualifiesForFinding = hasActivity && isRecent &&
                                       (cheatSig != null || (isDeletedExe && isStagingPath));
            if (!qualifiesForFinding)
                continue;

            if (!findingAggregates.TryGetValue(entry.AppPath, out var agg))
            {
                agg = new SrumFindingAggregate
                {
                    AppPath = entry.AppPath,
                    FileName = fileName,
                    CheatName = cheatSig?.Name,
                    IsCheatMatch = cheatSig != null,
                    ExistsOnDisk = exists
                };
                findingAggregates[entry.AppPath] = agg;
            }

            agg.RowCount++;
            agg.ForegroundCycleTime += entry.ForegroundCycleTime;
            agg.BackgroundCycleTime += entry.BackgroundCycleTime;
            agg.BytesRead += entry.BytesRead;
            agg.BytesWritten += entry.BytesWritten;
            agg.BytesSent += entry.BytesSent;
            agg.BytesReceived += entry.BytesReceived;
            if (!agg.LatestTimestampUtc.HasValue || entry.TimestampUtc > agg.LatestTimestampUtc)
                agg.LatestTimestampUtc = entry.TimestampUtc;
        }

        int cheatCount = 0;
        int deletedStagingCount = 0;

        foreach (var agg in findingAggregates.Values
            .OrderByDescending(a => a.IsCheatMatch ? 1 : 0)
            .ThenByDescending(a => a.LatestTimestampUtc ?? DateTimeOffset.MinValue))
        {
            if (agg.IsCheatMatch)
            {
                if (cheatCount >= MaxCheatFindings) continue;
                cheatCount++;
            }
            else
            {
                if (deletedStagingCount >= MaxDeletedStagingFindings) continue;
                deletedStagingCount++;
            }

            bool isAuditTool = CheatDetectionDatabase.IsKnownAuditOrSsTool(agg.AppPath);
            bool ranNearMcSession = latestJavawStartUtc.HasValue && agg.LatestTimestampUtc.HasValue &&
                Math.Abs((agg.LatestTimestampUtc.Value.ToUniversalTime() - latestJavawStartUtc.Value.ToUniversalTime()).TotalHours) <= 2.0;
            bool isExeFile = agg.FileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
            bool inMcOrModsPath = agg.AppPath.Contains(@"\mods\", StringComparison.OrdinalIgnoreCase) ||
                                  agg.AppPath.Contains(@"\.minecraft\", StringComparison.OrdinalIgnoreCase) ||
                                  IsMinecraftOrLauncher(agg.AppPath);
            bool isNonMcStagingExeOutsideSession = !agg.IsCheatMatch && isExeFile && !ranNearMcSession && !inMcOrModsPath &&
                (agg.AppPath.Contains(@"\downloads\", StringComparison.OrdinalIgnoreCase) ||
                 agg.AppPath.Contains(@"\appdata\local\temp\", StringComparison.OrdinalIgnoreCase) ||
                 agg.AppPath.Contains(@"\windows\temp\", StringComparison.OrdinalIgnoreCase));
            bool isTempInstaller = !agg.IsCheatMatch && isExeFile && !ranNearMcSession &&
                (CheatDetectionDatabase.IsTempInstallerOrUpdater(agg.AppPath) || isNonMcStagingExeOutsideSession);
            bool isInformational = isAuditTool || isTempInstaller;
            bool hasNet = agg.BytesSent > 0 || agg.BytesReceived > 0;
            bool hasCpuOrIo = agg.ForegroundCycleTime > 0 || agg.BackgroundCycleTime > 0 ||
                              agg.BytesRead > 0 || agg.BytesWritten > 0;

            findings.Add(new FindingRecord
            {
                RuleId = "HIST-SRUM-DELETED-EXE",
                DetectionName = isAuditTool
                    ? $"Audit/SS Utility Telemetry: {agg.FileName}"
                    : isTempInstaller
                        ? $"Ephemeral Temp Installer/Updater (SRUM): {agg.FileName}"
                        : agg.IsCheatMatch
                            ? $"SRUM Execution/Network Telemetry for Cheat-Named EXE: {agg.FileName} ({agg.CheatName})"
                            : $"SRUM Execution/Network Telemetry for Deleted Staging EXE: {agg.FileName}",
                FindingTitle = isAuditTool
                    ? $"Audit/SS Utility: {agg.FileName}"
                    : isTempInstaller
                        ? $"Temp Installer/Updater (SRUM): {agg.FileName}"
                        : agg.IsCheatMatch
                            ? $"SRUM Verified Telemetry: {agg.FileName} ({agg.CheatName})"
                            : $"SRUM Telemetry for Deleted Staging EXE: {agg.FileName}",
                Category = FindingCategory.ExecutionArtifacts,
                EvidenceCategory = EvidenceCategory.Historical,
                Classification = isInformational
                    ? FindingClassification.Informational
                    : agg.IsCheatMatch ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                Severity = isInformational
                    ? Severity.Informational
                    : agg.IsCheatMatch ? Severity.High : Severity.Medium,
                EvidenceStrength = isInformational ? EvidenceStrength.Weak : (agg.IsCheatMatch ? EvidenceStrength.Strong : EvidenceStrength.Moderate),
                Confidence = ConfidenceLevel.High,
                DetectionMethod = DetectionMethod.HistoricalArtifact,
                EvidenceState = isInformational ? EvidenceState.INCONCLUSIVE : (agg.IsCheatMatch ? EvidenceState.STRONG_INDICATOR : EvidenceState.WEAK_INDICATOR),
                EvidenceTier = isInformational
                    ? EvidenceTier.ContextualReview
                    : agg.IsCheatMatch ? EvidenceTier.VerifiedProof : EvidenceTier.UnverifiedHistoricalLead,
                EvidenceTierExplicitlySet = true,
                SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                ExecutionState = ExecutionEvidenceState.HistoricalExecution,
                EvidenceSource = "SRUM:SRUDB.dat",
                FilePath = agg.AppPath,
                ObservedTimestamp = agg.LatestTimestampUtc,
                TimestampReliability = "SRUM OLE Automation UTC (hourly bucket)",
                Interpretation = $"SRUM recorded {agg.RowCount} telemetry row(s) within the last 60 days for '{agg.AppPath}' (exists on disk: {agg.ExistsOnDisk}). CPU cycles FG/BG: {agg.ForegroundCycleTime:N0}/{agg.BackgroundCycleTime:N0}; Disk I/O R/W: {agg.BytesRead:N0}/{agg.BytesWritten:N0} bytes; Network S/R: {agg.BytesSent:N0}/{agg.BytesReceived:N0} bytes.",
                WhyItMatters = "Windows SRUM logs concrete CPU cycle, disk I/O, and network byte counters for executed binaries even after Prefetch is cleared or the executable is deleted.",
                AlternativeLegitimateExplanations = "Legitimate temporary installers, game updaters, and self-deleting launchers can execute from Temp/Downloads and legitimately generate CPU, I/O, and network telemetry.",
                WhatIsProven = $"Windows SRUM recorded {(hasCpuOrIo ? "CPU/I/O execution telemetry" : "telemetry")}{(hasNet ? " and network bytes transferred" : string.Empty)} for this path.",
                WhatIsNotProven = "Does not prove binary contents/hash or confirm interaction with the active Minecraft process.",
                SupportingEvidencePayload = new
                {
                    agg.RowCount,
                    agg.ForegroundCycleTime,
                    agg.BackgroundCycleTime,
                    agg.BytesRead,
                    agg.BytesWritten,
                    agg.BytesSent,
                    agg.BytesReceived,
                    agg.ExistsOnDisk,
                    agg.CheatName
                }
            });
        }

        return relevant
            .OrderByDescending(e => e.IsSuspicious ? 1 : 0)
            .ThenByDescending(e => !e.ExistsOnDisk ? 1 : 0)
            .ThenByDescending(e => e.TimestampUtc ?? DateTimeOffset.MinValue)
            .Take(MaxReturnedEntries)
            .ToList();
    }

    [SupportedOSPlatform("windows")]
    private static Dictionary<string, string> BuildVolumeDeviceMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var sb = new StringBuilder(512);

        try
        {
            foreach (string drive in Environment.GetLogicalDrives())
            {
                string driveName = drive.TrimEnd('\\');
                if (driveName.Length != 2 || driveName[1] != ':')
                    continue;

                sb.Clear();
                uint len = QueryDosDeviceW(driveName, sb, (uint)sb.Capacity);
                if (len > 0)
                {
                    string target = sb.ToString();
                    int nullIdx = target.IndexOf('\0');
                    if (nullIdx >= 0)
                        target = target.Substring(0, nullIdx);

                    if (!string.IsNullOrWhiteSpace(target))
                        map[target] = driveName;
                }
            }
        }
        catch
        {
            // Keep empty map; unresolved device paths stay untouched.
        }

        return map;
    }

    private static string ResolveDevicePathConservatively(string path, Dictionary<string, string> deviceMap)
    {
        if (!path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
            return path;

        foreach (var kvp in deviceMap)
        {
            if (path.StartsWith(kvp.Key + "\\", StringComparison.OrdinalIgnoreCase))
            {
                return kvp.Value + path.Substring(kvp.Key.Length);
            }
        }

        return path;
    }

    private static (bool Exists, bool CanVerify) CheckPathExistsCached(
        string path,
        Dictionary<string, (bool Exists, bool CanVerify)> cache)
    {
        if (cache.TryGetValue(path, out var cached))
            return cached;

        if (string.IsNullOrWhiteSpace(path) || path.Length < 3 ||
            !char.IsLetter(path[0]) || path[1] != ':' || (path[2] != '\\' && path[2] != '/'))
        {
            var unverifiable = (false, false);
            cache[path] = unverifiable;
            return unverifiable;
        }

        (bool Exists, bool CanVerify) result;
        try
        {
            result = (File.Exists(path), true);
        }
        catch
        {
            result = (false, false);
        }

        cache[path] = result;
        return result;
    }

    private static bool IsStagingOrGamePath(string path)
    {
        string lower = path.Replace('/', '\\').ToLowerInvariant();
        return lower.Contains("\\temp\\", StringComparison.Ordinal) ||
               lower.Contains("\\downloads\\", StringComparison.Ordinal) ||
               lower.Contains("\\desktop\\", StringComparison.Ordinal) ||
               lower.Contains("\\$recycle.bin\\", StringComparison.Ordinal) ||
               lower.Contains("\\mods\\", StringComparison.Ordinal);
    }

    private static bool IsMinecraftOrLauncher(string path)
    {
        string lower = path.ToLowerInvariant();
        return lower.Contains("minecraft", StringComparison.Ordinal) ||
               lower.Contains("javaw", StringComparison.Ordinal) ||
               lower.Contains("java.exe", StringComparison.Ordinal) ||
               lower.Contains("lunar", StringComparison.Ordinal) ||
               lower.Contains("badlion", StringComparison.Ordinal) ||
               lower.Contains("modrinth", StringComparison.Ordinal) ||
               lower.Contains("prism", StringComparison.Ordinal) ||
               lower.Contains("curseforge", StringComparison.Ordinal) ||
               lower.Contains("feather", StringComparison.Ordinal) ||
               lower.Contains("tlauncher", StringComparison.Ordinal) ||
               lower.Contains("atlauncher", StringComparison.Ordinal) ||
               lower.Contains("multimc", StringComparison.Ordinal) ||
               lower.Contains("labymod", StringComparison.Ordinal) ||
               lower.Contains("technic", StringComparison.Ordinal) ||
               lower.Contains("sklauncher", StringComparison.Ordinal);
    }

    private static string ExtractFileName(string path)
    {
        int sep = Math.Max(path.LastIndexOf('\\'), path.LastIndexOf('/'));
        return sep >= 0 && sep + 1 < path.Length ? path.Substring(sep + 1) : path;
    }

    private static string DecodeUtf16TrimNull(byte[] data)
    {
        int usableLen = data.Length & ~1;
        if (usableLen <= 0)
            return string.Empty;

        string text = Encoding.Unicode.GetString(data, 0, usableLen);
        int nullIdx = text.IndexOf('\0');
        return (nullIdx >= 0 ? text.Substring(0, nullIdx) : text).Trim();
    }

    [SupportedOSPlatform("windows")]
    private static bool TryGetColumnId(
        IntPtr sesid,
        uint dbid,
        IntPtr tableid,
        string tableName,
        string columnName,
        out uint columnId)
    {
        columnId = 0;
        uint cbStruct = (uint)Marshal.SizeOf<JET_COLUMNDEF>();

        int err = JetGetTableColumnInfoW(sesid, tableid, columnName, out JET_COLUMNDEF colDef, cbStruct, JET_ColInfo);
        if (err < 0)
        {
            err = JetGetColumnInfoW(sesid, dbid, tableName, columnName, out colDef, cbStruct, JET_ColInfo);
        }

        if (err < 0)
            return false;

        columnId = colDef.columnid;
        return columnId != 0;
    }

    [SupportedOSPlatform("windows")]
    private static int ReadInt32Column(IntPtr sesid, IntPtr tableid, uint columnId, byte[] buf, int defaultValue)
    {
        int err = JetRetrieveColumn(sesid, tableid, columnId, buf, (uint)buf.Length, out uint actual, 0, IntPtr.Zero);
        if (err < 0 || err == JET_wrnColumnNull || actual == 0)
            return defaultValue;

        if (actual >= 4) return BitConverter.ToInt32(buf, 0);
        if (actual == 2) return BitConverter.ToInt16(buf, 0);
        return buf[0];
    }

    [SupportedOSPlatform("windows")]
    private static long ReadInt64Column(IntPtr sesid, IntPtr tableid, uint columnId, byte[] buf)
    {
        int err = JetRetrieveColumn(sesid, tableid, columnId, buf, (uint)buf.Length, out uint actual, 0, IntPtr.Zero);
        if (err < 0 || err == JET_wrnColumnNull || actual == 0)
            return 0;

        if (actual >= 8) return BitConverter.ToInt64(buf, 0);
        if (actual >= 4) return BitConverter.ToInt32(buf, 0);
        if (actual == 2) return BitConverter.ToInt16(buf, 0);
        return buf[0];
    }

    [SupportedOSPlatform("windows")]
    private static double ReadDoubleColumn(IntPtr sesid, IntPtr tableid, uint columnId, byte[] buf)
    {
        int err = JetRetrieveColumn(sesid, tableid, columnId, buf, (uint)buf.Length, out uint actual, 0, IntPtr.Zero);
        if (err < 0 || err == JET_wrnColumnNull || actual < 8)
            return double.NaN;

        return BitConverter.ToDouble(buf, 0);
    }

    [SupportedOSPlatform("windows")]
    private static byte[]? ReadBinaryColumn(IntPtr sesid, IntPtr tableid, uint columnId, byte[] reusableBuf, uint maxLen)
    {
        int err = JetRetrieveColumn(sesid, tableid, columnId, reusableBuf, (uint)reusableBuf.Length, out uint actual, 0, IntPtr.Zero);
        if (err == JET_wrnColumnNull || err < 0 || actual == 0)
            return null;

        if (err == JET_wrnBufferTruncated)
        {
            uint allocLen = Math.Min(actual, maxLen);
            byte[] larger = new byte[allocLen];
            err = JetRetrieveColumn(sesid, tableid, columnId, larger, allocLen, out actual, 0, IntPtr.Zero);
            if (err < 0 || err == JET_wrnColumnNull || actual == 0)
                return null;

            int copyLen = (int)Math.Min(actual, allocLen);
            if (copyLen == larger.Length)
                return larger;

            var exact = new byte[copyLen];
            Buffer.BlockCopy(larger, 0, exact, 0, copyLen);
            return exact;
        }

        int len = (int)Math.Min(actual, (uint)reusableBuf.Length);
        var copy = new byte[len];
        Buffer.BlockCopy(reusableBuf, 0, copy, 0, len);
        return copy;
    }

    private sealed class SrumFindingAggregate
    {
        public string AppPath { get; init; } = string.Empty;
        public string FileName { get; init; } = string.Empty;
        public string? CheatName { get; init; }
        public bool IsCheatMatch { get; init; }
        public bool ExistsOnDisk { get; init; }
        public int RowCount { get; set; }
        public DateTimeOffset? LatestTimestampUtc { get; set; }
        public long ForegroundCycleTime { get; set; }
        public long BackgroundCycleTime { get; set; }
        public long BytesRead { get; set; }
        public long BytesWritten { get; set; }
        public long BytesSent { get; set; }
        public long BytesReceived { get; set; }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JET_COLUMNDEF
    {
        public uint cbStruct;
        public uint columnid;
        public uint coltyp;
        public ushort wCountry;
        public ushort langid;
        public ushort cp;
        public ushort wCollate;
        public uint cbMax;
        public uint grbit;
    }

    [SupportedOSPlatform("windows")]
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDeviceW(string lpDeviceName, StringBuilder lpTargetPath, uint ucchMax);

    [SupportedOSPlatform("windows")]
    [DllImport("esent.dll", CharSet = CharSet.Unicode)]
    private static extern int JetCreateInstanceW(out IntPtr instance, string szInstanceName);

    [SupportedOSPlatform("windows")]
    [DllImport("esent.dll", CharSet = CharSet.Unicode)]
    private static extern int JetSetSystemParameterW(
        ref IntPtr instance,
        IntPtr sesid,
        uint paramid,
        IntPtr lParam,
        string? szParam);

    [SupportedOSPlatform("windows")]
    [DllImport("esent.dll")]
    private static extern int JetInit(ref IntPtr instance);

    [SupportedOSPlatform("windows")]
    [DllImport("esent.dll", EntryPoint = "JetBeginSession", CharSet = CharSet.Ansi)]
    private static extern int JetBeginSession(
        IntPtr instance,
        out IntPtr sesid,
        string? szUserName,
        string? szPassword);

    [SupportedOSPlatform("windows")]
    [DllImport("esent.dll", CharSet = CharSet.Unicode)]
    private static extern int JetAttachDatabaseW(IntPtr sesid, string szFilename, uint grbit);

    [SupportedOSPlatform("windows")]
    [DllImport("esent.dll", CharSet = CharSet.Unicode)]
    private static extern int JetOpenDatabaseW(
        IntPtr sesid,
        string szFilename,
        string? szConnect,
        out uint dbid,
        uint grbit);

    [SupportedOSPlatform("windows")]
    [DllImport("esent.dll", CharSet = CharSet.Unicode)]
    private static extern int JetOpenTableW(
        IntPtr sesid,
        uint dbid,
        string szTableName,
        IntPtr pvParameters,
        uint cbParameters,
        uint grbit,
        out IntPtr tableid);

    [SupportedOSPlatform("windows")]
    [DllImport("esent.dll")]
    private static extern int JetMove(IntPtr sesid, IntPtr tableid, int cRow, uint grbit);

    [SupportedOSPlatform("windows")]
    [DllImport("esent.dll")]
    private static extern int JetRetrieveColumn(
        IntPtr sesid,
        IntPtr tableid,
        uint columnid,
        byte[]? pvData,
        uint cbData,
        out uint pcbActual,
        uint grbit,
        IntPtr pretinfo);

    [SupportedOSPlatform("windows")]
    [DllImport("esent.dll", CharSet = CharSet.Unicode)]
    private static extern int JetGetTableColumnInfoW(
        IntPtr sesid,
        IntPtr tableid,
        string szColumnName,
        out JET_COLUMNDEF pvResult,
        uint cbMax,
        uint InfoLevel);

    [SupportedOSPlatform("windows")]
    [DllImport("esent.dll", CharSet = CharSet.Unicode)]
    private static extern int JetGetColumnInfoW(
        IntPtr sesid,
        uint dbid,
        string szTableName,
        string szColumnName,
        out JET_COLUMNDEF pvResult,
        uint cbMax,
        uint InfoLevel);

    [SupportedOSPlatform("windows")]
    [DllImport("esent.dll")]
    private static extern int JetCloseTable(IntPtr sesid, IntPtr tableid);

    [SupportedOSPlatform("windows")]
    [DllImport("esent.dll")]
    private static extern int JetCloseDatabase(IntPtr sesid, uint dbid, uint grbit);

    [SupportedOSPlatform("windows")]
    [DllImport("esent.dll", CharSet = CharSet.Unicode)]
    private static extern int JetDetachDatabaseW(IntPtr sesid, string szFilename);

    [SupportedOSPlatform("windows")]
    [DllImport("esent.dll")]
    private static extern int JetEndSession(IntPtr sesid, uint grbit);

    [SupportedOSPlatform("windows")]
    [DllImport("esent.dll")]
    private static extern int JetTerm(IntPtr instance);
}
