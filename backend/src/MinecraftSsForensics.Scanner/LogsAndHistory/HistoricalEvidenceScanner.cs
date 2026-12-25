using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.LogsAndHistory;

public sealed class UsnDeletedFileEvent
{
    public string FullPath { get; set; } = string.Empty;
    public string FileName { get; set; } = string.Empty;
    public string ActionTag { get; set; } = string.Empty;
    public DateTime TimestampUtc { get; set; }
}

public class HistoricalArtifactRecord
{
    public string Source { get; set; } = string.Empty;
    public string Path { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public DateTime? Timestamp { get; set; }
    public DateTimeOffset CollectionTimeUtc { get; set; } = DateTimeOffset.UtcNow;
    public int? RunCount { get; set; }
    public bool IsDeletedIndicator { get; set; }
    public bool HasAccessDenied { get; set; }
    public string? LimitationNote { get; set; }
    public bool IsCorruptOrMalformed { get; set; }
    public string? ParseFailureReason { get; set; }
    public List<string> ReferencedPaths { get; set; } = new();
    public List<UsnDeletedFileEvent> UsnEvents { get; set; } = new();
}

/// <summary>
/// Historical execution artifact collector auditing Windows Prefetch (.pf with MAM decompression),
/// BAM/DAM registry execution keys with volume resolution, and PowerShell history.
/// </summary>
public class HistoricalEvidenceScanner
{
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool GetVolumeInformationW(
        string lpRootPathName,
        StringBuilder? lpVolumeNameBuffer,
        uint nVolumeNameSize,
        out uint lpVolumeSerialNumber,
        out uint lpMaximumComponentLength,
        out uint lpFileSystemFlags,
        StringBuilder? lpFileSystemNameBuffer,
        uint nFileSystemNameSize);

    private static readonly Dictionary<string, string> DeviceToDriveMap = InitDeviceDriveMap();
    private static readonly Dictionary<string, string> VolumeSerialToDriveMap = InitVolumeSerialMap();

    private static Dictionary<string, string> InitDeviceDriveMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!OperatingSystem.IsWindows()) return map;
        try
        {
            var sb = new StringBuilder(1024);
            foreach (string drive in Environment.GetLogicalDrives())
            {
                string cleanDrive = drive.TrimEnd('\\');
                if (QueryDosDevice(cleanDrive, sb, sb.Capacity) > 0)
                {
                    string target = sb.ToString().Trim();
                    if (!string.IsNullOrEmpty(target))
                        map[target] = cleanDrive;
                }
            }
        }
        catch { }
        return map;
    }

    private static Dictionary<string, string> InitVolumeSerialMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!OperatingSystem.IsWindows()) return map;
        try
        {
            foreach (string drive in Environment.GetLogicalDrives())
            {
                if (GetVolumeInformationW(drive, null, 0, out uint serial, out _, out _, null, 0))
                {
                    map[$"{serial:x8}"] = drive.TrimEnd('\\');
                }
            }
        }
        catch { }
        return map;
    }

    public static string ResolveDevicePath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath)) return string.Empty;

        // Handle Windows 10/11 Prefetch \VOLUME{01dd6bdc7087dc80-00709179}\... format
        if (rawPath.StartsWith(@"\VOLUME{", StringComparison.OrdinalIgnoreCase))
        {
            int closeIdx = rawPath.IndexOf('}');
            if (closeIdx > 8)
            {
                string inner = rawPath[8..closeIdx];
                int dashIdx = inner.LastIndexOf('-');
                if (dashIdx >= 0 && dashIdx + 1 < inner.Length)
                {
                    string serialHex = inner[(dashIdx + 1)..].ToLowerInvariant().PadLeft(8, '0');
                    if (VolumeSerialToDriveMap.TryGetValue(serialHex, out string? driveLetter))
                    {
                        return driveLetter + rawPath[(closeIdx + 1)..];
                    }
                }
            }
        }

        foreach (var kvp in DeviceToDriveMap)
        {
            if (rawPath.StartsWith(kvp.Key, StringComparison.OrdinalIgnoreCase))
            {
                return kvp.Value + rawPath[kvp.Key.Length..];
            }
        }
        return rawPath;
    }

    public List<HistoricalArtifactRecord> ScanHistoricalArtifacts()
    {
        var records = new List<HistoricalArtifactRecord>();

        // 1. Scan %TEMP% for JAR artifacts
        try
        {
            string tempDir = Path.GetTempPath();
            if (Directory.Exists(tempDir))
            {
                var files = Directory.GetFiles(tempDir, "*.jar", SearchOption.TopDirectoryOnly);
                foreach (var file in files)
                {
                    var fi = new FileInfo(file);
                    records.Add(new HistoricalArtifactRecord
                    {
                        Source = "WindowsTemp",
                        Path = file,
                        Description = $"JAR file located in user Temp directory: {Path.GetFileName(file)} ({fi.Length} bytes)",
                        Timestamp = fi.LastWriteTimeUtc,
                        IsDeletedIndicator = false
                    });
                }
            }
        }
        catch (Exception ex)
        {
            records.Add(new HistoricalArtifactRecord
            {
                Source = "WindowsTemp",
                HasAccessDenied = true,
                LimitationNote = $"User temp directory access was restricted: {ex.Message}"
            });
        }

        // 2. Windows Prefetch Inspection & Tampering Check
        if (OperatingSystem.IsWindows())
        {
            CheckPrefetchConfiguration(records);
            ScanPrefetchDirectory(records);
            ScanWindows11PcaTextLogs(records);
            ScanAmcacheReadOnlyFallback(records);
            ScanBamRegistry(records);
            ScanPowerShellHistory(records);
            ScanHotspotPerfData(records);
            ScanWerAndCrashDumps(records);
            ScanDefenderDetectionHistory(records);
            ScanUsnJournalRecentDeletions(records);
        }

        return records;
    }

    [SupportedOSPlatform("windows")]
    private void CheckPrefetchConfiguration(List<HistoricalArtifactRecord> records)
    {
        try
        {
            using var pfKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters");
            if (pfKey != null)
            {
                var val = pfKey.GetValue("EnablePrefetcher");
                if (val is int intVal && intVal == 0)
                {
                    records.Add(new HistoricalArtifactRecord
                    {
                        Source = "PrefetchConfig",
                        Path = @"HKLM\...\PrefetchParameters\EnablePrefetcher",
                        Description = "Windows Prefetcher is explicitly DISABLED (EnablePrefetcher = 0). Potential anti-screenshare evasion or system optimizer tweak.",
                        IsDeletedIndicator = true
                    });
                }
            }
        }
        catch { /* Non-fatal access restriction */ }
    }

    private void ScanPrefetchDirectory(List<HistoricalArtifactRecord> records)
    {
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string prefetchDir = Path.Combine(winDir, "Prefetch");

        try
        {
            if (Directory.Exists(prefetchDir))
            {
                var dirInfo = new DirectoryInfo(prefetchDir);
                var pfFiles = dirInfo.GetFiles("*.pf", SearchOption.TopDirectoryOnly);
                var pfHashMap = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                var hiddenPfFiles = new List<string>();
                using var sha256 = System.Security.Cryptography.SHA256.Create();

                foreach (var pf in pfFiles)
                {
                    try
                    {
                        if ((pf.Attributes & FileAttributes.Hidden) != 0 && hiddenPfFiles.Count < 15)
                            hiddenPfFiles.Add(pf.Name);
                        if (pf.Length > 0 && pf.Length <= 2 * 1024 * 1024)
                        {
                            using var pfs = new FileStream(pf.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                            string hex = Convert.ToHexString(sha256.ComputeHash(pfs));
                            if (!pfHashMap.TryGetValue(hex, out var list)) pfHashMap[hex] = list = new List<string>();
                            list.Add(pf.Name);
                        }
                    }
                    catch { }

                    string nameUpper = pf.Name.ToUpperInvariant();
                    bool isInstallerPf = nameUpper.Contains("SETUP") || nameUpper.Contains("INSTALL") ||
                        nameUpper.Contains("UPDATER") || nameUpper.Contains("UNINS");
                    bool isJavaOrMinecraft = !isInstallerPf && (
                        nameUpper.Contains("JAVA") || nameUpper.Contains("MINECRAFT") ||
                        nameUpper.Contains("SKLAUNCHER") || nameUpper.Contains("MODRINTH") ||
                        nameUpper.Contains("PRISM") || nameUpper.Contains("FEATHER") ||
                        nameUpper.Contains("LUNAR") || nameUpper.Contains("BADLION"));

                    bool isWiperOrMacroTool =
                        nameUpper.StartsWith("FSUTIL") || nameUpper.StartsWith("VSSADMIN") ||
                        nameUpper.StartsWith("WEVTUTIL") || nameUpper.StartsWith("CIPHER") ||
                        nameUpper.StartsWith("SDELETE") || nameUpper.StartsWith("BLEACHBIT") ||
                        nameUpper.StartsWith("AUTOHOTKEY") || nameUpper.StartsWith("SUBST") ||
                        nameUpper.StartsWith("IMDISK") || nameUpper.StartsWith("OSFMOUNT") ||
                        nameUpper.StartsWith("VERACRYPT");

                var cheatMatch = CheatDetectionDatabase.Signatures.FirstOrDefault(s =>
                        s.KnownFileNames.Any(k => nameUpper.StartsWith(Path.GetFileNameWithoutExtension(k).ToUpperInvariant())));

                    bool isRecentNonNoise = !isJavaOrMinecraft && !isWiperOrMacroTool && cheatMatch == null &&
                        pf.LastWriteTimeUtc >= DateTime.UtcNow.AddDays(-10) &&
                        !IsKnownBenignPrefetchPrefix(nameUpper);

                    if (isJavaOrMinecraft || isWiperOrMacroTool || cheatMatch != null || isRecentNonNoise)
                    {
                        // Parse MAM compressed or uncompressed prefetch header
                        var parsed = PrefetchParser.ParsePrefetchFile(pf.FullName);

                        if (parsed.Success)
                        {
                            // For general recent executables, only flag executables that actually loaded JVM.DLL
                            // (not browsers/file pickers/archivers merely opening files in .minecraft\) or referenced
                            // a known cheat module. Also skip validly CA-signed non-cheat apps still present on disk.
                            bool loadedJvmDll = false;
                            bool referencedMcPath = false;
                            string? selfExePath = null;
                            string pfStem = nameUpper;
                            int pfDash = pfStem.LastIndexOf('-');
                            if (pfDash > 0) pfStem = pfStem[..pfDash];
                            string? suspiciousLoadedHit = null;
                            var deletedGameArtifacts = new List<string>();
                            if (parsed.LoadedFilesAndModules.Count > 0)
                            {
                                foreach (string loaded in parsed.LoadedFilesAndModules)
                                {
                                    string resolvedLoaded = ResolveDevicePath(loaded);
                                    if (selfExePath == null &&
                                        resolvedLoaded.EndsWith(".EXE", StringComparison.OrdinalIgnoreCase) &&
                                        string.Equals(Path.GetFileName(resolvedLoaded), pfStem, StringComparison.OrdinalIgnoreCase))
                                    {
                                        selfExePath = resolvedLoaded;
                                    }

                                    if (resolvedLoaded.EndsWith(@"\JVM.DLL", StringComparison.OrdinalIgnoreCase))
                                    {
                                        loadedJvmDll = true;
                                    }
                                    else if (resolvedLoaded.EndsWith(@"\JAVAW.EXE", StringComparison.OrdinalIgnoreCase) ||
                                             resolvedLoaded.Contains(@"\.MINECRAFT\", StringComparison.OrdinalIgnoreCase) ||
                                             resolvedLoaded.Contains(@"\.SKLAUNCHER\", StringComparison.OrdinalIgnoreCase))
                                    {
                                        referencedMcPath = true;
                                    }

                                    // Check JAVAW/JAVA Prefetch references for mods\*.jar or AppData\Local\Temp\*.dll missing on disk
                                    // AND check non-.jar files for disguised PK\x03\x04 ZIP/JAR magic (spoofed extension bypass)
                                    if (isJavaOrMinecraft)
                                    {
                                        if (deletedGameArtifacts.Count < 12 && IsCandidateDeletedModOrTempDll(resolvedLoaded))
                                        {
                                            if (resolvedLoaded.Length >= 3 && resolvedLoaded[1] == ':' && !File.Exists(resolvedLoaded))
                                            {
                                                if (!deletedGameArtifacts.Contains(resolvedLoaded, StringComparer.OrdinalIgnoreCase))
                                                    deletedGameArtifacts.Add(resolvedLoaded);
                                            }
                                        }
                                        else if (resolvedLoaded.Length >= 3 && resolvedLoaded[1] == ':' &&
                                                 !resolvedLoaded.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) &&
                                                 !resolvedLoaded.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) &&
                                                 !resolvedLoaded.EndsWith(".jmod", StringComparison.OrdinalIgnoreCase) &&
                                                 !resolvedLoaded.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) &&
                                                 !resolvedLoaded.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                                                 !resolvedLoaded.EndsWith(".pack", StringComparison.OrdinalIgnoreCase) &&
                                                 !resolvedLoaded.Contains(@"\windows\", StringComparison.OrdinalIgnoreCase) &&
                                                 !resolvedLoaded.Contains(@"\resourcepacks\", StringComparison.OrdinalIgnoreCase) &&
                                                 !resolvedLoaded.Contains(@"\shaderpacks\", StringComparison.OrdinalIgnoreCase) &&
                                                 IsSpoofedZipMagicFile(resolvedLoaded))
                                        {
                                            records.Add(new HistoricalArtifactRecord
                                            {
                                                Source = "Prefetch",
                                                Path = pf.FullName,
                                                Description = $"Prefetch spoofed-extension JAR/ZIP referenced by {pf.Name}: {resolvedLoaded}",
                                                Timestamp = parsed.ExecutionTimestamps.Count > 0 ? parsed.ExecutionTimestamps[0].UtcDateTime : null,
                                                RunCount = parsed.RunCount,
                                                ReferencedPaths = new List<string> { resolvedLoaded }
                                            });
                                        }
                                    }

                                    if (suspiciousLoadedHit == null)
                                    {
                                        string? matchedName = MatchPrefetchReferencedFileCheat(resolvedLoaded);
                                        if (matchedName != null)
                                            suspiciousLoadedHit = $"{resolvedLoaded} ({matchedName})";
                                    }
                                }
                            }

                            bool selfExeIsSignedLegit = !string.IsNullOrWhiteSpace(selfExePath) &&
                                MinecraftSsForensics.Scanner.Process.AuthenticodeTrustValidator.IsValidCaSignedNonBlockedBinary(selfExePath);
                            bool isMissingExeTouchingMc = referencedMcPath &&
                                (string.IsNullOrWhiteSpace(selfExePath) || !File.Exists(selfExePath)) &&
                                !isInstallerPf;
                            bool loadedJvmOrMc = (loadedJvmDll || isMissingExeTouchingMc) && !selfExeIsSignedLegit;

                            if (isRecentNonNoise && !loadedJvmOrMc && suspiciousLoadedHit == null)
                                continue;

                            DateTime? timestamp = parsed.ExecutionTimestamps.Count > 0
                                ? parsed.ExecutionTimestamps[0].UtcDateTime
                                : null;

                            if (deletedGameArtifacts.Count > 0)
                            {
                                records.Add(new HistoricalArtifactRecord
                                {
                                    Source = "Prefetch",
                                    Path = pf.FullName,
                                    Description = $"Prefetch missing-on-disk Minecraft artifact(s) ({pf.Name}, Run Count: {parsed.RunCount}): {string.Join("; ", deletedGameArtifacts)}",
                                    Timestamp = timestamp,
                                    RunCount = parsed.RunCount,
                                    IsDeletedIndicator = true,
                                    ReferencedPaths = new List<string>(deletedGameArtifacts)
                                });
                            }

                            string desc;
                            if (cheatMatch != null)
                            {
                                desc = $"Prefetch execution matching cheat '{cheatMatch.Name}' (Run Count: {parsed.RunCount}, Compression: {parsed.CompressionType})";
                            }
                            else if (isWiperOrMacroTool)
                            {
                                desc = $"Prefetch anti-forensic / mount / macro tool execution: {pf.Name} (Run Count: {parsed.RunCount})";
                            }
                            else if (isRecentNonNoise && suspiciousLoadedHit != null)
                            {
                                desc = $"Prefetch execution matching cheat module ({pf.Name}, Run Count: {parsed.RunCount})";
                            }
                            else if (isRecentNonNoise && loadedJvmOrMc)
                            {
                                desc = $"Recent executable ({pf.Name}, Run Count: {parsed.RunCount}) referenced JVM / Minecraft files (possible renamed loader/injector)";
                            }
                            else
                            {
                                desc = $"Prefetch execution record: {pf.Name} (Run Count: {parsed.RunCount})";
                            }

                            if (suspiciousLoadedHit != null)
                            {
                                desc += $" • References suspicious module: {suspiciousLoadedHit}";
                            }

                            records.Add(new HistoricalArtifactRecord
                            {
                                Source = "Prefetch",
                                Path = pf.FullName,
                                Description = desc,
                                Timestamp = timestamp,
                                RunCount = parsed.RunCount,
                                IsDeletedIndicator = false
                            });
                        }
                        else if (!isRecentNonNoise)
                        {
                            records.Add(new HistoricalArtifactRecord
                            {
                                Source = "Prefetch",
                                Path = pf.FullName,
                                Description = $"Malformed or corrupted Prefetch record: {pf.Name} ({parsed.FailureReason ?? "Failed to parse header"})",
                                Timestamp = null, // Do NOT fabricate an execution timestamp
                                RunCount = null,
                                IsCorruptOrMalformed = true,
                                ParseFailureReason = parsed.FailureReason ?? "Failed to parse prefetch header",
                                IsDeletedIndicator = false
                            });
                        }
                    }
                }

                if (hiddenPfFiles.Count > 0)
                {
                    records.Add(new HistoricalArtifactRecord
                    {
                        Source = "PrefetchIntegrity",
                        Path = prefetchDir,
                        Description = $"Hidden Prefetch file attribute(s) detected ({hiddenPfFiles.Count}): {string.Join(", ", hiddenPfFiles)}",
                        IsDeletedIndicator = false
                    });
                }

                foreach (var dup in pfHashMap.Values.Where(v => v.Count > 1).Take(5))
                {
                    records.Add(new HistoricalArtifactRecord
                    {
                        Source = "PrefetchIntegrity",
                        Path = prefetchDir,
                        Description = $"Duplicate SHA-256 hash across distinct Prefetch files (possible overwrite tampering): {string.Join(", ", dup)}",
                        IsDeletedIndicator = false
                    });
                }
            }
            else
            {
                records.Add(new HistoricalArtifactRecord
                {
                    Source = "Prefetch",
                    HasAccessDenied = false,
                    LimitationNote = "Prefetch directory does not exist on this operating system edition or was disabled."
                });
            }
        }
        catch (UnauthorizedAccessException)
        {
            records.Add(new HistoricalArtifactRecord
            {
                Source = "Prefetch",
                HasAccessDenied = true,
                LimitationNote = "Windows Prefetch directory access was denied in standard user mode. Non-elevated scan cannot audit historical prefetch records."
            });
        }
        catch (Exception ex)
        {
            records.Add(new HistoricalArtifactRecord
            {
                Source = "Prefetch",
                HasAccessDenied = true,
                LimitationNote = $"Prefetch collection error: {ex.Message}"
            });
        }
    }

    private static bool IsSpoofedZipMagicFile(string path)
    {
        try
        {
            if (!File.Exists(path)) return false;
            var fi = new FileInfo(path);
            if (fi.Length < 22 || fi.Length > 80 * 1024 * 1024) return false;
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            Span<byte> hdr = stackalloc byte[4];
            if (fs.Read(hdr) != 4) return false;
            return hdr[0] == 0x50 && hdr[1] == 0x4B && hdr[2] == 0x03 && hdr[3] == 0x04;
        }
        catch { return false; }
    }

    public static bool IsCandidateDeletedModOrTempDll(string resolvedPath)
    {
        if (string.IsNullOrWhiteSpace(resolvedPath)) return false;
        string lower = resolvedPath.ToLowerInvariant();
        if (lower.Contains(@"\.fabric\processedmods\") || lower.Contains(@"\.fabric\remappedjars\") ||
            lower.Contains(@"\minecraftssforensics") || lower.Contains(@"\rb_test_"))
        {
            return false;
        }

        bool isModJar = lower.Contains(@"\mods\") && lower.EndsWith(".jar", StringComparison.Ordinal);
        bool isTempDll = lower.Contains(@"\appdata\local\temp\") && lower.EndsWith(".dll", StringComparison.Ordinal);
        if (!isModJar && !isTempDll) return false;

        if (isTempDll)
        {
            if (CheatDetectionDatabase.IsBenignInstallerTempPath(lower))
                return false;

            int sep = lower.LastIndexOfAny(new[] { '\\', '/' });
            string dllName = sep >= 0 ? lower[(sep + 1)..] : lower;
            string[] benignPrefixes =
            {
                "lwjgl", "jna", "libopus", "opus", "sqlite", "openal", "freetype",
                "discord_game_sdk", "discord-rpc", "glfw", "jemalloc", "stb", "tinyfd",
                "shaderc", "msvcp", "vcruntime", "ucrtbase", "netty", "jansi", "jline",
                "flatlaf", "narrator", "sapi", "avif", "libwebp"
            };
            if (benignPrefixes.Any(p => dllName.StartsWith(p, StringComparison.Ordinal)))
                return false;
        }

        return true;
    }

    private static bool IsKnownBenignPrefetchPrefix(string upperName)
    {
        return upperName.StartsWith("SVCHOST") || upperName.StartsWith("RUNDLL32") ||
               upperName.StartsWith("CONHOST") || upperName.StartsWith("SEARCH") ||
               upperName.StartsWith("CHROME") || upperName.StartsWith("MSEDGE") ||
               upperName.StartsWith("FIREFOX") || upperName.StartsWith("DISCORD") ||
               upperName.StartsWith("SPOTIFY") || upperName.StartsWith("WUDFHOST") ||
               upperName.StartsWith("SMARTSCREEN") || upperName.StartsWith("RUNTIMEBROKER") ||
               upperName.StartsWith("TASKHOST") || upperName.StartsWith("EXPLORER") ||
               upperName.StartsWith("CSRSS") || upperName.StartsWith("DWM") ||
               upperName.StartsWith("MSIEXEC") || upperName.StartsWith("TIWORKER") ||
               upperName.StartsWith("TRUSTEDINSTALLER") || upperName.StartsWith("SPPSVC") ||
               upperName.StartsWith("MINECRAFTSSFORENSICS") || upperName.StartsWith("DOTNET") ||
               upperName.StartsWith("TESTHOST") || upperName.StartsWith("VSTEST") ||
               upperName.StartsWith("GAMEBAR") || upperName.StartsWith("TASKMGR") ||
               upperName.StartsWith("PROCESSHACKER") || upperName.StartsWith("SYSTEMINFORMER") ||
               upperName.StartsWith("OBS64") || upperName.StartsWith("NVIDIA") ||
               upperName.StartsWith("CODE.EXE") || upperName.StartsWith("GIT") ||
               upperName.StartsWith("CMD.EXE") || upperName.StartsWith("POWERSHELL") ||
               upperName.StartsWith("PWSH") || upperName.StartsWith("REG.EXE") ||
               upperName.StartsWith("SC.EXE") || upperName.StartsWith("WMI") ||
               upperName.StartsWith("MSMPENG") || upperName.StartsWith("STEAM") ||
               upperName.StartsWith("DATAEXCHANGEHOST") || upperName.StartsWith("DLLHOST") ||
               upperName.StartsWith("PHOTOS") || upperName.StartsWith("SYSTEMSETTINGS") ||
               upperName.StartsWith("WERFAULT") || upperName.StartsWith("SHELLEXPERIENCEHOST") ||
               upperName.StartsWith("STARTMENUEXPERIENCEHOST") || upperName.StartsWith("APPLICATIONFRAMEHOST") ||
               upperName.StartsWith("BACKGROUNDTASKHOST") || upperName.StartsWith("WIDGETS") ||
               upperName.StartsWith("NANAZIP") || upperName.StartsWith("7ZFM") ||
               upperName.StartsWith("WINRAR") || upperName.StartsWith("WINZIP") ||
               upperName.StartsWith("ONECLIENT") || upperName.StartsWith("MODRINTH") ||
               upperName.StartsWith("PRISMLAUNCHER") || upperName.StartsWith("MULTIMC") ||
               upperName.StartsWith("SKLAUNCHER") || upperName.StartsWith("LUNAR") ||
               upperName.StartsWith("BADLION") || upperName.StartsWith("FEATHER") ||
               upperName.StartsWith("CURSEFORGE") || upperName.StartsWith("OVERWOLF") ||
               upperName.StartsWith("ATLAUNCHER") || upperName.StartsWith("GDLAUNCHER") ||
               upperName.StartsWith("TLAUNCHER") || upperName.StartsWith("XMCL") ||
               upperName.StartsWith("HMCL") || upperName.StartsWith("PCL2") ||
               upperName.StartsWith("SALWYRR") || upperName.StartsWith("CRYSTAL") ||
               upperName.StartsWith("BRAVE") || upperName.StartsWith("OPERA") ||
               upperName.StartsWith("SETUPHOST") || upperName.StartsWith("NOTEPAD") ||
               upperName.StartsWith("PICKERHOST") || upperName.StartsWith("SIHOST") ||
               upperName.StartsWith("CONSENT") || upperName.StartsWith("MOUSOCOREWORKER") ||
               upperName.StartsWith("CROSSDEVICE") || upperName.StartsWith("PHONEEXPERIENCEHOST") ||
               upperName.StartsWith("CLIPCHAMP") || upperName.StartsWith("MSTEAMS") ||
               upperName.StartsWith("TEAMS") || upperName.StartsWith("ZOOM") ||
               upperName.StartsWith("OBS") || upperName.StartsWith("WINWORD") ||
               upperName.StartsWith("EXCEL") || upperName.StartsWith("POWERPNT") ||
               upperName.StartsWith("CALC") || upperName.StartsWith("SNIPPINGTOOL") ||
               upperName.StartsWith("WINSTORE") || upperName.StartsWith("WINDOWSTERMINAL") ||
               upperName.StartsWith("WT.EXE") || upperName.StartsWith("ANTIGRAVITY") ||
               upperName.StartsWith("STREMIO");
    }

    [SupportedOSPlatform("windows")]
    private void ScanBamRegistry(List<HistoricalArtifactRecord> records)
    {
        try
        {
            string[] moderatorKeys = { @"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings", @"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings" };

            foreach (var rootPath in moderatorKeys)
            {
                using var rootKey = Registry.LocalMachine.OpenSubKey(rootPath);
                if (rootKey == null) continue;

                foreach (string sid in rootKey.GetSubKeyNames())
                {
                    try
                    {
                        using var sidKey = rootKey.OpenSubKey(sid);
                        if (sidKey == null) continue;

                        foreach (string valName in sidKey.GetValueNames())
                        {
                            if (string.IsNullOrWhiteSpace(valName)) continue;

                            DateTime? executionTime = null;
                            if (sidKey.GetValue(valName) is byte[] bytes && bytes.Length >= 8)
                            {
                                try
                                {
                                    long fileTime = BitConverter.ToInt64(bytes, 0);
                                    if (fileTime > 0)
                                    {
                                        executionTime = DateTime.FromFileTimeUtc(fileTime);
                                    }
                                }
                                catch { }
                            }

                            string resolvedPath = ResolveDevicePath(valName);
                            string upperName = resolvedPath.ToUpperInvariant();
                            string fileNameOnly = Path.GetFileName(resolvedPath);

                            var cheatMatch = CheatDetectionDatabase.MatchFileName(fileNameOnly) ?? CheatDetectionDatabase.MatchFileName(resolvedPath);
                            bool isWiperOrMacro =
                                upperName.EndsWith(@"\FSUTIL.EXE") || upperName.EndsWith(@"\VSSADMIN.EXE") ||
                                upperName.EndsWith(@"\WEVTUTIL.EXE") || upperName.EndsWith(@"\SDELETE.EXE") ||
                                upperName.EndsWith(@"\SDELETE64.EXE") || upperName.EndsWith(@"\CIPHER.EXE") ||
                                upperName.Contains("BLEACHBIT") || upperName.Contains("AUTOHOTKEY") ||
                                upperName.Contains("IMDISK") || upperName.Contains("OSFMOUNT") ||
                                upperName.Contains("VERACRYPT") || upperName.EndsWith(@"\SUBST.EXE") ||
                                upperName.Contains("KDMAPPER");

                            if (cheatMatch != null || isWiperOrMacro || upperName.Contains("JAVA") || upperName.Contains("MINECRAFT") ||
                                upperName.Contains(@"\TEMP\") || upperName.Contains(@"\DOWNLOADS\") || upperName.Contains(@"\DESKTOP\"))
                            {
                                records.Add(new HistoricalArtifactRecord
                                {
                                    Source = rootPath.Contains("bam") ? "WindowsBAM" : "WindowsDAM",
                                    Path = resolvedPath,
                                    Description = cheatMatch != null
                                        ? $"BAM execution record matching known cheat '{cheatMatch.Name}': {resolvedPath}"
                                        : isWiperOrMacro
                                            ? $"BAM execution record for anti-forensic / macro / mount utility: {resolvedPath}"
                                            : $"BAM execution record: {fileNameOnly}",
                                    Timestamp = executionTime,
                                    IsDeletedIndicator = isWiperOrMacro
                                });
                            }
                        }
                    }
                    catch { /* Restricted SID subkey */ }
                }
            }
        }
        catch (Exception ex)
        {
            records.Add(new HistoricalArtifactRecord
            {
                Source = "BamDam",
                HasAccessDenied = true,
                LimitationNote = $"BAM/DAM registry access restricted in user mode: {ex.Message}"
            });
        }
    }

    private static readonly string[] WiperOrMountExeNames =
    {
        "fsutil.exe", "vssadmin.exe", "wevtutil.exe", "sdelete.exe", "sdelete64.exe",
        "cipher.exe", "bleachbit.exe", "autohotkey.exe", "autohotkey64.exe", "autohotkeyu64.exe",
        "imdisk.exe", "osfmount.exe", "veracrypt.exe", "subst.exe", "kdmapper.exe"
    };

    /// <summary>
    /// Parses Windows 11 Program Compatibility Assistant text logs (PcaAppLaunchDic.txt,
    /// PcaGeneralDb0.txt, PcaGeneralDb1.txt). Requires Administrator privileges on standard installs.
    /// </summary>
    private static void ScanWindows11PcaTextLogs(List<HistoricalArtifactRecord> records)
    {
        string pcaDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"appcompat\pca");
        if (!Directory.Exists(pcaDir)) return;

        string[] files = { "PcaAppLaunchDic.txt", "PcaGeneralDb0.txt", "PcaGeneralDb1.txt" };
        bool deniedLogged = false;

        foreach (string name in files)
        {
            string fullPath = Path.Combine(pcaDir, name);
            if (!File.Exists(fullPath)) continue;

            try
            {
                using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                if (fs.Length == 0 || fs.Length > 12 * 1024 * 1024) continue;
                byte[] raw = new byte[fs.Length];
                int read = fs.Read(raw, 0, raw.Length);
                if (read <= 0) continue;

                string text = DecodePcaTextBytes(raw.AsSpan(0, read));
                ParsePcaTextContent(text, name, records);
            }
            catch (UnauthorizedAccessException)
            {
                if (!deniedLogged)
                {
                    deniedLogged = true;
                    records.Add(new HistoricalArtifactRecord
                    {
                        Source = "Windows11PCA",
                        Path = pcaDir,
                        HasAccessDenied = true,
                        LimitationNote = @"Windows 11 PCA text logs (C:\Windows\appcompat\pca\) require Administrator privileges."
                    });
                }
            }
            catch { }
        }
    }

    private static string DecodePcaTextBytes(ReadOnlySpan<byte> raw)
    {
        // Detect UTF-16LE BOM or null-interleaved ASCII typical of PcaGeneralDb*.txt
        if (raw.Length >= 2 && raw[0] == 0xFF && raw[1] == 0xFE)
            return Encoding.Unicode.GetString(raw[2..]);

        int nulls = 0;
        int sample = Math.Min(raw.Length, 128);
        for (int i = 1; i < sample; i += 2)
        {
            if (raw[i] == 0) nulls++;
        }

        if (sample >= 16 && nulls >= sample / 6)
            return Encoding.Unicode.GetString(raw);

        return Encoding.UTF8.GetString(raw);
    }

    /// <summary>
    /// Pure parser for Windows 11 PCA pipe-delimited logs (path|timestamp or timestamp|...|path).
    /// </summary>
    public static void ParsePcaTextContent(string content, string sourceFileName, List<HistoricalArtifactRecord> records)
    {
        if (string.IsNullOrWhiteSpace(content)) return;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string rawLine in content.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            if (!rawLine.Contains('|')) continue;
            string[] parts = rawLine.Split('|');
            if (parts.Length < 2) continue;

            string? candidatePath = null;
            DateTime? parsedUtc = null;

            foreach (string part in parts)
            {
                string trimmed = part.Trim();
                if (string.IsNullOrEmpty(trimmed)) continue;

                if (candidatePath == null &&
                    (trimmed.Contains(@":\", StringComparison.Ordinal) || trimmed.StartsWith(@"\\", StringComparison.Ordinal)))
                {
                    candidatePath = trimmed;
                }
                else if (parsedUtc == null &&
                         DateTime.TryParse(trimmed, System.Globalization.CultureInfo.InvariantCulture,
                             System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
                             out DateTime dt) &&
                         dt.Year >= 2018 && dt <= DateTime.UtcNow.AddDays(2))
                {
                    parsedUtc = dt;
                }
            }

            if (string.IsNullOrWhiteSpace(candidatePath) || !seen.Add(candidatePath)) continue;

            string fileName = Path.GetFileName(candidatePath);
            string lowerName = fileName.ToLowerInvariant();
            if (lowerName.Contains("minecraft-ss-forensics", StringComparison.Ordinal) ||
                lowerName.Contains("minecraftssforensics", StringComparison.Ordinal))
            {
                continue;
            }

            var cheatSig = CheatDetectionDatabase.MatchFileName(fileName);
            bool isWiperOrMacro = WiperOrMountExeNames.Contains(lowerName);

            if (cheatSig != null || isWiperOrMacro)
            {
                records.Add(new HistoricalArtifactRecord
                {
                    Source = "Windows11PCA",
                    Path = candidatePath,
                    Timestamp = parsedUtc,
                    IsDeletedIndicator = isWiperOrMacro,
                    Description = cheatSig != null
                        ? $"PCA log ({sourceFileName}) records execution of known cheat '{cheatSig.Name}': {candidatePath}"
                        : $"PCA log ({sourceFileName}) records execution of anti-forensic / macro / mount utility: {candidatePath}"
                });
            }
        }
    }

    /// <summary>
    /// Best-effort read-only Amcache.hve + transaction log (.LOG1/.LOG2) check.
    /// Reports kernel-lock honestly when the live OS holds an exclusive handle to Amcache.hve.
    /// </summary>
    private static void ScanAmcacheReadOnlyFallback(List<HistoricalArtifactRecord> records)
    {
        string appCompatDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"AppCompat\Programs");
        if (!Directory.Exists(appCompatDir)) return;

        string[] hiveFiles = { "Amcache.hve", "Amcache.hve.LOG1", "Amcache.hve.LOG2" };
        bool anyReadable = false;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string hf in hiveFiles)
        {
            string full = Path.Combine(appCompatDir, hf);
            if (!File.Exists(full)) continue;
            try
            {
                using var fs = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                if (fs.Length == 0) continue;
                int cap = (int)Math.Min(fs.Length, 24 * 1024 * 1024);
                byte[] raw = new byte[cap];
                int read = fs.Read(raw, 0, cap);
                if (read <= 0) continue;
                anyReadable = true;

                ScanAmcacheBytes(raw.AsSpan(0, read), hf, seen, records);
            }
            catch (IOException)
            {
                if (hf == "Amcache.hve" && !anyReadable)
                {
                    records.Add(new HistoricalArtifactRecord
                    {
                        Source = "Amcache",
                        Path = full,
                        HasAccessDenied = false,
                        LimitationNote = "Amcache.hve is locked by the Windows kernel; offline hive analysis requires a volume/memory image."
                    });
                }
            }
            catch (UnauthorizedAccessException)
            {
                if (hf == "Amcache.hve")
                {
                    records.Add(new HistoricalArtifactRecord
                    {
                        Source = "Amcache",
                        Path = full,
                        HasAccessDenied = true,
                        LimitationNote = "Amcache.hve requires Administrator privileges."
                    });
                }
            }
        }
    }

    public static void ScanAmcacheBytes(ReadOnlySpan<byte> raw, string sourceFileName, HashSet<string> seen, List<HistoricalArtifactRecord> records)
    {
        var sb = new StringBuilder(128);
        for (int i = 0; i + 1 < raw.Length; i += 2)
        {
            char c = (char)(raw[i] | (raw[i + 1] << 8));
            if (c >= 0x20 && c <= 0x7E)
            {
                if (sb.Length < 300) sb.Append(c);
            }
            else
            {
                if (sb.Length >= 10)
                {
                    string s = sb.ToString();
                    if ((s.Contains(@":\", StringComparison.Ordinal) || s.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) &&
                        (s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || s.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) || s.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)))
                    {
                        string fname = Path.GetFileName(s);
                        if (!fname.Contains("minecraftssforensics", StringComparison.OrdinalIgnoreCase) && seen.Add(s))
                        {
                            var sig = CheatDetectionDatabase.MatchFileName(fname);
                            if (sig != null)
                            {
                                records.Add(new HistoricalArtifactRecord
                                {
                                    Source = "Amcache",
                                    Path = s,
                                    Description = $"Amcache ({sourceFileName}) retains record matching known cheat '{sig.Name}': {s}"
                                });
                            }
                        }
                    }
                }
                sb.Clear();
            }
        }
    }

    private void ScanPowerShellHistory(List<HistoricalArtifactRecord> records)
    {
        try
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string psHistoryPath = Path.Combine(appData, @"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt");

            if (File.Exists(psHistoryPath))
            {
                using var fs = new FileStream(psHistoryPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(fs);
                var lines = new List<string>();
                string? l;
                while ((l = reader.ReadLine()) != null)
                {
                    lines.Add(l);
                }

                foreach (var line in lines.TakeLast(200))
                {
                    string lower = line.ToLowerInvariant();
                    if (lower.Contains("minecraft-ss-forensics") || lower.Contains("minecraftssforensics") ||
                        lower.Contains("launch.ps1"))
                    {
                        continue;
                    }

                    bool isSuspiciousTaskKill = lower.Contains("taskkill") &&
                        (lower.Contains("javaw") || lower.Contains("java.exe") || lower.Contains("sysmain") ||
                         lower.Contains("dps") || lower.Contains("pcasvc") || lower.Contains("eventlog") ||
                         lower.Contains("msmpeng") || lower.Contains("minecraft") || lower.Contains("taskmgr") ||
                         lower.Contains("diagtrack") || lower.Contains("dusmsvc") || lower.Contains("svchost"));

                    bool isTargetedDeletion =
                        (lower.Contains("remove-item", StringComparison.Ordinal) ||
                         ContainsCommandWordWithArg(lower, "del") ||
                         ContainsCommandWordWithArg(lower, "erase") ||
                         ContainsCommandWordWithArg(lower, "rd") ||
                         ContainsCommandWordWithArg(lower, "rmdir")) &&
                        (lower.Contains("prefetch") || lower.Contains(".minecraft") || lower.Contains(".sklauncher") ||
                         lower.Contains("consolehost") || lower.Contains(@"\temp") || lower.Contains(@"\downloads") ||
                         lower.Contains(".jar") || lower.Contains(".dll") || lower.Contains(".exe") ||
                         lower.Contains(".pf") || lower.Contains(".log"));

                    if (lower.Contains("fsutil") || lower.Contains("deletejournal") || lower.Contains("wevtutil") ||
                        lower.Contains("vssadmin") || lower.Contains("shadowcopy") || lower.Contains("wbadmin") ||
                        isSuspiciousTaskKill || ContainsSubstDriveCommand(lower) ||
                        lower.Contains("vape") || lower.Contains("slinky") || lower.Contains("doomsday") ||
                        lower.Contains("shadowclicker") || lower.Contains("set-mppreference") ||
                        lower.Contains("add-mppreference") || lower.Contains("exclusionpath") ||
                        lower.Contains("stop-service sysmain") || lower.Contains("stop-service dps") ||
                        lower.Contains("stop-service pcasvc") || lower.Contains("clear-eventlog") ||
                        lower.Contains("attrib +h") || lower.Contains("attrib +s") ||
                        lower.Contains("reg delete") || lower.Contains("schtasks /delete") ||
                        isTargetedDeletion ||
                        lower.Contains("mshta") || lower.Contains("downloadstring") ||
                        lower.Contains("invoke-expression") || lower.Contains("iex ") || lower.Contains("irm ") ||
                        lower.Contains("-encodedcommand") || lower.Contains(" -enc "))
                    {
                        bool isAntiForensic = lower.Contains("delete") || lower.Contains("wevtutil") ||
                            lower.Contains("clear-eventlog") || lower.Contains("attrib +h") || lower.Contains("sysmain") ||
                            lower.Contains("stop-service dps") || lower.Contains("stop-service pcasvc") ||
                            lower.Contains("exclusionpath") || lower.Contains("vssadmin") || lower.Contains("shadowcopy") ||
                            lower.Contains("wbadmin") || lower.Contains("remove-item") ||
                            isSuspiciousTaskKill || lower.Contains("subst ") || isTargetedDeletion;

                        records.Add(new HistoricalArtifactRecord
                        {
                            Source = "PowerShellHistory",
                            Path = psHistoryPath,
                            Description = $"PowerShell history entry: {Process.CommandLineRedactor.Redact(line.Trim())}",
                            IsDeletedIndicator = isAntiForensic
                        });
                    }
                }
            }
        }
        catch { /* Non-fatal */ }
    }

    private static void ScanWerAndCrashDumps(List<HistoricalArtifactRecord> records)
    {
        try
        {
            string localCrashDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CrashDumps");
            if (Directory.Exists(localCrashDir))
            {
                int dmpScanned = 0;
                var dmpSw = System.Diagnostics.Stopwatch.StartNew();
                foreach (var dmp in new DirectoryInfo(localCrashDir).GetFiles("*.dmp", SearchOption.TopDirectoryOnly).OrderByDescending(f => f.LastWriteTimeUtc).Take(40))
                {
                    var sig = CheatDetectionDatabase.MatchFileName(dmp.Name);
                    bool isJavaw = dmp.Name.Contains("javaw", StringComparison.OrdinalIgnoreCase);
                    if (sig != null || isJavaw)
                    {
                        string extra = string.Empty;
                        if (isJavaw && dmpScanned < 3 && dmp.LastWriteTimeUtc >= DateTime.UtcNow.AddDays(-14) &&
                            dmp.Length > 1024 && dmp.Length <= 128L * 1024 * 1024 && dmpSw.ElapsedMilliseconds < 2000)
                        {
                            dmpScanned++;
                            var hits = ScanCrashDumpBounded(dmp.FullName, dmpSw);
                            if (hits.Count > 0)
                                extra = $" • References: {string.Join(", ", hits)}";
                        }

                        records.Add(new HistoricalArtifactRecord
                        {
                            Source = "CrashDumps",
                            Path = dmp.FullName,
                            Timestamp = dmp.LastWriteTimeUtc,
                            Description = sig != null
                                ? $"Windows CrashDump matching known cheat '{sig.Name}': {dmp.Name} ({dmp.Length:N0} bytes){extra}"
                                : $"Java crash dump retained in CrashDumps: {dmp.Name} ({dmp.Length:N0} bytes){extra}"
                        });
                    }
                }
            }

            string[] werRoots =
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\WER\ReportArchive"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\WER\ReportQueue"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\Windows\WER\ReportArchive")
            };

            foreach (string root in werRoots)
            {
                if (!Directory.Exists(root)) continue;
                foreach (var dir in new DirectoryInfo(root).GetDirectories().OrderByDescending(d => d.LastWriteTimeUtc).Take(40))
                {
                    string reportWer = Path.Combine(dir.FullName, "Report.wer");
                    if (!File.Exists(reportWer)) continue;
                    try
                    {
                        string content = File.ReadAllText(reportWer);
                        string? hitLine = null;
                        string? label = null;
                        foreach (string line in content.Split('\n'))
                        {
                            if (!(line.StartsWith("AppPath=", StringComparison.OrdinalIgnoreCase) ||
                                  line.StartsWith("AppName=", StringComparison.OrdinalIgnoreCase) ||
                                  line.StartsWith("NsAppName=", StringComparison.OrdinalIgnoreCase) ||
                                  line.StartsWith("LoadedModule[", StringComparison.OrdinalIgnoreCase)))
                            {
                                continue;
                            }

                            var sig = CheatDetectionDatabase.MatchFileName(line);
                            string? mem = sig == null ? CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(line) : null;
                            if (sig != null || mem != null)
                            {
                                label = sig?.Name ?? mem!;
                                hitLine = line.Trim();
                                break;
                            }
                        }

                        if (label != null && hitLine != null)
                        {
                            records.Add(new HistoricalArtifactRecord
                            {
                                Source = "WindowsWER",
                                Path = reportWer,
                                Timestamp = dir.LastWriteTimeUtc,
                                Description = $"WER crash telemetry retains reference to '{label}': {hitLine}"
                            });
                        }
                    }
                    catch { }
                }
            }
        }
        catch { }
    }

    private static List<string> ScanCrashDumpBounded(string dmpPath, System.Diagnostics.Stopwatch sw)
    {
        var hits = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var fs = new FileStream(dmpPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            byte[] buf = new byte[512 * 1024];
            long readTotal = 0;
            const long maxBytes = 24L * 1024 * 1024;
            while (readTotal < maxBytes && sw.ElapsedMilliseconds < 2000 && hits.Count < 6)
            {
                int n = fs.Read(buf, 0, buf.Length);
                if (n <= 16) break;
                readTotal += n;

                string ascii = Encoding.ASCII.GetString(buf, 0, n);
                string? cheatHit = CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(ascii);
                if (cheatHit != null && seen.Add(cheatHit))
                    hits.Add($"indicator '{cheatHit}'");

                string wide = Encoding.Unicode.GetString(buf, 0, n & ~1);
                string? wideHit = CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(wide);
                if (wideHit != null && seen.Add(wideHit))
                    hits.Add($"indicator '{wideHit}'");

                foreach (string dllName in ExtractTempDllNamesFromText(wide))
                {
                    if (!dllName.StartsWith("jna", StringComparison.OrdinalIgnoreCase) &&
                        !dllName.StartsWith("lwjgl", StringComparison.OrdinalIgnoreCase) &&
                        !dllName.StartsWith("libopus", StringComparison.OrdinalIgnoreCase) &&
                        !dllName.StartsWith("sqlite", StringComparison.OrdinalIgnoreCase) &&
                        seen.Add(dllName))
                    {
                        hits.Add($"temp DLL '{dllName}'");
                        if (hits.Count >= 6) break;
                    }
                }
            }
        }
        catch { }
        return hits;
    }

    private static void ScanDefenderDetectionHistory(List<HistoricalArtifactRecord> records)
    {
        try
        {
            string histDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                @"Microsoft\Windows\Defender\Scans\History\Service\DetectionHistory");
            if (!Directory.Exists(histDir)) return;

            int scanned = 0;
            foreach (string subDir in Directory.EnumerateDirectories(histDir))
            {
                foreach (string file in Directory.EnumerateFiles(subDir))
                {
                    if (++scanned > 40) return;
                    var fi = new FileInfo(file);
                    if (fi.Length == 0 || fi.Length > 512 * 1024) continue;

                    byte[] raw = File.ReadAllBytes(file);
                    string unicode = Encoding.Unicode.GetString(raw);
                    var sig = CheatDetectionDatabase.MatchFileName(unicode);
                    string? mem = sig == null ? CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(unicode) : null;

                    bool mentionsMinecraftOrCheat =
                        unicode.Contains(@"\.minecraft\", StringComparison.OrdinalIgnoreCase) ||
                        unicode.Contains("HackTool:", StringComparison.OrdinalIgnoreCase) ||
                        sig != null || mem != null;

                    if (mentionsMinecraftOrCheat)
                    {
                        string detail = sig != null ? sig.Name : mem ?? "Defender HackTool/Minecraft path detection";
                        records.Add(new HistoricalArtifactRecord
                        {
                            Source = "DefenderHistory",
                            Path = file,
                            Timestamp = fi.LastWriteTimeUtc,
                            Description = $"Windows Defender DetectionHistory retains record matching '{detail}' (read-only audit)"
                        });
                    }
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            records.Add(new HistoricalArtifactRecord
            {
                Source = "DefenderHistory",
                HasAccessDenied = true,
                LimitationNote = "Windows Defender DetectionHistory requires Administrator privileges."
            });
        }
        catch { }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct USN_JOURNAL_DATA_V0
    {
        public ulong UsnJournalID;
        public long FirstUsn;
        public long NextUsn;
        public long LowestValidUsn;
        public long MaxUsn;
        public ulong MaximumSize;
        public ulong AllocationDelta;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct READ_USN_JOURNAL_DATA_V0
    {
        public long StartUsn;
        public uint ReasonMask;
        public uint ReturnOnlyOnClose;
        public ulong Timeout;
        public ulong BytesToWaitFor;
        public ulong UsnJournalID;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        IntPtr hDevice,
        uint dwIoControlCode,
        IntPtr lpInBuffer,
        int nInBufferSize,
        IntPtr lpOutBuffer,
        int nOutBufferSize,
        out int lpBytesReturned,
        IntPtr lpOverlapped);

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_ID_DESCRIPTOR
    {
        public uint dwSize;
        public int Type; // 0 = FileIdType (64-bit), 2 = ExtendedFileIdType (128-bit)
        public ulong FileIdLow;
        public ulong FileIdHigh;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenFileById(
        IntPtr hVolumeHint,
        ref FILE_ID_DESCRIPTOR lpFileId,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwFlagsAndAttributes);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(
        IntPtr hFile,
        [Out] char[] lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    private static void ScanUsnJournalRecentDeletions(List<HistoricalArtifactRecord> records)
    {
        if (!OperatingSystem.IsWindows()) return;

        var drivesToScan = new List<string>();
        try
        {
            foreach (var d in DriveInfo.GetDrives())
            {
                if (d.DriveType == DriveType.Fixed && d.IsReady &&
                    string.Equals(d.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase))
                {
                    drivesToScan.Add(d.Name.TrimEnd('\\'));
                }
            }
        }
        catch { }

        if (drivesToScan.Count == 0)
        {
            string sysDrive = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows))?.TrimEnd('\\') ?? "C:";
            drivesToScan.Add(sysDrive);
        }

        string primaryDrive = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows))?.TrimEnd('\\') ?? "C:";

        foreach (string volumeDrive in drivesToScan.Distinct(StringComparer.OrdinalIgnoreCase).Take(4))
        {
            ScanSingleVolumeUsnJournal(volumeDrive, string.Equals(volumeDrive, primaryDrive, StringComparison.OrdinalIgnoreCase), records);
        }
    }

    private static readonly HashSet<string> PrefetchExecutableOrModExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".jar", ".sys", ".ps1", ".bat", ".cmd"
    };

    private static readonly string[] BenignDevPackagePathSegments =
    {
        @"\wally\index\",
        @"\.cargo\registry\",
        @"\node_modules\",
        @"\.nuget\packages\",
        @"\pip\cache\"
    };

    public static bool ShouldSkipPrefetchReferencedPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return true;

        foreach (var seg in BenignDevPackagePathSegments)
        {
            if (path.Contains(seg, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        string normalized = path.Replace('/', '\\');
        int sep = normalized.LastIndexOf('\\');
        string leaf = sep >= 0 ? normalized[(sep + 1)..] : normalized;
        int dot = leaf.LastIndexOf('.');
        if (dot <= 0) return true;
        string ext = leaf[dot..];
        return !PrefetchExecutableOrModExtensions.Contains(ext);
    }

    private static bool ContainsCommandWordWithArg(string lower, string word)
    {
        int from = 0;
        while (from <= lower.Length - word.Length - 1)
        {
            int idx = lower.IndexOf(word, from, StringComparison.Ordinal);
            if (idx < 0) return false;
            bool leftOk = idx == 0 || !char.IsAsciiLetterOrDigit(lower[idx - 1]);
            int after = idx + word.Length;
            bool rightOk = after < lower.Length && char.IsWhiteSpace(lower[after]);
            if (leftOk && rightOk) return true;
            from = idx + 1;
        }
        return false;
    }

    private static bool ContainsSubstDriveCommand(string lower)
    {
        int from = 0;
        while (from <= lower.Length - 8)
        {
            int idx = lower.IndexOf("subst", from, StringComparison.Ordinal);
            if (idx < 0) return false;
            bool leftOk = idx == 0 || !char.IsAsciiLetterOrDigit(lower[idx - 1]);
            int p = idx + 5;
            if (leftOk && p < lower.Length && char.IsWhiteSpace(lower[p]))
            {
                while (p < lower.Length && char.IsWhiteSpace(lower[p])) p++;
                if (p + 1 < lower.Length && char.IsAsciiLetter(lower[p]) && lower[p + 1] == ':')
                    return true;
            }
            from = idx + 1;
        }
        return false;
    }

    private static List<string> ExtractTempDllNamesFromText(string text)
    {
        var results = new List<string>();
        const string marker = @"\AppData\Local\Temp\";
        int from = 0;
        while (from < text.Length && results.Count < 16)
        {
            int idx = text.IndexOf(marker, from, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) break;
            int nameStart = idx + marker.Length;
            int end = nameStart;
            while (end < text.Length && end - nameStart < 84)
            {
                char c = text[end];
                if (c < 0x20 || c is '"' or '<' or '>' or '|' or '*' or '?' or '\\' or '/')
                    break;
                end++;
            }
            string candidate = text[nameStart..end];
            if (candidate.Length >= 6 && candidate.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                results.Add(candidate);
            from = Math.Max(idx + marker.Length, end);
        }
        return results;
    }

    public static bool IsSrumOrEseTransactionLog(ReadOnlySpan<char> fileName)
    {
        if (fileName.Length < 10) return false;
        int dot = fileName.LastIndexOf('.');
        if (dot <= 0) return false;
        ReadOnlySpan<char> ext = fileName[dot..];
        if (!ext.Equals(".log", StringComparison.OrdinalIgnoreCase) &&
            !ext.Equals(".jrs", StringComparison.OrdinalIgnoreCase) &&
            !ext.Equals(".chk", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        ReadOnlySpan<char> stem = fileName[..dot];
        if (!stem.StartsWith("SRU", StringComparison.OrdinalIgnoreCase) &&
            !stem.StartsWith("edb", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        ReadOnlySpan<char> tail = stem[3..];
        if (tail.Equals("tmp", StringComparison.OrdinalIgnoreCase))
            return true;

        if (tail.StartsWith("res", StringComparison.OrdinalIgnoreCase))
            tail = tail[3..];

        if (tail.Length != 5) return false;
        for (int i = 0; i < 5; i++)
        {
            if (!char.IsAsciiHexDigit(tail[i]))
                return false;
        }
        return true;
    }

    public static string? MatchPrefetchReferencedFileCheat(string resolvedPath)
    {
        if (ShouldSkipPrefetchReferencedPath(resolvedPath))
            return null;

        string normalized = resolvedPath.Replace('/', '\\');
        int sep = normalized.LastIndexOf('\\');
        string fileName = sep >= 0 ? normalized[(sep + 1)..] : normalized;
        int dot = fileName.LastIndexOf('.');
        string stem = dot > 0 ? fileName[..dot] : fileName;

        var modCheat = CheatDetectionDatabase.MatchFileName(normalized);
        if (modCheat != null)
            return modCheat.Name;

        string? ind = CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(stem);
        if (ind != null && CheatDetectionDatabase.ContainsBoundedToken(stem, ind))
            return ind;

        return null;
    }

    private static readonly string[] BenignSystemLogDirs =
    {
        @"\windows\system32\sru\",
        @"\windows\softwaredistribution\datastore\logs\",
        @"\programdata\microsoft\search\data\applications\windows\"
    };

    private static readonly HashSet<string> SecureWipeTargetExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".jar", ".dll", ".exe", ".zip", ".7z", ".rar", ".sys", ".ps1", ".bat", ".cmd", ".class"
    };

    public static bool IsBenignSystemRotationOrIrrelevant(string fileName, string? resolvedFullPath = null)
    {
        if (string.IsNullOrWhiteSpace(fileName))
            return true;

        if (IsSrumOrEseTransactionLog(fileName))
            return true;

        if (!string.IsNullOrEmpty(resolvedFullPath))
        {
            foreach (var dir in BenignSystemLogDirs)
            {
                if (resolvedFullPath.Contains(dir, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }

        int dot = fileName.LastIndexOf('.');
        if (dot <= 0) return true;
        string ext = fileName[dot..];
        return !SecureWipeTargetExtensions.Contains(ext);
    }

    private const uint USN_REASON_DATA_OVERWRITE = 0x00000001;
    private const uint USN_REASON_DATA_TRUNCATION = 0x00000004;
    private const uint USN_REASON_FILE_DELETE = 0x00000200;
    private const uint USN_REASON_RENAME_OLD_NAME = 0x00001000;
    private const uint USN_REASON_RENAME_NEW_NAME = 0x00002000;

    /// <summary>
    /// Detects secure-wipe / anti-forensic self-destruct sequences on a single NTFS FileReferenceNumber:
    /// DATA_OVERWRITE (0x01) + optional DATA_TRUNCATION (0x04) or RENAME_OLD/NEW chain immediately
    /// preceding or coalesced with FILE_DELETE (0x0200).
    /// </summary>
    public static bool IsSecureWipeSequence(uint priorReasonMask, uint deleteReasonFlags)
    {
        uint combined = priorReasonMask | deleteReasonFlags;
        if ((deleteReasonFlags & USN_REASON_FILE_DELETE) == 0) return false;
        bool hasOverwrite = (combined & USN_REASON_DATA_OVERWRITE) != 0;
        bool hasTruncateOrRename = (combined & (USN_REASON_DATA_TRUNCATION | USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME)) != 0;
        return hasOverwrite && hasTruncateOrRename;
    }

    private static void ScanSingleVolumeUsnJournal(string sysDrive, bool isPrimarySystemVolume, List<HistoricalArtifactRecord> records)
    {
        IntPtr hVol = CreateFileW(@"\\.\" + sysDrive, 0x80000000u /* GENERIC_READ */, 7 /* RW|D */, IntPtr.Zero, 3 /* OPEN_EXISTING */, 0, IntPtr.Zero);
        if (hVol == IntPtr.Zero || hVol == new IntPtr(-1))
        {
            if (isPrimarySystemVolume)
            {
                int err = Marshal.GetLastWin32Error();
                records.Add(new HistoricalArtifactRecord
                {
                    Source = "UsnJournal",
                    Path = sysDrive,
                    HasAccessDenied = err == 5,
                    LimitationNote = err == 5
                        ? $"NTFS USN Journal inspection on {sysDrive} requires Administrator privileges."
                        : $"Unable to open {sysDrive} volume handle for USN Journal read (Win32 {err})."
                });
            }
            return;
        }

        const uint FSCTL_QUERY_USN_JOURNAL = 0x000900f4;
        const uint FSCTL_READ_USN_JOURNAL = 0x000900bb;
        const uint USN_REASON_DATA_OVERWRITE = 0x00000001;
        const uint USN_REASON_DATA_TRUNCATION = 0x00000004;
        const uint USN_REASON_FILE_CREATE = 0x00000100;
        const uint USN_REASON_FILE_DELETE = 0x00000200;
        const uint USN_REASON_RENAME_OLD_NAME = 0x00001000;
        const uint USN_REASON_RENAME_NEW_NAME = 0x00002000;
        const uint USN_REASON_BASIC_INFO_CHANGE = 0x00008000;
        const uint USN_REASON_HARD_LINK_CHANGE = 0x00010000;
        const uint USN_REASON_STREAM_CHANGE = 0x00200000;

        const int ReadBufferSize = 4 * 1024 * 1024; // 4 MB forward read chunks (always starting from valid journal.FirstUsn)
        IntPtr queryPtr = Marshal.AllocHGlobal(Marshal.SizeOf<USN_JOURNAL_DATA_V0>());
        IntPtr readInPtr = Marshal.AllocHGlobal(Marshal.SizeOf<READ_USN_JOURNAL_DATA_V0>());
        IntPtr outBufPtr = Marshal.AllocHGlobal(ReadBufferSize);

        try
        {
            if (!DeviceIoControl(hVol, FSCTL_QUERY_USN_JOURNAL, IntPtr.Zero, 0, queryPtr, Marshal.SizeOf<USN_JOURNAL_DATA_V0>(), out _, IntPtr.Zero))
            {
                if (isPrimarySystemVolume)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == 1179) // ERROR_JOURNAL_NOT_ACTIVE
                    {
                        records.Add(new HistoricalArtifactRecord
                        {
                            Source = "UsnJournal",
                            Path = sysDrive,
                            Description = $"NTFS USN Journal on {sysDrive} is INACTIVE / disabled (possible fsutil usn deleteJournal).",
                            IsDeletedIndicator = true
                        });
                    }
                    else
                    {
                        records.Add(new HistoricalArtifactRecord
                        {
                            Source = "UsnJournal",
                            Path = sysDrive,
                            HasAccessDenied = err == 5,
                            LimitationNote = $"USN Journal query unavailable on {sysDrive} (Win32 {err})."
                        });
                    }
                }
                return;
            }

            var journal = Marshal.PtrToStructure<USN_JOURNAL_DATA_V0>(queryPtr);
            var sw = System.Diagnostics.Stopwatch.StartNew();
            DateTime cheatCutoffUtc = DateTime.UtcNow.AddDays(-10);
            DateTime burstCutoffUtc = DateTime.UtcNow.AddMinutes(-45);
            DateTime approxBootUtc = DateTime.UtcNow.AddMilliseconds(-Environment.TickCount64);
            DateTime? earliestTimestampSeen = null;
            DateTime? latestCheatEventUtc = null;
            DateTime? latestBurstEventUtc = null;

            int relevantDeleteBurst = 0;
            var matchedDeletedCheats = new List<string>();
            var matchedRawFileNames = new List<string>();
            var matchedCheatUsnEvents = new List<UsnDeletedFileEvent>();
            var scopedFolderEvents = new List<string>(); // Ring buffer keeping NEWEST 20 events
            var priorityModsEvents = new List<string>(); // Ring buffer keeping NEWEST 15 mods/.minecraft/.sklauncher deletions
            var structuredScopedEvents = new List<UsnDeletedFileEvent>(); // Ring buffer keeping NEWEST 40 structured events
            var structuredPriorityEvents = new List<UsnDeletedFileEvent>(); // Ring buffer keeping NEWEST 30 structured mods/mc events
            var tamperedJavaPfEvents = new List<string>(); // Post-boot JAVA/JAVAW .pf delete/rename/BASIC_INFO_CHANGE
            var secureWipeEvents = new List<string>();
            var frnPriorReasons = new Dictionary<(ulong Low, ulong High), uint>();
            var parentPathCache = new Dictionary<(ulong Low, ulong High), string>();
            DateTime? latestScopedEventUtc = null;
            DateTime? latestRecordSeenUtc = null;
            DateTime scopedCutoffUtc = DateTime.UtcNow.AddDays(-2);
            bool reachedJournalEnd = false;
            var readParams = new READ_USN_JOURNAL_DATA_V0
            {
                StartUsn = journal.FirstUsn, // Strictly valid USN offset; never guess NextUsn - delta
                // Include DATA_OVERWRITE solely for monitored-extension secure-wipe FRN tracking (fast-skipped for others).
                ReasonMask = USN_REASON_DATA_OVERWRITE |
                             USN_REASON_DATA_TRUNCATION |
                             USN_REASON_FILE_DELETE |
                             USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME |
                             USN_REASON_BASIC_INFO_CHANGE | USN_REASON_HARD_LINK_CHANGE | USN_REASON_STREAM_CHANGE,
                ReturnOnlyOnClose = 0,
                Timeout = 0,
                BytesToWaitFor = 0,
                UsnJournalID = journal.UsnJournalID
            };

            long timeBudgetMs = isPrimarySystemVolume ? 12_000 : 4_000;
            int maxIters = isPrimarySystemVolume ? 8000 : 2500;
            byte[] managed = new byte[ReadBufferSize];
            char[] pathBuf = new char[520];
            for (int iter = 0; iter < maxIters && sw.ElapsedMilliseconds < timeBudgetMs; iter++)
            {
                Marshal.StructureToPtr(readParams, readInPtr, false);
                if (!DeviceIoControl(hVol, FSCTL_READ_USN_JOURNAL, readInPtr, Marshal.SizeOf<READ_USN_JOURNAL_DATA_V0>(), outBufPtr, ReadBufferSize, out int bytesRet, IntPtr.Zero))
                    break;
                if (bytesRet <= 8)
                {
                    reachedJournalEnd = true;
                    break;
                }

                Marshal.Copy(outBufPtr, managed, 0, bytesRet);
                long nextUsn = BitConverter.ToInt64(managed, 0);
                int offset = 8;

                while (offset + 60 <= bytesRet)
                {
                    uint recLen = BitConverter.ToUInt32(managed, offset);
                    if (recLen < 60 || offset + recLen > bytesRet) break;

                    ushort majorVer = BitConverter.ToUInt16(managed, offset + 4);
                    if (majorVer is 2 or 3)
                    {
                        int tsOff = majorVer == 3 ? 48 : 32;
                        int reasonOff = majorVer == 3 ? 56 : 40;
                        int nameLenOff = majorVer == 3 ? 72 : 56;
                        int nameOffOff = majorVer == 3 ? 74 : 58;

                        long fileTime = BitConverter.ToInt64(managed, offset + tsOff);
                        uint reasonFlags = BitConverter.ToUInt32(managed, offset + reasonOff);
                        ushort nameLen = BitConverter.ToUInt16(managed, offset + nameLenOff);
                        ushort nameOff = BitConverter.ToUInt16(managed, offset + nameOffOff);
                        bool isDeleteOrRename = (reasonFlags & (USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD_NAME)) != 0;
                        bool isCreateOrOverwrite = (reasonFlags & (USN_REASON_FILE_CREATE | USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_TRUNCATION | USN_REASON_RENAME_NEW_NAME)) != 0;

                        if (fileTime > 0 && nameLen > 0 && offset + nameOff + nameLen <= bytesRet)
                        {
                            DateTime tsUtc = DateTime.FromFileTimeUtc(fileTime);
                            earliestTimestampSeen ??= tsUtc;
                            if (latestRecordSeenUtc == null || tsUtc > latestRecordSeenUtc)
                                latestRecordSeenUtc = tsUtc;

                            string name = Encoding.Unicode.GetString(managed, offset + nameOff, nameLen);
                            bool isMonitoredExt =
                                name.EndsWith(".pf", StringComparison.OrdinalIgnoreCase) ||
                                name.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) ||
                                name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                                name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
                                name.EndsWith(".bat", StringComparison.OrdinalIgnoreCase) ||
                                name.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase) ||
                                name.EndsWith(".ahk", StringComparison.OrdinalIgnoreCase) ||
                                name.EndsWith(".lua", StringComparison.OrdinalIgnoreCase);
                            bool isLogExt =
                                name.EndsWith(".log", StringComparison.OrdinalIgnoreCase) ||
                                name.EndsWith(".log.gz", StringComparison.OrdinalIgnoreCase);

                            if (isDeleteOrRename && isMonitoredExt && tsUtc >= burstCutoffUtc)
                            {
                                relevantDeleteBurst++;
                                if (latestBurstEventUtc == null || tsUtc > latestBurstEventUtc)
                                    latestBurstEventUtc = tsUtc;
                            }

                            // High-signal post-boot JAVA/JAVAW Prefetch deletion, rename, or attribute lock (attrib +r)
                            if (name.EndsWith(".pf", StringComparison.OrdinalIgnoreCase) &&
                                tsUtc >= approxBootUtc &&
                                (name.StartsWith("JAVA.EXE-", StringComparison.OrdinalIgnoreCase) ||
                                 name.StartsWith("JAVAW.EXE-", StringComparison.OrdinalIgnoreCase)) &&
                                (isDeleteOrRename || (reasonFlags & USN_REASON_BASIC_INFO_CHANGE) != 0) &&
                                tamperedJavaPfEvents.Count < 10)
                            {
                                string opLabel = (reasonFlags & USN_REASON_FILE_DELETE) != 0 ? "Deleted"
                                    : (reasonFlags & USN_REASON_RENAME_OLD_NAME) != 0 ? "Renamed"
                                    : "AttrChanged";
                                string pfEntry = $"{name} [{opLabel} @ {ForensicTimeFormatter.FormatIstDateTime(tsUtc)}]";
                                if (!tamperedJavaPfEvents.Contains(pfEntry))
                                    tamperedJavaPfEvents.Add(pfEntry);
                            }

                            // Fast-skip BASIC_INFO_CHANGE noise on non-.pf records and DATA_OVERWRITE-only noise on non-monitored files
                            bool onlyBasicInfoChange = (reasonFlags & ~USN_REASON_BASIC_INFO_CHANGE) == 0;
                            bool onlyOverwrite = (reasonFlags & ~USN_REASON_DATA_OVERWRITE) == 0;
                            if (onlyBasicInfoChange || (onlyOverwrite && !isMonitoredExt && !isLogExt))
                            {
                                offset += (int)((recLen + 7) & ~7u);
                                continue;
                            }

                            // Track FRN secure-wipe state (DATA_OVERWRITE + TRUNCATION/RENAME -> FILE_DELETE) strictly on cheat-relevant extensions
                            if (!IsBenignSystemRotationOrIrrelevant(name) && tsUtc >= cheatCutoffUtc)
                            {
                                (ulong FrnLow, ulong FrnHigh) frnKey = majorVer == 3
                                    ? (BitConverter.ToUInt64(managed, offset + 8), BitConverter.ToUInt64(managed, offset + 16))
                                    : (BitConverter.ToUInt64(managed, offset + 8), 0UL);
                                frnPriorReasons.TryGetValue(frnKey, out uint priorMask);
                                if ((reasonFlags & USN_REASON_FILE_DELETE) != 0 && IsSecureWipeSequence(priorMask, reasonFlags))
                                {
                                    (ulong Low, ulong High) wipeParentKey = majorVer == 3
                                        ? (BitConverter.ToUInt64(managed, offset + 24), BitConverter.ToUInt64(managed, offset + 32))
                                        : (BitConverter.ToUInt64(managed, offset + 16), 0UL);
                                    string wipeParentPath = ResolveParentDirectoryPath(hVol, majorVer == 3, wipeParentKey, parentPathCache, pathBuf);
                                    string wipeFullPath = string.IsNullOrEmpty(wipeParentPath) ? name : $"{wipeParentPath}\\{name}";
                                    if (!IsBenignSystemRotationOrIrrelevant(name, wipeFullPath) && secureWipeEvents.Count < 12)
                                    {
                                        string wipeNote = $"{wipeFullPath} [OVERWRITE+TRUNC/RENAME->DELETE @ {ForensicTimeFormatter.FormatIstDateTime(tsUtc)}]";
                                        if (!secureWipeEvents.Contains(wipeNote))
                                            secureWipeEvents.Add(wipeNote);
                                    }
                                    frnPriorReasons.Remove(frnKey);
                                }
                                else if (frnPriorReasons.Count < 16_384 &&
                                         (reasonFlags & (USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_TRUNCATION | USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME)) != 0)
                                {
                                    frnPriorReasons[frnKey] = priorMask | reasonFlags;
                                }
                            }
                            if (onlyOverwrite)
                            {
                                offset += (int)((recLen + 7) & ~7u);
                                continue;
                            }

                            if (tsUtc >= cheatCutoffUtc)
                            {
                                bool isArchiveScriptOrTemp = isMonitoredExt || isLogExt ||
                                    name.EndsWith(".hta", StringComparison.OrdinalIgnoreCase) ||
                                    name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) ||
                                    name.EndsWith(".rar", StringComparison.OrdinalIgnoreCase) ||
                                    name.EndsWith(".7z", StringComparison.OrdinalIgnoreCase) ||
                                    name.EndsWith(".cfg", StringComparison.OrdinalIgnoreCase) ||
                                    name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase) ||
                                    name.EndsWith(".dat", StringComparison.OrdinalIgnoreCase) ||
                                    !name.Contains('.');

                                if (isArchiveScriptOrTemp)
                                {
                                    string tag = (reasonFlags & USN_REASON_FILE_DELETE) != 0 ? "Deleted"
                                        : (reasonFlags & USN_REASON_RENAME_OLD_NAME) != 0 ? "RenamedFrom"
                                        : (reasonFlags & USN_REASON_RENAME_NEW_NAME) != 0 ? "RenamedTo"
                                        : (reasonFlags & USN_REASON_DATA_TRUNCATION) != 0 ? "Truncated"
                                        : (reasonFlags & USN_REASON_DATA_OVERWRITE) != 0 ? "Overwritten"
                                        : (reasonFlags & USN_REASON_STREAM_CHANGE) != 0 ? "ADS"
                                        : (reasonFlags & USN_REASON_HARD_LINK_CHANGE) != 0 ? "HardLink"
                                        : (reasonFlags & USN_REASON_FILE_CREATE) != 0 ? "Created"
                                        : "Meta/Time";

                                    var sig = CheatDetectionDatabase.MatchFileName(name);
                                    if (sig != null)
                                    {
                                        if (latestCheatEventUtc == null || tsUtc > latestCheatEventUtc)
                                            latestCheatEventUtc = tsUtc;
                                        string entry = $"{name} ({sig.Name} [{tag}])";
                                        if (matchedDeletedCheats.Count < 12 && !matchedDeletedCheats.Contains(entry))
                                        {
                                            matchedDeletedCheats.Add(entry);
                                            matchedRawFileNames.Add(name);
                                            matchedCheatUsnEvents.Add(new UsnDeletedFileEvent
                                            {
                                                FullPath = name,
                                                FileName = name,
                                                ActionTag = tag,
                                                TimestampUtc = tsUtc
                                            });
                                        }
                                    }
                                    else if (tsUtc >= scopedCutoffUtc &&
                                             (isMonitoredExt || isLogExt) &&
                                             (isDeleteOrRename || (isLogExt && (reasonFlags & USN_REASON_DATA_TRUNCATION) != 0)) &&
                                             !name.Contains("MinecraftSsForensics", StringComparison.OrdinalIgnoreCase) &&
                                             !name.StartsWith("jna", StringComparison.OrdinalIgnoreCase) &&
                                             !name.StartsWith("lwjgl", StringComparison.OrdinalIgnoreCase))
                                    {
                                        // Resolve parent FRN read-only (cached) to catch renamed/randomized self-destruct files
                                        (ulong Low, ulong High) parentKey = majorVer == 3
                                            ? (BitConverter.ToUInt64(managed, offset + 24), BitConverter.ToUInt64(managed, offset + 32))
                                            : (BitConverter.ToUInt64(managed, offset + 16), 0UL);
                                        string parentPath = ResolveParentDirectoryPath(hVol, majorVer == 3, parentKey, parentPathCache, pathBuf);
                                        if (IsForensicallySensitiveDirectory(parentPath))
                                        {
                                            // Ignore routine launcher log rotation (e.g., OneClient hotwire\logs\previous.log, last-close.log, latest.log rename)
                                            bool isRoutineLogRotation =
                                                (parentPath.Contains(@"\hotwire\logs", StringComparison.OrdinalIgnoreCase) && isLogExt) ||
                                                (parentPath.EndsWith(@"\logs", StringComparison.OrdinalIgnoreCase) &&
                                                 (name.Equals("previous.log", StringComparison.OrdinalIgnoreCase) ||
                                                  name.Equals("last-close.log", StringComparison.OrdinalIgnoreCase) ||
                                                  (name.Equals("latest.log", StringComparison.OrdinalIgnoreCase) && tag == "RenamedFrom")));
                                            if (isRoutineLogRotation)
                                            {
                                                // Skip routine launcher log rotation without breaking USN offset advancement
                                            }
                                            else
                                            {
                                                string scopedEntry = $"{parentPath}\\{name} [{tag} @ {ForensicTimeFormatter.FormatIstDateTime(tsUtc)}]";
                                                bool isPriorityMcPath =
                                                    parentPath.Contains(@"\mods", StringComparison.OrdinalIgnoreCase) ||
                                                    parentPath.Contains(@"\.minecraft", StringComparison.OrdinalIgnoreCase) ||
                                                    parentPath.Contains(@"\.sklauncher", StringComparison.OrdinalIgnoreCase) ||
                                                    parentPath.Contains(@"\oneclient", StringComparison.OrdinalIgnoreCase) ||
                                                    parentPath.Contains(@"\clusters\", StringComparison.OrdinalIgnoreCase) ||
                                                    parentPath.Contains(@"\instances\", StringComparison.OrdinalIgnoreCase);

                                                if (isPriorityMcPath && (name.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) ||
                                                                         name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
                                                                         name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                                                                         isLogExt))
                                                {
                                                    if (!priorityModsEvents.Contains(scopedEntry))
                                                    {
                                                        if (priorityModsEvents.Count >= 15) priorityModsEvents.RemoveAt(0);
                                                        priorityModsEvents.Add(scopedEntry);
                                                        if (structuredPriorityEvents.Count >= 30) structuredPriorityEvents.RemoveAt(0);
                                                        structuredPriorityEvents.Add(new UsnDeletedFileEvent
                                                        {
                                                            FullPath = $"{parentPath}\\{name}",
                                                            FileName = name,
                                                            ActionTag = tag,
                                                            TimestampUtc = tsUtc
                                                        });
                                                        if (latestScopedEventUtc == null || tsUtc > latestScopedEventUtc)
                                                            latestScopedEventUtc = tsUtc;
                                                    }
                                                }
                                                else if (!scopedFolderEvents.Contains(scopedEntry))
                                                {
                                                    // Sliding ring buffer keeps NEWEST 20 events instead of oldest 15!
                                                    if (scopedFolderEvents.Count >= 20) scopedFolderEvents.RemoveAt(0);
                                                    scopedFolderEvents.Add(scopedEntry);
                                                    if (structuredScopedEvents.Count >= 40) structuredScopedEvents.RemoveAt(0);
                                                    structuredScopedEvents.Add(new UsnDeletedFileEvent
                                                    {
                                                        FullPath = $"{parentPath}\\{name}",
                                                        FileName = name,
                                                        ActionTag = tag,
                                                        TimestampUtc = tsUtc
                                                    });
                                                    if (latestScopedEventUtc == null || tsUtc > latestScopedEventUtc)
                                                        latestScopedEventUtc = tsUtc;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    offset += (int)((recLen + 7) & ~7u);
                }

                if (nextUsn <= readParams.StartUsn || nextUsn >= journal.NextUsn)
                {
                    reachedJournalEnd = true;
                    break;
                }
                readParams.StartUsn = nextUsn;
            }

            if (isPrimarySystemVolume &&
                earliestTimestampSeen.HasValue &&
                earliestTimestampSeen.Value > approxBootUtc.AddMinutes(5) &&
                journal.NextUsn - journal.FirstUsn < 1024 * 1024)
            {
                records.Add(new HistoricalArtifactRecord
                {
                    Source = "UsnJournal",
                    Path = sysDrive,
                    Timestamp = earliestTimestampSeen,
                    Description = $"NTFS USN Journal on {sysDrive} starts post-boot at {ForensicTimeFormatter.FormatIstDateTime(earliestTimestampSeen.Value)} (<1 MB active span); possible recent journal deletion/recreation.",
                    IsDeletedIndicator = true
                });
            }

            if (secureWipeEvents.Count > 0)
            {
                records.Add(new HistoricalArtifactRecord
                {
                    Source = "UsnJournal",
                    Path = sysDrive,
                    Timestamp = latestRecordSeenUtc ?? DateTime.UtcNow,
                    Description = $"USN Journal on {sysDrive} detected secure-wipe deletion sequence (DATA_OVERWRITE + TRUNCATION/RENAME -> FILE_DELETE on same FRN): {string.Join("; ", secureWipeEvents)}.",
                    IsDeletedIndicator = true
                });
            }

            if (tamperedJavaPfEvents.Count > 0)
            {
                records.Add(new HistoricalArtifactRecord
                {
                    Source = "UsnJournal",
                    Path = sysDrive,
                    Timestamp = latestRecordSeenUtc ?? DateTime.UtcNow,
                    Description = $"USN Journal on {sysDrive} recorded post-boot JAVA/JAVAW Prefetch tamper event(s): {string.Join("; ", tamperedJavaPfEvents)}.",
                    IsDeletedIndicator = true
                });
            }

            if (priorityModsEvents.Count > 0 || scopedFolderEvents.Count > 0)
            {
                var combined = priorityModsEvents.AsEnumerable().Reverse()
                    .Concat(scopedFolderEvents.AsEnumerable().Reverse())
                    .Take(12)
                    .ToList();
                DateTime eventTime = latestScopedEventUtc ?? DateTime.UtcNow;
                string covNote = reachedJournalEnd
                    ? "reached NextUsn"
                    : $"partial up to {(latestRecordSeenUtc.HasValue ? ForensicTimeFormatter.FormatIstDateTime(latestRecordSeenUtc.Value) : "unknown")}";
                records.Add(new HistoricalArtifactRecord
                {
                    Source = "UsnJournal",
                    Path = sysDrive,
                    Timestamp = eventTime,
                    Description = $"USN Journal on {sysDrive} ({covNote}) recorded recent (<=48h) file deletion/rename/truncation inside Minecraft/Temp/Downloads folders: {string.Join("; ", combined)}.",
                    IsDeletedIndicator = true,
                    UsnEvents = structuredPriorityEvents.Concat(structuredScopedEvents).ToList()
                });
            }

            if (matchedDeletedCheats.Count > 0)
            {
                DateTime eventTime = latestCheatEventUtc ?? DateTime.UtcNow;
                records.Add(new HistoricalArtifactRecord
                {
                    Source = "UsnJournal",
                    Path = $"{sysDrive}\\ ({string.Join(", ", matchedRawFileNames.Take(4))})",
                    Timestamp = eventTime,
                    Description = $"USN Journal on {sysDrive} recorded deletion/rename/overwrite events within last 10 days (latest {ForensicTimeFormatter.FormatIstDateTime(eventTime)}) matching known cheats: {string.Join(", ", matchedDeletedCheats)}.",
                    IsDeletedIndicator = true,
                    UsnEvents = matchedCheatUsnEvents
                });
            }
            else if (relevantDeleteBurst >= 20)
            {
                DateTime burstTime = latestBurstEventUtc ?? DateTime.UtcNow;
                records.Add(new HistoricalArtifactRecord
                {
                    Source = "UsnJournal",
                    Path = sysDrive,
                    Timestamp = burstTime,
                    Description = $"USN Journal recorded {relevantDeleteBurst} recent .pf/.jar/.exe/.dll/script deletions in the last 45 minutes (latest {ForensicTimeFormatter.FormatIstDateTime(burstTime)}).",
                    IsDeletedIndicator = true
                });
            }

            if (!reachedJournalEnd && isPrimarySystemVolume)
            {
                records.Add(new HistoricalArtifactRecord
                {
                    Source = "UsnJournal",
                    Path = sysDrive,
                    LimitationNote = $"USN Journal read on {sysDrive} stopped at {sw.ElapsedMilliseconds} ms (latest record seen: {(latestRecordSeenUtc.HasValue ? ForensicTimeFormatter.FormatIstDateTime(latestRecordSeenUtc.Value) : "unknown")}) before reaching NextUsn; newest records may be partial."
                });
            }
        }
        catch { }
        finally
        {
            Marshal.FreeHGlobal(queryPtr);
            Marshal.FreeHGlobal(readInPtr);
            Marshal.FreeHGlobal(outBufPtr);
            CloseHandle(hVol);
        }
    }

    private static string ResolveParentDirectoryPath(
        IntPtr hVol,
        bool isExtendedId,
        (ulong Low, ulong High) id,
        Dictionary<(ulong Low, ulong High), string> cache,
        char[] pathBuf)
    {
        if (id.Low == 0 && id.High == 0) return string.Empty;
        if (cache.TryGetValue(id, out string? cached)) return cached;
        if (cache.Count >= 512) return string.Empty;

        string resolved = string.Empty;
        try
        {
            var desc = new FILE_ID_DESCRIPTOR
            {
                dwSize = (uint)Marshal.SizeOf<FILE_ID_DESCRIPTOR>(),
                Type = isExtendedId ? 2 : 0,
                FileIdLow = id.Low,
                FileIdHigh = isExtendedId ? id.High : 0
            };
            IntPtr hDir = OpenFileById(hVol, ref desc, 0x0080 /* FILE_READ_ATTRIBUTES */, 7 /* RW|D */, IntPtr.Zero, 0x02000000 /* FILE_FLAG_BACKUP_SEMANTICS */);
            if (hDir != IntPtr.Zero && hDir != new IntPtr(-1))
            {
                try
                {
                    uint len = GetFinalPathNameByHandleW(hDir, pathBuf, (uint)pathBuf.Length, 0);
                    if (len > 0 && len < pathBuf.Length)
                    {
                        resolved = new string(pathBuf, 0, (int)len);
                        if (resolved.StartsWith(@"\\?\", StringComparison.Ordinal))
                            resolved = resolved[4..];
                    }
                }
                finally
                {
                    CloseHandle(hDir);
                }
            }
        }
        catch { }

        cache[id] = resolved;
        return resolved;
    }

    public static bool IsForensicallySensitiveDirectory(string dirPath)
    {
        if (string.IsNullOrWhiteSpace(dirPath)) return false;
        string lower = dirPath.ToLowerInvariant();
        if (lower.Contains(@"\.fabric\processedmods") || lower.Contains(@"\.fabric\remappedjars") ||
            lower.Contains(@"\minecraftssforensics") || lower.Contains(@"\node_modules\") ||
            lower.Contains(@"\obj\") || lower.Contains(@"\bin\release"))
            return false;

        return lower.Contains(@"\.minecraft") ||
               lower.Contains(@"\.sklauncher") ||
               lower.Contains(@"\mods") ||
               lower.Contains(@"\appdata\local\temp") ||
               lower.Contains(@"\downloads");
    }

    private static void ScanHotspotPerfData(List<HistoricalArtifactRecord> records)
    {
        try
        {
            string tempDir = Path.GetTempPath();
            string hsDir = Path.Combine(tempDir, $"hsperfdata_{Environment.UserName}");
            if (!Directory.Exists(hsDir)) return;

            foreach (string file in Directory.GetFiles(hsDir))
            {
                try
                {
                    var fi = new FileInfo(file);
                    if (fi.Length == 0 || fi.Length > 2 * 1024 * 1024) continue;
                    using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    byte[] data = new byte[fi.Length];
                    int read = fs.Read(data, 0, data.Length);
                    if (read <= 0) continue;

                    string rawText = Encoding.ASCII.GetString(data, 0, read);
                    string? hit = CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(rawText);
                    bool hasSuspiciousTempAgent = rawText.Contains("-javaagent:", StringComparison.OrdinalIgnoreCase) &&
                                                  (rawText.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) || rawText.Contains("attach", StringComparison.OrdinalIgnoreCase));

                    if (hit != null || hasSuspiciousTempAgent)
                    {
                        records.Add(new HistoricalArtifactRecord
                        {
                            Source = "HotSpotPerfData",
                            Path = file,
                            Timestamp = fi.LastWriteTimeUtc,
                            Description = hit != null
                                ? $"HotSpot PerfData JVM snapshot references indicator '{hit}'"
                                : "HotSpot PerfData JVM snapshot references temporary -javaagent or attach listener",
                            IsDeletedIndicator = false
                        });
                    }
                }
                catch { }
            }
        }
        catch { }
    }
}
