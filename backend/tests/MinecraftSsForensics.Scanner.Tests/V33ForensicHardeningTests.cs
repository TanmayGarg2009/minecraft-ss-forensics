using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using MinecraftSsForensics.Scanner.Collectors;
using MinecraftSsForensics.Scanner.Correlation;
using MinecraftSsForensics.Scanner.Engine;
using MinecraftSsForensics.Scanner.LogsAndHistory;
using MinecraftSsForensics.Scanner.Models;
using MinecraftSsForensics.Scanner.Process;
using Xunit;

namespace MinecraftSsForensics.Scanner.Tests;

public class V33ForensicHardeningTests
{
    [Fact]
    public void CorrelateEmbeddedModToLoadedTempDlls_RespectsModrinthAndSignatureWhitelist()
    {
        string jarPath = @"C:\Users\Player\AppData\Roaming\.minecraft\mods\custom-loader.jar";
        string dllPath = @"C:\Users\Player\AppData\Local\Temp\customlib123456.dll";

        StandaloneReport BuildReport(bool modVerified, bool dllSigned, string modFileName, string embeddedDllName, string loadedDllPath)
        {
            string fullJar = jarPath.Replace("custom-loader.jar", modFileName);
            return new StandaloneReport
            {
                ModInventory = new List<DiscoveredModItem>
                {
                    new()
                    {
                        FileName = modFileName,
                        FullPath = fullJar,
                        ModId = Path.GetFileNameWithoutExtension(modFileName),
                        Name = Path.GetFileNameWithoutExtension(modFileName),
                        Verified = modVerified
                    }
                },
                RunningProcesses = new List<ProcessTelemetryItem>
                {
                    new()
                    {
                        ProcessId = 4444,
                        ProcessName = "javaw"
                    }
                },
                LoadedModules = new List<LoadedModuleItem>
                {
                    new()
                    {
                        ProcessId = 4444,
                        ModuleName = Path.GetFileName(loadedDllPath),
                        ModulePath = loadedDllPath,
                        IsSigned = dllSigned,
                        IsTrustedSignature = dllSigned,
                        IsRecognizedJavaNativeLibrary = false
                    }
                },
                Findings = new List<FindingRecord>
                {
                    new()
                    {
                        RuleId = "MOD-EMBEDDED-EXECUTABLE",
                        FilePath = fullJar,
                        Interpretation = $"Mod archive '{modFileName}' embeds Windows executable/script files: natives/{embeddedDllName}."
                    },
                    new()
                    {
                        RuleId = "PROC-SUSP-TEMP-MODULE",
                        FilePath = loadedDllPath,
                        ProcessId = 4444,
                        ProcessName = "javaw"
                    }
                }
            };
        }

        // Unverified JAR + unsigned temp DLL -> MUST escalate behaviorally
        var unverifiedReport = BuildReport(modVerified: false, dllSigned: false, "custom-loader.jar", "customlib.dll", dllPath);
        StandaloneScannerEngine.CorrelateEmbeddedModToLoadedTempDlls(unverifiedReport);
        var escalated = Assert.Single(unverifiedReport.Findings, f => f.RuleId == "PROC-ACTIVE-EMBEDDED-DLL-INJECTION");
        Assert.Equal(Severity.Critical, escalated.Severity);
        Assert.Equal(FindingCategoryMapper.ActiveInjection, FindingCategoryMapper.Classify(escalated));

        // Modrinth/CurseForge hash-verified JAR -> MUST NOT escalate
        var verifiedReport = BuildReport(modVerified: true, dllSigned: false, "custom-loader.jar", "customlib.dll", dllPath);
        StandaloneScannerEngine.CorrelateEmbeddedModToLoadedTempDlls(verifiedReport);
        Assert.DoesNotContain(verifiedReport.Findings, f => f.RuleId == "PROC-ACTIVE-EMBEDDED-DLL-INJECTION");

        // Signed temp DLL -> MUST NOT escalate
        var signedReport = BuildReport(modVerified: false, dllSigned: true, "custom-loader.jar", "customlib.dll", dllPath);
        StandaloneScannerEngine.CorrelateEmbeddedModToLoadedTempDlls(signedReport);
        Assert.DoesNotContain(signedReport.Findings, f => f.RuleId == "PROC-ACTIVE-EMBEDDED-DLL-INJECTION");

        // Known native wrapper (voicechat / opus / jna / lwjgl) -> MUST NOT escalate
        var opusReport = BuildReport(modVerified: false, dllSigned: false, "voicechat-fabric.jar", "opus.dll", @"C:\Users\Player\AppData\Local\Temp\opus1234.dll");
        StandaloneScannerEngine.CorrelateEmbeddedModToLoadedTempDlls(opusReport);
        Assert.DoesNotContain(opusReport.Findings, f => f.RuleId == "PROC-ACTIVE-EMBEDDED-DLL-INJECTION");
    }

    [Fact]
    public void EvaluateServiceRestart_RespectsFastStartupAndSecondaryServices()
    {
        var scanTime = DateTimeOffset.UtcNow;
        var bootTime = scanTime.AddHours(-6);
        var javawStart = scanTime.AddMinutes(-45);

        // Normal boot start
        Assert.Null(AntiForensicScanner.EvaluateServiceRestart("DPS", bootTime.AddMinutes(2), bootTime, javawStart, scanTime));

        // Old restart (before javaw and >30 min before scan) -> Fast Startup restraint
        Assert.Null(AntiForensicScanner.EvaluateServiceRestart("SysMain", scanTime.AddHours(-2), bootTime, javawStart, scanTime));

        // Core service restarted AFTER javaw started -> High Anti-Forensic Tampering
        var afterJavaw = AntiForensicScanner.EvaluateServiceRestart("DPS", javawStart.AddMinutes(5), bootTime, javawStart, scanTime);
        Assert.NotNull(afterJavaw);
        Assert.Equal("ANTIFORENSIC-SERVICE-RESTARTED", afterJavaw!.RuleId);
        Assert.Equal(Severity.High, afterJavaw.Severity);
        Assert.Equal(FindingCategoryMapper.AntiForensicTampering, FindingCategoryMapper.Classify(afterJavaw));

        // Core service restarted within 30 min of scan (even with game closed) -> High Anti-Forensic Tampering
        var recentCore = AntiForensicScanner.EvaluateServiceRestart("PcaSvc", scanTime.AddMinutes(-12), bootTime, null, scanTime);
        Assert.NotNull(recentCore);
        Assert.Equal(Severity.High, recentCore!.Severity);

        // Secondary services (DiagTrack / DusmSvc) -> Low / Informational / Needs Review
        var diagRestart = AntiForensicScanner.EvaluateServiceRestart("DiagTrack", scanTime.AddMinutes(-5), bootTime, javawStart, scanTime);
        Assert.NotNull(diagRestart);
        Assert.Equal(Severity.Low, diagRestart!.Severity);
        Assert.Equal(FindingCategoryMapper.SuspiciousNeedsReview, FindingCategoryMapper.Classify(diagRestart));

        var dusmRestart = AntiForensicScanner.EvaluateServiceRestart("DusmSvc", scanTime.AddMinutes(-5), bootTime, javawStart, scanTime);
        Assert.NotNull(dusmRestart);
        Assert.Equal(Severity.Low, dusmRestart!.Severity);
    }

    [Fact]
    public void PrefetchParser_SccaV30_ReadsExecutionTimestampAtOffset0x80()
    {
        byte[] scca = new byte[256];
        BitConverter.GetBytes(30).CopyTo(scca, 0);          // SCCA version 30
        BitConverter.GetBytes(0x41434353u).CopyTo(scca, 4); // "SCCA"
        Encoding.Unicode.GetBytes("TESTTOOL.EXE").CopyTo(scca, 16);

        var expectedUtc = new DateTimeOffset(2026, 12, 18, 9, 30, 0, TimeSpan.Zero);
        BitConverter.GetBytes(expectedUtc.ToFileTime()).CopyTo(scca, 128); // offset 0x80
        BitConverter.GetBytes(7).CopyTo(scca, 208);                        // run count 0xD0

        var res = PrefetchParser.ParsePrefetchBytes(scca);
        Assert.True(res.Success);
        Assert.Equal(30, res.SccaVersion);
        Assert.Equal(7, res.RunCount);
        Assert.Equal("TESTTOOL.EXE", res.ExecutableName);
        Assert.Single(res.ExecutionTimestamps);
        Assert.Equal(expectedUtc, res.ExecutionTimestamps[0].ToUniversalTime());
    }

    [Fact]
    public void UsnJournal_SensitiveDirectoryFilter_IncludesGamePathsAndSkipsCaches()
    {
        Assert.True(HistoricalEvidenceScanner.IsForensicallySensitiveDirectory(@"C:\Users\P\AppData\Roaming\.minecraft\mods"));
        Assert.True(HistoricalEvidenceScanner.IsForensicallySensitiveDirectory(@"C:\Users\P\AppData\Roaming\.sklauncher\instances\fabric-1-21\logs"));
        Assert.True(HistoricalEvidenceScanner.IsForensicallySensitiveDirectory(@"C:\Users\P\AppData\Local\Temp"));
        Assert.True(HistoricalEvidenceScanner.IsForensicallySensitiveDirectory(@"C:\Users\P\Downloads"));

        Assert.False(HistoricalEvidenceScanner.IsForensicallySensitiveDirectory(@"C:\Users\P\AppData\Roaming\.minecraft\.fabric\processedMods"));
        Assert.False(HistoricalEvidenceScanner.IsForensicallySensitiveDirectory(@"C:\Users\P\repo\node_modules\pkg"));
        Assert.False(HistoricalEvidenceScanner.IsForensicallySensitiveDirectory(@"C:\Windows\System32"));
    }

    [Fact]
    public void FileDiscoveryScanner_RecycleBin_IgnoresNestedSubdirFakeIndexFiles()
    {
        string tempBin = Path.Combine(Path.GetTempPath(), $"rb_test_{Guid.NewGuid():N}");
        try
        {
            string sidDir = Path.Combine(tempBin, "S-1-5-21-1001");
            string nestedDir = Path.Combine(sidDir, "$RABCDEF");
            Directory.CreateDirectory(nestedDir);

            // Create a fake $I file nested inside a deleted folder; must NOT be traversed/reported.
            string fakePath = @"C:\Users\P\Downloads\doomsday.jar";
            byte[] payload = BuildRecycleBinV2Index(fakePath);
            File.WriteAllBytes(Path.Combine(nestedDir, "$INESTED.jar"), payload);

            var scanner = new FileDiscoveryScanner();
            var items = new List<DiscoveredFileItem>();
            var findings = new List<FindingRecord>();
            scanner.ScanRecycleBinDirectory(tempBin, items, findings, "C:");

            Assert.Empty(findings);
        }
        finally
        {
            if (Directory.Exists(tempBin)) Directory.Delete(tempBin, recursive: true);
        }
    }

    [Fact]
    public void FindingCategoryMapper_FormatsFourCategoriesAndSessionRelativeOffset()
    {
        Assert.Equal(FindingCategoryMapper.ActiveInjection, FindingCategoryMapper.Classify(new FindingRecord { RuleId = "PROC-MANUAL-MAPPED-PE" }));
        Assert.Equal(FindingCategoryMapper.ConfirmedCheat, FindingCategoryMapper.Classify(new FindingRecord { RuleId = "CHEAT-LOGGZ-HISTORY" }));
        Assert.Equal(FindingCategoryMapper.AntiForensicTampering, FindingCategoryMapper.Classify(new FindingRecord { RuleId = "ANTIFORENSIC-EVENTLOG-CLEARED" }));
        Assert.Equal(FindingCategoryMapper.SuspiciousNeedsReview, FindingCategoryMapper.Classify(new FindingRecord { RuleId = "PROC-SUSP-TEMP-MODULE" }));

        var javawStart = new DateTimeOffset(2026, 12, 19, 8, 0, 0, TimeSpan.Zero);
        var eventAfter = javawStart.AddMinutes(4).AddSeconds(12);
        Assert.Equal("+4m 12s vs javaw", FindingCategoryMapper.FormatSessionRelativeOffset(eventAfter, javawStart, javawStart.AddMinutes(10)));
        Assert.Equal(FindingCategoryMapper.ActiveInjection, FindingCategoryMapper.Classify(new FindingRecord { RuleId = "PROC-EXTERNAL-PROCESS-HANDLE", Severity = Severity.High }));
        Assert.Equal(FindingCategoryMapper.AntiForensicTampering, FindingCategoryMapper.Classify(new FindingRecord { RuleId = "EXEC-SESSION-SELF-DESTRUCT" }));
        Assert.Equal(FindingCategoryMapper.ConfirmedCheat, FindingCategoryMapper.Classify(new FindingRecord { RuleId = "MOD-ACTIVE-XRAY-RESOURCEPACK" }));
    }

    [Fact]
    public void StaticBytecodeAnalyzer_DetectsInvisibleClassesAndBehavioralCombatObfuscation()
    {
        var result = new MinecraftSsForensics.Scanner.Archive.BytecodeAnalysisResult
        {
            TotalClassesAnalyzed = 10,
            InvisibleClassCount = 3,
            HasUnsafeMemoryAccess = true,
            CombatMixinTargetHits = new List<string> { "getBoundingBox", "PlayerMoveC2SPacket" }
        };
        MinecraftSsForensics.Scanner.Archive.StaticBytecodeAnalyzer.FinalizeObfuscationAndSecuritySummary(result);

        Assert.Contains(result.SecurityFlags, f => f.Contains("Invisible/zero-width Unicode", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.SecurityFlags, f => f.Contains("Behavioral combat/evasion + obfuscation", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void IsSessionDeletedStagingExecutable_FlagsDeletedSessionExeAndIgnoresInstallers()
    {
        var now = DateTimeOffset.UtcNow;
        var report = new StandaloneReport
        {
            ScanStartedAt = now,
            RunningProcesses = new List<ProcessTelemetryItem>
            {
                new() { ProcessId = 1234, ProcessName = "javaw", StartTime = now.AddMinutes(-20) }
            }
        };

        string missingGhost = @"C:\Users\P\Downloads\renamed_loader_9x.exe";
        Assert.True(StandaloneScannerEngine.IsSessionDeletedStagingExecutable(missingGhost, now.AddMinutes(-10), report));
        Assert.False(StandaloneScannerEngine.IsSessionDeletedStagingExecutable(missingGhost, now.AddHours(-5), report));
        Assert.False(StandaloneScannerEngine.IsSessionDeletedStagingExecutable(@"C:\Users\P\Downloads\ChromeSetup.exe", now.AddMinutes(-5), report));
    }

    [Fact]
    public void InspectActiveResourcePacksFromOptions_DetectsTransparentTerrainStubPack()
    {
        string tempGame = Path.Combine(Path.GetTempPath(), $"mc_opt_{Guid.NewGuid():N}");
        try
        {
            string packsDir = Path.Combine(tempGame, "resourcepacks");
            Directory.CreateDirectory(packsDir);
            File.WriteAllText(Path.Combine(tempGame, "options.txt"), "fov:1.0\nresourcePacks:[\"vanilla\",\"file/clean-looking.zip\"]\n");

            string zipPath = Path.Combine(packsDir, "clean-looking.zip");
            using (var zip = System.IO.Compression.ZipFile.Open(zipPath, System.IO.Compression.ZipArchiveMode.Create))
            {
                foreach (string entryName in new[] { "assets/minecraft/textures/block/stone.png", "assets/minecraft/textures/block/deepslate.png" })
                {
                    var e = zip.CreateEntry(entryName);
                    using var s = e.Open();
                    s.Write(new byte[64], 0, 64);
                }
            }

            var inst = new DiscoveredInstallation { InstanceId = "test-inst", Name = "Test Profile", GameDirectory = tempGame };
            var report = new StandaloneReport();
            StandaloneScannerEngine.InspectActiveResourcePacksFromOptions(inst, report);

            var hit = Assert.Single(report.Findings, f => f.RuleId == "MOD-ACTIVE-XRAY-RESOURCEPACK");
            Assert.Equal(Severity.High, hit.Severity);
        }
        finally
        {
            if (Directory.Exists(tempGame)) Directory.Delete(tempGame, recursive: true);
        }
    }

    [Fact]
    public void FileDiscoveryScanner_DetectsCompiledAutoHotkeyExecutableMarker()
    {
        string tmpAhk = Path.Combine(Path.GetTempPath(), $"ahk_test_{Guid.NewGuid():N}.exe");
        string tmpClean = Path.Combine(Path.GetTempPath(), $"clean_test_{Guid.NewGuid():N}.exe");
        try
        {
            byte[] ahkPayload = new byte[2048];
            Encoding.ASCII.GetBytes(">AUTOHOTKEY SCRIPT<").CopyTo(ahkPayload, 1024);
            File.WriteAllBytes(tmpAhk, ahkPayload);
            File.WriteAllBytes(tmpClean, new byte[2048]);

            Assert.True(FileDiscoveryScanner.IsCompiledAutoHotkeyExecutable(tmpAhk));
            Assert.False(FileDiscoveryScanner.IsCompiledAutoHotkeyExecutable(tmpClean));
        }
        finally
        {
            if (File.Exists(tmpAhk)) File.Delete(tmpAhk);
            if (File.Exists(tmpClean)) File.Delete(tmpClean);
        }
    }

    [Fact]
    public void HistoricalEvidenceScanner_FlagsDeletedModJarAndTempDllButSkipsBenignNatives()
    {
        Assert.True(HistoricalEvidenceScanner.IsCandidateDeletedModOrTempDll(@"C:\Users\P\AppData\Roaming\.sklauncher\instances\fabric-1-21-11\mods\1.jar"));
        Assert.True(HistoricalEvidenceScanner.IsCandidateDeletedModOrTempDll(@"C:\Users\P\AppData\Local\Temp\sub\custom_native1234.dll"));
        Assert.True(HistoricalEvidenceScanner.IsCandidateDeletedModOrTempDll(@"C:\Users\P\AppData\Local\Temp\jvmtp-abc123.dll"));

        Assert.False(HistoricalEvidenceScanner.IsCandidateDeletedModOrTempDll(@"C:\Users\P\AppData\Local\Temp\lwjgl_opengl.dll"));
        Assert.False(HistoricalEvidenceScanner.IsCandidateDeletedModOrTempDll(@"C:\Users\P\AppData\Local\Temp\jna123456.dll"));
        Assert.False(HistoricalEvidenceScanner.IsCandidateDeletedModOrTempDll(@"C:\Users\P\AppData\Local\Temp\opus4j.dll"));
        Assert.False(HistoricalEvidenceScanner.IsCandidateDeletedModOrTempDll(@"C:\Users\P\AppData\Local\Temp\sqlite-3.45.dll"));
        Assert.False(HistoricalEvidenceScanner.IsCandidateDeletedModOrTempDll(@"C:\Users\P\AppData\Roaming\.minecraft\.fabric\processedMods\foo.jar"));
        Assert.False(HistoricalEvidenceScanner.IsCandidateDeletedModOrTempDll(@"C:\Windows\System32\kernel32.dll"));

        // Verify EXEC-PREFETCH-DELETED-TARGET maps to Anti-Forensic Tampering
        Assert.Equal(
            FindingCategoryMapper.AntiForensicTampering,
            FindingCategoryMapper.Classify(new FindingRecord { RuleId = "EXEC-PREFETCH-DELETED-TARGET", Severity = Severity.High }));
    }

    [Fact]
    public void HistoricalEvidenceScanner_ResolvesPrefetchVolumeSerialPathsOnWindows()
    {
        if (!OperatingSystem.IsWindows()) return;
        string sysRoot = Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\";
        if (GetVolumeInformationW(sysRoot, null, 0, out uint serial, out _, out _, null, 0))
        {
            string raw = $@"\VOLUME{{01dd6bdc7087dc80-{serial:x8}}}\Windows\System32\cmd.exe";
            string resolved = HistoricalEvidenceScanner.ResolveDevicePath(raw);
            Assert.Equal(Path.Combine(sysRoot, @"Windows\System32\cmd.exe"), resolved);
        }
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern bool GetVolumeInformationW(
        string lpRootPathName,
        StringBuilder? lpVolumeNameBuffer,
        uint nVolumeNameSize,
        out uint lpVolumeSerialNumber,
        out uint lpMaximumComponentLength,
        out uint lpFileSystemFlags,
        StringBuilder? lpFileSystemNameBuffer,
        uint nFileSystemNameSize);

    private static byte[] BuildRecycleBinV2Index(string originalPath)
    {
        byte[] pathBytes = Encoding.Unicode.GetBytes(originalPath + "\0");
        byte[] buf = new byte[28 + pathBytes.Length];
        BitConverter.GetBytes(2L).CopyTo(buf, 0);
        BitConverter.GetBytes(1024L).CopyTo(buf, 8);
        BitConverter.GetBytes(DateTimeOffset.UtcNow.ToFileTime()).CopyTo(buf, 16);
        BitConverter.GetBytes((originalPath.Length + 1)).CopyTo(buf, 24);
        Buffer.BlockCopy(pathBytes, 0, buf, 28, pathBytes.Length);
        return buf;
    }
}
