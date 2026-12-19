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

        // Verify EXEC-PREFETCH-DELETED-TARGET maps cleanly by severity (High -> Tampering, Medium/Low -> Needs Review)
        Assert.Equal(
            FindingCategoryMapper.AntiForensicTampering,
            FindingCategoryMapper.Classify(new FindingRecord { RuleId = "EXEC-PREFETCH-DELETED-TARGET", Severity = Severity.High }));
        Assert.Equal(
            FindingCategoryMapper.SuspiciousNeedsReview,
            FindingCategoryMapper.Classify(new FindingRecord { RuleId = "EXEC-PREFETCH-DELETED-TARGET", Severity = Severity.Medium }));
        Assert.Equal(
            FindingCategoryMapper.SuspiciousNeedsReview,
            FindingCategoryMapper.Classify(new FindingRecord { RuleId = "EXEC-PREFETCH-DELETED-TARGET", Severity = Severity.Low }));
    }

    [Fact]
    public void EvaluateAndEmitPrefetchDeletedTargets_SmartEscalationCoversIsolatedSiblingAndCorroboration()
    {
        var scanTime = DateTimeOffset.UtcNow;
        var javawStart = scanTime.AddMinutes(-30);
        string modsDir = @"C:\Users\Player\AppData\Roaming\.minecraft\mods";
        var jarsOverride = new Dictionary<string, IReadOnlyCollection<string>>(StringComparer.OrdinalIgnoreCase)
        {
            [modsDir] = new[] { "sodium-fabric-0.6.0+mc1.21.1.jar", "2.jar" }
        };

        // 1. Isolated deleted mods\*.jar -> Medium / Suspicious / Needs Review
        var isolatedReport = new StandaloneReport { ScanStartedAt = scanTime };
        var isolatedPf = new[]
        {
            new HistoricalArtifactRecord
            {
                Source = "Prefetch",
                Path = @"C:\Windows\Prefetch\JAVAW.EXE-11111111.pf",
                Timestamp = scanTime.AddHours(-5).UtcDateTime,
                ReferencedPaths = new List<string> { Path.Combine(modsDir, "mysterymod.jar") }
            }
        };
        StandaloneScannerEngine.EvaluateAndEmitPrefetchDeletedTargets(isolatedReport, isolatedPf, Array.Empty<UsnDeletedFileEvent>(), javawStart, jarsOverride);
        var isoFinding = Assert.Single(isolatedReport.Findings, f => f.RuleId == "EXEC-PREFETCH-DELETED-TARGET");
        Assert.Equal(Severity.Medium, isoFinding.Severity);
        Assert.Equal(FindingCategoryMapper.SuspiciousNeedsReview, FindingCategoryMapper.Classify(isoFinding));

        // 2. Mod update sibling (sodium 0.5.11 -> sodium 0.6.0) + unrelated Defender exclusion -> Low / Informational
        var siblingReport = new StandaloneReport
        {
            ScanStartedAt = scanTime,
            Findings = new List<FindingRecord>
            {
                new()
                {
                    RuleId = "ANTIFORENSIC-DEFENDER-EXCLUSION",
                    FilePath = @"C:\Users\Player\OneDrive\Documents\MinimizeToTray",
                    Interpretation = "Windows Defender path exclusions include: C:\\Users\\Player\\OneDrive\\Documents\\MinimizeToTray"
                }
            }
        };
        var siblingPf = new[]
        {
            new HistoricalArtifactRecord
            {
                Source = "Prefetch",
                Path = @"C:\Windows\Prefetch\JAVAW.EXE-22222222.pf",
                Timestamp = scanTime.AddDays(-2).UtcDateTime,
                ReferencedPaths = new List<string> { Path.Combine(modsDir, "sodium-fabric-0.5.11+mc1.21.jar") }
            }
        };
        StandaloneScannerEngine.EvaluateAndEmitPrefetchDeletedTargets(siblingReport, siblingPf, Array.Empty<UsnDeletedFileEvent>(), javawStart, jarsOverride);
        var sibFinding = Assert.Single(siblingReport.Findings, f => f.RuleId == "EXEC-PREFETCH-DELETED-TARGET");
        Assert.Equal(Severity.Low, sibFinding.Severity);
        Assert.Equal(FindingClassification.Informational, sibFinding.Classification);
        Assert.Equal(FindingCategoryMapper.SuspiciousNeedsReview, FindingCategoryMapper.Classify(sibFinding));

        // 3. Numeric jar "1.jar" must NOT be treated as an update of "2.jar"
        var numericReport = new StandaloneReport { ScanStartedAt = scanTime };
        var numericPf = new[]
        {
            new HistoricalArtifactRecord
            {
                Source = "Prefetch",
                Path = @"C:\Windows\Prefetch\JAVAW.EXE-33333333.pf",
                Timestamp = scanTime.AddHours(-6).UtcDateTime,
                ReferencedPaths = new List<string> { Path.Combine(modsDir, "1.jar") }
            }
        };
        StandaloneScannerEngine.EvaluateAndEmitPrefetchDeletedTargets(numericReport, numericPf, Array.Empty<UsnDeletedFileEvent>(), javawStart, jarsOverride);
        var numFinding = Assert.Single(numericReport.Findings, f => f.RuleId == "EXEC-PREFETCH-DELETED-TARGET");
        Assert.Equal(Severity.Medium, numFinding.Severity);

        // 4. Corroboration (a): USN delete within 60 min of scan -> High / Anti-Forensic Tampering
        var usnReport = new StandaloneReport { ScanStartedAt = scanTime };
        var usnEvents = new[]
        {
            new UsnDeletedFileEvent
            {
                FullPath = Path.Combine(modsDir, "1.jar"),
                FileName = "1.jar",
                ActionTag = "Deleted",
                TimestampUtc = scanTime.AddMinutes(-12).UtcDateTime
            }
        };
        StandaloneScannerEngine.EvaluateAndEmitPrefetchDeletedTargets(usnReport, numericPf, usnEvents, javawStart, jarsOverride);
        var usnFinding = Assert.Single(usnReport.Findings, f => f.RuleId == "EXEC-PREFETCH-DELETED-TARGET");
        Assert.Equal(Severity.High, usnFinding.Severity);
        Assert.Equal(FindingCategoryMapper.AntiForensicTampering, FindingCategoryMapper.Classify(usnFinding));

        // 5. Corroboration (b): paired unknown deleted Temp DLL in same Prefetch -> High / Anti-Forensic Tampering
        var pairedReport = new StandaloneReport { ScanStartedAt = scanTime };
        var pairedPf = new[]
        {
            new HistoricalArtifactRecord
            {
                Source = "Prefetch",
                Path = @"C:\Windows\Prefetch\JAVAW.EXE-44444444.pf",
                Timestamp = scanTime.AddHours(-3).UtcDateTime,
                ReferencedPaths = new List<string>
                {
                    Path.Combine(modsDir, "1.jar"),
                    @"C:\Users\Player\AppData\Local\Temp\custom_native.dll"
                }
            }
        };
        StandaloneScannerEngine.EvaluateAndEmitPrefetchDeletedTargets(pairedReport, pairedPf, Array.Empty<UsnDeletedFileEvent>(), javawStart, jarsOverride);
        Assert.Equal(2, pairedReport.Findings.Count(f => f.RuleId == "EXEC-PREFETCH-DELETED-TARGET"));
        Assert.All(pairedReport.Findings, f =>
        {
            Assert.Equal(Severity.High, f.Severity);
            Assert.Equal(FindingCategoryMapper.AntiForensicTampering, FindingCategoryMapper.Classify(f));
        });

        // 6. Corroboration (c): core service restart -> High / Anti-Forensic Tampering
        var tamperReport = new StandaloneReport
        {
            ScanStartedAt = scanTime,
            Findings = new List<FindingRecord>
            {
                new() { RuleId = "ANTIFORENSIC-SERVICE-RESTARTED", Severity = Severity.High }
            }
        };
        StandaloneScannerEngine.EvaluateAndEmitPrefetchDeletedTargets(tamperReport, isolatedPf, Array.Empty<UsnDeletedFileEvent>(), javawStart, jarsOverride);
        var tamperFinding = Assert.Single(tamperReport.Findings, f => f.RuleId == "EXEC-PREFETCH-DELETED-TARGET");
        Assert.Equal(Severity.High, tamperFinding.Severity);
        Assert.Equal(FindingCategoryMapper.AntiForensicTampering, FindingCategoryMapper.Classify(tamperFinding));
    }

    [Fact]
    public void ExtractModNamePrefix_And_CrossCheckDeletedJarAgainstSessionLogs()
    {
        Assert.Equal("sodium", StandaloneScannerEngine.ExtractModNamePrefix("sodium-fabric-0.5.11+mc1.21.jar"));
        Assert.Equal("fabric-api", StandaloneScannerEngine.ExtractModNamePrefix("fabric-api-0.102.0+1.21.jar"));
        Assert.Equal("creativecore", StandaloneScannerEngine.ExtractModNamePrefix("CreativeCore_FABRIC_v2.12.9_mc1.21.jar"));
        Assert.Equal(string.Empty, StandaloneScannerEngine.ExtractModNamePrefix("1.jar"));
        Assert.Equal(string.Empty, StandaloneScannerEngine.ExtractModNamePrefix("mod-1.0.jar"));

        string tempRoot = Path.Combine(Path.GetTempPath(), $"log_xchk_{Guid.NewGuid():N}");
        try
        {
            string modsDir = Path.Combine(tempRoot, "mods");
            string logsDir = Path.Combine(tempRoot, "logs");
            Directory.CreateDirectory(modsDir);
            Directory.CreateDirectory(logsDir);
            File.WriteAllText(Path.Combine(logsDir, "latest.log"),
                "[14:00:01] [main/INFO]: Loading Minecraft 1.21 with Fabric Loader 0.16.0\n" +
                "[14:00:02] [main/INFO]: Loading 3 mods:\n" +
                "\t- appleskin 3.0.5+mc1.21\n" +
                "\t- sodium 0.6.0+mc1.21.1\n" +
                "\t   \\-- fabric-api-base 0.4.42+6573ed8c90\n" +
                "[14:00:05] [main/INFO]: SpongePowered MIXIN Subsystem Version=0.8.7\n");

            var report = new StandaloneReport
            {
                MinecraftInstallations = new List<MinecraftInstallationInfo>
                {
                    new() { InstanceId = "i1", RootPath = tempRoot, ModsPath = modsDir, LogsPath = logsDir }
                }
            };
            var cache = new Dictionary<string, StandaloneScannerEngine.SessionLoadedModList?>(StringComparer.OrdinalIgnoreCase);

            string hitNote = StandaloneScannerEngine.CrossCheckDeletedJarAgainstSessionLogs(
                Path.Combine(modsDir, "sodium-fabric-0.5.11+mc1.21.jar"), report, cache);
            Assert.Contains("WAS listed", hitNote, StringComparison.OrdinalIgnoreCase);

            string missNote = StandaloneScannerEngine.CrossCheckDeletedJarAgainstSessionLogs(
                Path.Combine(modsDir, "1.jar"), report, cache);
            Assert.Contains("ABSENT/hidden", missNote, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void ParseDefenderOperationalEventXml_Parses5007And1116And1117Properly()
    {
        var scanTime = DateTimeOffset.UtcNow;
        var javawStart = scanTime.AddMinutes(-25);

        // Event 5007: Exclusion added during session -> High / Anti-Forensic Tampering
        string xml5007Excl =
            "<Event><EventData>" +
            "<Data Name='Old Value'></Data>" +
            "<Data Name='New Value'>HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Users\\P\\.minecraft\\mods = 0x0</Data>" +
            "</EventData></Event>";
        var fExcl = AntiForensicScanner.ParseDefenderOperationalEventXml(5007, scanTime.AddMinutes(-10), xml5007Excl, javawStart, scanTime);
        Assert.NotNull(fExcl);
        Assert.Equal("ANTIFORENSIC-DEFENDER-EVENT-5007", fExcl!.RuleId);
        Assert.Equal(Severity.High, fExcl.Severity);
        Assert.Equal(FindingCategoryMapper.AntiForensicTampering, FindingCategoryMapper.Classify(fExcl));
        Assert.Equal(@"C:\Users\P\.minecraft\mods", fExcl.FilePath);

        // Event 5007: Real-Time Protection disabled 2 days ago -> Medium (outside session window)
        string xml5007Rtp =
            "<Event><EventData>" +
            "<Data Name='Old Value'>HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring = 0x0</Data>" +
            "<Data Name='New Value'>HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring = 0x1</Data>" +
            "</EventData></Event>";
        var fRtp = AntiForensicScanner.ParseDefenderOperationalEventXml(5007, scanTime.AddDays(-2), xml5007Rtp, javawStart, scanTime);
        Assert.NotNull(fRtp);
        Assert.Equal(Severity.Medium, fRtp!.Severity);

        // Event 5007: Benign signature version update -> ignored (null)
        string xml5007Benign =
            "<Event><EventData>" +
            "<Data Name='Old Value'>1.400.1.0</Data>" +
            "<Data Name='New Value'>HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Signature Updates\\AVSignatureVersion = 1.400.2.0</Data>" +
            "</EventData></Event>";
        Assert.Null(AntiForensicScanner.ParseDefenderOperationalEventXml(5007, scanTime.AddMinutes(-5), xml5007Benign, javawStart, scanTime));

        // Event 1116: Malware detection inside .minecraft\mods\1.jar -> High, strips containerfile:_ and ->inner
        string xml1116 =
            "<Event><EventData>" +
            "<Data Name='Threat Name'>Trojan:Win32/Wacatac.B!ml</Data>" +
            "<Data Name='Path'>containerfile:_C:\\Users\\P\\.minecraft\\mods\\1.jar-&gt;payload.dll</Data>" +
            "<Data Name='Process Name'>C:\\Program Files\\Java\\javaw.exe</Data>" +
            "</EventData></Event>";
        var f1116 = AntiForensicScanner.ParseDefenderOperationalEventXml(1116, scanTime.AddHours(-1), xml1116, javawStart, scanTime);
        Assert.NotNull(f1116);
        Assert.Equal("HIST-DEFENDER-EVENT-DETECTION", f1116!.RuleId);
        Assert.Equal(Severity.High, f1116.Severity);
        Assert.Equal(@"C:\Users\P\.minecraft\mods\1.jar", f1116.FilePath);

        // Event 1117: Allowed threat in Downloads -> High
        string xml1117 =
            "<Event><EventData>" +
            "<Data Name='Threat Name'>PUA:Win32/Presenoker</Data>" +
            "<Data Name='Path'>file:_C:\\Users\\P\\Downloads\\loader.exe</Data>" +
            "<Data Name='Action Name'>Allow</Data>" +
            "</EventData></Event>";
        var f1117 = AntiForensicScanner.ParseDefenderOperationalEventXml(1117, scanTime.AddHours(-2), xml1117, javawStart, scanTime);
        Assert.NotNull(f1117);
        Assert.Equal(Severity.High, f1117!.Severity);

        // Event 1116: Unrelated document -> ignored (null)
        string xml1116Doc =
            "<Event><EventData>" +
            "<Data Name='Threat Name'>Test</Data>" +
            "<Data Name='Path'>file:_C:\\Users\\P\\Documents\\notes.txt</Data>" +
            "</EventData></Event>";
        Assert.Null(AntiForensicScanner.ParseDefenderOperationalEventXml(1116, scanTime.AddMinutes(-5), xml1116Doc, javawStart, scanTime));
    }

    [Fact]
    public void BrowserHistoryScanner_DownloadsFilter_MatchesDeletedKeywordsAndMcTargetsOnly()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"dl_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "History");
        string mcMods = Path.Combine(tempDir, ".minecraft", "mods");
        Directory.CreateDirectory(mcMods);
        string legitSodiumPath = Path.Combine(mcMods, "sodium-fabric-0.6.0.jar");
        File.WriteAllBytes(legitSodiumPath, new byte[] { 1, 2, 3, 4 });

        try
        {
            long nowWebKit = DateTimeOffset.UtcNow.AddHours(-2).ToFileTime() / 10;
            using (var conn = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={dbPath};Pooling=false"))
            {
                conn.Open();
                using var cmd = conn.CreateCommand();
                cmd.CommandText = @"
                    CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER);
                    CREATE TABLE downloads (target_path TEXT, current_path TEXT, tab_url TEXT, start_time INTEGER);";
                cmd.ExecuteNonQuery();

                void InsertDl(string target, string tabUrl)
                {
                    using var ins = conn.CreateCommand();
                    ins.CommandText = "INSERT INTO downloads (target_path, current_path, tab_url, start_time) VALUES (@t, @t, @u, @ts)";
                    ins.Parameters.AddWithValue("@t", target);
                    ins.Parameters.AddWithValue("@u", tabUrl);
                    ins.Parameters.AddWithValue("@ts", nowWebKit);
                    ins.ExecuteNonQuery();
                }

                // Must IGNORE: unrelated personal PDF
                InsertDl(@"C:\Users\P\Downloads\resume.pdf", "https://docs.google.com/document?token=private");
                // Must IGNORE: on-disk Modrinth download into mods/
                InsertDl(legitSodiumPath, "https://cdn.modrinth.com/data/abc/sodium-fabric-0.6.0.jar");
                // Must FLAG (High): matches deleted USN/Prefetch filename
                InsertDl(Path.Combine(tempDir, "Downloads", "1.jar"), "https://cdn.discordapp.com/attachments/1/2/1.jar?ex=secret123");
                // Must FLAG (Medium): cheat keyword in .zip
                InsertDl(Path.Combine(tempDir, "Downloads", "my_ghostclient_v2.zip"), "https://example.org/file?key=secret456");
                // Must FLAG (Medium): non-Modrinth direct download into .minecraft\mods\
                InsertDl(Path.Combine(mcMods, "custom_mod.jar"), "https://randomhost.example/custom_mod.jar?tok=abc");
            }

            var scanner = new BrowserHistoryScanner();
            var items = new List<BrowserHistoryItem>();
            var findings = new List<FindingRecord>();
            bool ok = scanner.QueryChromiumSqlite(
                "Google Chrome",
                dbPath,
                items,
                findings,
                out string err,
                new[] { "1.jar" },
                new[] { Path.Combine(tempDir, ".minecraft") });

            Assert.True(ok, err);
            Assert.Equal(3, findings.Count);
            Assert.DoesNotContain(findings, f => (f.FilePath ?? "").Contains("resume.pdf", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(findings, f => (f.FilePath ?? "").Contains("sodium-fabric-0.6.0.jar", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(findings, f => f.RuleId == "BROWSER-DELETED-OR-MC-DOWNLOAD" && f.Severity == Severity.High && (f.FilePath ?? "").EndsWith("1.jar"));
            Assert.Contains(findings, f => f.RuleId == "BROWSER-DELETED-OR-MC-DOWNLOAD" && f.Severity == Severity.Medium && (f.FilePath ?? "").EndsWith("my_ghostclient_v2.zip"));
            Assert.Contains(findings, f => f.RuleId == "BROWSER-DELETED-OR-MC-DOWNLOAD" && f.Severity == Severity.Medium && (f.FilePath ?? "").EndsWith("custom_mod.jar"));
            Assert.All(findings, f => Assert.DoesNotContain("secret", f.Interpretation, StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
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
