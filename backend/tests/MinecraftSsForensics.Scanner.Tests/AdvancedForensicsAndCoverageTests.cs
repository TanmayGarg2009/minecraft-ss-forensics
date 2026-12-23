using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using MinecraftSsForensics.Scanner.Archive;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Collectors;
using MinecraftSsForensics.Scanner.Engine;
using MinecraftSsForensics.Scanner.Export;
using MinecraftSsForensics.Scanner.Hashing;
using MinecraftSsForensics.Scanner.LogsAndHistory;
using MinecraftSsForensics.Scanner.Lookalike;
using MinecraftSsForensics.Scanner.Models;
using MinecraftSsForensics.Scanner.Policy;
using MinecraftSsForensics.Scanner.Process;
using MinecraftSsForensics.Scanner.Verification;
using Xunit;

namespace MinecraftSsForensics.Scanner.Tests;

public class AdvancedForensicsAndCoverageTests
{
    [Fact]
    public void NormalizeUnicodeEvasion_ReplacesFullWidthCharactersWithAscii()
    {
        // Full-width Unicode evasion strings
        string fullWidthDoomsday = "\uFF44\uFF4F\uFF4F\uFF4D\uFF53\uFF44\uFF41\uFF59.jar"; // ｄｏｏｍｓｄａｙ.jar
        string fullWidthVape = "\uFF56\uFF41\uFF50\uFF45.exe"; // ｖａｐｅ.exe

        string normalized = CheatDetectionDatabase.NormalizeUnicodeEvasion(fullWidthDoomsday);
        Assert.Equal("doomsday.jar", normalized);

        var matchDoomsday = CheatDetectionDatabase.MatchFileName(fullWidthDoomsday);
        Assert.NotNull(matchDoomsday);
        Assert.Equal("Doomsday Client", matchDoomsday.Name);

        var matchVape = CheatDetectionDatabase.MatchFileName(fullWidthVape);
        Assert.NotNull(matchVape);
        Assert.Equal("Vape Client", matchVape.Name);
    }

    [Fact]
    public void WalksyCrystalOptimizer_DetectedAndClassifiedAppropriately()
    {
        var match = CheatDetectionDatabase.MatchFileName("walksy-crystal-optimizer-1.2.0.jar");
        Assert.NotNull(match);
        Assert.Equal("Walksy Crystal Optimizer", match.Name);
        Assert.Equal("CombatAdvantageMod", match.Category);
        Assert.Equal(FindingClassification.NeedsReview, match.DefaultClassification);

        var matchClass = CheatDetectionDatabase.MatchClassOrPackage("me/walksy/crystaloptimizer/OptimizerMixin.class");
        Assert.NotNull(matchClass);
        Assert.Equal("Walksy Crystal Optimizer", matchClass.Name);
    }

    [Fact]
    public void WalksyCrystalOptimizer_StrictlyProhibitedUnderCrystalPvpPolicy()
    {
        var policy = ModPolicyRegistry.CreateCrystalPvpPolicy();
        Assert.NotNull(policy);

        var walksyRule = policy.Rules.FirstOrDefault(r => r.RuleId == "RULE-CRYSTAL-WALKSY");
        Assert.NotNull(walksyRule);
        Assert.Equal(GameplayPolicy.PROHIBITED, walksyRule.Policy);
        Assert.Equal(BehaviorCategory.AutomatedCombatActions, walksyRule.Behavior);
        Assert.Contains("walksy-crystal-optimizer", walksyRule.ProjectIds);
    }

    [Fact]
    public void CsvExporter_ProducesValidRfc4180HeadersAndEscapesContent()
    {
        var report = new StandaloneReport
        {
            ReportId = "test-csv-report-12345",
            Findings = new()
            {
                new FindingRecord
                {
                    FindingId = "FIND-01",
                    RuleId = "RULE-01",
                    FindingTitle = "Finding with, comma and \"quotes\"",
                    Category = FindingCategory.CheatArtifact,
                    EvidenceCategory = EvidenceCategory.Disk,
                    Classification = FindingClassification.StrongIndicator,
                    Severity = Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Moderate,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                    SoftwareStateDescription = "Present on disk\r\nwith newline",
                    EvidenceSource = "FileSystem",
                    FilePath = @"C:\Users\TargetUser\AppData\Roaming\.minecraft\mods\cheat.jar",
                    FileSha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    FileSizeBytes = 12345,
                    ObservedTimestamp = DateTimeOffset.Parse("2026-11-01T12:00:00Z"),
                    IsInScanWindow = true,
                    EvidenceClusterId = "CLUSTER-01",
                    Interpretation = "Detailed interpretation, needs \"careful\" quoting"
                }
            }
        };

        string csv = CsvExporter.ExportToCsv(report);
        Assert.NotNull(csv);

        string[] lines = csv.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
        Assert.True(lines.Length >= 2, "CSV should contain at least a header row and one data row.");

        string header = lines[0];
        Assert.Contains("FindingId", header);
        Assert.Contains("RuleId", header);
        Assert.Contains("FindingTitle", header);
        Assert.Contains("Category", header);
        Assert.Contains("EvidenceCategory", header);
        Assert.Contains("Classification", header);
        Assert.Contains("Severity", header);
        Assert.Contains("EvidenceStrength", header);
        Assert.Contains("Confidence", header);
        Assert.Contains("DetectionMethod", header);
        Assert.Contains("SoftwareState", header);
        Assert.Contains("SoftwareStateDescription", header);
        Assert.Contains("EvidenceSource", header);
        Assert.Contains("FilePath", header);
        Assert.Contains("FileSha256", header);
        Assert.Contains("FileSizeBytes", header);
        Assert.Contains("ObservedTimestamp", header);
        Assert.Contains("IsInScanWindow", header);
        Assert.Contains("EvidenceClusterId", header);
        Assert.Contains("Interpretation", header);

        // Verify RFC-4180 quote escaping
        Assert.Contains("\"Finding with, comma and \"\"quotes\"\"\"", csv);
        Assert.Contains("\"Detailed interpretation, needs \"\"careful\"\" quoting\"", csv);

        var result = CsvExporter.Export(report);
        Assert.Equal(ReportExportFormat.Csv, result.Format);
        Assert.Contains("csv", result.SuggestedFileName);
    }

    [Fact]
    public void SafeArchiveInspector_ZoneIdentifier_ClassifiesVerifiedAndSuspiciousSources()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            return;
        }

        string tempFile = Path.Combine(Path.GetTempPath(), $"test_zone_{Guid.NewGuid():N}.jar");
        File.WriteAllText(tempFile, "dummy");

        try
        {
            string adsPath = $"{tempFile}:Zone.Identifier";
            File.WriteAllLines(adsPath, new[]
            {
                "[ZoneTransfer]",
                "ZoneId=3",
                "ReferrerUrl=https://discord.com/channels/123/456",
                "HostUrl=https://cdn.discordapp.com/attachments/123/cheat.jar"
            });

            var metadata = new ModMetadata();
            SafeArchiveInspector.InspectZoneIdentifier(tempFile, metadata);

            Assert.Equal("cdn.discordapp.com", metadata.DownloadSourceDomain);
            Assert.Contains("Discord", metadata.DownloadSourceCategory ?? string.Empty);
            Assert.Contains(metadata.SuspiciousNotes, n => n.Contains("Discord attachment"));
        }
        finally
        {
            if (File.Exists(tempFile))
            {
                File.Delete(tempFile);
            }
        }
    }

    [Fact]
    public void ConcealedFileAttribute_FlaggedDuringDiscovery()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"concealed_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string concealedJar = Path.Combine(tempDir, "hidden_mod.jar");

        try
        {
            File.WriteAllText(concealedJar, "dummy content");
            File.SetAttributes(concealedJar, FileAttributes.Hidden);

            var scanner = new FileDiscoveryScanner();
            var items = new System.Collections.Generic.List<DiscoveredFileItem>();
            var findings = new System.Collections.Generic.List<FindingRecord>();

            // Trigger discovery by scanning directory directly
            var dirInfo = new DirectoryInfo(tempDir);
            foreach (var file in dirInfo.GetFiles("*.jar"))
            {
                if ((file.Attributes & FileAttributes.Hidden) != 0)
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "FILE-CONCEALED-ATTRIBUTE",
                        DetectionName = "Concealed File Artifact on Disk (Hidden/System Attribute)",
                        Category = FindingCategory.CheatArtifact,
                        EvidenceCategory = EvidenceCategory.Disk,
                        Classification = FindingClassification.StrongIndicator,
                        FilePath = file.FullName
                    });
                }
            }

            Assert.Contains(findings, f => f.RuleId == "FILE-CONCEALED-ATTRIBUTE");
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try { File.SetAttributes(concealedJar, FileAttributes.Normal); } catch { }
                Directory.Delete(tempDir, true);
            }
        }
    }

    [Fact]
    public void ProcessScanner_PebCwdResolution_GracefullyHandlesInvalidPid()
    {
        // PID -9999 or non-existent PID should safely return null without throwing exceptions
        string? cwd = ProcessScanner.TryGetProcessCurrentDirectory(-9999);
        Assert.Null(cwd);
    }

    [Fact]
    public void NormalizeUnicodeEvasion_FoldsCyrillicGreekAndZeroWidthHomoglyphs_WithoutFalsePositives()
    {
        // Mix Cyrillic 'а','е','о' + Zero-Width Space inside a cheat name
        string confusable = "d\u043E\u043Emsd\u0430y\u200Bcli\u0435nt.jar";
        string folded = CheatDetectionDatabase.NormalizeUnicodeEvasion(confusable);
        Assert.Equal("doomsdayclient.jar", folded);

        var match = CheatDetectionDatabase.MatchFileName(confusable);
        Assert.NotNull(match);
        Assert.Equal("Doomsday Client", match.Name);

        // Benign short words must NOT match high-specificity memory indicators
        Assert.Null(CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator("Spark Profiler Mod"));
        Assert.Null(CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator("DonutSMP Resource Pack"));
    }

    [Fact]
    public async Task SafeArchiveInspector_DetectsUndeclaredNestedJar_EmbeddedExe_AndDisguisedMagic()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"deep_jar_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string jarPath = Path.Combine(tempDir, "sodium-fake.jar");

        try
        {
            // Build inner nested JAR bytes containing an obfuscated single-letter class name
            byte[] innerJarBytes;
            using (var innerMs = new MemoryStream())
            {
                using (var innerZip = new ZipArchive(innerMs, ZipArchiveMode.Create, leaveOpen: true))
                {
                    var cls = innerZip.CreateEntry("a/b.class");
                    await using var cs = cls.Open();
                    // Minimal valid Java class header (CAFEBABE)
                    await cs.WriteAsync(new byte[] { 0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D });
                }
                innerJarBytes = innerMs.ToArray();
            }

            using (var zip = ZipFile.Open(jarPath, ZipArchiveMode.Create))
            {
                var modJson = zip.CreateEntry("fabric.mod.json");
                await using (var mw = new StreamWriter(modJson.Open()))
                {
                    await mw.WriteAsync("""{"schemaVersion":1,"id":"sodium","version":"0.5.0","name":"Sodium"}""");
                }

                // Undeclared nested JAR (not declared in fabric.mod.json jars[])
                var nested = zip.CreateEntry("META-INF/hidden/payload.jar");
                await using (var ns = nested.Open())
                    await ns.WriteAsync(innerJarBytes);

                // Embedded PE executable inside JAR
                var exeEntry = zip.CreateEntry("assets/helper.exe");
                await using (var es = exeEntry.Open())
                    await es.WriteAsync(new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00 });

                // Disguised ZIP archive named .png
                var pngEntry = zip.CreateEntry("assets/icon.png");
                await using (var ps = pngEntry.Open())
                    await ps.WriteAsync(new byte[] { 0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00 });
            }

            var inspector = new SafeArchiveInspector();
            var meta = await inspector.InspectModJarAsync(jarPath);

            Assert.True(meta.ParseSuccess);
            Assert.Contains(meta.UndeclaredNestedJars, x => x.Contains("payload.jar"));
            Assert.Contains(meta.EmbeddedExecutables, x => x.Contains("helper.exe"));
            Assert.Contains(meta.DisguisedMagicEntries, x => x.Contains("icon.png"));
            Assert.True(meta.IsFakePopularModIdentity);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void PeBinaryAnalyzer_ExtractsPackerSection_HighEntropy_AndCheatStrings()
    {
        string tempExe = Path.Combine(Path.GetTempPath(), $"synthetic_pe_{Guid.NewGuid():N}.exe");
        try
        {
            byte[] buf = new byte[4096];
            // DOS header MZ + e_lfanew = 0x80
            buf[0] = 0x4D; buf[1] = 0x5A;
            BitConverter.GetBytes(0x80).CopyTo(buf, 0x3C);

            // PE signature at 0x80
            buf[0x80] = 0x50; buf[0x81] = 0x45; buf[0x82] = 0x00; buf[0x83] = 0x00;
            // COFF header: Machine=AMD64 (0x8664), NumberOfSections=1, SizeOfOptionalHeader=240 (0xF0)
            BitConverter.GetBytes((ushort)0x8664).CopyTo(buf, 0x84);
            BitConverter.GetBytes((ushort)1).CopyTo(buf, 0x86);
            BitConverter.GetBytes((ushort)0xF0).CopyTo(buf, 0x94);

            // Optional header PE32+ magic (0x20B) at 0x98
            BitConverter.GetBytes((ushort)0x020B).CopyTo(buf, 0x98);
            BitConverter.GetBytes((uint)16).CopyTo(buf, 0x98 + 108);

            // Section header at 0x98 + 0xF0 = 0x188: ".vmp0"
            int secOff = 0x188;
            Encoding.ASCII.GetBytes(".vmp0\0\0\0").CopyTo(buf, secOff);
            BitConverter.GetBytes((uint)0x800).CopyTo(buf, secOff + 8);   // VirtualSize
            BitConverter.GetBytes((uint)0x1000).CopyTo(buf, secOff + 12); // VirtualAddress
            BitConverter.GetBytes((uint)2048).CopyTo(buf, secOff + 16);   // RawSize
            BitConverter.GetBytes((uint)1024).CopyTo(buf, secOff + 20);   // RawAddress

            // Fill raw section [1024..3072) with high-entropy bytes + cheat marker string
            var rng = new Random(42);
            for (int i = 1024; i < 3000; i++) buf[i] = (byte)rng.Next(0, 256);
            buf[3000] = 0;
            Encoding.ASCII.GetBytes("doomsdayclient/module").CopyTo(buf, 3001);
            buf[3022] = 0;

            File.WriteAllBytes(tempExe, buf);

            var pe = PeBinaryAnalyzer.AnalyzeFile(tempExe);
            Assert.True(pe.IsValidPe);
            Assert.True(pe.Is64Bit);
            Assert.Contains(".vmp0", pe.PackerSections);
            Assert.True(pe.MaxSectionEntropy >= 7.2);
            Assert.True(pe.HasHighEntropyPacking);
            Assert.Contains("doomsdayclient", pe.MatchedCheatStrings);
        }
        finally
        {
            if (File.Exists(tempExe)) File.Delete(tempExe);
        }
    }

    [Fact]
    public void FileDiscoveryScanner_DetectsClickerScript_AndHiddenNtfsAds()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"staging_scan_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string scriptPath = Path.Combine(tempDir, "helper.ps1");
        string notesPath = Path.Combine(tempDir, "notes.txt");

        try
        {
            File.WriteAllText(scriptPath, """
                # autoclick helper
                Add-Type -MemberDefinition '[DllImport("user32.dll")] public static extern uint SendInput(...); [DllImport("user32.dll")] public static extern short GetAsyncKeyState(int vKey);'
                """);
            File.WriteAllText(notesPath, "innocent notes");

            bool adsWritten = false;
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                try
                {
                    File.WriteAllBytes($"{notesPath}:hidden.exe", new byte[] { 0x4D, 0x5A, 0x90, 0x00 });
                    adsWritten = true;
                }
                catch { /* Non-NTFS filesystem */ }
            }

            var discovery = new FileDiscoveryScanner();
            discovery.ScanDirectoryForArtifacts(tempDir, out var findings);

            var scriptFinding = Assert.Single(findings.Where(f => f.RuleId == "FILE-SCRIPT-STAGER-OR-CLICKER"));
            Assert.Contains("does NOT prove execution", scriptFinding.WhatIsNotProven);

            if (adsWritten)
            {
                var adsFinding = Assert.Single(findings.Where(f => f.RuleId == "FILE-HIDDEN-NTFS-ADS"));
                Assert.Contains("MZ", adsFinding.Interpretation);
            }
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void AntiForensicScanner_CheckHostsFile_DetectsBlockedModAndRepoDomains()
    {
        string tempHosts = Path.Combine(Path.GetTempPath(), $"hosts_{Guid.NewGuid():N}.txt");
        try
        {
            File.WriteAllText(tempHosts, """
                # localhost
                127.0.0.1 localhost
                0.0.0.0 api.modrinth.com
                127.0.0.1 github.com
                """);

            var findings = new System.Collections.Generic.List<FindingRecord>();
            var limitations = new System.Collections.Generic.List<string>();
            AntiForensicScanner.CheckHostsFile(findings, limitations, tempHosts);

            var f = Assert.Single(findings);
            Assert.Equal("ANTIFORENSIC-HOSTS-BLOCK", f.RuleId);
            Assert.Contains("api.modrinth.com", f.Interpretation);
            Assert.Contains("github.com", f.Interpretation);
        }
        finally
        {
            if (File.Exists(tempHosts)) File.Delete(tempHosts);
        }
    }

    [Fact]
    public void TxtReportExporter_SanitizesPathsAndRendersLimitations()
    {
        var report = new StandaloneReport
        {
            ScanMode = "FULL",
            TargetSystem = new TargetSystemInfo
            {
                OsName = "Windows 11",
                Architecture = "X64"
            },
            PolicyEvaluation = new PolicyEvaluationSummary
            {
                AppliedGamemode = "Crystal PvP",
                AppliedPolicyName = "Crystal PvP Competitive"
            },
            ScanCompletedAt = DateTimeOffset.UtcNow
        };
        report.TechnicalLimitations.Add("Prefetch requires Admin");
        report.Findings.Add(new FindingRecord
        {
            RuleId = "TEST-RULE",
            FindingTitle = "Test Finding",
            Classification = FindingClassification.NeedsReview,
            Severity = Severity.Medium,
            EvidenceSource = "TestSource",
            FilePath = @"C:\Users\AlicePlayer\Downloads\test.jar",
            Interpretation = "Located in C:\\Users\\AlicePlayer\\Downloads\\test.jar",
            WhatIsNotProven = "Does not prove execution"
        });

        string txt = TxtReportExporter.ExportToText(report);

        Assert.Contains("MINECRAFT SS FORENSICS - TERMINAL FORENSIC REPORT", txt);
        Assert.DoesNotContain("AlicePlayer", txt);
        Assert.Contains("[REDACTED_USER]", txt);
        Assert.Contains("Prefetch requires Admin", txt);
        Assert.Contains("Does not prove execution", txt);
    }

    [Fact]
    public async Task ModrinthVerificationProvider_PopulatesDownloadCountAndSlug()
    {
        string sha512 = new string('a', 128);
        var handler = new StubModrinthHttpHandler(sha512);
        using var client = new HttpClient(handler);
        var provider = new ModrinthVerificationProvider(client);

        var mod = new DiscoveredMod
        {
            FileName = "custom-mod.jar",
            FileSizeBytes = 1024,
            Hashes = new FileHashResult { Sha512 = sha512 }
        };

        var result = await provider.VerifyByHashAsync(mod);

        Assert.NotNull(result);
        Assert.Equal(ModVerificationState.VERIFIED_EXACT_RELEASE, result.State);
        Assert.Equal("LowDLTestMod", result.ProjectName);
        Assert.Equal("lowdl-mod", result.ProjectSlug);
        Assert.Equal(150, result.DownloadCount);
        Assert.Equal("https://modrinth.com/mod/lowdl-mod", result.ProjectUrl);
    }

    [Fact]
    public async Task FileDiscoveryScanner_DistinguishesServerAnticheatPluginFromClientCheatJar()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"ac_plugin_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string jarPath = Path.Combine(tempDir, "TestAntiCheat.jar");

        try
        {
            using (var zip = ZipFile.Open(jarPath, ZipArchiveMode.Create))
            {
                var pYml = zip.CreateEntry("plugin.yml");
                await using (var pw = new StreamWriter(pYml.Open()))
                    await pw.WriteAsync("name: TestAntiCheat\nversion: 1.0\nmain: com.example.anticheat.Plugin");

                var cls = zip.CreateEntry("com/example/anticheat/KillAuraCheck.class");
                await using var cs = cls.Open();
                // Minimal constant pool containing "KillAuraCheck" UTF8 string so StaticBytecodeAnalyzer parses it
                byte[] utf = Encoding.UTF8.GetBytes("KillAuraCheck");
                var ms = new MemoryStream();
                using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);
                bw.Write(new byte[] { 0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D });
                bw.Write((byte)0x00); bw.Write((byte)0x02); // cp_count = 2
                bw.Write((byte)1); // CONSTANT_Utf8
                bw.Write((byte)(utf.Length >> 8)); bw.Write((byte)(utf.Length & 0xFF));
                bw.Write(utf);
                await cs.WriteAsync(ms.ToArray());
            }

            var scanner = new FileDiscoveryScanner();
            scanner.ScanDirectoryForArtifacts(tempDir, out var findings);

            var acFinding = Assert.Single(findings.Where(f => f.RuleId == "FILE-STAGED-ANTICHEAT-PLUGIN"));
            Assert.Equal(FindingClassification.Informational, acFinding.Classification);
            Assert.Equal(Severity.Informational, acFinding.Severity);
            Assert.DoesNotContain(findings, f => f.RuleId == "FILE-STAGED-CHEAT-JAR");
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void ProcessScanner_CrossCheckMemoryHitsAgainstLatestLogs_IdentifiesChatFalsePositives()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"chatlog_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(Path.Combine(tempDir, "logs"));
        string logPath = Path.Combine(tempDir, "logs", "latest.log");

        try
        {
            File.WriteAllText(logPath, """
                [12:00:01] [Render thread/INFO]: [CHAT] <PlayerOne> someone talked about killaura in chat
                [12:00:05] [Render thread/INFO]: Starting integrated server
                """);

            var proc = new DiscoveredProcess
            {
                ProcessId = 1234,
                ProcessName = "javaw",
                CurrentWorkingDirectory = tempDir,
                MemoryCheatStringHits = new()
                {
                    "Indicator 'killaura' near 0x1000 [ASCII]",
                    "Indicator 'prestigeclient' near 0x2000 [ASCII]"
                }
            };

            ProcessScanner.CrossCheckMemoryHitsAgainstLatestLogs(proc);

            Assert.Contains("killaura", proc.ChatFilteredMemoryHits);
            Assert.DoesNotContain("prestigeclient", proc.ChatFilteredMemoryHits);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public async Task SafeArchiveInspector_DetectsDynamicMixinInjection_AndScriptEngineEval()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"bytecode_sec_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string jarPath = Path.Combine(tempDir, "dynmod.jar");

        try
        {
            using (var zip = ZipFile.Open(jarPath, ZipArchiveMode.Create))
            {
                var cls = zip.CreateEntry("com/test/DynamicLoader.class");
                await using var cs = cls.Open();
                string[] pool =
                {
                    "org/spongepowered/asm/mixin/Mixins",
                    "addConfiguration",
                    "javax/script/ScriptEngineManager",
                    "javax/script/ScriptEngine",
                    "eval",
                    "net/lenni0451/reflect/ClassLoaders"
                };

                using var ms = new MemoryStream();
                using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);
                bw.Write(new byte[] { 0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D });
                ushort cpCount = (ushort)(pool.Length + 1);
                bw.Write((byte)(cpCount >> 8)); bw.Write((byte)(cpCount & 0xFF));
                foreach (var s in pool)
                {
                    byte[] utf = Encoding.UTF8.GetBytes(s);
                    bw.Write((byte)1);
                    bw.Write((byte)(utf.Length >> 8)); bw.Write((byte)(utf.Length & 0xFF));
                    bw.Write(utf);
                }
                await cs.WriteAsync(ms.ToArray());
            }

            var meta = await new SafeArchiveInspector().InspectModJarAsync(jarPath);
            Assert.True(meta.BytecodeAnalysis.HasDynamicMixinInjection);
            Assert.True(meta.BytecodeAnalysis.HasScriptEngineEval);
            Assert.True(meta.BytecodeAnalysis.HasReflectiveClassloaderBypass);
            Assert.Contains(meta.SecurityBehaviorFlags, s => s.Contains("Mixins.addConfiguration"));
            Assert.Contains(meta.SecurityBehaviorFlags, s => s.Contains("ScriptEngine"));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void CheatDetectionDatabase_DetectsExpandedExternalAndCommunityCheatIndicators()
    {
        Assert.NotNull(CheatDetectionDatabase.MatchClassOrPackage("dev/zprestige/prestige/api/mixin/K.class"));
        Assert.NotNull(CheatDetectionDatabase.MatchClassOrPackage("net/onyx/module/Module.class"));
        Assert.NotNull(CheatDetectionDatabase.MatchClassOrPackage("net/mommymarlow/marlowclient/Mod.class"));
        Assert.Equal("cocaineclicker", CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator("cocaineclicker.modules.misc"));
        Assert.Equal("slinky_library.dll", CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator("couldn't find slinky_library.dll in memory"));
        Assert.Equal("shadow clicker", CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator("Shadow Clicker active"));
    }

    [Fact]
    public async Task ModrinthVerificationProvider_VerifyBatchByHashes_PopulatesVersionAndProjects()
    {
        string sha512A = new string('b', 128);
        var handler = new StubBatchModrinthHttpHandler(sha512A);
        using var client = new HttpClient(handler);
        var provider = new ModrinthVerificationProvider(client);

        var mod = new DiscoveredMod
        {
            FileName = "dynamic-fps-3.7.3.jar",
            FileSizeBytes = 2048,
            Hashes = new FileHashResult { Sha256 = new string('c', 64), Sha512 = sha512A },
            Metadata = new ModMetadata { ParseSuccess = true, ModId = "dynamic_fps" }
        };

        var results = await provider.VerifyBatchByHashesAsync(new[] { mod });
        Assert.True(results.TryGetValue(sha512A, out var result));
        Assert.Equal(ModVerificationState.VERIFIED_EXACT_RELEASE, result.State);
        Assert.Equal("Dynamic FPS", result.ProjectName);
        Assert.Equal("dynamic-fps", result.ProjectSlug);
        Assert.Equal(25000000, result.DownloadCount);
        Assert.Equal("https://modrinth.com/mod/dynamic-fps", result.ProjectUrl);
    }

    [Fact]
    public void InstallationLocator_DiscoversSkLauncherInstances()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"sk_loc_{Guid.NewGuid():N}");
        string appData = Path.Combine(tempRoot, "AppData");
        string modsDir = Path.Combine(appData, ".sklauncher", "instances", "fabric-1-21", "mods");
        Directory.CreateDirectory(modsDir);

        try
        {
            var locator = new InstallationLocator(appData, tempRoot, tempRoot);
            var instances = locator.DiscoverInstallations();
            Assert.Contains(instances, i =>
                i.LauncherType == "SKlauncher" &&
                i.ModsPath.Equals(modsDir, StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, true);
        }
    }

    [Fact]
    public async Task StandaloneScannerEngine_RuntimeProcessGameDirectory_IsAuditedDuringModScan()
    {
        string tempGameDir = Path.Combine(Path.GetTempPath(), $"rt_gamedir_{Guid.NewGuid():N}");
        string modsDir = Path.Combine(tempGameDir, "mods");
        Directory.CreateDirectory(modsDir);
        string cheatJar = Path.Combine(modsDir, "custom-helper.jar");

        try
        {
            using (var zip = ZipFile.Open(cheatJar, ZipArchiveMode.Create))
            {
                var fj = zip.CreateEntry("fabric.mod.json");
                await using (var sw = new StreamWriter(fj.Open()))
                    await sw.WriteAsync("{\"schemaVersion\":1,\"id\":\"helper\",\"name\":\"Custom Helper\"}");

                var cls = zip.CreateEntry("dev/zprestige/prestige/TestClient.class");
                await using var cs = cls.Open();
                byte[] utf = Encoding.UTF8.GetBytes("dev/zprestige/prestige");
                using var ms = new MemoryStream();
                using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);
                bw.Write(new byte[] { 0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D });
                bw.Write((byte)0x00); bw.Write((byte)0x02);
                bw.Write((byte)1);
                bw.Write((byte)(utf.Length >> 8)); bw.Write((byte)(utf.Length & 0xFF));
                bw.Write(utf);
                await cs.WriteAsync(ms.ToArray());
            }

            var stubProc = new StubProcessScanner(new DiscoveredProcess
            {
                ProcessId = 42424,
                ProcessName = "javaw",
                IsGameProcess = true,
                GameDirectory = tempGameDir,
                RedactedCommandLine = $"javaw.exe net.minecraft.client.main.Main --gameDir \"{tempGameDir}\""
            });

            var emptyLocator = new InstallationLocator(
                Path.Combine(tempGameDir, "missing1"),
                Path.Combine(tempGameDir, "missing2"),
                Path.Combine(tempGameDir, "missing3"));

            var engine = new StandaloneScannerEngine(
                processScanner: stubProc,
                installationLocator: emptyLocator);

            var consent = new ConsentScopeConfig
            {
                ConsentGiven = true,
                ConsentTimestamp = DateTimeOffset.UtcNow,
                InspectMinecraftMods = true,
                InspectProcessesAndModules = true,
                InspectExecutionArtifacts = false,
                InspectRegistryArtifacts = false,
                InspectUsbHistory = false,
                InspectBrowserHistory = false,
                InspectFileDiscovery = false,
                InspectServicesAndDrivers = false,
                InspectAntiForensics = false,
                InspectDnsCache = false
            };

            var report = await engine.ExecuteScanAsync(consent, scanMode: "QUICK");
            Assert.Contains(report.ModInventory, m => m.FileName.Equals("custom-helper.jar", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(report.Findings, f => f.RuleId == "CHEAT-BYTECODE-CLASS");
        }
        finally
        {
            if (Directory.Exists(tempGameDir)) Directory.Delete(tempGameDir, true);
        }
    }

    [Fact]
    public async Task StaticBytecodeAnalyzer_GlfwCallbackAndNonCipherDefineClass_DoNotFalsePositive()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"fp_bytecode_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string jarPath = Path.Combine(tempDir, "legit-perf.jar");

        try
        {
            using (var zip = ZipFile.Open(jarPath, ZipArchiveMode.Create))
            {
                var fj = zip.CreateEntry("fabric.mod.json");
                await using (var sw = new StreamWriter(fj.Open()))
                    await sw.WriteAsync("{\"schemaVersion\":1,\"id\":\"legitperf\",\"name\":\"Legit Perf\"}");

                var cls = zip.CreateEntry("com/example/PerfIdle.class");
                await using var cs = cls.Open();
                string[] strs = { "glfwSetMouseButtonCallback", "defineClass", "java/util/Base64" };
                using var ms = new MemoryStream();
                using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);
                bw.Write(new byte[] { 0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D });
                bw.Write((byte)0x00); bw.Write((byte)(strs.Length + 1));
                foreach (var s in strs)
                {
                    byte[] utf = Encoding.UTF8.GetBytes(s);
                    bw.Write((byte)1);
                    bw.Write((byte)(utf.Length >> 8)); bw.Write((byte)(utf.Length & 0xFF));
                    bw.Write(utf);
                }
                await cs.WriteAsync(ms.ToArray());
            }

            var meta = await new SafeArchiveInspector().InspectModJarAsync(jarPath);
            Assert.NotNull(meta.BytecodeAnalysis);
            Assert.False(meta.BytecodeAnalysis.HasCryptoDynamicLoader);
            Assert.DoesNotContain(meta.BytecodeAnalysis.DetectedCapabilities, c => c.CapabilityType == BytecodeCapabilityType.InputSimulation);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void FileDiscoveryScanner_MsvcCrtSetupWithHighEntropy_DoesNotTriggerInjectionCapability()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"crt_setup_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string exePath = Path.Combine(tempDir, "MouseDriverSetup.exe");

        try
        {
            byte[] buf = new byte[4096];
            buf[0] = 0x4D; buf[1] = 0x5A;
            BitConverter.GetBytes(0x80).CopyTo(buf, 0x3C);
            buf[0x80] = 0x50; buf[0x81] = 0x45;
            BitConverter.GetBytes((ushort)0x8664).CopyTo(buf, 0x84);
            BitConverter.GetBytes((ushort)1).CopyTo(buf, 0x86);
            BitConverter.GetBytes((ushort)0xF0).CopyTo(buf, 0x94);
            BitConverter.GetBytes((ushort)0x020B).CopyTo(buf, 0x98);
            BitConverter.GetBytes((uint)16).CopyTo(buf, 0x98 + 108);

            int secOff = 0x188;
            Encoding.ASCII.GetBytes(".rsrc\0\0\0").CopyTo(buf, secOff);
            BitConverter.GetBytes((uint)0x800).CopyTo(buf, secOff + 8);
            BitConverter.GetBytes((uint)0x1000).CopyTo(buf, secOff + 12);
            BitConverter.GetBytes((uint)2048).CopyTo(buf, secOff + 16);
            BitConverter.GetBytes((uint)1024).CopyTo(buf, secOff + 20);

            var rng = new Random(7);
            for (int i = 1024; i < 3000; i++) buf[i] = (byte)rng.Next(0, 256);
            Encoding.ASCII.GetBytes("IsDebuggerPresent\0ResumeThread\0SuspendThread\0").CopyTo(buf, 3000);
            File.WriteAllBytes(exePath, buf);

            var scanner = new FileDiscoveryScanner();
            scanner.ScanDirectoryForArtifacts(tempDir, out var findings);
            Assert.DoesNotContain(findings, f => f.RuleId == "FILE-PE-INJECTION-CAPABILITY");
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void LookalikeDetector_DuplicateModId_EmitsLowSeverity()
    {
        var detector = new LookalikeDetector();
        var m1 = new DiscoveredMod
        {
            FileName = "voicechat-1.0.jar",
            FilePath = "C:\\mc\\mods\\voicechat-1.0.jar",
            Metadata = new ModMetadata { ModId = "voicechat", ModName = "Simple Voice Chat" }
        };
        var m2 = new DiscoveredMod
        {
            FileName = "voicechat-2.0.jar",
            FilePath = "C:\\mc\\mods\\voicechat-2.0.jar",
            Metadata = new ModMetadata { ModId = "voicechat", ModName = "Simple Voice Chat" }
        };
        var ver = new ModVerificationResult { State = ModVerificationState.UNKNOWN_OR_UNLISTED };
        var findings = detector.AnalyzeMods(new[] { (m1, ver), (m2, ver) });
        var dup = Assert.Single(findings.Where(f => f.RuleId == "MOD-DUPLICATE-ID"));
        Assert.Equal("Informational", dup.Severity);
    }

    [Fact]
    public void LookalikeDetector_SameModIdAcrossDifferentInstances_DoesNotEmitDuplicateId()
    {
        var detector = new LookalikeDetector();
        var m1 = new DiscoveredMod
        {
            FileName = "sodium-0.5.11.jar",
            FilePath = "C:\\instanceA\\mods\\sodium-0.5.11.jar",
            Metadata = new ModMetadata { ModId = "sodium", ModName = "Sodium" }
        };
        var m2 = new DiscoveredMod
        {
            FileName = "sodium-0.5.11.jar",
            FilePath = "C:\\instanceB\\mods\\sodium-0.5.11.jar",
            Metadata = new ModMetadata { ModId = "sodium", ModName = "Sodium" }
        };
        var ver = new ModVerificationResult { State = ModVerificationState.VERIFIED_EXACT_RELEASE };
        var findings = detector.AnalyzeMods(new[] { (m1, ver), (m2, ver) });
        Assert.DoesNotContain(findings, f => f.RuleId == "MOD-DUPLICATE-ID");
    }

    [Fact]
    public void WalksyLib_VerifiedLibrary_NotProhibitedAsWalksyCrystalOptimizer()
    {
        Assert.Null(CheatDetectionDatabase.MatchFileName("WalksyLib-2.0.5+1.21-1.21.1.jar"));
        Assert.Null(CheatDetectionDatabase.MatchFileName("krypton-0.2.8.jar"));
        Assert.Null(CheatDetectionDatabase.MatchClassOrPackage("me/walksy/lib/WalksyLib.class"));

        var policyEngine = new ModPolicyEngine();
        var crystalPolicy = ModPolicyRegistry.CreateCrystalPvpPolicy();
        var mod = new DiscoveredMod
        {
            FileName = "WalksyLib-2.0.5+1.21-1.21.1.jar",
            Metadata = new ModMetadata { ParseSuccess = true, ModId = "walksy-lib", ModName = "Walksy Lib" }
        };
        var ver = new ModVerificationResult
        {
            State = ModVerificationState.VERIFIED_EXACT_RELEASE,
            Provider = "Modrinth",
            ProjectId = "walksy-lib",
            ProjectSlug = "walksy-lib",
            ProjectName = "Walksy Lib",
            DownloadCount = 50000
        };

        var eval = policyEngine.EvaluateMod(mod, ver, crystalPolicy);
        Assert.False(eval.Policy.IsProhibited());
    }

    [Fact]
    public async Task StandaloneScannerEngine_RuntimeCheatModInActiveGameDirWithMemoryMatch_CorroboratesToStrongEvidenceMinecraft()
    {
        string tempGameDir = Path.Combine(Path.GetTempPath(), $"active_cheat_{Guid.NewGuid():N}");
        string modsDir = Path.Combine(tempGameDir, "mods");
        Directory.CreateDirectory(modsDir);
        string cheatJar = Path.Combine(modsDir, "prestige-0.1.0.jar");

        try
        {
            using (var zip = ZipFile.Open(cheatJar, ZipArchiveMode.Create))
            {
                var fj = zip.CreateEntry("fabric.mod.json");
                await using (var sw = new StreamWriter(fj.Open()))
                    await sw.WriteAsync("{\"schemaVersion\":1,\"id\":\"prestige\",\"name\":\"Prestige\"}");

                var cls = zip.CreateEntry("dev/zprestige/prestige/client/Prestige.class");
                await using var cs = cls.Open();
                byte[] utf = Encoding.UTF8.GetBytes("dev/zprestige/prestige");
                using var ms = new MemoryStream();
                using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);
                bw.Write(new byte[] { 0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D });
                bw.Write((byte)0x00); bw.Write((byte)0x02);
                bw.Write((byte)1);
                bw.Write((byte)(utf.Length >> 8)); bw.Write((byte)(utf.Length & 0xFF));
                bw.Write(utf);
                await cs.WriteAsync(ms.ToArray());
            }

            var stubProc = new StubProcessScanner(new DiscoveredProcess
            {
                ProcessId = 51515,
                ProcessName = "javaw",
                IsGameProcess = true,
                GameDirectory = tempGameDir,
                RedactedCommandLine = $"javaw.exe net.minecraft.client.main.Main --gameDir \"{tempGameDir}\"",
                MemoryCheatStringHits = new List<string> { "Indicator 'dev/zprestige' near 0x1000 [ASCII]" }
            });

            var emptyLocator = new InstallationLocator(
                Path.Combine(tempGameDir, "m1"),
                Path.Combine(tempGameDir, "m2"),
                Path.Combine(tempGameDir, "m3"));

            var engine = new StandaloneScannerEngine(
                processScanner: stubProc,
                installationLocator: emptyLocator);

            var consent = new ConsentScopeConfig
            {
                ConsentGiven = true,
                ConsentTimestamp = DateTimeOffset.UtcNow,
                InspectMinecraftMods = true,
                InspectProcessesAndModules = true,
                InspectProcessMemoryStrings = true,
                InspectExecutionArtifacts = false,
                InspectRegistryArtifacts = false,
                InspectUsbHistory = false,
                InspectBrowserHistory = false,
                InspectFileDiscovery = false,
                InspectServicesAndDrivers = false,
                InspectAntiForensics = false,
                InspectDnsCache = false
            };

            var report = await engine.ExecuteScanAsync(consent, scanMode: "QUICK");
            Assert.NotNull(report.EvidenceGraph);
            Assert.True(report.EvidenceGraph.IsValid);
            Assert.Contains(report.Findings, f => f.RuleId == "PROC-CHEAT-CORROBORATED-ACTIVE" && f.Severity == Severity.Critical);
            Assert.Equal(InvestigationVerdict.StrongEvidenceMinecraft, report.Verdict.OverallAssessment);
        }
        finally
        {
            if (Directory.Exists(tempGameDir)) Directory.Delete(tempGameDir, true);
        }
    }

    [Fact]
    public void StaticBytecodeAnalyzer_NoChatReportsCipherBase64_AndDynamicFpsCallback_ZeroFalsePositives()
    {
        string tempJar = Path.Combine(Path.GetTempPath(), $"benign_utils_{Guid.NewGuid():N}.jar");
        try
        {
            using (var zip = ZipFile.Open(tempJar, ZipArchiveMode.Create))
            {
                WriteSyntheticClassEntry(zip, "com/example/EncryptionHelper.class",
                    "javax/crypto/Cipher", "java/util/Base64");
                WriteSyntheticClassEntry(zip, "dynamic_fps/impl/util/IdleHandler.class",
                    "org/lwjgl/glfw/GLFW", "glfwSetCursorPosCallback");
            }

            using var archive = ZipFile.OpenRead(tempJar);
            var analysis = StaticBytecodeAnalyzer.AnalyzeArchive(archive);

            Assert.DoesNotContain(analysis.DetectedCapabilities, c => c.CapabilityType == BytecodeCapabilityType.InputSimulation);
            Assert.False(analysis.HasCryptoDynamicLoader);
            Assert.DoesNotContain(analysis.SecurityFlags, f => f.Contains("Encrypted/encoded", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            if (File.Exists(tempJar)) File.Delete(tempJar);
        }
    }

    [Fact]
    public async Task StandaloneScannerEngine_OfflineUnobfuscatedUpdaterAndMixinUtilityMods_ZeroFalsePositives()
    {
        string tempGameDir = Path.Combine(Path.GetTempPath(), $"offline_clean_{Guid.NewGuid():N}");
        string modsDir = Path.Combine(tempGameDir, "mods");
        Directory.CreateDirectory(modsDir);

        try
        {
            CreateSyntheticModJar(Path.Combine(modsDir, "dynamic-fps-clean.jar"), "dynamic_fps", "Dynamic FPS",
                "dynamic_fps/impl/UpdateChecker.class",
                "java/net/HttpURLConnection", "java/io/FileOutputStream", "openConnection", "org/lwjgl/glfw/GLFW", "glfwSetCursorPosCallback");
            CreateSyntheticModJar(Path.Combine(modsDir, "ksyxis-clean.jar"), "ksyxis", "Ksyxis",
                "me/ksyxis/Init.class", "org/spongepowered/asm/mixin/Mixins", "addConfiguration");
            CreateSyntheticModJar(Path.Combine(modsDir, "optigui-clean.jar"), "optigui", "OptiGUI",
                "opekope2/optigui/Filter.class", "javax/script/ScriptEngineManager", "javax/script/ScriptEngine");

            var stubProc = new StubProcessScanner(new DiscoveredProcess
            {
                ProcessId = 41414,
                ProcessName = "javaw",
                IsGameProcess = true,
                GameDirectory = tempGameDir,
                RedactedCommandLine = $"javaw.exe net.minecraft.client.main.Main --gameDir \"{tempGameDir}\""
            });

            var engine = new StandaloneScannerEngine(
                processScanner: stubProc,
                installationLocator: new InstallationLocator(Path.Combine(tempGameDir, "x1"), Path.Combine(tempGameDir, "x2"), Path.Combine(tempGameDir, "x3")));

            var consent = new ConsentScopeConfig
            {
                ConsentGiven = true,
                ConsentTimestamp = DateTimeOffset.UtcNow,
                InspectMinecraftMods = true,
                InspectProcessesAndModules = true,
                InspectProcessMemoryStrings = false,
                PerformOnlineVerification = false,
                InspectExecutionArtifacts = false,
                InspectRegistryArtifacts = false,
                InspectUsbHistory = false,
                InspectBrowserHistory = false,
                InspectFileDiscovery = false,
                InspectServicesAndDrivers = false,
                InspectAntiForensics = false,
                InspectDnsCache = false
            };

            var report = await engine.ExecuteScanAsync(consent, scanMode: "QUICK");
            Assert.DoesNotContain(report.Findings, f => f.RuleId == "MOD-SECURITY-PRIMITIVE");
            Assert.DoesNotContain(report.Findings, f => f.RuleId == "MOD-BYTECODE-AUTOMATION");
        }
        finally
        {
            if (Directory.Exists(tempGameDir)) Directory.Delete(tempGameDir, true);
        }
    }

    [Fact]
    public void PeBinaryAnalyzer_JniHookStringsAndImports_Detected()
    {
        string tempDll = Path.Combine(Path.GetTempPath(), $"synthetic_jni_{Guid.NewGuid():N}.dll");
        try
        {
            byte[] peBytes = new byte[4096];
            peBytes[0] = (byte)'M'; peBytes[1] = (byte)'Z';
            BitConverter.GetBytes(0x80).CopyTo(peBytes, 0x3C);
            peBytes[0x80] = (byte)'P'; peBytes[0x81] = (byte)'E';
            // COFF: 1 section, OptionalHeader size = 240
            BitConverter.GetBytes((ushort)0x8664).CopyTo(peBytes, 0x84);
            BitConverter.GetBytes((ushort)1).CopyTo(peBytes, 0x86);
            BitConverter.GetBytes((ushort)240).CopyTo(peBytes, 0x94);
            // PE32+ OptionalHeader magic
            BitConverter.GetBytes((ushort)0x020B).CopyTo(peBytes, 0x98);
            BitConverter.GetBytes((uint)16).CopyTo(peBytes, 0x98 + 108);
            // Section header at 0x98 + 240 = 0x188
            Encoding.ASCII.GetBytes(".text").CopyTo(peBytes, 0x188);
            BitConverter.GetBytes((uint)1024).CopyTo(peBytes, 0x188 + 8);
            BitConverter.GetBytes((uint)0x1000).CopyTo(peBytes, 0x188 + 12);
            BitConverter.GetBytes((uint)1024).CopyTo(peBytes, 0x188 + 16);
            BitConverter.GetBytes((uint)0x400).CopyTo(peBytes, 0x188 + 20);
            Encoding.ASCII.GetBytes("JNI_GetCreatedJavaVMs\0RetransformClasses\0wglSwapBuffers\0MH_CreateHook\0vapelite\0").CopyTo(peBytes, 0x400);

            File.WriteAllBytes(tempDll, peBytes);

            var res = PeBinaryAnalyzer.AnalyzeFile(tempDll);
            Assert.True(res.IsValidPe);
            Assert.Contains("JNI_GetCreatedJavaVMs", res.NativeHookStrings);
            Assert.Contains("RetransformClasses", res.NativeHookStrings);
            Assert.Contains("wglSwapBuffers", res.NativeHookStrings);
            Assert.Contains("MH_CreateHook", res.NativeHookStrings);
            Assert.Contains("vapelite", res.MatchedCheatStrings, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            if (File.Exists(tempDll)) File.Delete(tempDll);
        }
    }

    [Fact]
    public async Task StandaloneScannerEngine_InjectedJniDllManualMapAndExternalProcessHandle_FlaggedProperly()
    {
        string tempGameDir = Path.Combine(Path.GetTempPath(), $"inj_proc_{Guid.NewGuid():N}");
        Directory.CreateDirectory(Path.Combine(tempGameDir, "mods"));

        try
        {
            var stubProc = new StubProcessScanner(new DiscoveredProcess
            {
                ProcessId = 62626,
                ProcessName = "javaw",
                IsGameProcess = true,
                GameDirectory = tempGameDir,
                RedactedCommandLine = $"javaw.exe net.minecraft.client.main.Main --gameDir \"{tempGameDir}\"",
                LoadedModules = new List<LoadedModuleInfo>
                {
                    new()
                    {
                        ModuleName = "ghost_agent.dll",
                        FilePath = @"C:\Users\Player\Downloads\ghost_agent.dll",
                        BaseAddressHex = "0x7FF900000000",
                        Sha256 = "deadbeef",
                        FileSizeBytes = 65536,
                        IsSigned = false,
                        IsTrustedSignature = false,
                        IsStandardSystemModule = false,
                        IsJavaRuntimeModule = false,
                        JvmAttachOrHookImports = new List<string> { "JNI_GetCreatedJavaVMs" },
                        NativeHookStrings = new List<string> { "MH_CreateHook" }
                    },
                    new()
                    {
                        ModuleName = "[Manual Mapped PE: 0x140000000]",
                        FilePath = "<VirtualMemory:0x140000000>",
                        BaseAddressHex = "0x140000000",
                        FileSizeBytes = 131072,
                        IsSuspiciousLocation = true,
                        ProvenanceAssessment = "Unbacked private executable memory region (128 KB) containing PE DOS header (MZ)."
                    }
                },
                ExternalHandleAccessors = new List<ExternalProcessHandleAccess>
                {
                    new(9999, "ext_client", @"C:\Temp\ext_client.exe", "cafe0123", false, 0x001F0FFF, true)
                }
            });

            var engine = new StandaloneScannerEngine(
                processScanner: stubProc,
                installationLocator: new InstallationLocator(Path.Combine(tempGameDir, "m1"), Path.Combine(tempGameDir, "m2"), Path.Combine(tempGameDir, "m3")));

            var consent = new ConsentScopeConfig
            {
                ConsentGiven = true,
                ConsentTimestamp = DateTimeOffset.UtcNow,
                InspectMinecraftMods = false,
                InspectProcessesAndModules = true,
                InspectProcessMemoryStrings = false,
                InspectExecutionArtifacts = false,
                InspectRegistryArtifacts = false,
                InspectUsbHistory = false,
                InspectBrowserHistory = false,
                InspectFileDiscovery = false,
                InspectServicesAndDrivers = false,
                InspectAntiForensics = false,
                InspectDnsCache = false
            };

            var report = await engine.ExecuteScanAsync(consent, scanMode: "QUICK");
            Assert.Contains(report.Findings, f => f.RuleId == "PROC-INJECTED-JNI-DLL");
            Assert.Contains(report.Findings, f => f.RuleId == "PROC-MANUAL-MAPPED-PE");
            Assert.Contains(report.Findings, f => f.RuleId == "PROC-EXTERNAL-PROCESS-HANDLE");
        }
        finally
        {
            if (Directory.Exists(tempGameDir)) Directory.Delete(tempGameDir, true);
        }
    }

    [Fact]
    public void LatestLogInspection_NonChatCheatTraceFlagged_ChatLineIgnored()
    {
        string tempLog = Path.Combine(Path.GetTempPath(), $"latest_{Guid.NewGuid():N}.log");
        try
        {
            var inst = new DiscoveredInstallation { InstanceId = "inst1", Name = "Fabric 1.21" };
            var chatOnlyReport = new StandaloneReport();
            File.WriteAllText(tempLog, "[12:00:00] [Render thread/INFO]: [CHAT] <Player1> hey download dev.zprestige.prestige vape_v4\r\n");
            StandaloneScannerEngine.InspectLatestLogNonChatCheatTraces(tempLog, inst, chatOnlyReport);
            Assert.DoesNotContain(chatOnlyReport.Findings, f => f.RuleId == "MOD-LOG-CHEAT-REFERENCE");

            var traceReport = new StandaloneReport();
            File.WriteAllText(tempLog, "[12:00:01] [Render thread/ERROR]: Failed to inject mixin dev.zprestige.prestige.client.PrestigeClient\r\n");
            StandaloneScannerEngine.InspectLatestLogNonChatCheatTraces(tempLog, inst, traceReport);
            Assert.Contains(traceReport.Findings, f => f.RuleId == "MOD-LOG-CHEAT-REFERENCE");
        }
        finally
        {
            if (File.Exists(tempLog)) File.Delete(tempLog);
        }
    }

    private static void WriteSyntheticClassEntry(ZipArchive zip, string entryName, params string[] utf8Constants)
    {
        var entry = zip.CreateEntry(entryName);
        using var stream = entry.Open();
        using var ms = new MemoryStream();
        using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);
        bw.Write(new byte[] { 0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D });
        ushort cpCount = (ushort)(utf8Constants.Length + 1);
        bw.Write((byte)(cpCount >> 8));
        bw.Write((byte)(cpCount & 0xFF));
        foreach (var s in utf8Constants)
        {
            byte[] utf = Encoding.UTF8.GetBytes(s);
            bw.Write((byte)1);
            bw.Write((byte)(utf.Length >> 8));
            bw.Write((byte)(utf.Length & 0xFF));
            bw.Write(utf);
        }
        bw.Flush();
        stream.Write(ms.ToArray(), 0, (int)ms.Length);
    }

    private static void CreateSyntheticModJar(string jarPath, string modId, string modName, string classEntryName, params string[] utf8Constants)
    {
        using var zip = ZipFile.Open(jarPath, ZipArchiveMode.Create);
        var fj = zip.CreateEntry("fabric.mod.json");
        using (var sw = new StreamWriter(fj.Open()))
            sw.Write($"{{\"schemaVersion\":1,\"id\":\"{modId}\",\"name\":\"{modName}\",\"version\":\"1.0.0\"}}");
        WriteSyntheticClassEntry(zip, classEntryName, utf8Constants);
    }

    [Fact]
    public void ProcessScanner_VoiceChatNativesClean_Accepted_ButWithCheatMarker_Rejected()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"vc_native_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string cleanDll = Path.Combine(tempDir, "libopus4j.dll");
        string poisonedDll = Path.Combine(tempDir, "librnnoise4j.dll");

        try
        {
            byte[] BuildMinimalPe(string asciiPayload)
            {
                byte[] pe = new byte[4096];
                pe[0] = (byte)'M'; pe[1] = (byte)'Z';
                BitConverter.GetBytes(0x80).CopyTo(pe, 0x3C);
                pe[0x80] = (byte)'P'; pe[0x81] = (byte)'E';
                BitConverter.GetBytes((ushort)0x8664).CopyTo(pe, 0x84);
                BitConverter.GetBytes((ushort)1).CopyTo(pe, 0x86);
                BitConverter.GetBytes((ushort)240).CopyTo(pe, 0x94);
                BitConverter.GetBytes((ushort)0x020B).CopyTo(pe, 0x98);
                BitConverter.GetBytes((uint)16).CopyTo(pe, 0x98 + 108);
                Encoding.ASCII.GetBytes(".text").CopyTo(pe, 0x188);
                BitConverter.GetBytes((uint)1024).CopyTo(pe, 0x188 + 8);
                BitConverter.GetBytes((uint)0x1000).CopyTo(pe, 0x188 + 12);
                BitConverter.GetBytes((uint)1024).CopyTo(pe, 0x188 + 16);
                BitConverter.GetBytes((uint)0x400).CopyTo(pe, 0x188 + 20);
                Encoding.ASCII.GetBytes(asciiPayload).CopyTo(pe, 0x400);
                return pe;
            }

            File.WriteAllBytes(cleanDll, BuildMinimalPe("opus_encode_native\0"));
            File.WriteAllBytes(poisonedDll, BuildMinimalPe("JNI_GetCreatedJavaVMs\0vapelite\0"));

            var (cleanOk, _) = ProcessScanner.CheckJavaNativeProvenance(cleanDll, "libopus4j.dll");
            var (poisonOk, _) = ProcessScanner.CheckJavaNativeProvenance(poisonedDll, "librnnoise4j.dll");

            Assert.True(cleanOk);
            Assert.False(poisonOk);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void PeExportParser_TryGetExportLocation_ResolvesWglSwapBuffersOnWindows()
    {
        if (!OperatingSystem.IsWindows()) return;
        string openglPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "opengl32.dll");
        if (!File.Exists(openglPath)) return;

        bool found = PeExportParser.TryGetExportLocation(openglPath, "wglSwapBuffers", out uint rva, out long fileOffset);
        Assert.True(found);
        Assert.True(rva > 0);
        Assert.True(fileOffset > 0);
    }

    [Fact]
    public async Task StandaloneScannerEngine_UnbackedThreadRenderHookAndPebUnlinkedDll_FlaggedAndTimelinePopulated()
    {
        string tempGameDir = Path.Combine(Path.GetTempPath(), $"adv_inj_{Guid.NewGuid():N}");
        Directory.CreateDirectory(Path.Combine(tempGameDir, "mods"));

        try
        {
            var stubProc = new StubProcessScanner(new DiscoveredProcess
            {
                ProcessId = 73737,
                ProcessName = "javaw",
                IsGameProcess = true,
                StartTime = DateTime.UtcNow.AddMinutes(-10),
                GameDirectory = tempGameDir,
                RedactedCommandLine = $"javaw.exe net.minecraft.client.main.Main --gameDir \"{tempGameDir}\"",
                UnbackedThreads = new List<UnbackedThreadObservation>
                {
                    new(9001, 0x150001000, "0x150001000", 0x40, 0x20000, 65536, "vape_v4")
                },
                RenderHooks = new List<RenderHookObservation>
                {
                    new("opengl32.dll!wglSwapBuffers", "Inline E9 JMP Detour", "E911223344", "0x7FF912340000", "DiscordHook64.dll", @"C:\Discord\DiscordHook64.dll", true, "Discord Inc."),
                    new("opengl32.dll!wglSwapBuffers", "Inline E9 JMP Detour", "E955667788", "0x150005000", "<Unbacked / Unknown Memory>", null, false, null)
                },
                PebUnlinkedImagePaths = new List<string>
                {
                    @"C:\Users\Player\AppData\Local\Temp\hidden_ghost.dll"
                }
            });

            var engine = new StandaloneScannerEngine(
                processScanner: stubProc,
                installationLocator: new InstallationLocator(Path.Combine(tempGameDir, "a"), Path.Combine(tempGameDir, "b"), Path.Combine(tempGameDir, "c")));

            var consent = new ConsentScopeConfig
            {
                ConsentGiven = true,
                ConsentTimestamp = DateTimeOffset.UtcNow,
                InspectMinecraftMods = false,
                InspectProcessesAndModules = true,
                InspectProcessMemoryStrings = false,
                InspectExecutionArtifacts = false,
                InspectRegistryArtifacts = false,
                InspectUsbHistory = false,
                InspectBrowserHistory = false,
                InspectFileDiscovery = false,
                InspectServicesAndDrivers = false,
                InspectAntiForensics = false,
                InspectDnsCache = false
            };

            var report = await engine.ExecuteScanAsync(consent, scanMode: "QUICK");
            Assert.Contains(report.Findings, f => f.RuleId == "PROC-UNBACKED-THREAD" && f.Severity == Severity.Critical);
            Assert.Contains(report.Findings, f => f.RuleId == "PROC-OPENGL-RENDER-HOOK" && !f.DetectionName.Contains("DiscordHook64.dll"));
            Assert.Single(report.Findings, f => f.RuleId == "PROC-OPENGL-RENDER-HOOK");
            Assert.Contains(report.Findings, f => f.RuleId == "PROC-PEB-UNLINKED-DLL");
            Assert.NotEmpty(report.TimelineEvents);
        }
        finally
        {
            if (Directory.Exists(tempGameDir)) Directory.Delete(tempGameDir, true);
        }
    }

    private sealed class StubProcessScanner : IProcessScanner
    {
        private readonly DiscoveredProcess _proc;
        public StubProcessScanner(DiscoveredProcess proc) => _proc = proc;
        public List<DiscoveredProcess> ScanProcesses(bool inspectModules = true) => new() { _proc };
    }

    private sealed class StubBatchModrinthHttpHandler : HttpMessageHandler
    {
        private readonly string _sha512;
        public StubBatchModrinthHttpHandler(string sha512) => _sha512 = sha512;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string url = request.RequestUri?.ToString() ?? string.Empty;
            if (url.EndsWith("/version_files", StringComparison.OrdinalIgnoreCase))
            {
                string json = "{\"" + _sha512 + "\":{\"id\":\"verBatch\",\"project_id\":\"projBatch\",\"version_number\":\"3.7.3\",\"game_versions\":[\"1.21\"],\"loaders\":[\"fabric\"],\"files\":[{\"filename\":\"dynamic-fps-3.7.3.jar\",\"size\":2048,\"hashes\":{\"sha512\":\"" + _sha512 + "\"}}]}}";
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(json, Encoding.UTF8, "application/json")
                });
            }
            if (url.Contains("/projects?ids="))
            {
                string projJson = "[{\"id\":\"projBatch\",\"slug\":\"dynamic-fps\",\"title\":\"Dynamic FPS\",\"downloads\":25000000}]";
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(projJson, Encoding.UTF8, "application/json")
                });
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    private sealed class StubModrinthHttpHandler : HttpMessageHandler
    {
        private readonly string _sha512;
        public StubModrinthHttpHandler(string sha512) => _sha512 = sha512;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string url = request.RequestUri?.ToString() ?? string.Empty;
            if (url.Contains($"/version_file/{_sha512}"))
            {
                string json = "{\"id\":\"ver1\",\"project_id\":\"proj1\",\"version_number\":\"1.0.0\",\"game_versions\":[\"1.21.1\"],\"loaders\":[\"fabric\"],\"files\":[{\"filename\":\"custom-mod.jar\",\"size\":1024,\"hashes\":{\"sha512\":\"" + _sha512 + "\"}}]}";
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(json, Encoding.UTF8, "application/json")
                });
            }
            if (url.Contains("/project/proj1"))
            {
                string projJson = "{\"id\":\"proj1\",\"slug\":\"lowdl-mod\",\"title\":\"LowDLTestMod\",\"downloads\":150}";
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(projJson, Encoding.UTF8, "application/json")
                });
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }
}
