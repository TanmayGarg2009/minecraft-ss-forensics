using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.Data.Sqlite;
using MinecraftSsForensics.Scanner.Archive;
using MinecraftSsForensics.Scanner.Cli;
using MinecraftSsForensics.Scanner.Collectors;
using MinecraftSsForensics.Scanner.Correlation;
using MinecraftSsForensics.Scanner.Engine;
using MinecraftSsForensics.Scanner.Export;
using MinecraftSsForensics.Scanner.LogsAndHistory;
using MinecraftSsForensics.Scanner.Models;
using MinecraftSsForensics.Scanner.Policy;
using MinecraftSsForensics.Scanner.Verification;
using Xunit;

namespace MinecraftSsForensics.Scanner.Tests;

public class V31ForensicEnhancementsTests : IDisposable
{
    private readonly string _workspace;

    public V31ForensicEnhancementsTests()
    {
        _workspace = Path.Combine(Path.GetTempPath(), $"SsForensicsV31Tests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_workspace);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_workspace))
                Directory.Delete(_workspace, recursive: true);
        }
        catch { }
    }

    [Fact]
    public void CheatingLikelihood_UnknownModsAndBenignRenamedMod_StaysZeroPercent()
    {
        var report = new StandaloneReport();
        for (int i = 0; i < 15; i++)
        {
            report.ModInventory.Add(new DiscoveredModItem
            {
                Name = $"CommunityMod{i}",
                FileName = $"community-{i}.jar",
                VerificationState = "UNKNOWN_OR_UNLISTED",
                GameplayPolicy = "NEEDS_REVIEW"
            });
        }
        report.Findings.Add(new FindingRecord
        {
            RuleId = "INFO-RENAMED-MOD",
            FindingTitle = "Renamed Verified Mod",
            Severity = Severity.Informational,
            Classification = FindingClassification.Informational
        });
        report.Findings.Add(new FindingRecord
        {
            RuleId = "FILE-STAGED-ANTICHEAT-PLUGIN",
            FindingTitle = "GrimAC Server Plugin",
            Severity = Severity.Informational,
            Classification = FindingClassification.Informational
        });

        var result = CheatingLikelihoodCalculator.Evaluate(report, hasUnavailableRequiredTelemetry: false);

        Assert.Equal(0, result.ScorePercent);
        Assert.Equal("Very Low", result.Band);
    }

    [Fact]
    public void CheatingLikelihood_AntiForensicsOnly_CappedAtModerateCeiling()
    {
        var report = new StandaloneReport();
        report.Findings.Add(new FindingRecord
        {
            RuleId = "ANTIFORENSIC-EVENTLOG-CLEARED",
            FindingTitle = "System Event Log Cleared",
            Severity = Severity.High,
            Classification = FindingClassification.StrongIndicator,
            EvidenceCategory = EvidenceCategory.Historical
        });
        report.Findings.Add(new FindingRecord
        {
            RuleId = "ANTIFORENSIC-TELEMETRY-SERVICE-STOPPED",
            FindingTitle = "SysMain Stopped",
            Severity = Severity.Medium,
            Classification = FindingClassification.NeedsReview,
            EvidenceCategory = EvidenceCategory.Historical
        });

        var result = CheatingLikelihoodCalculator.Evaluate(report, hasUnavailableRequiredTelemetry: true);

        Assert.InRange(result.ScorePercent, 15, 42);
        Assert.Contains("restricted", result.Summary, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(result.Factors, f => f.Contains("Caveat:", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void CheatingLikelihood_DiskCheatVsActiveMinecraftRuntime_StrictlyDifferentiated()
    {
        var diskOnly = new StandaloneReport
        {
            Verdict = new InvestigationVerdict { OverallAssessment = InvestigationVerdict.ProhibitedArtifactNotActive }
        };
        diskOnly.Findings.Add(new FindingRecord
        {
            RuleId = "FILE-STAGED-CHEAT-JAR",
            FindingTitle = "Staged Cheat JAR in Downloads",
            FilePath = @"C:\Users\Player\Downloads\doomsday.jar",
            Severity = Severity.High,
            Classification = FindingClassification.ConfirmedCheatArtifact,
            EvidenceCategory = EvidenceCategory.Disk
        });

        var diskScore = CheatingLikelihoodCalculator.Evaluate(diskOnly, false);
        Assert.InRange(diskScore.ScorePercent, 20, 68);

        var activeRuntime = new StandaloneReport
        {
            Verdict = new InvestigationVerdict { OverallAssessment = InvestigationVerdict.StrongEvidenceMinecraft }
        };
        activeRuntime.Findings.Add(new FindingRecord
        {
            RuleId = "PROC-CHEAT-CORROBORATED-ACTIVE",
            FindingTitle = "Confirmed Cheat Active in Running Minecraft Instance",
            TargetProcessName = "javaw.exe",
            TargetProcessId = 4420,
            Severity = Severity.Critical,
            Classification = FindingClassification.ConfirmedCheatArtifact,
            EvidenceCategory = EvidenceCategory.ActiveInScanWindow
        });
        activeRuntime.Findings.Add(new FindingRecord
        {
            RuleId = "PROC-INJECTED-JNI-DLL",
            FindingTitle = "Cheat-Linked Unsigned DLL Loaded",
            TargetProcessName = "javaw.exe",
            TargetProcessId = 4420,
            Severity = Severity.Critical,
            Classification = FindingClassification.StrongIndicator,
            EvidenceCategory = EvidenceCategory.Injected
        });

        var activeScore = CheatingLikelihoodCalculator.Evaluate(activeRuntime, false);
        Assert.InRange(activeScore.ScorePercent, 78, 99);
        Assert.True(activeScore.ScorePercent > diskScore.ScorePercent + 30);
    }

    [Fact]
    public void ModPolicyRegistry_HasNoDuplicatesAndSupportsUnifiedAllModes()
    {
        var reg = new ModPolicyRegistry();
        var allPolicies = reg.GetAllPolicies();

        Assert.Equal(allPolicies.Count, allPolicies.Select(p => p.PolicyId).Distinct(StringComparer.OrdinalIgnoreCase).Count());

        var unified = reg.GetPolicy("all");
        Assert.Equal("all-modes-v1", unified.PolicyId);

        var engine = new ModPolicyEngine(reg);
        var verifiedModResult = new ModVerificationResult { State = ModVerificationState.VERIFIED_EXACT_RELEASE };

        var sodium = engine.EvaluateMod(new DiscoveredMod { FileName = "sodium.jar", Metadata = new ModMetadata { ModId = "sodium", ModName = "Sodium", ParseSuccess = true } }, verifiedModResult, unified);
        var walksy = engine.EvaluateMod(new DiscoveredMod { FileName = "walksy.jar", Metadata = new ModMetadata { ModId = "walksyoptimizer", ModName = "Walksy Crystal Optimizer", ParseSuccess = true } }, verifiedModResult, unified);
        var freecam = engine.EvaluateMod(new DiscoveredMod { FileName = "freecam.jar", Metadata = new ModMetadata { ModId = "freecam", ModName = "Freecam", ParseSuccess = true } }, verifiedModResult, unified);

        Assert.Equal(GameplayPolicy.ALLOWED, sodium.Policy);
        Assert.Equal(GameplayPolicy.NEEDS_REVIEW, walksy.Policy);
        Assert.Equal(GameplayPolicy.PROHIBITED, freecam.Policy);
    }

    [Fact]
    public void BinaryMagicDetector_ValidatesPeHeadersStrictlyWithoutRandomMzFalsePositives()
    {
        string pePath = Path.Combine(_workspace, "cache.tmp");
        byte[] validPe = new byte[128];
        validPe[0] = 0x4D; validPe[1] = 0x5A; // MZ
        BitConverter.GetBytes(0x50).CopyTo(validPe, 0x3C); // e_lfanew = 0x50
        validPe[0x50] = 0x50; validPe[0x51] = 0x45; // PE\0\0
        File.WriteAllBytes(pePath, validPe);

        string fakeMzPath = Path.Combine(_workspace, "texture.png");
        byte[] randomMz = new byte[128];
        randomMz[0] = 0x4D; randomMz[1] = 0x5A; // Coincidental MZ bytes, invalid PE offset
        File.WriteAllBytes(fakeMzPath, randomMz);

        Assert.True(BinaryMagicDetector.HasVerifiedPeHeader(pePath));
        Assert.False(BinaryMagicDetector.HasVerifiedPeHeader(fakeMzPath));
    }

    [Fact]
    public async Task Engine_DetectsNestedModsCloakedShaderPayloadsAndDisguisedPeFiles()
    {
        string instDir = Path.Combine(_workspace, "TestProfile");
        string nestedMods = Path.Combine(instDir, "mods", "hidden", "sub");
        string shaderDir = Path.Combine(instDir, "shaderpacks");
        string configDir = Path.Combine(instDir, "config");
        Directory.CreateDirectory(nestedMods);
        Directory.CreateDirectory(shaderDir);
        Directory.CreateDirectory(configDir);

        // 1. Nested cheat jar 2+ folders deep inside mods/
        string nestedJar = Path.Combine(nestedMods, "doomsday-helper.jar");
        using (var zip = ZipFile.Open(nestedJar, ZipArchiveMode.Create))
        {
            var modJson = zip.CreateEntry("fabric.mod.json");
            using (var w = new StreamWriter(modJson.Open()))
                await w.WriteAsync("{\"schemaVersion\":1,\"id\":\"doomsdayclient\",\"name\":\"DoomsdayClient\",\"version\":\"1.0\"}");
            var cls = zip.CreateEntry("bot/DoomsdayClient.class");
            using var cw = cls.Open();
            await cw.WriteAsync(new byte[] { 0xCA, 0xFE, 0xBA, 0xBE });
        }

        // 2. Shaderpack zip smuggling a .dll and .class inside shaders/
        string cloakedShader = Path.Combine(shaderDir, "ComplementaryClean.zip");
        using (var zip = ZipFile.Open(cloakedShader, ZipArchiveMode.Create))
        {
            var shaderFile = zip.CreateEntry("shaders/gbuffers_terrain.fsh");
            using (var w = new StreamWriter(shaderFile.Open()))
                await w.WriteAsync("void main() {}");
            var smuggled = zip.CreateEntry("shaders/payload/slinkyhook.dll");
            using var sw = smuggled.Open();
            await sw.WriteAsync(new byte[] { 0x4D, 0x5A, 0x90, 0x00 });
        }

        // 3. Disguised PE executable masquerading as .png in config/
        string disguisedCfg = Path.Combine(configDir, "badge.png");
        byte[] validPe = new byte[128];
        validPe[0] = 0x4D; validPe[1] = 0x5A;
        BitConverter.GetBytes(0x50).CopyTo(validPe, 0x3C);
        validPe[0x50] = 0x50; validPe[0x51] = 0x45;
        File.WriteAllBytes(disguisedCfg, validPe);

        var engine = new StandaloneScannerEngine(installationDiscoveryOverride: () => new List<DiscoveredInstallation>
        {
            new DiscoveredInstallation
            {
                InstanceId = "test-inst",
                Name = "Test Profile",
                LauncherType = "Custom",
                GameDirectory = instDir,
                ModsPath = Path.Combine(instDir, "mods"),
                ConfigPath = configDir,
                LogsPath = Path.Combine(instDir, "logs"),
                DirectoryExists = true,
                IsAccessible = true
            }
        });

        var consent = new ConsentScopeConfig
        {
            ConsentGiven = true,
            InspectProcessesAndModules = false,
            InspectExecutionArtifacts = false,
            InspectRegistryArtifacts = false,
            InspectUsbHistory = false,
            InspectFileDiscovery = false,
            InspectServicesAndDrivers = false,
            InspectAntiForensics = false,
            InspectDnsCache = false
        };

        var report = await engine.ExecuteScanAsync(consent, policy: new ModPolicyRegistry().GetPolicy("all"));

        Assert.Contains(report.ModInventory, m => m.FileName == "doomsday-helper.jar");
        Assert.Contains(report.Findings, f => f.RuleId == "MOD-PACK-CLOAKED-PAYLOAD" && (f.FilePath?.Contains("ComplementaryClean.zip") ?? false));
        Assert.Contains(report.Findings, f => f.RuleId == "FILE-DISGUISED-PAYLOAD" && (f.FilePath?.Contains("badge.png") ?? false));
        Assert.True(report.Verdict.LikelihoodScorePercent >= 30);
    }

    [Fact]
    public void FileDiscoveryScanner_DetectsAhkMacroVssDeletionAndPeripheralMacroConfigs()
    {
        string staging = Path.Combine(_workspace, "staging");
        Directory.CreateDirectory(staging);

        string ahk = Path.Combine(staging, "combat.ahk");
        File.WriteAllText(ahk, "LButton::\nLoop {\n  if !GetKeyState(\"LButton\", \"P\")\n    break\n  Send, {LButton}\n  Sleep, 25 ; minecraft crystal cps\n}");

        string vssBat = Path.Combine(staging, "clean.bat");
        File.WriteAllText(vssBat, "@echo off\nvssadmin delete shadows /all /quiet\nwevtutil cl System\n");

        var scanner = new FileDiscoveryScanner();
        scanner.ScanDirectoryForArtifacts(staging, out var findings);

        Assert.Contains(findings, f => f.RuleId == "MACRO-SCRIPT-ARTIFACT" && f.FilePath == ahk);
        Assert.Contains(findings, f => f.RuleId == "FILE-SCRIPT-STAGER-OR-CLICKER" && f.FilePath == vssBat);

        string macroDir = Path.Combine(_workspace, "LGHUB");
        Directory.CreateDirectory(macroDir);
        File.WriteAllText(Path.Combine(macroDir, "benign.json"), "{\"dpi\": 800, \"profile\": \"Desktop\"}");
        File.WriteAllText(Path.Combine(macroDir, "pvp.lua"), "-- butterfly autoclick 20cps for pvp");

        var macroFindings = new List<FindingRecord>();
        FileDiscoveryScanner.ScanPeripheralMacroConfigs(macroFindings, new[] { macroDir });

        Assert.Single(macroFindings);
        Assert.Equal("MACRO-PERIPHERAL-CONFIG", macroFindings[0].RuleId);
        Assert.Contains("autoclick", macroFindings[0].FindingTitle, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void BrowserHistoryScanner_ParsesFirefoxPlacesSqliteForCheatDomains()
    {
        string placesDb = Path.Combine(_workspace, "places.sqlite");
        using (var conn = new SqliteConnection($"Data Source={placesDb}"))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER);";
            cmd.ExecuteNonQuery();

            long unixUs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * 1000L;
            cmd.CommandText = $"INSERT INTO moz_places (url, title, visit_count, last_visit_date) VALUES ('https://vape.gg/features?token=secret', 'Vape Client', 4, {unixUs});";
            cmd.ExecuteNonQuery();
        }

        var items = new List<BrowserHistoryItem>();
        var findings = new List<FindingRecord>();
        var browserScanner = new BrowserHistoryScanner();

        bool ok = browserScanner.QueryFirefoxSqlite("Mozilla Firefox (default)", placesDb, items, findings, out string err);

        Assert.True(ok, err);
        Assert.Single(items);
        Assert.Equal("vape.gg", items[0].Domain);
        Assert.Contains(findings, f => f.RuleId == "BROWSER-CHEAT-SITE-VISIT");
    }

    [Fact]
    public void CliOptions_FullAuditAndGuiFlags_WireUnifiedDefaultsAndHtmlDashboard()
    {
        var parsed = ScanCliOptions.Parse(new[] { "scan", "--consent", "--full-audit", "--gui" });

        Assert.True(parsed.Success);
        Assert.NotNull(parsed.Options);
        Assert.True(parsed.Options.IncludeBrowserHistory);
        Assert.True(parsed.Options.EnableOnlineVerification);
        Assert.True(parsed.Options.OpenGui);
        Assert.Equal("all-modes-v1", parsed.Options.Policy);
        Assert.Contains("html", parsed.Options.Formats);

        var report = new StandaloneReport
        {
            PolicyEvaluation = new PolicyEvaluationSummary { AppliedGamemode = "All Gamemodes" },
            Verdict = new InvestigationVerdict
            {
                OverallAssessment = InvestigationVerdict.SuspiciousRuntimeReview,
                LikelihoodScorePercent = 64,
                LikelihoodBand = "High",
                LikelihoodSummary = "64% (High): Test likelihood summary",
                LikelihoodFactors = new() { "+Test factor for C:\\Users\\VictimUser\\Desktop" }
            }
        };
        report.MinecraftInstallations.Add(new MinecraftInstallationInfo
        {
            InstanceId = "inst-1",
            Name = "<script>alert('xss')</script>Profile",
            LauncherType = "SKlauncher",
            RootPath = @"C:\Users\VictimUser\AppData\Roaming\.minecraft",
            ModsPath = @"C:\Users\VictimUser\AppData\Roaming\.minecraft\mods",
            InspectionStatus = "Inspected"
        });
        report.ModInventory.Add(new DiscoveredModItem
        {
            MinecraftInstanceId = "inst-1",
            Name = "Sodium",
            FileName = "sodium.jar",
            Sha256 = "abcdef1234567890",
            Verified = true,
            VerificationState = "VERIFIED_EXACT_RELEASE",
            VerificationProvider = "Modrinth",
            DownloadCount = 1234567,
            GameplayPolicy = "ALLOWED"
        });

        report.RegistryEvidence.Add(new RegistryEvidenceItem
        {
            KeyPath = @"C:\Users\VictimUser\AppData\Roaming\Microsoft\Windows\Recent",
            ValueName = @"C:\Users\VictimUser\Desktop\tool.exe",
            ValueData = @"""C:\Users\VictimUser\AppData\Local\App\app.exe"" --launch"
        });
        report.CollectionOutcomes.Add(MinecraftSsForensics.Scanner.Observations.CollectionOutcome.PartiallySucceeded(
            "Instance:test", 0, TimeSpan.Zero, @"No mod folder at C:\Users\VictimUser\AppData\Roaming\.minecraft\mods"));

        report.Findings.Add(new FindingRecord
        {
            RuleId = "CHEAT-BYTECODE-CLASS",
            FindingTitle = "Cheat Bytecode Match: ExampleClient",
            Severity = Severity.Critical,
            Classification = FindingClassification.ConfirmedCheatArtifact,
            FilePath = @"C:\Users\VictimUser\AppData\Roaming\.minecraft\mods\client.jar",
            WhatIsProven = "Cheat package signature present inside JAR.",
            WhatIsNotProven = "Active runtime injection not established while game is closed."
        });

        string html = StandaloneHtmlExporter.ExportToHtml(report);
        string json = PortableJsonExporter.ExportToJson(report);

        Assert.DoesNotContain("<script>alert('xss')</script>", html);
        Assert.DoesNotContain("VictimUser", html);
        Assert.DoesNotContain("VictimUser", json);
        Assert.Contains("[REDACTED_USER]", html);
        Assert.Contains("[REDACTED_USER]", json);
        Assert.Contains("64%", html);
        Assert.Contains("Instances &amp; Mods", html);
        Assert.Contains("Processes &amp; DLLs", html);
        Assert.Contains("History &amp; Files", html);
        Assert.Contains("Correlation &amp; Scope", html);
        Assert.Contains("What This Proves", html);
        Assert.Contains("Limitations &amp; Not Proven", html);
        Assert.Contains("Key Cheat &amp; Security Alerts", html);
        Assert.Contains("1,234,567 downloads", html);
    }

    [Fact]
    public async Task SafeArchiveInspector_IgnoresBenignNativeLibsWhileFlaggingCheatDlls()
    {
        var inspector = new SafeArchiveInspector();

        string benignJar = Path.Combine(_workspace, "netty-benign.jar");
        using (var zip = ZipFile.Open(benignJar, ZipArchiveMode.Create))
        {
            var modJson = zip.CreateEntry("fabric.mod.json");
            using (var w = new StreamWriter(modJson.Open()))
                await w.WriteAsync("{\"schemaVersion\":1,\"id\":\"benignnetty\",\"name\":\"Benign Netty\",\"version\":\"1.0.0\"}");

            foreach (string benignDll in new[]
            {
                "META-INF/native/netty_quiche42_windows_x86_64.dll",
                "com/sun/jna/win32-x86-64/jnidispatch.dll",
                "org/sqlite/native/Windows/x86_64/sqlitejdbc.dll"
            })
            {
                var e = zip.CreateEntry(benignDll);
                using var s = e.Open();
                await s.WriteAsync(new byte[] { 0x4D, 0x5A, 0x90, 0x00 });
            }
        }

        var benignMeta = await inspector.InspectModJarAsync(benignJar);
        Assert.Empty(benignMeta.EmbeddedExecutables);

        string suspectJar = Path.Combine(_workspace, "disguised-cheat.jar");
        using (var zip = ZipFile.Open(suspectJar, ZipArchiveMode.Create))
        {
            foreach (string cheatNative in new[]
            {
                "io/imgui/java/native-bin/imgui-java64.dll",
                "META-INF/native/slinkyhook.dll",
                "payload/helper.exe"
            })
            {
                var e = zip.CreateEntry(cheatNative);
                using var s = e.Open();
                await s.WriteAsync(new byte[] { 0x4D, 0x5A, 0x90, 0x00 });
            }
        }

        var suspectMeta = await inspector.InspectModJarAsync(suspectJar);
        Assert.Contains("io/imgui/java/native-bin/imgui-java64.dll", suspectMeta.EmbeddedExecutables);
        Assert.Contains("META-INF/native/slinkyhook.dll", suspectMeta.EmbeddedExecutables);
        Assert.Contains("payload/helper.exe", suspectMeta.EmbeddedExecutables);
    }

    [Fact]
    public void RegistryScanner_IgnoresNonWindowsBuildShortcutsWhileFlaggingCheatShortcuts()
    {
        string recentDir = Path.Combine(_workspace, "Recent");
        Directory.CreateDirectory(recentDir);

        File.WriteAllBytes(Path.Combine(recentDir, "prestige-0.1.0-linux-x86_64.lnk"), new byte[] { 0x4C, 0x00, 0x00, 0x00 });
        File.WriteAllBytes(Path.Combine(recentDir, "meteor-macos-arm64.lnk"), new byte[] { 0x4C, 0x00, 0x00, 0x00 });
        File.WriteAllBytes(Path.Combine(recentDir, "prestige-client.lnk"), new byte[] { 0x4C, 0x00, 0x00, 0x00 });

        var records = new List<RegistryEvidenceItem>();
        var findings = new List<FindingRecord>();
        RegistryScanner.ScanRecentShortcutsInDirectory(recentDir, records, findings);

        Assert.Single(findings);
        Assert.Equal("FILE-RECENT-LNK-CHEAT", findings[0].RuleId);
        Assert.Equal(Severity.Critical, findings[0].Severity);
        Assert.Contains("prestige-client", findings[0].FindingTitle, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void StaticBytecodeAnalyzer_RequiresRobotClassForConstantPoolInputSimulation()
    {
        static byte[] CreateClassBytes(string internalClassName, string literal)
        {
            using var ms = new MemoryStream();
            void WriteU2(ushort v) { ms.WriteByte((byte)(v >> 8)); ms.WriteByte((byte)(v & 0xFF)); }
            void WriteU4(uint v) { WriteU2((ushort)(v >> 16)); WriteU2((ushort)(v & 0xFFFF)); }
            void WriteUtf8(string s)
            {
                byte[] utf8 = System.Text.Encoding.UTF8.GetBytes(s);
                ms.WriteByte(1);
                WriteU2((ushort)utf8.Length);
                ms.Write(utf8, 0, utf8.Length);
            }

            WriteU4(0xCAFEBABE);
            WriteU2(0);
            WriteU2(52);
            WriteU2(6); // 5 entries (#1..#5)
            ms.WriteByte(7); WriteU2(2); // #1 Class -> #2 (this)
            WriteUtf8(internalClassName); // #2
            ms.WriteByte(7); WriteU2(4); // #3 Class -> #4 (super)
            WriteUtf8("java/lang/Object"); // #4
            WriteUtf8(literal); // #5

            WriteU2(0x0021); // access_flags
            WriteU2(1); // this_class #1
            WriteU2(3); // super_class #3
            WriteU2(0); // interfaces_count
            WriteU2(0); // fields_count
            WriteU2(0); // methods_count
            WriteU2(0); // attributes_count
            return ms.ToArray();
        }

        string safeJar = Path.Combine(_workspace, "glfw-safe.jar");
        using (var zip = ZipFile.Open(safeJar, ZipArchiveMode.Create))
        {
            var e = zip.CreateEntry("me/example/SafeScreen.class");
            using var s = e.Open();
            byte[] cls = CreateClassBytes("me/example/SafeScreen", "glfwSetCursorPos");
            s.Write(cls, 0, cls.Length);
        }

        using (var za = ZipFile.OpenRead(safeJar))
        {
            var safeBc = StaticBytecodeAnalyzer.AnalyzeArchive(za);
            Assert.DoesNotContain(safeBc.DetectedCapabilities, c => c.CapabilityType == BytecodeCapabilityType.InputSimulation);
        }

        string robotJar = Path.Combine(_workspace, "robot-sim.jar");
        using (var zip = ZipFile.Open(robotJar, ZipArchiveMode.Create))
        {
            var e = zip.CreateEntry("me/example/AutoClicker.class");
            using var s = e.Open();
            byte[] cls = CreateClassBytes("me/example/AutoClicker", "java/awt/Robot");
            s.Write(cls, 0, cls.Length);
        }

        using (var za = ZipFile.OpenRead(robotJar))
        {
            var robotBc = StaticBytecodeAnalyzer.AnalyzeArchive(za);
            Assert.Contains(robotBc.DetectedCapabilities, c => c.CapabilityType == BytecodeCapabilityType.InputSimulation);
        }
    }

    private sealed class StubArchiveInspector : ISafeArchiveInspector
    {
        private readonly ModMetadata _meta;
        public StubArchiveInspector(ModMetadata meta) => _meta = meta;
        public Task<ModMetadata> InspectModJarAsync(string filePath, CancellationToken cancellationToken = default) => Task.FromResult(_meta);
    }

    private sealed class StubVerifier : IModVerifier
    {
        private readonly ModVerificationResult _result;
        public StubVerifier(ModVerificationResult result) => _result = result;
        public Task<ModVerificationResult> VerifyModAsync(DiscoveredMod mod, CancellationToken ct = default) => Task.FromResult(_result);
    }

    [Fact]
    public async Task StandaloneScannerEngine_SuppressesNoisySecurityAndAutomationFlagsOnHighTrustModrinthMods()
    {
        string instDir = Path.Combine(_workspace, "PackProfile");
        string modsDir = Path.Combine(instDir, "mods");
        Directory.CreateDirectory(modsDir);
        string modJar = Path.Combine(modsDir, "ImmediatelyFast-1.2.21.jar");
        File.WriteAllBytes(modJar, new byte[] { 0x50, 0x4B, 0x03, 0x04 });

        ModMetadata CreateMeta() => new ModMetadata
        {
            ModId = "immediatelyfast",
            ModName = "ImmediatelyFast",
            Version = "1.2.21",
            Loader = "Fabric",
            DuplicateZipEntryCount = 2,
            ObfuscationFlags = new List<string> { "Single-letter classes: 22%" },
            SecurityBehaviorFlags = new List<string>
            {
                "Encrypted/encoded dynamic payload loading markers (AES/Cipher + Base64 + defineClass/URLClassLoader).",
                "Reflective classloader/MethodHandles URL injection primitive (addUrlFwd / lenni0451 reflect) detected."
            },
            BytecodeAnalysis = new BytecodeAnalysisResult
            {
                DetectedCapabilities = new List<BytecodeCapabilityFinding>
                {
                    new() { CapabilityType = BytecodeCapabilityType.PacketManipulation, ClassName = "net/raphimc/Foo" }
                }
            }
        };

        List<DiscoveredInstallation> Discover() => new()
        {
            new DiscoveredInstallation
            {
                InstanceId = "pack-1",
                Name = "Pack Profile",
                LauncherType = "Official Launcher",
                GameDirectory = instDir,
                ModsPath = modsDir,
                ConfigPath = Path.Combine(instDir, "config"),
                LogsPath = Path.Combine(instDir, "logs"),
                DirectoryExists = true,
                IsAccessible = true
            }
        };

        var consent = new ConsentScopeConfig
        {
            ConsentGiven = true,
            PerformOnlineVerification = true,
            InspectProcessesAndModules = false,
            InspectExecutionArtifacts = false,
            InspectRegistryArtifacts = false,
            InspectUsbHistory = false,
            InspectFileDiscovery = false,
            InspectServicesAndDrivers = false,
            InspectAntiForensics = false,
            InspectDnsCache = false
        };

        var trustedEngine = new StandaloneScannerEngine(
            archiveInspector: new StubArchiveInspector(CreateMeta()),
            verifier: new StubVerifier(new ModVerificationResult
            {
                State = ModVerificationState.VERIFIED_EXACT_RELEASE,
                Provider = "Modrinth",
                ProjectName = "ImmediatelyFast",
                DownloadCount = 120_000
            }),
            installationDiscoveryOverride: Discover);

        var trustedReport = await trustedEngine.ExecuteScanAsync(consent, policy: new ModPolicyRegistry().GetPolicy("all"));

        Assert.DoesNotContain(trustedReport.Findings, f => f.RuleId == "MOD-BYTECODE-AUTOMATION");
        Assert.DoesNotContain(trustedReport.Findings, f => f.RuleId == "MOD-SECURITY-PRIMITIVE");
        Assert.DoesNotContain(trustedReport.Findings, f => f.RuleId == "MOD-ARCHIVE-ANOMALY");
        Assert.DoesNotContain(trustedReport.Findings, f => f.RuleId == "MOD-OBFUSCATED-BYTECODE");
        Assert.DoesNotContain(trustedReport.Findings, f => f.RuleId == "MOD-MODRINTH-LOW-DOWNLOADS");

        var lowDownloadEngine = new StandaloneScannerEngine(
            archiveInspector: new StubArchiveInspector(CreateMeta()),
            verifier: new StubVerifier(new ModVerificationResult
            {
                State = ModVerificationState.VERIFIED_EXACT_RELEASE,
                Provider = "Modrinth",
                ProjectName = "UnknownLowMod",
                DownloadCount = 120
            }),
            installationDiscoveryOverride: Discover);

        var lowReport = await lowDownloadEngine.ExecuteScanAsync(consent, policy: new ModPolicyRegistry().GetPolicy("all"));

        Assert.Contains(lowReport.Findings, f => f.RuleId == "MOD-BYTECODE-AUTOMATION");
        Assert.Contains(lowReport.Findings, f => f.RuleId == "MOD-SECURITY-PRIMITIVE");
        Assert.Contains(lowReport.Findings, f => f.RuleId == "MOD-MODRINTH-LOW-DOWNLOADS");
    }

    [Fact]
    public void CheatingLikelihood_ConfirmedHackClientBytecodeInModsFolder_ScoresAbove90Percent()
    {
        string modsJar = @"C:\Users\Player\AppData\Roaming\.sklauncher\instances\fabric-1-21-11\mods\no-chat-report.jar";
        var report = new StandaloneReport
        {
            Verdict = new InvestigationVerdict { OverallAssessment = InvestigationVerdict.ProhibitedArtifactNotActive }
        };
        report.MinecraftInstallations.Add(new MinecraftInstallationInfo
        {
            InstanceId = "sk-1",
            Name = "fabric-1-21-11",
            RootPath = @"C:\Users\Player\AppData\Roaming\.sklauncher\instances\fabric-1-21-11",
            ModsPath = @"C:\Users\Player\AppData\Roaming\.sklauncher\instances\fabric-1-21-11\mods"
        });

        report.Findings.Add(new FindingRecord
        {
            RuleId = "CHEAT-BYTECODE-CLASS",
            FindingTitle = "Cheat Bytecode / Class Match: Prestige Client",
            FilePath = modsJar,
            Severity = Severity.Critical,
            Classification = FindingClassification.ConfirmedCheatArtifact,
            EvidenceCategory = EvidenceCategory.ModIntegrity
        });

        var bytecodeOnlyResult = CheatingLikelihoodCalculator.Evaluate(report, false);
        Assert.InRange(bytecodeOnlyResult.ScorePercent, 91, 98);
        Assert.Equal("Very High", bytecodeOnlyResult.Band);
        Assert.Contains("no active game process", bytecodeOnlyResult.Summary, StringComparison.OrdinalIgnoreCase);

        report.Findings.Add(new FindingRecord
        {
            RuleId = "MOD-EMBEDDED-EXECUTABLE",
            FindingTitle = "Executable Payload Embedded in Mod JAR: Prestige",
            FilePath = modsJar,
            Severity = Severity.Critical,
            Classification = FindingClassification.ConfirmedCheatArtifact,
            EvidenceCategory = EvidenceCategory.Disk
        });
        report.Findings.Add(new FindingRecord
        {
            RuleId = "MOD-JAVA-AGENT-ENTRYPOINT",
            FindingTitle = "Java Agent Instrumentation Defined in Mod Archive: 'no-chat-report.jar'",
            FilePath = modsJar,
            Severity = Severity.Critical,
            Classification = FindingClassification.StrongIndicator,
            EvidenceCategory = EvidenceCategory.ModIntegrity
        });
        report.Findings.Add(new FindingRecord
        {
            RuleId = "REG-DIALOG-MRU-CHEAT",
            FindingTitle = "File Open/Save Dialog Trace: Prestige Client",
            Severity = Severity.Critical,
            Classification = FindingClassification.ConfirmedCheatArtifact,
            EvidenceCategory = EvidenceCategory.Historical
        });
        report.Findings.Add(new FindingRecord
        {
            RuleId = "FILE-RECENT-LNK-CHEAT",
            FindingTitle = "Windows Recent Shortcut References Cheat Name: prestige-0.1.0",
            FilePath = @"C:\Users\Player\AppData\Roaming\Microsoft\Windows\Recent\prestige-0.1.0.lnk",
            Severity = Severity.Critical,
            Classification = FindingClassification.ConfirmedCheatArtifact,
            EvidenceCategory = EvidenceCategory.Historical
        });

        var corroboratedResult = CheatingLikelihoodCalculator.Evaluate(report, false);
        Assert.InRange(corroboratedResult.ScorePercent, 95, 98);
        Assert.Equal("Very High", corroboratedResult.Band);
        Assert.Contains("not running during scan", corroboratedResult.Summary, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ForensicTimeFormatter_FormatsUtcTimestampsIn12HourIst()
    {
        var afternoonUtc = new DateTimeOffset(2026, 12, 16, 7, 35, 10, TimeSpan.Zero); // 1:05:10 PM IST
        string formattedPm = ForensicTimeFormatter.FormatIstDateTime(afternoonUtc);
        Assert.Contains("1:05:10 PM IST", formattedPm);

        var nightUtc = new DateTimeOffset(2026, 12, 16, 18, 32, 51, TimeSpan.Zero); // 2026-12-17 12:02:51 AM IST
        string formattedAm = ForensicTimeFormatter.FormatIstDateTime(nightUtc);
        Assert.Equal("2026-12-17 12:02:51 AM IST", formattedAm);
    }

    [Fact]
    public void CheatingLikelihood_DeletedCheatHistoryWithin10Days_ScoresAbove80Percent()
    {
        DateTimeOffset scanTime = new(2026, 12, 16, 19, 15, 0, TimeSpan.Zero);
        var report = new StandaloneReport
        {
            ScanStartedAt = scanTime,
            Verdict = new InvestigationVerdict { OverallAssessment = InvestigationVerdict.ProhibitedArtifactNotActive }
        };

        report.Findings.Add(new FindingRecord
        {
            RuleId = "REG-DIALOG-MRU-CHEAT",
            FindingTitle = "File Open/Save Dialog Trace: Prestige Client",
            Severity = Severity.Critical,
            Classification = FindingClassification.ConfirmedCheatArtifact,
            EvidenceCategory = EvidenceCategory.Historical
        });
        report.Findings.Add(new FindingRecord
        {
            RuleId = "FILE-RECENT-LNK-CHEAT",
            FindingTitle = "Windows Recent Shortcut References Cheat Name: prestige-0.1.0",
            FilePath = @"C:\Users\Player\AppData\Roaming\Microsoft\Windows\Recent\prestige-0.1.0.lnk",
            ObservedTimestamp = scanTime.AddDays(-7),
            Severity = Severity.Critical,
            Classification = FindingClassification.ConfirmedCheatArtifact,
            EvidenceCategory = EvidenceCategory.Historical
        });
        report.Findings.Add(new FindingRecord
        {
            RuleId = "HIST-USN-DELETION-TRACE",
            FindingTitle = "USN Journal Records Deletion of Cheat-Named File",
            ObservedTimestamp = scanTime.AddHours(-2),
            Severity = Severity.Critical,
            Classification = FindingClassification.ConfirmedCheatArtifact,
            EvidenceCategory = EvidenceCategory.FileDeletion
        });

        var result = CheatingLikelihoodCalculator.Evaluate(report, false);
        // v5.0.0 corroboration cap: uncorroborated filename-only deleted history with NO surviving content/hash
        // must stay strictly below 30% (<30%, never High/Very High).
        Assert.InRange(result.ScorePercent, 10, 29);
        Assert.NotEqual("Very High", result.Band);
        Assert.NotEqual("High", result.Band);
        Assert.Contains("Filename/metadata-only", result.Summary, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void BrowserHistoryScanner_ParsesChromiumDownloadsTableForCheatDownloads()
    {
        string chromeHist = Path.Combine(_workspace, "History");
        using (var conn = new SqliteConnection($"Data Source={chromeHist}"))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER);
                CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, current_path TEXT, tab_url TEXT, start_time INTEGER);";
            cmd.ExecuteNonQuery();

            long webkitUs = (DateTimeOffset.UtcNow.ToFileTime() / 10L);
            cmd.CommandText = $"INSERT INTO downloads (target_path, current_path, tab_url, start_time) VALUES ('C:\\\\Users\\\\Player\\\\Downloads\\\\prestige-0.1.0.jar', '', 'https://cdn.example/dl', {webkitUs});";
            cmd.ExecuteNonQuery();
        }

        var items = new List<BrowserHistoryItem>();
        var findings = new List<FindingRecord>();
        var scanner = new BrowserHistoryScanner();

        bool ok = scanner.QueryChromiumSqlite("Google Chrome", chromeHist, items, findings, out string err);

        Assert.True(ok, err);
        Assert.Contains(findings, f => f.RuleId == "BROWSER-CHEAT-DOWNLOAD" && f.Severity == Severity.Critical);
    }

    [Fact]
    public async Task StandaloneScannerEngine_DetectsLauncherProfileJavaAgentOverride()
    {
        string instDir = Path.Combine(_workspace, "OfflineAgentProfile");
        Directory.CreateDirectory(instDir);

        var engine = new StandaloneScannerEngine(installationDiscoveryOverride: () => new List<DiscoveredInstallation>
        {
            new DiscoveredInstallation
            {
                InstanceId = "agent-inst",
                Name = "Custom Agent Profile",
                LauncherType = "Official Launcher",
                GameDirectory = instDir,
                ModsPath = Path.Combine(instDir, "mods"),
                ConfigPath = Path.Combine(instDir, "config"),
                LogsPath = Path.Combine(instDir, "logs"),
                DiscoverySource = "launcher_profiles.json",
                DirectoryExists = true,
                IsAccessible = true,
                ConfiguredJavaArgs = new List<string> { "-Xmx2G -javaagent:C:\\Users\\Public\\prestige-agent.jar" }
            }
        });

        var consent = new ConsentScopeConfig
        {
            ConsentGiven = true,
            InspectMinecraftMods = false,
            InspectProcessesAndModules = false,
            InspectExecutionArtifacts = false,
            InspectRegistryArtifacts = false,
            InspectUsbHistory = false,
            InspectFileDiscovery = false,
            InspectServicesAndDrivers = false,
            InspectAntiForensics = false,
            InspectDnsCache = false
        };

        var report = await engine.ExecuteScanAsync(consent, policy: new ModPolicyRegistry().GetPolicy("all"));

        Assert.Contains(report.Findings, f =>
            f.RuleId == "LAUNCHER-JVM-AGENT-CONFIG" &&
            f.Severity == Severity.Critical);
    }

    [Fact]
    public void KernelAndPersistenceScanner_EvaluatesCodeIntegrityAndScriptBlocksAndTasks()
    {
        Assert.Empty(KernelAndPersistenceScanner.EvaluateCodeIntegrityOptions(
            KernelAndPersistenceScanner.CODEINTEGRITY_OPTION_ENABLED,
            kernelDebuggerEnabled: false,
            kernelDebuggerNotPresent: true));

        var tampered = KernelAndPersistenceScanner.EvaluateCodeIntegrityOptions(
            KernelAndPersistenceScanner.CODEINTEGRITY_OPTION_TESTSIGN | KernelAndPersistenceScanner.CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED,
            kernelDebuggerEnabled: true,
            kernelDebuggerNotPresent: false);
        Assert.Contains(tampered, f => f.RuleId == "KERNEL-DSE-DISABLED" && f.Severity == Severity.Critical);
        Assert.Contains(tampered, f => f.RuleId == "KERNEL-TESTSIGNING-ENABLED");
        Assert.Contains(tampered, f => f.RuleId == "KERNEL-DEBUGMODE-ENABLED");

        Assert.True(KernelAndPersistenceScanner.IsSuspiciousScriptBlock("fsutil usn deletejournal /d c:", out _));
        Assert.True(KernelAndPersistenceScanner.IsSuspiciousScriptBlock("Set-MpPreference -ExclusionPath 'C:\\Users\\a\\AppData'", out _));
        Assert.True(KernelAndPersistenceScanner.IsSuspiciousScriptBlock("curl https://api.prestigeclient.vip/dl", out _));
        Assert.False(KernelAndPersistenceScanner.IsSuspiciousScriptBlock(
            "Invoke-WebRequest 'https://raw.githubusercontent.com/TanmayGarg2009/minecraft-ss-forensics/master/launch.ps1'", out _));
        Assert.False(KernelAndPersistenceScanner.IsSuspiciousScriptBlock(
            "[CmdletBinding()] param([string]$Path, [switch]$SkipRuntimeScan, [switch]$SkipMemoryScan, [int]$MemoryScanMB = 192, [switch]$NoModVerification, [switch]$NoMegabase) $sigs = @('doomsdayclient')", out _));
        Assert.True(KernelAndPersistenceScanner.IsSuspiciousScriptBlock(
            "[CmdletBinding()] param([switch]$SkipRuntimeScan, [switch]$SkipMemoryScan) fsutil usn deletejournal /d c:", out _));

        string badTaskXml = "<Task><Actions><Exec><Command>powershell.exe</Command><Arguments>-c vssadmin delete shadows /all</Arguments></Exec></Actions></Task>";
        var badTask = KernelAndPersistenceScanner.AnalyzeScheduledTaskXml(badTaskXml);
        Assert.True(badTask.Suspicious);
        Assert.False(badTask.IsCheatMatch);

        string cleanTaskXml = "<Task><Actions><Exec><Command>C:\\Program Files\\Vendor\\updater.exe</Command><Arguments>--quiet</Arguments></Exec></Actions></Task>";
        var cleanTask = KernelAndPersistenceScanner.AnalyzeScheduledTaskXml(cleanTaskXml);
        Assert.False(cleanTask.Suspicious);
    }

    [Fact]
    public void HistoricalAndServiceMemory_ParsesPcaAmcacheAndUnalignedUtf16ServiceBuffers()
    {
        var pcaRecords = new List<HistoricalArtifactRecord>();
        string pcaText = "C:\\Users\\Player\\Downloads\\prestige-0.1.0.exe|2026-12-18 10:15:30.123\r\nC:\\Windows\\System32\\fsutil.exe|2026-12-18 10:20:00.000\r\n";
        HistoricalEvidenceScanner.ParsePcaTextContent(pcaText, "PcaAppLaunchDic.txt", pcaRecords);
        Assert.Equal(2, pcaRecords.Count);
        Assert.Contains(pcaRecords, r => r.Source == "Windows11PCA" && r.Path.Contains("prestige-0.1.0.exe") && !r.IsDeletedIndicator);
        Assert.Contains(pcaRecords, r => r.Source == "Windows11PCA" && r.Path.Contains("fsutil.exe") && r.IsDeletedIndicator);

        byte[] amcacheBytes = System.Text.Encoding.Unicode.GetBytes("\0\0C:\\Users\\Player\\Desktop\\doomsdayclient.exe\0\0");
        var amcacheRecords = new List<HistoricalArtifactRecord>();
        HistoricalEvidenceScanner.ScanAmcacheBytes(amcacheBytes, "Amcache.hve.LOG1", new HashSet<string>(StringComparer.OrdinalIgnoreCase), amcacheRecords);
        Assert.Single(amcacheRecords);
        Assert.Equal("Amcache", amcacheRecords[0].Source);

        // Odd-offset unaligned UTF-16LE buffer simulating DPS !!<exe>! trace
        byte[] dpsText = System.Text.Encoding.Unicode.GetBytes("!!doomsday.exe!2026/12/18:10:00:00!");
        byte[] unaligned = new byte[dpsText.Length + 3];
        unaligned[0] = 0xAA;
        Array.Copy(dpsText, 0, unaligned, 1, dpsText.Length);
        var dpsHits = MinecraftSsForensics.Scanner.Process.ServiceMemoryForensics.ScanBufferForServiceTraces(unaligned, "DPS", 1234);
        Assert.Contains(dpsHits, h => h.MatchedClient == "Doomsday Client");

        // ASCII buffer simulating PcaSvc TRACE, line
        byte[] pcaMem = System.Text.Encoding.ASCII.GetBytes("\0TRACE,C:\\Users\\Player\\Downloads\\slinky.exe,0\0");
        var pcaHits = MinecraftSsForensics.Scanner.Process.ServiceMemoryForensics.ScanBufferForServiceTraces(pcaMem, "PcaSvc", 4321);
        Assert.Contains(pcaHits, h => h.MatchedClient.Contains("Slinky", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void CheatingLikelihood_SeparatesRotatedLogFromInstalledBytecodeAndPrioritizesPrimaryFactors()
    {
        var now = DateTimeOffset.UtcNow;
        var report = new StandaloneReport
        {
            ScanStartedAt = now,
            MinecraftInstallations = new List<MinecraftInstallationInfo>
            {
                new() { RootPath = @"C:\Users\Player\.minecraft", ModsPath = @"C:\Users\Player\.minecraft\mods" }
            },
            Findings = new List<FindingRecord>
            {
                new() { RuleId = "MOD-RENAMED-GENUINE", FindingTitle = "Renamed benign mod 1", Severity = Severity.Low, Classification = FindingClassification.NeedsReview },
                new() { RuleId = "MOD-RENAMED-GENUINE", FindingTitle = "Renamed benign mod 2", Severity = Severity.Low, Classification = FindingClassification.NeedsReview },
                new() { RuleId = "MOD-DUPLICATE-ID", FindingTitle = "Duplicate voicechat 1", Severity = Severity.Low, Classification = FindingClassification.NeedsReview },
                new() { RuleId = "MOD-DUPLICATE-ID", FindingTitle = "Duplicate voicechat 2", Severity = Severity.Low, Classification = FindingClassification.NeedsReview },
                new()
                {
                    RuleId = "CHEAT-LOGGZ-HISTORY",
                    FindingTitle = "Rotated Log Archive Match: dev/zprestige",
                    Severity = Severity.Critical,
                    Classification = FindingClassification.ConfirmedCheatArtifact,
                    FilePath = @"C:\Users\Player\.minecraft\logs\2026-12-12-2.log.gz",
                    ObservedTimestamp = now.AddDays(-2)
                },
                new()
                {
                    RuleId = "REG-DIALOG-MRU-CHEAT",
                    FindingTitle = "File Open/Save Dialog Trace: Prestige Client",
                    Severity = Severity.Critical,
                    Classification = FindingClassification.ConfirmedCheatArtifact
                }
            }
        };

        var result = CheatingLikelihoodCalculator.Evaluate(report, hasUnavailableRequiredTelemetry: false);
        Assert.InRange(result.ScorePercent, 82, 96);
        Assert.Contains(".log.gz archive", result.Summary);
        Assert.DoesNotContain("bytecode was found installed", result.Summary);
        Assert.Contains("CHEAT-LOGGZ-HISTORY", result.Factors[0]);
        Assert.Contains("REG-DIALOG-MRU-CHEAT", result.Factors[1]);

        var dseOnlyReport = new StandaloneReport
        {
            ScanStartedAt = now,
            Findings = KernelAndPersistenceScanner.EvaluateCodeIntegrityOptions(0, false, true)
        };
        var dseResult = CheatingLikelihoodCalculator.Evaluate(dseOnlyReport, hasUnavailableRequiredTelemetry: false);
        Assert.InRange(dseResult.ScorePercent, 15, 42);
    }
}
