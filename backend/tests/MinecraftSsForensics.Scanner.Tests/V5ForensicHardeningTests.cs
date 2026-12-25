using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using MinecraftSsForensics.Scanner.Archive;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Collectors;
using MinecraftSsForensics.Scanner.Correlation;
using MinecraftSsForensics.Scanner.Engine;
using MinecraftSsForensics.Scanner.Hashing;
using MinecraftSsForensics.Scanner.LogsAndHistory;
using MinecraftSsForensics.Scanner.Models;
using MinecraftSsForensics.Scanner.Process;
using MinecraftSsForensics.Scanner.Verification;
using Xunit;

namespace MinecraftSsForensics.Scanner.Tests;

public class V5ForensicHardeningTests
{
    [Fact]
    public void TwoTierGrading_And_RecencyDecay_CapFilenameOnlyAndOldLeads()
    {
        var scanNow = new DateTimeOffset(2026, 12, 22, 18, 0, 0, TimeSpan.Zero);

        // 1-year-old deleted filename-only lead MUST NOT inflate risk score to Very High
        var staleLeadReport = new StandaloneReport
        {
            ScanStartedAt = scanNow,
            Findings = new List<FindingRecord>
            {
                new()
                {
                    RuleId = "REG-RECENTDOCS-CHEAT",
                    FindingTitle = "Windows RecentDocs Traces Cheat File: oldcheat.jar",
                    Classification = FindingClassification.ConfirmedCheatArtifact,
                    Severity = Severity.Critical,
                    ObservedTimestamp = scanNow.AddDays(-365)
                },
                new()
                {
                    RuleId = "HIST-USN-DELETION-TRACE",
                    FindingTitle = "USN Deletion Trace",
                    Severity = Severity.High,
                    ObservedTimestamp = scanNow.AddDays(-180)
                }
            }
        };
        staleLeadReport.RecomputeSummaryCounts();
        Assert.Equal(2, staleLeadReport.SummaryCounts.HistoricalLeadFindings);
        Assert.Equal(0, staleLeadReport.SummaryCounts.VerifiedProofFindings);
        var staleScore = CheatingLikelihoodCalculator.Evaluate(staleLeadReport, hasUnavailableRequiredTelemetry: false);
        Assert.True(staleScore.ScorePercent <= 28, $"Expected <=28% for 1yo filename-only leads, got {staleScore.ScorePercent}%");

        // Recent (<24h) filename-only lead alone stays capped (never 99% Very High)
        var recentLeadReport = new StandaloneReport
        {
            ScanStartedAt = scanNow,
            Findings = new List<FindingRecord>
            {
                new()
                {
                    RuleId = "FILE-RECENT-LNK-CHEAT",
                    FindingTitle = "Recent shortcut",
                    Severity = Severity.High,
                    ObservedTimestamp = scanNow.AddHours(-3)
                }
            }
        };
        var recentLeadScore = CheatingLikelihoodCalculator.Evaluate(recentLeadReport, hasUnavailableRequiredTelemetry: false);
        Assert.True(recentLeadScore.ScorePercent <= 29, $"Expected <=29% for uncorroborated filename-only lead, got {recentLeadScore.ScorePercent}%");

        // Recovered VSS cheat bytecode => VerifiedProof + >90%
        var verifiedReport = new StandaloneReport
        {
            ScanStartedAt = scanNow,
            Findings = new List<FindingRecord>
            {
                new()
                {
                    RuleId = "RECOVERED-VSS-CHEAT",
                    FindingTitle = "Recovered VSS Cheat JAR",
                    Classification = FindingClassification.ConfirmedCheatArtifact,
                    Severity = Severity.Critical,
                    FileSha256 = new string('a', 64),
                    ObservedTimestamp = scanNow.AddHours(-6)
                }
            }
        };
        verifiedReport.RecomputeSummaryCounts();
        Assert.Equal(1, verifiedReport.SummaryCounts.VerifiedProofFindings);
        var verifiedScore = CheatingLikelihoodCalculator.Evaluate(verifiedReport, hasUnavailableRequiredTelemetry: false);
        Assert.True(verifiedScore.ScorePercent >= 90, $"Expected >=90% for VSS verified cheat, got {verifiedScore.ScorePercent}%");
    }

    [Fact]
    public void SessionLogCorrelator_ParsesModListDurationMpJoins_AndFlagsMissingLogGap()
    {
        string logText = string.Join('\n', new[]
        {
            "[12:00:00] [main/INFO]: Loading Minecraft 1.21.4 with Fabric Loader 0.16.9",
            "[12:00:01] [main/INFO]: Loading 3 mods:",
            "\t- appleskin 3.0.6+mc1.21.3",
            "\t- sodium 0.6.5+mc1.21.4",
            "\t- fabric-api 0.114.0+1.21.4",
            "[12:00:03] [main/INFO]: SpongePowered MIXIN Subsystem Version=0.8.7",
            "[12:05:10] [Render thread/INFO]: Connecting to play.example.net, 25565",
            "[12:30:00] [Render thread/INFO]: Stopping!"
        });

        var ts = new DateTimeOffset(2026, 12, 22, 12, 30, 0, TimeSpan.Zero);
        using var sr = new StringReader(logText);
        var summary = SessionLogCorrelator.ParseLogStream(sr, "logs/2026-12-22-1.log.gz", "2026-12-22-1.log.gz", "inst1", "Fabric 1.21.4", ts);

        Assert.Equal("1.21.4", summary.MinecraftVersion);
        Assert.Equal("Fabric 0.16.9", summary.Loader);
        Assert.Contains("appleskin", summary.LoadedModIds);
        Assert.Contains("sodium", summary.LoadedModIds);
        Assert.True(summary.JoinedMultiplayer);
        Assert.Single(summary.MixinEntries);
        Assert.NotNull(summary.EstimatedDurationMinutes);
        Assert.InRange(summary.EstimatedDurationMinutes!.Value, 29.0, 31.0);

        string corr = SessionLogCorrelator.CorrelateDeletedJarToSessions(@"C:\mods\appleskin-3.0.6.jar", ts, new[] { summary });
        Assert.Contains("appleskin", corr, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("play.example.net", corr, StringComparison.OrdinalIgnoreCase);

        // Missing-sequence gap check on a real temp directory
        string tmpDir = Path.Combine(Path.GetTempPath(), "mcssf_loggap_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmpDir);
        try
        {
            string today = DateTime.UtcNow.ToString("yyyy-MM-dd");
            WriteGz(Path.Combine(tmpDir, $"{today}-1.log.gz"), "[10:00:00] [main/INFO]: Start\n");
            WriteGz(Path.Combine(tmpDir, $"{today}-3.log.gz"), "[11:00:00] [main/INFO]: Start\n");
            var findings = new List<FindingRecord>();
            SessionLogCorrelator.ScanLogsDirectory(tmpDir, "inst", "Test", findings);
            Assert.Contains(findings, f => f.RuleId == "HIST-LOGGZ-GAP" && f.EvidenceTier == EvidenceTier.AntiForensicAnomaly);
        }
        finally
        {
            try { Directory.Delete(tmpDir, true); } catch { }
        }
    }

    [Fact]
    public void HotSpotMetaspaceScanner_ResolvesDynamicVmStructsAndDiffsOrphans()
    {
        var mem = new FakeMemoryReader();
        const ulong baseAddr = 0x10000000UL;
        const ulong strBase = 0x20000000UL;
        const ulong tableAddr = 0x30000000UL;
        const ulong cldgHeadPtrAddr = 0x40000000UL;
        const ulong cld1 = 0x50000000UL;
        const ulong klass1 = 0x60000000UL;
        const ulong klass2 = 0x60001000UL;
        const ulong sym1 = 0x70000000UL;
        const ulong sym2 = 0x70001000UL;

        // Export globals with non-default stride (48) and offsets (simulating arbitrary JDK 17/21/25 build)
        const ulong stride = 48;
        var exports = new Dictionary<string, ulong>
        {
            ["gHotSpotVMStructs"] = baseAddr + 0x00,
            ["gHotSpotVMStructEntryTypeNameOffset"] = baseAddr + 0x08,
            ["gHotSpotVMStructEntryFieldNameOffset"] = baseAddr + 0x10,
            ["gHotSpotVMStructEntryTypeStringOffset"] = baseAddr + 0x18,
            ["gHotSpotVMStructEntryIsStaticOffset"] = baseAddr + 0x20,
            ["gHotSpotVMStructEntryOffsetOffset"] = baseAddr + 0x28,
            ["gHotSpotVMStructEntryAddressOffset"] = baseAddr + 0x30,
            ["gHotSpotVMStructEntryArrayStride"] = baseAddr + 0x38
        };
        mem.WriteU64(exports["gHotSpotVMStructs"], tableAddr);
        mem.WriteU64(exports["gHotSpotVMStructEntryTypeNameOffset"], 0);
        mem.WriteU64(exports["gHotSpotVMStructEntryFieldNameOffset"], 8);
        mem.WriteU64(exports["gHotSpotVMStructEntryTypeStringOffset"], 16);
        mem.WriteU64(exports["gHotSpotVMStructEntryIsStaticOffset"], 24);
        mem.WriteU64(exports["gHotSpotVMStructEntryOffsetOffset"], 32);
        mem.WriteU64(exports["gHotSpotVMStructEntryAddressOffset"], 40);
        mem.WriteU64(exports["gHotSpotVMStructEntryArrayStride"], stride);

        ulong nextStr = strBase;
        ulong AddStr(string s)
        {
            ulong addr = nextStr;
            mem.WriteCString(addr, s);
            nextStr += (ulong)(s.Length + 8);
            return addr;
        }

        int entryIdx = 0;
        void AddEntry(string t, string f, string ts, bool isStatic, ulong off, ulong addrVal)
        {
            ulong e = tableAddr + (ulong)entryIdx++ * stride;
            mem.WriteBytes(e, new byte[stride]);
            mem.WriteU64(e + 0, AddStr(t));
            mem.WriteU64(e + 8, AddStr(f));
            mem.WriteU64(e + 16, AddStr(ts));
            mem.WriteI32(e + 24, isStatic ? 1 : 0);
            mem.WriteU64(e + 32, off);
            mem.WriteU64(e + 40, addrVal);
        }

        AddEntry("ClassLoaderDataGraph", "_head", "ClassLoaderData*", true, 0, cldgHeadPtrAddr);
        AddEntry("ClassLoaderData", "_klasses", "Klass*", false, 0x28, 0);
        AddEntry("ClassLoaderData", "_next", "ClassLoaderData*", false, 0x60, 0);
        AddEntry("Klass", "_name", "Symbol*", false, 0x10, 0);
        AddEntry("Klass", "_next_link", "Klass*", false, 0x90, 0);
        AddEntry("Symbol", "_length", "unsigned short", false, 0x00, 0);
        AddEntry("Symbol", "_body", "u1[1]", false, 0x06, 0);
        // Null terminator row
        mem.WriteBytes(tableAddr + (ulong)entryIdx * stride, new byte[stride]);

        mem.WriteU64(cldgHeadPtrAddr, cld1);
        mem.WriteU64(cld1 + 0x28, klass1);
        mem.WriteU64(cld1 + 0x60, 0);
        mem.WriteU64(klass1 + 0x10, sym1);
        mem.WriteU64(klass1 + 0x90, klass2);
        mem.WriteU64(klass2 + 0x10, sym2);
        mem.WriteU64(klass2 + 0x90, 0);

        void WriteSym(ulong addr, string s)
        {
            byte[] b = Encoding.UTF8.GetBytes(s);
            mem.WriteU16(addr + 0x00, (ushort)b.Length);
            mem.WriteBytes(addr + 0x06, b);
        }
        WriteSym(sym1, "net/sodium/SodiumClientMod");
        WriteSym(sym2, "com/secret/HiddenReachMod");

        var layout = HotSpotMetaspaceScanner.ParseVmStructs(mem, exports);
        Assert.NotNull(layout);
        var loaded = HotSpotMetaspaceScanner.EnumerateLoadedClasses(mem, layout!);
        Assert.Contains("net/sodium/SodiumClientMod", loaded);
        Assert.Contains("com/secret/HiddenReachMod", loaded);

        var verified = new HashSet<string>(StringComparer.Ordinal) { "net/sodium/SodiumClientMod" };
        var (nonRt, matched, orphans) = HotSpotMetaspaceScanner.DiffAgainstVerifiedDiskClasses(loaded, verified);
        Assert.Equal(2, nonRt);
        Assert.Equal(1, matched);
        Assert.Single(orphans, "com/secret/HiddenReachMod");

        // Graceful fallback when required export is missing (e.g. OpenJ9)
        Assert.Null(HotSpotMetaspaceScanner.ParseVmStructs(mem, new Dictionary<string, ulong>()));
    }

    [Fact]
    public async Task CurseForgeBatchProvider_PostsToFingerprints432()
    {
        Uri? capturedUri = null;
        var handler = new FakeHttpHandler(req =>
        {
            capturedUri = req.RequestUri;
            string json = """{"data":{"exactMatches":[{"id":12345,"file":{"fileFingerprint":999111,"fileName":"sodium.jar","fileLength":1000}}]}}""";
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
        });

        var provider = new CurseForgeVerificationProvider(new HttpClient(handler), apiKey: "test-key");
        var mod = new DiscoveredMod
        {
            FileName = "sodium.jar",
            FileSizeBytes = 1000,
            Hashes = new FileHashResult { Murmur2 = 999111, Sha256 = "abc" }
        };
        var batch = await provider.VerifyBatchByFingerprintsAsync(new[] { mod });
        Assert.Equal("https://api.curseforge.com/v1/fingerprints/432", capturedUri?.ToString());
        Assert.True(batch.ContainsKey(999111));
        Assert.Equal(ModVerificationState.VERIFIED_EXACT_RELEASE, batch[999111].State);
    }

    [Fact]
    public void StaticBytecodeAnalyzer_SingleFeatureRules_And_ClassLevelMixinFirewall()
    {
        // Positive 1: PUTFIELD on RenderTickCounter.Dynamic field_51958 -> MOD-SINGLE-FEATURE-TIMER-SPEED
        byte[] timerCls = BuildSyntheticClass("me/timer/TimerMod",
            putField: ("net/minecraft/class_9779$class_9781", "field_51958", "F"),
            invokeMethod: null,
            extraStrings: Array.Empty<string>(),
            annotationTypes: Array.Empty<string>());
        var timerRes = AnalyzeSingleClassZip("me/timer/TimerMod.class", timerCls);
        Assert.Contains(timerRes.SingleFeatureRuleHits, h => h.RuleId == "MOD-SINGLE-FEATURE-TIMER-SPEED");

        // Positive 2: PUTFIELD on PlayerEntity.ENTITY_INTERACTION_RANGE field_47820 -> MOD-SINGLE-FEATURE-REACH
        byte[] reachCls = BuildSyntheticClass("me/reach/ReachMod",
            putField: ("net/minecraft/class_1657", "field_47820", "F"),
            invokeMethod: null,
            extraStrings: Array.Empty<string>(),
            annotationTypes: Array.Empty<string>());
        var reachRes = AnalyzeSingleClassZip("me/reach/ReachMod.class", reachCls);
        Assert.Contains(reachRes.SingleFeatureRuleHits, h => h.RuleId == "MOD-SINGLE-FEATURE-REACH");

        // Positive 3: 1.21.5+ StorageESP (WorldRenderer + DepthTestFunction + NO_DEPTH_TEST + ChestBlockEntity)
        byte[] espCls = BuildSyntheticClass("me/esp/StorageEsp",
            putField: null,
            invokeMethod: null,
            extraStrings: new[] { "net/minecraft/class_761", "com/mojang/blaze3d/platform/DepthTestFunction", "NO_DEPTH_TEST", "ChestBlockEntity" },
            annotationTypes: Array.Empty<string>());
        var espRes = AnalyzeSingleClassZip("me/esp/StorageEsp.class", espCls);
        Assert.Contains(espRes.SingleFeatureRuleHits, h => h.RuleId == "MOD-SINGLE-FEATURE-ESP");

        // Positive 4: AutoClicker (doAttack + ClientTickEvents + PUTFIELD itemUseCooldown + crosshairTarget)
        byte[] acCls = BuildSyntheticClass("me/ac/AutoClick",
            putField: ("net/minecraft/class_310", "field_1752", "I"),
            invokeMethod: ("net/minecraft/class_310", "method_1536", "()Z"),
            extraStrings: new[] { "ClientTickEvents", "field_1765" },
            annotationTypes: Array.Empty<string>());
        var acRes = AnalyzeSingleClassZip("me/ac/AutoClick.class", acCls);
        Assert.Contains(acRes.SingleFeatureRuleHits, h => h.RuleId == "MOD-SINGLE-FEATURE-AUTOCLICKER");

        // Positive 5: Lookalike package prefix net/fabric/
        byte[] lookCls = BuildSyntheticClass("net/fabric/Helper", null, null, Array.Empty<string>(), Array.Empty<string>());
        var lookRes = AnalyzeSingleClassZip("net/fabric/Helper.class", lookCls);
        Assert.Contains(lookRes.SingleFeatureRuleHits, h => h.RuleId == "MOD-LOOKALIKE-PACKAGE");

        // Negative FP Firewall: class-level WorldRenderer / MinecraftClient Mixin alone MUST NOT flag!
        byte[] benignCls = BuildSyntheticClass("net/example/FpsHud",
            putField: null,
            invokeMethod: null,
            extraStrings: new[] { "net/minecraft/class_761", "net/minecraft/class_310", "WorldRenderer", "MinecraftClient", "GameRenderer" },
            annotationTypes: new[] { "Lorg/spongepowered/asm/mixin/Mixin;" });
        var benignRes = AnalyzeSingleClassZip("net/example/FpsHud.class", benignCls);
        Assert.Empty(benignRes.SingleFeatureRuleHits);

        // Entropy check: pseudo-random bytes >= 7.9, constant bytes == 0.0
        var rng = new Random(42);
        byte[] randBuf = new byte[16384];
        rng.NextBytes(randBuf);
        Assert.True(SafeArchiveInspector.ComputeShannonEntropy(randBuf) >= 7.9);
        Assert.Equal(0.0, SafeArchiveInspector.ComputeShannonEntropy(new byte[1024]));
    }

    [Fact]
    public void RawMft_UsnWipe_Trim_ShimCache_Wer_Srum_And_WipeCmdLine_Work()
    {
        // TRIM gating
        Assert.True(RawMftScanner.ShouldRecoverNonResidentClusters(isSsd: false, trimDisableDeleteNotify: false));
        Assert.True(RawMftScanner.ShouldRecoverNonResidentClusters(isSsd: true, trimDisableDeleteNotify: true));
        Assert.False(RawMftScanner.ShouldRecoverNonResidentClusters(isSsd: true, trimDisableDeleteNotify: false));
        Assert.False(RawMftScanner.ShouldRecoverNonResidentClusters(isSsd: true, trimDisableDeleteNotify: null));

        // Data run parsing (1 regular run + 1 sparse run)
        byte[] runs = { 0x21, 0x04, 0x10, 0x00, 0x01, 0x02, 0x00 };
        var parsedRuns = RawMftScanner.ParseDataRuns(runs);
        Assert.Equal(2, parsedRuns.Count);
        Assert.Equal((16L, 4L), parsedRuns[0]);
        Assert.Equal((-1L, 2L), parsedRuns[1]);

        // USN secure-wipe state machine
        Assert.True(HistoricalEvidenceScanner.IsSecureWipeSequence(0x00000001u | 0x00000004u, 0x00000200u));
        Assert.True(HistoricalEvidenceScanner.IsSecureWipeSequence(0x00000001u | 0x00001000u, 0x00000200u));
        Assert.False(HistoricalEvidenceScanner.IsSecureWipeSequence(0x00000000u, 0x00000200u));

        // ShimCache tampered header / short cache
        byte[] badCache = new byte[80];
        BitConverter.GetBytes(48).CopyTo(badCache, 0);
        var badHealth = RegistryScanner.InspectShimCacheHealth(badCache);
        Assert.True(badHealth.LooksTampered);

        // WER Report.wer parser
        var wer = SurvivingArtifactsScanner.ParseReportWerText(
            "AppPath=C:\\Games\\javaw.exe\r\nFaultModuleName=C:\\Temp\\mycheat.dll\r\n", DateTimeOffset.UtcNow);
        Assert.Equal(@"C:\Games\javaw.exe", wer.AppPath);
        Assert.Equal(@"C:\Temp\mycheat.dll", wer.FaultModuleName);

        // SRUM OLE date conversion
        var oleDt = SrumParser.OleDateToUtc(new DateTime(2026, 12, 22, 12, 0, 0, DateTimeKind.Utc).ToOADate());
        Assert.NotNull(oleDt);
        Assert.Equal(2026, oleDt!.Value.Year);
        Assert.Null(SrumParser.OleDateToUtc(0));

        // Wipe command-line regex
        Assert.True(AntiForensicScanner.IsWipeCommandLine("vssadmin delete shadows /all /quiet", out _));
        Assert.True(AntiForensicScanner.IsWipeCommandLine("fsutil usn deletejournal /d C:", out _));
        Assert.False(AntiForensicScanner.IsWipeCommandLine("dir C:\\Users", out _));
    }

    [Fact]
    public void AmcacheAndRegfParser_ReadsInventoryApplicationFileAndSha1()
    {
        byte[] hive = BuildSyntheticAmcacheHive("0000" + new string('b', 40), @"c:\temp\cheat.exe", 40L * 1024 * 1024, "prog-123");
        var entries = AmcacheParser.ParseFromHiveBytes(
            hive,
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "prog-123" });

        var hit = Assert.Single(entries);
        Assert.Equal(new string('b', 40), hit.Sha1);
        Assert.True(hit.Sha1CappedAt30MiB);
        Assert.True(hit.MatchedPcaLog);
        Assert.Equal("cheat.exe", hit.FileName);
    }

    [Fact]
    public void FalsePositiveRegressions_WallyOnyx_SrumLogWipe_And_DwmGpuShaderMacro()
    {
        // 1. Wally / Onyx-UI (EXEC-PREFETCH-CHEAT)
        Assert.True(HistoricalEvidenceScanner.ShouldSkipPrefetchReferencedPath(
            @"C:\Users\Dev\.wally\INDEX\GITHUB.COM-1EA56F4AD487F695\IMAVAFE\ONYX-UI"));
        Assert.Null(HistoricalEvidenceScanner.MatchPrefetchReferencedFileCheat(
            @"C:\Users\Dev\WALLY\INDEX\GITHUB.COM-1EA56F4AD487F695\IMAVAFE\ONYX-UI"));
        Assert.Null(HistoricalEvidenceScanner.MatchPrefetchReferencedFileCheat(
            @"C:\Users\Dev\WALLY\INDEX\GITHUB.COM-1EA56F4AD487F695\IMAVAFE\ONYX-UI\onyx-ui.dll"));
        Assert.NotNull(HistoricalEvidenceScanner.MatchPrefetchReferencedFileCheat(
            @"C:\Users\Player\Downloads\ONYX-LOADER.EXE"));
        Assert.NotNull(HistoricalEvidenceScanner.MatchPrefetchReferencedFileCheat(
            @"C:\Users\Player\AppData\Roaming\.minecraft\mods\onyx-client.jar"));

        // 2. SRUM / ESE transaction log rotation (HIST-USN-SECURE-WIPE)
        Assert.True(HistoricalEvidenceScanner.IsBenignSystemRotationOrIrrelevant("SRU02606.log"));
        Assert.True(HistoricalEvidenceScanner.IsBenignSystemRotationOrIrrelevant("SRU0260B.log"));
        Assert.True(HistoricalEvidenceScanner.IsBenignSystemRotationOrIrrelevant("SRUtmp.log"));
        Assert.True(HistoricalEvidenceScanner.IsBenignSystemRotationOrIrrelevant("edb0001A.jrs"));
        Assert.True(HistoricalEvidenceScanner.IsBenignSystemRotationOrIrrelevant(
            "helper.dat", @"C:\Windows\System32\sru\helper.dat"));
        Assert.True(HistoricalEvidenceScanner.IsBenignSystemRotationOrIrrelevant(
            "doomsday.jar", @"C:\Windows\System32\sru\doomsday.jar"));
        Assert.False(HistoricalEvidenceScanner.IsBenignSystemRotationOrIrrelevant(
            "doomsday.jar", @"C:\Users\Player\AppData\Roaming\.minecraft\mods\doomsday.jar"));

        // 3. DWM GPU shader compiler DPAS / Macro noise (MEM-DWM-MACRO-TRACE)
        Assert.True(ServiceMemoryForensics.ShouldSkipDwmRegion(0x1000000, "igc64.dll"));
        Assert.True(ServiceMemoryForensics.ShouldSkipDwmRegion(0x1000000, "igd10um64xe.dll"));
        Assert.True(ServiceMemoryForensics.ShouldSkipDwmRegion(0x1000000, "nvwgf2umx.dll"));
        Assert.False(ServiceMemoryForensics.ShouldSkipDwmRegion(0x20000, "igc64.dll")); // MEM_PRIVATE never skipped

        byte[] noiseBuf = Encoding.ASCII.GetBytes("noDPASMacro\0forceDPASMacro\0nableIm9TlleaveMacro\0interleaveMacro\0");
        Assert.Empty(ServiceMemoryForensics.ScanBufferForServiceTraces(noiseBuf, "DWM", 1234));

        byte[] realMacroBuf = Encoding.ASCII.GetBytes("Window: OP Auto Clicker v3.0\0C:\\Tools\\AutoHotkey.exe\0");
        var macroHits = ServiceMemoryForensics.ScanBufferForServiceTraces(realMacroBuf, "DWM", 1234);
        Assert.Contains(macroHits, h => h.MatchedClient.Contains("OP Auto Clicker", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(macroHits, h => h.MatchedClient.Contains("AutoHotkey", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void SystemicFalsePositiveRefactor_ZeroRegexTokenizer_Ads_Sru_Dwm_And_ContextMatching()
    {
        // 1. Deterministic tokenizer / bounded token / wildcard
        var tokens = CheatDetectionDatabase.TokenizeFileNameStem("prestige-0.1.0_(fabric).jar");
        Assert.Equal(new[] { "prestige", "0", "1", "0", "fabric", "jar" }, tokens);
        Assert.True(CheatDetectionDatabase.ContainsBoundedToken("Window: onyx-loader.exe", "onyx"));
        Assert.False(CheatDetectionDatabase.ContainsBoundedToken("Window: phonyx.exe", "onyx"));
        Assert.True(CheatDetectionDatabase.MatchesSimpleWildcard("opautoclicker-3.0.exe", "opautoclicker*.exe"));
        Assert.False(CheatDetectionDatabase.MatchesSimpleWildcard("myoptool.exe", "opautoclicker*.exe"));

        // 2. Ambiguous short words MUST stay null without MC context / qualifier
        Assert.Null(CheatDetectionDatabase.MatchFileName("echo.txt"));
        Assert.Null(CheatDetectionDatabase.MatchFileName("onyx-ui.dll"));
        Assert.Null(CheatDetectionDatabase.MatchFileName(@"C:\Users\Dev\WALLY\INDEX\GITHUB.COM-1EA56F4AD487F695\IMAVAFE\ONYX-UI"));
        Assert.Null(CheatDetectionDatabase.MatchFileName("rise.mp4"));
        Assert.Null(CheatDetectionDatabase.MatchFileName("nova-notes.pdf"));
        Assert.Null(CheatDetectionDatabase.MatchFileName("future-plan.docx"));
        Assert.Null(CheatDetectionDatabase.MatchFileName("meteor-talk.pptx"));
        Assert.Null(CheatDetectionDatabase.MatchFileName("impact-report.pdf"));

        // ...and MUST still match with MC/mod context, compound qualifier, or unambiguous cheat names
        Assert.NotNull(CheatDetectionDatabase.MatchFileName(@"C:\Users\Player\AppData\Roaming\.minecraft\mods\onyx-client.jar"));
        Assert.NotNull(CheatDetectionDatabase.MatchFileName(@"C:\Users\Player\Downloads\ONYX-LOADER.EXE"));
        Assert.NotNull(CheatDetectionDatabase.MatchFileName("vape.exe"));
        Assert.NotNull(CheatDetectionDatabase.MatchFileName("drip.exe"));
        Assert.NotNull(CheatDetectionDatabase.MatchFileName("doomsday-helper.jar"));
        Assert.NotNull(CheatDetectionDatabase.MatchFileName("prestige-0.1.0.jar"));
        Assert.NotNull(CheatDetectionDatabase.MatchFileName(@"C:\Users\Player\AppData\Roaming\Microsoft\Windows\Recent\prestige-0.1.0.lnk"));
        Assert.NotNull(CheatDetectionDatabase.MatchFileName(@"C:\Users\Player\AppData\Roaming\.sklauncher\instances\fabric\mods\novoline.jar"));

        // 3. SRU / ESE zero-regex checks
        Assert.True(HistoricalEvidenceScanner.IsSrumOrEseTransactionLog("SRU02606.log"));
        Assert.True(HistoricalEvidenceScanner.IsSrumOrEseTransactionLog("SRUres00001.jrs"));
        Assert.True(HistoricalEvidenceScanner.IsSrumOrEseTransactionLog("SRUtmp.log"));
        Assert.True(HistoricalEvidenceScanner.IsSrumOrEseTransactionLog("edb001AB.chk"));
        Assert.False(HistoricalEvidenceScanner.IsSrumOrEseTransactionLog("SRU1234.log"));
        Assert.False(HistoricalEvidenceScanner.IsSrumOrEseTransactionLog("SRUZZZZZ.log"));
        Assert.False(HistoricalEvidenceScanner.IsSrumOrEseTransactionLog("doomsday.jar"));

        // 4. DWM GPU shader compiler zero-regex noise checks
        Assert.True(ServiceMemoryForensics.IsGpuShaderCompilerString("noDPASMacro"));
        Assert.True(ServiceMemoryForensics.IsGpuShaderCompilerString("forceDPASMacro"));
        Assert.True(ServiceMemoryForensics.IsGpuShaderCompilerString("interleaveMacro"));
        Assert.False(ServiceMemoryForensics.IsGpuShaderCompilerString("OP Auto Clicker v3.0"));
        Assert.True(ServiceMemoryForensics.ShouldSkipDwmRegion(0x1000000, "igc64.dll"));
        Assert.False(ServiceMemoryForensics.ShouldSkipDwmRegion(0x20000, "igc64.dll"));

        // 5. Benign OS/cloud ADS names
        Assert.True(FileDiscoveryScanner.IsBenignAlternateDataStream("Zone.Identifier"));
        Assert.True(FileDiscoveryScanner.IsBenignAlternateDataStream(":StreamedFileState:$DATA"));
        Assert.True(FileDiscoveryScanner.IsBenignAlternateDataStream("SmartScreen"));
        Assert.True(FileDiscoveryScanner.IsBenignAlternateDataStream("OECustomProperty"));
        Assert.True(FileDiscoveryScanner.IsBenignAlternateDataStream("favicon"));
        Assert.True(FileDiscoveryScanner.IsBenignAlternateDataStream("com.dropbox.attrs"));
        Assert.False(FileDiscoveryScanner.IsBenignAlternateDataStream("hidden_payload.dll"));

        // 6. Audit tools, temp installers & trusted publishers
        Assert.True(CheatDetectionDatabase.IsKnownAuditOrSsTool(@"C:\Tools\JournalParser.exe"));
        Assert.True(CheatDetectionDatabase.IsKnownAuditOrSsTool(@"C:\Tools\BAM Parser++.exe"));
        Assert.True(CheatDetectionDatabase.IsKnownAuditOrSsTool(@"C:\Tools\SSTool.exe"));
        Assert.True(CheatDetectionDatabase.IsKnownAuditOrSsTool(@"C:\Tools\Ocean.exe"));
        Assert.True(CheatDetectionDatabase.IsKnownAuditOrSsTool(@"C:\Tools\MinecraftSsForensics.exe"));
        Assert.True(CheatDetectionDatabase.IsKnownAuditOrSsTool(@"C:\Tools\MeowModAnalyzer.exe"));
        Assert.Null(CheatDetectionDatabase.MatchFileName(@"C:\Tools\EchoAC.exe"));
        Assert.True(CheatDetectionDatabase.IsTempInstallerOrUpdater(@"C:\Users\Player\AppData\Local\Temp\app-setup.exe"));
        Assert.True(CheatDetectionDatabase.IsTempInstallerOrUpdater(@"C:\Downloads\DiscordSetup.exe"));
        Assert.False(CheatDetectionDatabase.IsTempInstallerOrUpdater(@"C:\Users\Player\AppData\Roaming\.minecraft\mods\doomsday.jar"));
        Assert.True(AuthenticodeTrustValidator.IsTrustedPublisherSubject("CN=NVIDIA Corporation, O=NVIDIA Corporation"));
        Assert.True(AuthenticodeTrustValidator.IsTrustedPublisherSubject("CN=REALiX s.r.o., O=HWiNFO"));
        Assert.False(AuthenticodeTrustValidator.IsTrustedPublisherSubject("CN=Random Unsigned Dev"));
    }

    [Fact]
    public void CorroborationScoreCap_NoisyCleanPcStaysUnder30_And_RealCheatsScoreHighOrVeryHigh()
    {
        var scanNow = new DateTimeOffset(2026, 12, 22, 18, 0, 0, TimeSpan.Zero);
        var javawStart = scanNow.AddMinutes(-20);

        // Noisy clean PC: filename-only MRU/LNK/USN, unverified clean mod, audit tools, temp installer,
        // verified renamed mod, duplicate mod ID, and a deleted non-MC temp DLL outside cheat match
        var cleanReport = new StandaloneReport
        {
            ScanStartedAt = scanNow,
            RunningProcesses = new List<ProcessTelemetryItem>
            {
                new() { ProcessName = "javaw", ProcessId = 4242, StartTime = javawStart }
            },
            Findings = new List<FindingRecord>
            {
                new()
                {
                    RuleId = "REG-DIALOG-MRU-CHEAT",
                    FindingTitle = "Dialog MRU: prestige-0.1.0.jar",
                    Severity = Severity.Critical,
                    Classification = FindingClassification.ConfirmedCheatArtifact,
                    ObservedTimestamp = scanNow.AddHours(-1)
                },
                new()
                {
                    RuleId = "FILE-RECENT-LNK-CHEAT",
                    FindingTitle = "Recent LNK: prestige-0.1.0.lnk",
                    Severity = Severity.High,
                    Classification = FindingClassification.StrongIndicator,
                    ObservedTimestamp = scanNow.AddHours(-2)
                },
                new()
                {
                    RuleId = "POLICY-UNLISTED-MOD",
                    FindingTitle = "Unlisted clean-bytecode mod",
                    Severity = Severity.Medium,
                    Classification = FindingClassification.NeedsReview
                },
                new()
                {
                    RuleId = "HIST-SRUM-DELETED-EXE",
                    FindingTitle = "Temp Installer/Updater (SRUM): foo_setup.exe",
                    FilePath = @"C:\Users\Clean\AppData\Local\Temp\foo_setup.exe",
                    Severity = Severity.Medium,
                    Classification = FindingClassification.NeedsReview,
                    EvidenceTier = EvidenceTier.UnverifiedHistoricalLead,
                    EvidenceTierExplicitlySet = true,
                    ObservedTimestamp = scanNow.AddDays(-3)
                },
                new()
                {
                    RuleId = "EXEC-PREFETCH-CHEAT",
                    FindingTitle = "Audit tool executed: SSTool.exe",
                    FilePath = @"C:\Users\Clean\Downloads\SSTool.exe",
                    Severity = Severity.High,
                    Classification = FindingClassification.StrongIndicator
                },
                new()
                {
                    RuleId = "MOD-RENAMED-GENUINE",
                    FindingTitle = "Genuine Verified Mod Renamed: my-sodium.jar",
                    Severity = Severity.Informational,
                    Classification = FindingClassification.Informational
                },
                new()
                {
                    RuleId = "MOD-DUPLICATE-ID",
                    FindingTitle = "Duplicate Mod ID Conflict: voicechat",
                    Severity = Severity.Informational,
                    Classification = FindingClassification.Informational
                },
                // Guardrail check: deleted Temp .dll MUST NOT be auto-downgraded by temp-installer hygiene!
                new()
                {
                    RuleId = "EXEC-PREFETCH-DELETED-TARGET",
                    FindingTitle = "Deleted Mod JAR / Temp DLL: mysterynative.dll",
                    FilePath = @"C:\Users\Clean\AppData\Local\Temp\mysterynative.dll",
                    Severity = Severity.Medium,
                    Classification = FindingClassification.NeedsReview,
                    ObservedTimestamp = scanNow.AddDays(-2)
                }
            }
        };

        StandaloneScannerEngine.ApplySystemicFalsePositiveHygienePass(cleanReport, javawStart);

        var tempSetup = cleanReport.Findings.Single(f => f.FindingTitle.Contains("foo_setup.exe"));
        Assert.Equal(Severity.Informational, tempSetup.Severity);
        Assert.Equal(FindingClassification.Informational, tempSetup.Classification);

        var auditTool = cleanReport.Findings.Single(f => f.FindingTitle.Contains("SSTool.exe"));
        Assert.Equal(Severity.Informational, auditTool.Severity);
        Assert.Equal(FindingClassification.Informational, auditTool.Classification);
        Assert.Contains("Audit/SS Utility", auditTool.DetectionName);

        var tempDll = cleanReport.Findings.Single(f => f.FindingTitle.Contains("mysterynative.dll"));
        Assert.Equal(Severity.Medium, tempDll.Severity);
        Assert.NotEqual(FindingClassification.Informational, tempDll.Classification);

        var cleanScore = CheatingLikelihoodCalculator.Evaluate(cleanReport, hasUnavailableRequiredTelemetry: false);
        Assert.True(cleanScore.ScorePercent < 30, $"Expected noisy clean PC <30%, got {cleanScore.ScorePercent}% ({cleanScore.Band})");
        Assert.True(cleanScore.Band is "Very Low" or "Low", $"Expected Very Low/Low band, got {cleanScore.Band}");

        // Real cheats MUST still score High / Very High (>=80-90%)
        var prestigeReport = new StandaloneReport
        {
            ScanStartedAt = scanNow,
            MinecraftInstallations = new List<MinecraftInstallationInfo>
            {
                new() { RootPath = @"C:\Users\Player\.minecraft", ModsPath = @"C:\Users\Player\.minecraft\mods" }
            },
            Findings = new List<FindingRecord>
            {
                new()
                {
                    RuleId = "CHEAT-BYTECODE-CLASS",
                    FindingTitle = "Cheat Bytecode / Class Match: Prestige Client",
                    FilePath = @"C:\Users\Player\.minecraft\mods\no-chat-report.jar",
                    FileSha256 = new string('c', 64),
                    Severity = Severity.Critical,
                    Classification = FindingClassification.ConfirmedCheatArtifact
                }
            }
        };
        StandaloneScannerEngine.ApplySystemicFalsePositiveHygienePass(prestigeReport, javawStart);
        var prestigeScore = CheatingLikelihoodCalculator.Evaluate(prestigeReport, hasUnavailableRequiredTelemetry: false);
        Assert.True(prestigeScore.ScorePercent >= 90, $"Expected Prestige bytecode >=90%, got {prestigeScore.ScorePercent}%");

        var injectionReport = new StandaloneReport
        {
            ScanStartedAt = scanNow,
            Findings = new List<FindingRecord>
            {
                new()
                {
                    RuleId = "PROC-ACTIVE-EMBEDDED-DLL-INJECTION",
                    FindingTitle = "Active Unsigned Embedded DLL Injection in javaw.exe (Echo loader)",
                    TargetProcessName = "javaw.exe",
                    FilePath = @"C:\Users\Player\AppData\Local\Temp\echonative.dll",
                    Severity = Severity.Critical,
                    Classification = FindingClassification.ConfirmedCheatArtifact,
                    EvidenceCategory = EvidenceCategory.Injected,
                    IsInScanWindow = true
                }
            }
        };
        StandaloneScannerEngine.ApplySystemicFalsePositiveHygienePass(injectionReport, javawStart);
        Assert.Equal(Severity.Critical, injectionReport.Findings[0].Severity);
        var injScore = CheatingLikelihoodCalculator.Evaluate(injectionReport, hasUnavailableRequiredTelemetry: false);
        Assert.True(injScore.ScorePercent >= 80, $"Expected active injection >=80%, got {injScore.ScorePercent}%");

        var doomsdayVssReport = new StandaloneReport
        {
            ScanStartedAt = scanNow,
            Findings = new List<FindingRecord>
            {
                new()
                {
                    RuleId = "RECOVERED-VSS-CHEAT",
                    FindingTitle = "Recovered VSS Cheat JAR: Doomsday Client",
                    FilePath = @"C:\Users\Player\.minecraft\mods\doomsday.jar",
                    FileSha256 = new string('d', 64),
                    Severity = Severity.Critical,
                    Classification = FindingClassification.ConfirmedCheatArtifact,
                    ObservedTimestamp = scanNow.AddHours(-4)
                }
            }
        };
        StandaloneScannerEngine.ApplySystemicFalsePositiveHygienePass(doomsdayVssReport, javawStart);
        var doomsdayScore = CheatingLikelihoodCalculator.Evaluate(doomsdayVssReport, hasUnavailableRequiredTelemetry: false);
        Assert.True(doomsdayScore.ScorePercent >= 90, $"Expected Doomsday VSS recovery >=90%, got {doomsdayScore.ScorePercent}%");
    }

    [Fact]
    public void RealWorldReportRegressions_OneClientDiscovery_WindowsOld_Installers_Metaspace_And_HackLoadedVerdict()
    {
        // 1. Dynamic sibling launcher discovery (OneClient / arbitrary custom launcher clusters/*)
        string root = Path.Combine(Path.GetTempPath(), "mcssf_oneclient_" + Guid.NewGuid().ToString("N"));
        try
        {
            string javaExe = Path.Combine(root, "metadata", "java", "jdk-25", "bin", "javaw.exe");
            string clusterMods = Path.Combine(root, "clusters", "1.21.11 FABRIC", "mods");
            string clusterLogs = Path.Combine(root, "clusters", "1.21.11 FABRIC", "logs");
            Directory.CreateDirectory(Path.GetDirectoryName(javaExe)!);
            Directory.CreateDirectory(clusterMods);
            Directory.CreateDirectory(clusterLogs);
            File.WriteAllText(Path.Combine(clusterLogs, "latest.log"), "[12:00:00] [main/INFO]: Loading Minecraft 1.21.11 with Fabric Loader 0.18.1\n");

            var locator = new InstallationLocator(appData: Path.Combine(root, "empty_roaming"), localAppData: Path.Combine(root, "empty_local"), userProfile: root);
            var sibs = locator.DiscoverSiblingInstancesFromRuntimeHints(new[] { javaExe });
            var found = Assert.Single(sibs);
            Assert.Contains("1.21.11 FABRIC", found.Name);
            Assert.Equal("1.21.11", found.GameVersion);
            Assert.Equal("Fabric", found.Loader);
        }
        finally
        {
            try { Directory.Delete(root, true); } catch { }
        }

        // 2. Stray prefix byte stripped cleanly from Explorer memory path snippet
        Assert.Equal(@"c:\windows.old\users\admin\downloads\prestige launcher.exe",
            ServiceMemoryForensics.StripLeadingGarbageBeforeDrivePath(@"Bc:\windows.old\users\admin\downloads\prestige launcher.exe"));
        Assert.Equal(@"C:\Users\Test\file.exe",
            ServiceMemoryForensics.StripLeadingGarbageBeforeDrivePath(@"C:\Users\Test\file.exe"));

        // 3. Glued/prefixed installer & GPU driver names detected cleanly without regex
        Assert.True(CheatDetectionDatabase.IsTempInstallerOrUpdater(@"C:\Users\Player\Downloads\PowerToysUserSetup-0.102.3290.0-x64.exe"));
        Assert.True(CheatDetectionDatabase.IsTempInstallerOrUpdater(@"C:\Users\Player\Downloads\SetupExitLag-5.25.0-x64.exe"));
        Assert.True(CheatDetectionDatabase.IsTempInstallerOrUpdater(@"C:\Users\Player\Downloads\475.14-desktop-win10-win11-64bit-international-dch-whql.exe"));
        Assert.False(CheatDetectionDatabase.IsTempInstallerOrUpdater(@"C:\Users\Player\Downloads\prestige-0.1.0.exe"));

        // 4. Windows.old leftover + external download MUST NOT push score to 99% or mark active instance "YES"
        var scanNow = new DateTimeOffset(2026, 12, 23, 18, 0, 0, TimeSpan.Zero);
        var report = new StandaloneReport
        {
            ScanStartedAt = scanNow,
            MinecraftInstallations = new List<MinecraftInstallationInfo>
            {
                new()
                {
                    InstanceId = "inst-1",
                    Name = "1.21.11 FABRIC",
                    LauncherType = "OneClient",
                    RootPath = @"C:\Users\Player\AppData\Roaming\Polyfrost\OneClient\clusters\1.21.11 FABRIC",
                    ModsPath = @"C:\Users\Player\AppData\Roaming\Polyfrost\OneClient\clusters\1.21.11 FABRIC\mods",
                    IsAccessible = true
                }
            },
            ModInventory = new List<DiscoveredModItem>
            {
                new() { MinecraftInstanceId = "inst-1", FileName = "sodium.jar", Verified = true, GameplayPolicy = "ALLOWED" },
                new() { MinecraftInstanceId = "inst-1", FileName = "lithium.jar", Verified = true, GameplayPolicy = "ALLOWED" }
            },
            Findings = new List<FindingRecord>
            {
                new()
                {
                    RuleId = "MEM-EXPLORER-CHEAT-TRACE",
                    FindingTitle = "[Windows.old] Explorer Memory Trace: Prestige Client",
                    FilePath = @"C:\Windows.old\Users\Administrator\Downloads\Prestige Launcher.exe",
                    Severity = Severity.Medium,
                    Classification = FindingClassification.NeedsReview,
                    EvidenceTier = EvidenceTier.UnverifiedHistoricalLead,
                    EvidenceTierExplicitlySet = true
                },
                new()
                {
                    RuleId = "BROWSER-CHEAT-DOWNLOAD",
                    FindingTitle = "Browser Download History Match: doomsdayclient.com",
                    FilePath = @"C:\Users\Player\Downloads\yak79frd.jar",
                    Severity = Severity.Medium,
                    Classification = FindingClassification.StrongIndicator,
                    ObservedTimestamp = scanNow.AddDays(-4)
                }
            }
        };

        StandaloneScannerEngine.EvaluateInstanceHackLoadedVerdicts(report);
        Assert.Equal("NO - CLEAN", report.MinecraftInstallations[0].HackLoadedStatus);
        Assert.Contains("external/previous-OS", report.MinecraftInstallations[0].HackLoadedReason, StringComparison.OrdinalIgnoreCase);

        var score = CheatingLikelihoodCalculator.Evaluate(report, hasUnavailableRequiredTelemetry: false);
        Assert.True(score.ScorePercent < 30, $"Expected Windows.old + external download <30%, got {score.ScorePercent}%");
        Assert.Equal(0, score.ActiveSessionRiskPercent);
        Assert.NotNull(score.ScoreBreakdown);
        Assert.NotEmpty(score.ScoreBreakdown!);

        // 5. Contrast: real cheat bytecode inside instance MUST report "YES - VERIFIED LOADED"
        report.Findings.Add(new FindingRecord
        {
            RuleId = "CHEAT-BYTECODE-CLASS",
            FindingTitle = "Cheat Bytecode: Prestige Client",
            MinecraftInstanceId = "inst-1",
            FilePath = @"C:\Users\Player\AppData\Roaming\Polyfrost\OneClient\clusters\1.21.11 FABRIC\mods\fake.jar",
            Severity = Severity.Critical,
            Classification = FindingClassification.ConfirmedCheatArtifact
        });
        StandaloneScannerEngine.EvaluateInstanceHackLoadedVerdicts(report);
        Assert.Equal("YES - VERIFIED LOADED", report.MinecraftInstallations[0].HackLoadedStatus);
    }

    [Fact]
    public void RepDe72919ae19eRegressions_CatleanBoundary_InnoSetup_Policy_Wevtutil_And_FriendlyServices()
    {
        // 1. "catlean" MUST require package/dot/slash boundary (never false-flag Polyfrost Polydium!)
        Assert.Null(CheatDetectionDatabase.MatchClassOrPackage("org/polyfrost/polydium/client/VulkanAvailability.class"));
        Assert.Null(CheatDetectionDatabase.MatchClassOrPackage("concatlean"));
        Assert.NotNull(CheatDetectionDatabase.MatchClassOrPackage("me/catlean/CatleanClient"));
        Assert.NotNull(CheatDetectionDatabase.MatchClassOrPackage("thunder.catlean.Module"));

        // 2. Inno Setup / NSIS temp installer paths (StremioSetup-*.tmp, _isetup\_setup64.tmp, nsh5ad9.tmp\SYSTEM.DLL)
        Assert.True(CheatDetectionDatabase.IsBenignInstallerTempPath(@"C:\Users\Player\AppData\Local\Temp\is-KI45B.tmp\StremioSetup-v5.0.31_x64.tmp"));
        Assert.True(CheatDetectionDatabase.IsBenignInstallerTempPath(@"C:\Users\Player\AppData\Local\Temp\is-AUU9S.tmp\_isetup\_setup64.tmp"));
        Assert.True(CheatDetectionDatabase.IsBenignInstallerTempPath(@"C:\Users\Player\AppData\Local\Temp\nsh5ad9.tmp\SYSTEM.DLL"));
        Assert.False(HistoricalEvidenceScanner.IsCandidateDeletedModOrTempDll(@"C:\Users\Player\AppData\Local\Temp\nsh5ad9.tmp\SYSTEM.DLL"));
        Assert.False(HistoricalEvidenceScanner.IsCandidateDeletedModOrTempDll(@"C:\Users\Player\AppData\Local\Temp\nsh5ad9.tmp\NSDIALOGS.DLL"));
        Assert.True(HistoricalEvidenceScanner.IsCandidateDeletedModOrTempDll(@"C:\Users\Player\AppData\Local\Temp\unknown_payload.dll"));
        Assert.False(CheatDetectionDatabase.IsBenignInstallerTempPath(@"C:\Users\Player\AppData\Roaming\.minecraft\mods\hidden.tmp"));

        // 3. Common desktop/dev installers recognized without regex
        Assert.True(CheatDetectionDatabase.IsTempInstallerOrUpdater(@"C:\Users\Player\Downloads\python-3.15.2-amd64.exe"));
        Assert.True(CheatDetectionDatabase.IsTempInstallerOrUpdater(@"C:\Users\Player\Downloads\winrar-x64-730.exe"));
        Assert.True(CheatDetectionDatabase.IsTempInstallerOrUpdater(@"C:\Users\Player\Downloads\OneClient_2.16.0_windows_x86_64.exe"));
        Assert.True(CheatDetectionDatabase.IsTempInstallerOrUpdater(@"C:\Users\Player\Downloads\Antigravity IDE.exe"));

        // 4. All Gamemodes policy must NOT mark Modrinth crystal optimizers as PROHIBITED hacked clients
        var allModes = Policy.ModPolicyRegistry.CreateAllModesPolicy();
        var walksyRule = allModes.Rules.First(r => r.RuleId == "RULE-ALL-WALKSY");
        Assert.Equal(Policy.GameplayPolicy.NEEDS_REVIEW, walksyRule.Policy);

        // 5. Plain-English Windows service labels (no cryptic raw acronyms like DusmSvc / DPS)
        Assert.Contains("Data Usage Monitor", AntiForensicScanner.GetFriendlyServiceLabel("DusmSvc"));
        Assert.Contains("Diagnostic Policy Service", AntiForensicScanner.GetFriendlyServiceLabel("DPS"));
        Assert.Contains("Telemetry", AntiForensicScanner.GetFriendlyServiceLabel("DiagTrack"));

        // 6. Isolated WEVTUTIL Prefetch hit stays in anti-forensic tamper bucket (NOT +28 pts execution cheat!)
        var now = new DateTimeOffset(2026, 12, 25, 1, 30, 0, TimeSpan.Zero);
        var wevtReport = new StandaloneReport
        {
            ScanStartedAt = now,
            Findings = new List<FindingRecord>
            {
                new()
                {
                    RuleId = "EXEC-ANTIFORENSIC-TOOL-RUN",
                    FindingTitle = "Prefetch Admin / Mount / Macro Tool: WEVTUTIL.EXE-1E154F39.pf",
                    Severity = Severity.Medium,
                    Classification = FindingClassification.NeedsReview,
                    ObservedTimestamp = now.AddHours(-4)
                }
            }
        };
        var wevtScore = CheatingLikelihoodCalculator.Evaluate(wevtReport, hasUnavailableRequiredTelemetry: false);
        Assert.True(wevtScore.ScorePercent < 30, $"Expected isolated WEVTUTIL Medium <30%, got {wevtScore.ScorePercent}%");
    }

    [Fact]
    public void UniversalStrangerCleanPc_SystemicGuards_KeepFalsePositivesNegligible_WithoutLosingRealCheats()
    {
        // 1. Class/package boundaries & Fabric Loom template refmap (zero mid-word or template collisions)
        Assert.Null(CheatDetectionDatabase.MatchClassOrPackage("com/example/tntmod/DoomsdayBlock.class"));
        Assert.NotNull(CheatDetectionDatabase.MatchClassOrPackage("bot/Doomsday.class"));
        Assert.NotNull(CheatDetectionDatabase.MatchClassOrPackage("com/doomsday/DoomsdayClient.class"));
        Assert.Null(CheatDetectionDatabase.MatchCombatBytecodeKeyword("client-refmap.json"));
        Assert.NotNull(CheatDetectionDatabase.MatchCombatBytecodeKeyword("prestige-refmap.json"));
        Assert.NotNull(CheatDetectionDatabase.MatchCombatBytecodeKeyword("phantom-refmap.json"));

        // 2. Structural Windows installer temp paths (Squirrel, MSI, NSIS, Inno — no hardcoded app names)
        Assert.True(CheatDetectionDatabase.IsBenignInstallerTempPath(@"C:\Users\Stranger\AppData\Local\SquirrelTemp\temp.dll"));
        Assert.True(CheatDetectionDatabase.IsBenignInstallerTempPath(@"C:\Users\Stranger\AppData\Local\Temp\msiA1B2.tmp\custom.dll"));

        // 3. Lookalike detector does NOT flag addon/compat mods on offline/CurseForge scans,
        //    yet still catches fake popular mod disguises.
        Assert.False(Lookalike.LookalikeDetector.ClaimsPopularModName("sodium-extra-0.5.4+mc1.21", "sodium"));
        Assert.False(Lookalike.LookalikeDetector.ClaimsPopularModName("iris-compat-1.2.0", "iris"));
        Assert.False(Lookalike.LookalikeDetector.ClaimsPopularModName("essential-commands-0.36.0", "essential"));
        Assert.True(Lookalike.LookalikeDetector.ClaimsPopularModName("Sodium-1.21-fabric", "sodium"));
        Assert.True(Lookalike.LookalikeDetector.ClaimsPopularModName("iris_1.7.0", "iris"));

        // 4. SRUM deleted EXE is NEVER VerifiedProof / ConfirmedCheat (path + counters only, no content/hash)
        var srumFinding = new FindingRecord
        {
            RuleId = "HIST-SRUM-DELETED-EXE",
            FindingTitle = "SRUM Telemetry for Deleted Staging EXE: RandomVideoEditorSetup.exe",
            Severity = Severity.Medium,
            Classification = FindingClassification.NeedsReview
        };
        var (srumTier, _) = EvidenceTierClassifier.ClassifyDefault(srumFinding);
        Assert.Equal(EvidenceTier.UnverifiedHistoricalLead, srumTier);
        Assert.Equal(FindingCategoryMapper.SuspiciousNeedsReview, FindingCategoryMapper.Classify(srumFinding));

        // 5. Noisy random stranger clean PC (dual-boot Secure Boot off + Logitech mouse + Windows Update
        //    WEVTUTIL + normal temp deletion + unverified audio DLL mod) stays LOW (<30%), never High/Very High.
        var now = new DateTimeOffset(2026, 12, 25, 9, 0, 0, TimeSpan.Zero);
        var cleanStrangerReport = new StandaloneReport
        {
            ScanStartedAt = now,
            MinecraftInstallations = new List<MinecraftInstallationInfo>
            {
                new() { InstanceId = "i1", Name = "Fabric 1.21", RootPath = @"C:\Users\Stranger\AppData\Roaming\.minecraft", ModsPath = @"C:\Users\Stranger\AppData\Roaming\.minecraft\mods" }
            },
            Findings = new List<FindingRecord>
            {
                new() { RuleId = "KERNEL-SECUREBOOT-DISABLED", FindingTitle = "UEFI Secure Boot Disabled", Severity = Severity.Low, Classification = FindingClassification.NeedsReview },
                new() { RuleId = "MACRO-PERIPHERAL-CONFIG", FindingTitle = "Logitech G HUB profile present", Severity = Severity.Low, Classification = FindingClassification.NeedsReview },
                new() { RuleId = "EXEC-ANTIFORENSIC-TOOL-RUN", FindingTitle = "WEVTUTIL.EXE-12345678.pf", Severity = Severity.Medium, Classification = FindingClassification.NeedsReview, ObservedTimestamp = now.AddHours(-3) },
                new() { RuleId = "HIST-USN-SCOPED-DELETION", FindingTitle = "Recent Deletion/Truncation in Minecraft/Temp/Downloads", Severity = Severity.Medium, Classification = FindingClassification.Suspicious, ObservedTimestamp = now.AddMinutes(-20) },
                new() { RuleId = "MOD-EMBEDDED-EXECUTABLE", FindingTitle = "Executable Payload Embedded in Mod JAR: CustomAudioMod", FilePath = @"C:\Users\Stranger\AppData\Roaming\.minecraft\mods\custom-audio.jar", Severity = Severity.High, Classification = FindingClassification.StrongIndicator, EvidenceTier = EvidenceTier.VerifiedProof, EvidenceTierExplicitlySet = true }
            }
        };
        var strangerScore = CheatingLikelihoodCalculator.Evaluate(cleanStrangerReport, hasUnavailableRequiredTelemetry: false);
        Assert.True(strangerScore.ScorePercent < 30, $"Expected noisy stranger clean PC <30%, got {strangerScore.ScorePercent}% ({strangerScore.Summary})");

        // 6. Real cheat JAR with confirmed embedded cheat native (Critical) STILL scores >= 91%.
        var cheatReport = new StandaloneReport
        {
            ScanStartedAt = now,
            MinecraftInstallations = cleanStrangerReport.MinecraftInstallations,
            Findings = new List<FindingRecord>
            {
                new()
                {
                    RuleId = "MOD-EMBEDDED-EXECUTABLE",
                    FindingTitle = "Executable Payload Embedded in Mod JAR: FakeMod",
                    FilePath = @"C:\Users\Stranger\AppData\Roaming\.minecraft\mods\fake.jar",
                    Severity = Severity.Critical,
                    Classification = FindingClassification.ConfirmedCheatArtifact,
                    EvidenceTier = EvidenceTier.VerifiedProof,
                    EvidenceTierExplicitlySet = true
                }
            }
        };
        var cheatScore = CheatingLikelihoodCalculator.Evaluate(cheatReport, hasUnavailableRequiredTelemetry: false);
        Assert.True(cheatScore.ScorePercent >= 91, $"Expected confirmed cheat native >=91%, got {cheatScore.ScorePercent}%");
    }

    // ---- Helpers ----

    private static void WriteGz(string path, string text)
    {
        using var fs = File.Create(path);
        using var gz = new GZipStream(fs, CompressionLevel.Fastest);
        byte[] b = Encoding.UTF8.GetBytes(text);
        gz.Write(b, 0, b.Length);
    }

    private static BytecodeAnalysisResult AnalyzeSingleClassZip(string entryName, byte[] classBytes)
    {
        using var ms = new MemoryStream();
        using (var za = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var e = za.CreateEntry(entryName);
            using var es = e.Open();
            es.Write(classBytes, 0, classBytes.Length);
        }
        ms.Position = 0;
        using var readZip = new ZipArchive(ms, ZipArchiveMode.Read);
        return StaticBytecodeAnalyzer.AnalyzeArchive(readZip);
    }

    private static byte[] BuildSyntheticClass(
        string thisClass,
        (string Cls, string Name, string Desc)? putField,
        (string Cls, string Name, string Desc)? invokeMethod,
        string[] extraStrings,
        string[] annotationTypes)
    {
        var cp = new List<byte[]>();
        int AddUtf8(string s)
        {
            byte[] utf = Encoding.UTF8.GetBytes(s);
            using var m = new MemoryStream();
            m.WriteByte(1);
            m.WriteByte((byte)(utf.Length >> 8));
            m.WriteByte((byte)(utf.Length & 0xFF));
            m.Write(utf);
            cp.Add(m.ToArray());
            return cp.Count;
        }
        int AddClass(string s)
        {
            int ni = AddUtf8(s);
            cp.Add(new byte[] { 7, (byte)(ni >> 8), (byte)(ni & 0xFF) });
            return cp.Count;
        }
        int AddNt(string n, string d)
        {
            int ni = AddUtf8(n);
            int di = AddUtf8(d);
            cp.Add(new byte[] { 12, (byte)(ni >> 8), (byte)(ni & 0xFF), (byte)(di >> 8), (byte)(di & 0xFF) });
            return cp.Count;
        }
        int AddRef(byte tag, string c, string n, string d)
        {
            int ci = AddClass(c);
            int nti = AddNt(n, d);
            cp.Add(new byte[] { tag, (byte)(ci >> 8), (byte)(ci & 0xFF), (byte)(nti >> 8), (byte)(nti & 0xFF) });
            return cp.Count;
        }

        int thisClsIdx = AddClass(thisClass);
        int superClsIdx = AddClass("java/lang/Object");
        int codeAttrName = AddUtf8("Code");
        int mNameIdx = AddUtf8("run");
        int mDescIdx = AddUtf8("()V");
        int pfIdx = putField.HasValue ? AddRef(9, putField.Value.Cls, putField.Value.Name, putField.Value.Desc) : 0;
        int invIdx = invokeMethod.HasValue ? AddRef(10, invokeMethod.Value.Cls, invokeMethod.Value.Name, invokeMethod.Value.Desc) : 0;
        foreach (string s in extraStrings) AddUtf8(s);
        int annAttrName = annotationTypes.Length > 0 ? AddUtf8("RuntimeVisibleAnnotations") : 0;
        var annTypeIdxs = annotationTypes.Select(AddUtf8).ToList();

        using var codeBytes = new MemoryStream();
        if (pfIdx > 0) { codeBytes.WriteByte(0xB5); codeBytes.WriteByte((byte)(pfIdx >> 8)); codeBytes.WriteByte((byte)pfIdx); }
        if (invIdx > 0) { codeBytes.WriteByte(0xB6); codeBytes.WriteByte((byte)(invIdx >> 8)); codeBytes.WriteByte((byte)invIdx); }
        codeBytes.WriteByte(0xB1); // return
        byte[] codeArr = codeBytes.ToArray();

        using var outMs = new MemoryStream();
        void W2(int v) { outMs.WriteByte((byte)(v >> 8)); outMs.WriteByte((byte)(v & 0xFF)); }
        void W4(int v) { outMs.WriteByte((byte)(v >> 24)); outMs.WriteByte((byte)(v >> 16)); outMs.WriteByte((byte)(v >> 8)); outMs.WriteByte((byte)(v & 0xFF)); }

        outMs.Write(new byte[] { 0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D });
        W2(cp.Count + 1);
        foreach (var entry in cp) outMs.Write(entry);
        W2(0x0021); // public
        W2(thisClsIdx);
        W2(superClsIdx);
        W2(0); // interfaces
        W2(0); // fields
        W2(1); // methods
        W2(0x0001); W2(mNameIdx); W2(mDescIdx); W2(1); // 1 attribute (Code)
        W2(codeAttrName);
        W4(12 + codeArr.Length);
        W2(4); W2(4); W4(codeArr.Length); outMs.Write(codeArr); W2(0); W2(0);

        if (annTypeIdxs.Count > 0)
        {
            W2(1);
            W2(annAttrName);
            W4(2 + annTypeIdxs.Count * 4);
            W2(annTypeIdxs.Count);
            foreach (int ti in annTypeIdxs) { W2(ti); W2(0); }
        }
        else
        {
            W2(0);
        }

        return outMs.ToArray();
    }

    private static byte[] BuildSyntheticAmcacheHive(string fileId, string lowerLongPath, long sizeBytes, string programId)
    {
        byte[] hive = new byte[0x2000];
        Encoding.ASCII.GetBytes("regf").CopyTo(hive, 0);
        BitConverter.GetBytes(0x20u).CopyTo(hive, 0x24); // root nk offset relative to 0x1000
        Encoding.ASCII.GetBytes("hbin").CopyTo(hive, 0x1000);
        BitConverter.GetBytes(0x1000u).CopyTo(hive, 0x1008);

        int cur = 0x1020;
        int AllocCell(byte[] payload)
        {
            int rel = cur - 0x1000;
            int total = (4 + payload.Length + 7) & ~7;
            BitConverter.GetBytes(-total).CopyTo(hive, cur);
            payload.CopyTo(hive, cur + 4);
            cur += total;
            return rel;
        }
        int MakeNk(string name, int subListRel, int subCount, int valListRel, int valCount)
        {
            byte[] nb = Encoding.ASCII.GetBytes(name);
            byte[] nk = new byte[0x4C + nb.Length];
            Encoding.ASCII.GetBytes("nk").CopyTo(nk, 0);
            BitConverter.GetBytes((ushort)0x0020).CopyTo(nk, 2); // compressed ASCII
            BitConverter.GetBytes((uint)subCount).CopyTo(nk, 0x14);
            BitConverter.GetBytes(subCount > 0 ? (uint)subListRel : 0xFFFFFFFFu).CopyTo(nk, 0x1C);
            BitConverter.GetBytes((uint)valCount).CopyTo(nk, 0x24);
            BitConverter.GetBytes(valCount > 0 ? (uint)valListRel : 0xFFFFFFFFu).CopyTo(nk, 0x28);
            BitConverter.GetBytes((ushort)nb.Length).CopyTo(nk, 0x48);
            nb.CopyTo(nk, 0x4C);
            return AllocCell(nk);
        }
        int MakeVkStr(string name, string val)
        {
            byte[] vb = Encoding.Unicode.GetBytes(val + "\0");
            int dataRel = AllocCell(vb);
            byte[] nb = Encoding.ASCII.GetBytes(name);
            byte[] vk = new byte[0x14 + nb.Length];
            Encoding.ASCII.GetBytes("vk").CopyTo(vk, 0);
            BitConverter.GetBytes((ushort)nb.Length).CopyTo(vk, 2);
            BitConverter.GetBytes((uint)vb.Length).CopyTo(vk, 4);
            BitConverter.GetBytes((uint)dataRel).CopyTo(vk, 8);
            BitConverter.GetBytes(1u).CopyTo(vk, 12); // REG_SZ
            BitConverter.GetBytes((ushort)1).CopyTo(vk, 16); // compressed ASCII
            nb.CopyTo(vk, 0x14);
            return AllocCell(vk);
        }
        int MakeVkQword(string name, long val)
        {
            int dataRel = AllocCell(BitConverter.GetBytes(val));
            byte[] nb = Encoding.ASCII.GetBytes(name);
            byte[] vk = new byte[0x14 + nb.Length];
            Encoding.ASCII.GetBytes("vk").CopyTo(vk, 0);
            BitConverter.GetBytes((ushort)nb.Length).CopyTo(vk, 2);
            BitConverter.GetBytes(8u).CopyTo(vk, 4);
            BitConverter.GetBytes((uint)dataRel).CopyTo(vk, 8);
            BitConverter.GetBytes(11u).CopyTo(vk, 12); // REG_QWORD
            BitConverter.GetBytes((ushort)1).CopyTo(vk, 16);
            nb.CopyTo(vk, 0x14);
            return AllocCell(vk);
        }
        int MakeList(string sig, int[] offsets)
        {
            byte[] buf = new byte[4 + offsets.Length * 8];
            Encoding.ASCII.GetBytes(sig).CopyTo(buf, 0);
            BitConverter.GetBytes((ushort)offsets.Length).CopyTo(buf, 2);
            for (int i = 0; i < offsets.Length; i++)
                BitConverter.GetBytes((uint)offsets[i]).CopyTo(buf, 4 + i * 8);
            return AllocCell(buf);
        }
        int MakeValList(int[] offsets)
        {
            byte[] buf = new byte[offsets.Length * 4];
            for (int i = 0; i < offsets.Length; i++)
                BitConverter.GetBytes((uint)offsets[i]).CopyTo(buf, i * 4);
            return AllocCell(buf);
        }

        // Reserve root nk slot at 0x20 by writing root last? Better: write leaf first and set +0x24 = rootRel!
        int v1 = MakeVkStr("FileId", fileId);
        int v2 = MakeVkStr("LowerCaseLongPath", lowerLongPath);
        int v3 = MakeVkQword("Size", sizeBytes);
        int v4 = MakeVkStr("ProgramId", programId);
        int valList = MakeValList(new[] { v1, v2, v3, v4 });
        int entryNk = MakeNk("cheat.exe|1", 0, 0, valList, 4);
        int entryList = MakeList("lh", new[] { entryNk });
        int invNk = MakeNk("InventoryApplicationFile", entryList, 1, 0, 0);
        int rootList = MakeList("lh", new[] { invNk });
        int rootRel = MakeNk("Root", rootList, 1, 0, 0);
        BitConverter.GetBytes((uint)rootRel).CopyTo(hive, 0x24);
        return hive;
    }

    private sealed class FakeMemoryReader : IProcessMemoryReader
    {
        private readonly SortedDictionary<ulong, byte> _bytes = new();
        public void WriteBytes(ulong addr, ReadOnlySpan<byte> data)
        {
            for (int i = 0; i < data.Length; i++) _bytes[addr + (ulong)i] = data[i];
        }
        public void WriteU64(ulong addr, ulong v) => WriteBytes(addr, BitConverter.GetBytes(v));
        public void WriteI32(ulong addr, int v) => WriteBytes(addr, BitConverter.GetBytes(v));
        public void WriteU16(ulong addr, ushort v) => WriteBytes(addr, BitConverter.GetBytes(v));
        public void WriteCString(ulong addr, string s)
        {
            WriteBytes(addr, Encoding.ASCII.GetBytes(s));
            _bytes[addr + (ulong)s.Length] = 0;
        }
        public bool TryRead(ulong address, Span<byte> buffer)
        {
            for (int i = 0; i < buffer.Length; i++)
            {
                if (!_bytes.TryGetValue(address + (ulong)i, out byte b)) return false;
                buffer[i] = b;
            }
            return true;
        }
    }

    private sealed class FakeHttpHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;
        public FakeHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) => _responder = responder;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(_responder(request));
    }
}
