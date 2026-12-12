using MinecraftSsForensics.Scanner.Cli;

namespace MinecraftSsForensics.Scanner.Tests;

public class CliArgumentParserTests
{
    [Fact]
    public void Parse_RejectsScanWithoutExplicitConsent()
    {
        var result = ScanCliOptions.Parse(new[] { "scan" });

        Assert.False(result.Success);
        Assert.Contains("--consent", result.ErrorMessage, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Parse_AcceptsExplicitConsentAndFormats()
    {
        var result = ScanCliOptions.Parse(new[] { "scan", "--consent", "--output", "reports", "--format", "json,html" });

        Assert.True(result.Success);
        Assert.NotNull(result.Options);
        Assert.Equal(new[] { "json", "html" }, result.Options.Formats);
        Assert.Equal("reports", result.Options.OutputDirectory);
    }

    [Fact]
    public void Parse_RejectsInvalidOrIncompleteOptions()
    {
        string[][] invalidArguments =
        [
            ["scan", "--consent", "--format", "exe"],
            ["scan", "--consent", "--mode", "FAST"],
            ["scan", "--consent", "--output"],
            ["scan", "--consent", "--unknown"]
        ];

        foreach (string[] args in invalidArguments)
        {
            var result = ScanCliOptions.Parse(args);
            Assert.False(result.Success);
            Assert.NotEmpty(result.ErrorMessage);
        }
    }

    [Fact]
    public void Parse_AllFormat_IncludesPlainTextAndSupportedExporters()
    {
        var result = ScanCliOptions.Parse(new[] { "scan", "--consent", "--format", "all" });

        Assert.True(result.Success);
        Assert.NotNull(result.Options);
        Assert.Contains("txt", result.Options.Formats);
        Assert.Contains("json", result.Options.Formats);
        Assert.Contains("csv", result.Options.Formats);
        Assert.Contains("markdown", result.Options.Formats);
        Assert.Contains("html", result.Options.Formats);
    }

    [Fact]
    public void Parse_SupportsOnlineBrowserPolicyAndSkipSwitches()
    {
        var result = ScanCliOptions.Parse(new[]
        {
            "scan", "--consent", "--mode", "QUICK", "--policy", "Sword PvP",
            "--format", "json,txt", "--online", "--browser",
            "--skip-string-scan", "--skip-anti-forensics", "--quiet"
        });

        Assert.True(result.Success);
        Assert.NotNull(result.Options);
        Assert.Equal("QUICK", result.Options.ScanMode);
        Assert.Equal("Sword PvP", result.Options.Gamemode);
        Assert.Equal(new[] { "json", "txt" }, result.Options.Formats);
        Assert.True(result.Options.EnableOnlineVerification);
        Assert.True(result.Options.IncludeBrowserHistory);
        Assert.True(result.Options.SkipStringScan);
        Assert.True(result.Options.SkipAntiForensics);
        Assert.True(result.Options.Quiet);
    }
}
