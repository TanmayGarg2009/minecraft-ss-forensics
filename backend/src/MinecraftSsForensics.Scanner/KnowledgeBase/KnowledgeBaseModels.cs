using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace MinecraftSsForensics.Scanner.KnowledgeBase;

public sealed class BypassKnowledgeBaseDocument
{
    [JsonPropertyName("schemaVersion")] public string SchemaVersion { get; set; } = "1.0.0";
    [JsonPropertyName("updatedAt")] public string UpdatedAt { get; set; } = string.Empty;
    [JsonPropertyName("entries")] public List<BypassKbEntry> Entries { get; set; } = new();
}

public sealed class BypassKbEntry
{
    [JsonPropertyName("id")] public string Id { get; set; } = string.Empty;
    [JsonPropertyName("title")] public string Title { get; set; } = string.Empty;
    [JsonPropertyName("category")] public string Category { get; set; } = string.Empty;
    [JsonPropertyName("level")] public string Level { get; set; } = string.Empty;
    [JsonPropertyName("os")] public List<string> Os { get; set; } = new();
    [JsonPropertyName("riskLevel")] public string RiskLevel { get; set; } = string.Empty;
    [JsonPropertyName("summary")] public string Summary { get; set; } = string.Empty;
    [JsonPropertyName("howItWorks")] public string HowItWorks { get; set; } = string.Empty;
    [JsonPropertyName("automatedIndicators")] public List<string> AutomatedIndicators { get; set; } = new();
    [JsonPropertyName("manualVerification")] public List<string> ManualVerification { get; set; } = new();
    [JsonPropertyName("falsePositiveNotes")] public string FalsePositiveNotes { get; set; } = string.Empty;
    [JsonPropertyName("relatedRuleIds")] public List<string> RelatedRuleIds { get; set; } = new();
}

public sealed class CheatsKnowledgeBaseDocument
{
    [JsonPropertyName("schemaVersion")] public string SchemaVersion { get; set; } = "1.0.0";
    [JsonPropertyName("updatedAt")] public string UpdatedAt { get; set; } = string.Empty;
    [JsonPropertyName("families")] public List<CheatFamilyKbEntry> Families { get; set; } = new();
}

public sealed class CheatFamilyKbEntry
{
    [JsonPropertyName("id")] public string Id { get; set; } = string.Empty;
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
    [JsonPropertyName("vector")] public string Vector { get; set; } = string.Empty;
    [JsonPropertyName("os")] public List<string> Os { get; set; } = new();
    [JsonPropertyName("riskLevel")] public string RiskLevel { get; set; } = string.Empty;
    [JsonPropertyName("summary")] public string Summary { get; set; } = string.Empty;
    [JsonPropertyName("behavioralSignals")] public List<string> BehavioralSignals { get; set; } = new();
    [JsonPropertyName("artifactsLeft")] public List<string> ArtifactsLeft { get; set; } = new();
    [JsonPropertyName("relatedKbIds")] public List<string> RelatedKbIds { get; set; } = new();
}

public sealed class OsGuidesKnowledgeBaseDocument
{
    [JsonPropertyName("schemaVersion")] public string SchemaVersion { get; set; } = "1.0.0";
    [JsonPropertyName("updatedAt")] public string UpdatedAt { get; set; } = string.Empty;
    [JsonPropertyName("guides")] public List<OsGuideKbEntry> Guides { get; set; } = new();
}

public sealed class OsGuideKbEntry
{
    [JsonPropertyName("id")] public string Id { get; set; } = string.Empty;
    [JsonPropertyName("title")] public string Title { get; set; } = string.Empty;
    [JsonPropertyName("platform")] public string Platform { get; set; } = string.Empty;
    [JsonPropertyName("summary")] public string Summary { get; set; } = string.Empty;
    [JsonPropertyName("limitations")] public List<string> Limitations { get; set; } = new();
    [JsonPropertyName("steps")] public List<OsGuideStep> Steps { get; set; } = new();
}

public sealed class OsGuideStep
{
    [JsonPropertyName("phase")] public int Phase { get; set; }
    [JsonPropertyName("title")] public string Title { get; set; } = string.Empty;
    [JsonPropertyName("details")] public string Details { get; set; } = string.Empty;
    [JsonPropertyName("commands")] public List<string> Commands { get; set; } = new();
}

public sealed class ToolsKnowledgeBaseDocument
{
    [JsonPropertyName("schemaVersion")] public string SchemaVersion { get; set; } = "1.0.0";
    [JsonPropertyName("updatedAt")] public string UpdatedAt { get; set; } = string.Empty;
    [JsonPropertyName("tools")] public List<ToolKbEntry> Tools { get; set; } = new();
}

public sealed class ToolKbEntry
{
    [JsonPropertyName("id")] public string Id { get; set; } = string.Empty;
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
    [JsonPropertyName("category")] public string Category { get; set; } = string.Empty;
    [JsonPropertyName("author")] public string Author { get; set; } = string.Empty;
    [JsonPropertyName("os")] public List<string> Os { get; set; } = new();
    [JsonPropertyName("url")] public string Url { get; set; } = string.Empty;
    [JsonPropertyName("readOnly")] public bool ReadOnly { get; set; }
    [JsonPropertyName("purpose")] public string Purpose { get; set; } = string.Empty;
    [JsonPropertyName("usageNotes")] public string UsageNotes { get; set; } = string.Empty;
}

public sealed class KnowledgeBaseBundle
{
    [JsonPropertyName("bundleVersion")] public string BundleVersion { get; set; } = "5.2.0";
    [JsonPropertyName("generatedAt")] public string GeneratedAt { get; set; } = string.Empty;
    [JsonPropertyName("bypasses")] public BypassKnowledgeBaseDocument Bypasses { get; set; } = new();
    [JsonPropertyName("cheats")] public CheatsKnowledgeBaseDocument Cheats { get; set; } = new();
    [JsonPropertyName("osGuides")] public OsGuidesKnowledgeBaseDocument OsGuides { get; set; } = new();
    [JsonPropertyName("tools")] public ToolsKnowledgeBaseDocument Tools { get; set; } = new();
}
