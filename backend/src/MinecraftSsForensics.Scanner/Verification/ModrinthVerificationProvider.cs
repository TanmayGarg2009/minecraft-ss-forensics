using System.Net.Http.Json;
using System.Text.Json;

namespace MinecraftSsForensics.Scanner.Verification;

public class ModrinthVerificationProvider
{
    private readonly HttpClient _httpClient;
    private const string BaseUrl = "https://api.modrinth.com/v2";

    public ModrinthVerificationProvider(HttpClient? httpClient = null, Func<bool>? isConsentGranted = null)
    {
        _httpClient = httpClient ?? NetworkBoundary.CreateConsentBoundedClient(isConsentGranted ?? (() => false));
        if (!_httpClient.DefaultRequestHeaders.Contains("User-Agent"))
        {
            _httpClient.DefaultRequestHeaders.Add("User-Agent", "MinecraftSsForensics/5.3.0 (security-forensics-tool)");
        }
    }

    public async Task<ModVerificationResult?> VerifyByHashAsync(DiscoveredMod mod, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(mod.Hashes.Sha512))
            return null;

        try
        {
            string url = $"{BaseUrl}/version_file/{mod.Hashes.Sha512}?algorithm=sha512";
            using var response = await _httpClient.GetAsync(url, ct);

            if (response.StatusCode == System.Net.HttpStatusCode.NotFound)
            {
                // Not found on Modrinth by exact SHA-512
                return null;
            }

            if (!response.IsSuccessStatusCode)
            {
                return new ModVerificationResult
                {
                    State = ModVerificationState.VERIFICATION_UNAVAILABLE,
                    Provider = "Modrinth",
                    Explanation = $"Modrinth API returned HTTP {(int)response.StatusCode}: {response.ReasonPhrase}",
                    Limitations = "External API rate limiting or temporary network outage."
                };
            }

            using var stream = await response.Content.ReadAsStreamAsync(ct);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
            var parsed = ParseVersionElement(doc.RootElement, mod.Hashes.Sha512);

            string? projectName = null;
            string? projectSlug = null;
            long? downloadCount = null;
            if (!string.IsNullOrWhiteSpace(parsed.ProjectId))
            {
                try
                {
                    using var projResp = await _httpClient.GetAsync($"{BaseUrl}/project/{Uri.EscapeDataString(parsed.ProjectId)}", ct);
                    if (projResp.IsSuccessStatusCode)
                    {
                        using var projStream = await projResp.Content.ReadAsStreamAsync(ct);
                        using var projDoc = await JsonDocument.ParseAsync(projStream, cancellationToken: ct);
                        var pRoot = projDoc.RootElement;
                        if (pRoot.TryGetProperty("title", out var tProp)) projectName = tProp.GetString();
                        if (pRoot.TryGetProperty("slug", out var sProp)) projectSlug = sProp.GetString();
                        if (pRoot.TryGetProperty("downloads", out var dProp) && dProp.TryGetInt64(out long dl)) downloadCount = dl;
                    }
                }
                catch
                {
                    // Optional secondary enrichment unavailable
                }
            }

            return BuildVerificationResult(mod, parsed, projectName, projectSlug, downloadCount);
        }
        catch (HttpRequestException ex)
        {
            return new ModVerificationResult
            {
                State = ModVerificationState.VERIFICATION_UNAVAILABLE,
                Provider = "Modrinth",
                Explanation = $"Network failure connecting to Modrinth API: {ex.Message}",
                Limitations = "Cannot verify authenticity while offline or blocked by firewall."
            };
        }
        catch (Exception ex)
        {
            return new ModVerificationResult
            {
                State = ModVerificationState.VERIFICATION_UNAVAILABLE,
                Provider = "Modrinth",
                Explanation = $"Error querying Modrinth: {ex.Message}",
                Limitations = "Verification lookup was not completed."
            };
        }
    }

    /// <summary>
    /// Verifies a collection of mods against Modrinth's batch /v2/version_files and /v2/projects endpoints
    /// to avoid sequential per-mod HTTP overhead and rate limits.
    /// </summary>
    public async Task<Dictionary<string, ModVerificationResult>> VerifyBatchByHashesAsync(
        IEnumerable<DiscoveredMod> mods,
        CancellationToken ct = default)
    {
        var resultsBySha512 = new Dictionary<string, ModVerificationResult>(StringComparer.OrdinalIgnoreCase);
        var uniqueMods = mods
            .Where(m => m.Metadata.ParseSuccess && !string.IsNullOrWhiteSpace(m.Hashes.Sha512))
            .GroupBy(m => m.Hashes.Sha512!, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();

        if (uniqueMods.Count == 0)
            return resultsBySha512;

        var parsedByHash = new Dictionary<string, (DiscoveredMod Mod, ParsedModrinthVersion Version)>(StringComparer.OrdinalIgnoreCase);

        try
        {
            foreach (var chunk in uniqueMods.Chunk(100))
            {
                ct.ThrowIfCancellationRequested();
                var payload = new { hashes = chunk.Select(m => m.Hashes.Sha512!).ToArray(), algorithm = "sha512" };
                using var response = await _httpClient.PostAsJsonAsync($"{BaseUrl}/version_files", payload, ct);
                if (!response.IsSuccessStatusCode)
                    continue;

                using var stream = await response.Content.ReadAsStreamAsync(ct);
                using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                    continue;

                var byHash = chunk.ToDictionary(m => m.Hashes.Sha512!, StringComparer.OrdinalIgnoreCase);
                foreach (var prop in doc.RootElement.EnumerateObject())
                {
                    if (!byHash.TryGetValue(prop.Name, out var matchedMod) || prop.Value.ValueKind != JsonValueKind.Object)
                        continue;

                    parsedByHash[prop.Name] = (matchedMod, ParseVersionElement(prop.Value, prop.Name));
                }
            }

            // Batch-fetch project metadata (title, slug, downloads) in chunks of 100
            var projectMeta = new Dictionary<string, (string? Name, string? Slug, long? Downloads)>(StringComparer.OrdinalIgnoreCase);
            var projectIds = parsedByHash.Values
                .Select(x => x.Version.ProjectId)
                .Where(id => !string.IsNullOrWhiteSpace(id))
                .Cast<string>()
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            foreach (var idChunk in projectIds.Chunk(100))
            {
                try
                {
                    string idsJson = Uri.EscapeDataString(JsonSerializer.Serialize(idChunk));
                    using var projResp = await _httpClient.GetAsync($"{BaseUrl}/projects?ids={idsJson}", ct);
                    if (!projResp.IsSuccessStatusCode) continue;

                    using var projStream = await projResp.Content.ReadAsStreamAsync(ct);
                    using var projDoc = await JsonDocument.ParseAsync(projStream, cancellationToken: ct);
                    if (projDoc.RootElement.ValueKind != JsonValueKind.Array) continue;

                    foreach (var pRoot in projDoc.RootElement.EnumerateArray())
                    {
                        string? id = pRoot.TryGetProperty("id", out var idP) ? idP.GetString() : null;
                        if (string.IsNullOrWhiteSpace(id)) continue;
                        string? pName = pRoot.TryGetProperty("title", out var tProp) ? tProp.GetString() : null;
                        string? pSlug = pRoot.TryGetProperty("slug", out var sProp) ? sProp.GetString() : null;
                        long? pDl = pRoot.TryGetProperty("downloads", out var dProp) && dProp.TryGetInt64(out long dl) ? dl : null;
                        projectMeta[id] = (pName, pSlug, pDl);
                    }
                }
                catch
                {
                    // Secondary project enrichment failure does not invalidate hash verification
                }
            }

            foreach (var (hash512, entry) in parsedByHash)
            {
                (string? pName, string? pSlug, long? pDl) metaTuple = default;
                if (!string.IsNullOrWhiteSpace(entry.Version.ProjectId))
                    projectMeta.TryGetValue(entry.Version.ProjectId, out metaTuple);

                resultsBySha512[hash512] = BuildVerificationResult(
                    entry.Mod,
                    entry.Version,
                    metaTuple.pName,
                    metaTuple.pSlug,
                    metaTuple.pDl);
            }
        }
        catch
        {
            // Return whatever batch entries succeeded cleanly; uncached mods fall back cleanly to normal pipeline
        }

        return resultsBySha512;
    }

    private sealed record ParsedModrinthVersion(
        string? ProjectId,
        string? VersionId,
        string? VersionNumber,
        List<string> GameVersions,
        List<string> Loaders,
        string? MatchedFileName,
        long? ExpectedSize);

    private static ParsedModrinthVersion ParseVersionElement(JsonElement root, string sha512)
    {
        string? projectId = root.TryGetProperty("project_id", out var pid) ? pid.GetString() : null;
        string? versionId = root.TryGetProperty("id", out var vid) ? vid.GetString() : null;
        string? versionNumber = root.TryGetProperty("version_number", out var vn) ? vn.GetString() : null;

        List<string> gameVersions = new();
        if (root.TryGetProperty("game_versions", out var gv) && gv.ValueKind == JsonValueKind.Array)
            foreach (var v in gv.EnumerateArray()) gameVersions.Add(v.GetString() ?? "");

        List<string> loaders = new();
        if (root.TryGetProperty("loaders", out var ld) && ld.ValueKind == JsonValueKind.Array)
            foreach (var l in ld.EnumerateArray()) loaders.Add(l.GetString() ?? "");

        string? matchedFileName = null;
        long? expectedSize = null;
        if (root.TryGetProperty("files", out var files) && files.ValueKind == JsonValueKind.Array)
        {
            foreach (var f in files.EnumerateArray())
            {
                if (f.TryGetProperty("hashes", out var hashes) &&
                    hashes.TryGetProperty("sha512", out var hash512) &&
                    hash512.GetString()?.Equals(sha512, StringComparison.OrdinalIgnoreCase) == true)
                {
                    matchedFileName = f.TryGetProperty("filename", out var fn) ? fn.GetString() : null;
                    expectedSize = f.TryGetProperty("size", out var sz) ? sz.GetInt64() : null;
                    break;
                }
            }
        }

        return new ParsedModrinthVersion(projectId, versionId, versionNumber, gameVersions, loaders, matchedFileName, expectedSize);
    }

    private static ModVerificationResult BuildVerificationResult(
        DiscoveredMod mod,
        ParsedModrinthVersion parsed,
        string? projectName,
        string? projectSlug,
        long? downloadCount)
    {
        bool filenameMatches = string.Equals(mod.FileName, parsed.MatchedFileName, StringComparison.OrdinalIgnoreCase);
        string explanation = filenameMatches
            ? $"Exact cryptographic SHA-512 match confirmed against official Modrinth release for project {projectName ?? parsed.ProjectId} (version {parsed.VersionNumber})."
            : $"Exact SHA-512 match confirmed against Modrinth project {projectName ?? parsed.ProjectId}, but local file is renamed: '{mod.FileName}' (Official: '{parsed.MatchedFileName}').";

        return new ModVerificationResult
        {
            State = ModVerificationState.VERIFIED_EXACT_RELEASE,
            Provider = "Modrinth",
            ProjectId = parsed.ProjectId,
            ProjectName = projectName,
            ProjectSlug = projectSlug,
            DownloadCount = downloadCount,
            VersionId = parsed.VersionId,
            VersionNumber = parsed.VersionNumber,
            MatchedFileName = parsed.MatchedFileName,
            ExpectedHash = mod.Hashes.Sha512,
            ExpectedSizeBytes = parsed.ExpectedSize ?? mod.FileSizeBytes,
            SupportedGameVersions = parsed.GameVersions,
            SupportedLoaders = parsed.Loaders,
            ProjectUrl = !string.IsNullOrEmpty(projectSlug ?? parsed.ProjectId) ? $"https://modrinth.com/mod/{projectSlug ?? parsed.ProjectId}" : null,
            Explanation = explanation,
            Limitations = "Verified against published Modrinth release artifact. Does not inspect runtime behavior outside the JAR boundaries."
        };
    }
}
