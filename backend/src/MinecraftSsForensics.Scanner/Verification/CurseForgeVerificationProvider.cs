using System.Net.Http.Json;
using System.Text.Json;

namespace MinecraftSsForensics.Scanner.Verification;

public class CurseForgeVerificationProvider
{
    private readonly HttpClient _httpClient;
    private readonly string? _apiKey;
    private const string BaseUrl = "https://api.curseforge.com/v1";

    public bool HasApiKey => !string.IsNullOrWhiteSpace(_apiKey);

    public CurseForgeVerificationProvider(HttpClient? httpClient = null, string? apiKey = null, Func<bool>? isConsentGranted = null)
    {
        _httpClient = httpClient ?? NetworkBoundary.CreateConsentBoundedClient(isConsentGranted ?? (() => false));
        _apiKey = apiKey ?? Environment.GetEnvironmentVariable("CURSEFORGE_API_KEY");

        if (!_httpClient.DefaultRequestHeaders.Contains("User-Agent"))
        {
            _httpClient.DefaultRequestHeaders.Add("User-Agent", "MinecraftSsForensics/5.1.1");
        }

        if (!string.IsNullOrEmpty(_apiKey) && !_httpClient.DefaultRequestHeaders.Contains("x-api-key"))
        {
            _httpClient.DefaultRequestHeaders.Add("x-api-key", _apiKey);
        }
    }

    /// <summary>
    /// Batch-verifies normalized Murmur2 fingerprints (seed 1, ASCII 9/10/13/32 stripped) against
    /// CurseForge Minecraft endpoint POST /v1/fingerprints/432. Gracefully returns empty map when no API key is configured.
    /// </summary>
    public async Task<Dictionary<uint, ModVerificationResult>> VerifyBatchByFingerprintsAsync(
        IEnumerable<DiscoveredMod> mods,
        CancellationToken ct = default)
    {
        var results = new Dictionary<uint, ModVerificationResult>();
        if (string.IsNullOrWhiteSpace(_apiKey)) return results;

        var uniqueMods = mods
            .Where(m => m.Hashes.Murmur2 != 0)
            .GroupBy(m => m.Hashes.Murmur2)
            .ToDictionary(g => g.Key, g => g.First());

        if (uniqueMods.Count == 0) return results;

        foreach (var chunk in uniqueMods.Keys.Chunk(100))
        {
            try
            {
                var requestBody = new { fingerprints = chunk };
                using var response = await _httpClient.PostAsJsonAsync($"{BaseUrl}/fingerprints/432", requestBody, ct);
                if (!response.IsSuccessStatusCode) continue;

                using var stream = await response.Content.ReadAsStreamAsync(ct);
                using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
                if (!doc.RootElement.TryGetProperty("data", out var data) ||
                    !data.TryGetProperty("exactMatches", out var exactMatches) ||
                    exactMatches.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                foreach (var match in exactMatches.EnumerateArray())
                {
                    int projectId = match.TryGetProperty("id", out var idProp) ? idProp.GetInt32() : 0;
                    var file = match.TryGetProperty("file", out var fProp) ? fProp : default;
                    if (file.ValueKind != JsonValueKind.Object) continue;

                    uint fp = file.TryGetProperty("fileFingerprint", out var fpProp) && fpProp.TryGetUInt32(out uint u) ? u : 0;
                    if (fp == 0 || !uniqueMods.TryGetValue(fp, out var mod)) continue;

                    string? fileName = file.TryGetProperty("fileName", out var fn) ? fn.GetString() : null;
                    long? fileLength = file.TryGetProperty("fileLength", out var fl) ? fl.GetInt64() : null;
                    bool filenameMatches = string.Equals(mod.FileName, fileName, StringComparison.OrdinalIgnoreCase);

                    results[fp] = new ModVerificationResult
                    {
                        State = ModVerificationState.VERIFIED_EXACT_RELEASE,
                        Provider = "CurseForge",
                        ProjectId = projectId.ToString(),
                        MatchedFileName = fileName,
                        ExpectedSizeBytes = fileLength ?? mod.FileSizeBytes,
                        ProjectUrl = $"https://www.curseforge.com/minecraft/mc-mods/{projectId}",
                        Explanation = filenameMatches
                            ? $"Exact normalized Murmur2 fingerprint match verified against CurseForge project {projectId} (batch /v1/fingerprints/432)."
                            : $"Exact Murmur2 fingerprint matched CurseForge project {projectId}, but local file was renamed: '{mod.FileName}' (Official: '{fileName}').",
                        Limitations = "Verified against published CurseForge artifact release fingerprint."
                    };
                }
            }
            catch
            {
                // Keep batch lookup resilient
            }
        }

        return results;
    }

    public async Task<ModVerificationResult?> VerifyByFingerprintAsync(DiscoveredMod mod, CancellationToken ct = default)
    {
        if (mod.Hashes.Murmur2 == 0)
            return null;

        if (string.IsNullOrEmpty(_apiKey))
        {
            return new ModVerificationResult
            {
                State = ModVerificationState.VERIFICATION_UNAVAILABLE,
                Provider = "CurseForge",
                Explanation = "CurseForge fingerprint computed locally, but CURSEFORGE_API_KEY is not configured.",
                Limitations = "Set CURSEFORGE_API_KEY or pass --curseforge-key to enable live CurseForge /v1/fingerprints/432 batch lookups."
            };
        }

        var batch = await VerifyBatchByFingerprintsAsync(new[] { mod }, ct);
        return batch.TryGetValue(mod.Hashes.Murmur2, out var hit) ? hit : null;
    }
}
