using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace MinecraftSsLauncher;

/// <summary>
/// Standalone zero-prerequisite launcher for Minecraft SS Forensics (Windows).
/// Downloads the latest signed-checksum release binary, verifies SHA-256 fail-closed,
/// offers optional UAC elevation with graceful standard-user fallback, and launches the scanner.
/// Strictly read-only helper: never modifies Windows Defender or system security settings.
/// </summary>
internal static class Program
{
    private const string RepoSlug = "TanmayGarg2009/minecraft-ss-forensics";
    private const string PrimaryAsset = "MinecraftSsForensics-v5.2.0-win-x64.exe";
    private const string FallbackAsset = "MinecraftSsForensics.exe";
    private const string ReleaseBaseUrl = $"https://github.com/{RepoSlug}/releases/latest/download";

    private static async Task<int> Main(string[] args)
    {
        Console.WriteLine("========================================================================");
        Console.WriteLine("  Minecraft SS Forensics - Verified Launcher v5.2.0");
        Console.WriteLine("========================================================================");
        Console.WriteLine("Read-only local forensic scanner launcher.");
        Console.WriteLine("Downloads the release binary from GitHub and verifies SHA-256 locally.");
        Console.WriteLine();

        bool isElevated = IsAdministrator();
        if (!isElevated && !args.Contains("--no-elevate", StringComparer.OrdinalIgnoreCase))
        {
            Console.WriteLine("Note: Administrator rights enable Prefetch, Event Logs, and NTFS MFT checks.");
            Console.Write("Relaunch launcher as Administrator? [y/N]: ");
            string? ans = Console.ReadLine()?.Trim();
            if (!string.IsNullOrEmpty(ans) && ans.StartsWith("y", StringComparison.OrdinalIgnoreCase))
            {
                if (TryRelaunchElevated(args))
                    return 0;
                Console.WriteLine("Continuing as Standard User (restricted telemetry will be clearly labeled).");
                Console.WriteLine();
            }
        }

        string[] passThroughArgs = args.Where(a => !a.Equals("--no-elevate", StringComparison.OrdinalIgnoreCase)).ToArray();

        string installDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "MinecraftSsForensics");
        Directory.CreateDirectory(installDir);

        string exePath = Path.Combine(installDir, FallbackAsset);

        using var handler = new HttpClientHandler
        {
            SslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate
        };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(3) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("MinecraftSsLauncher/5.2.0");

        try
        {
            Console.WriteLine("[1/4] Fetching SHA-256 checksum manifest...");
            var checksums = await FetchChecksumsAsync(http);
            string selectedAsset;
            string expectedHash;

            if (checksums.TryGetValue(PrimaryAsset, out var primaryHash))
            {
                selectedAsset = PrimaryAsset;
                expectedHash = primaryHash;
            }
            else if (checksums.TryGetValue(FallbackAsset, out var fallbackHash))
            {
                selectedAsset = FallbackAsset;
                expectedHash = fallbackHash;
            }
            else
            {
                Console.Error.WriteLine("[ERROR] Published checksum manifest did not contain a win-x64 scanner binary.");
                return 1;
            }

            Console.WriteLine($"      Asset:    {selectedAsset}");
            Console.WriteLine($"      Expected: {expectedHash}");

            bool needsDownload = true;
            if (File.Exists(exePath))
            {
                string existingHash = ComputeSha256(exePath);
                if (string.Equals(existingHash, expectedHash, StringComparison.OrdinalIgnoreCase))
                {
                    Console.WriteLine("[2/4] Cached binary already matches published SHA-256.");
                    needsDownload = false;
                }
            }

            if (needsDownload)
            {
                Console.WriteLine("[2/4] Downloading release binary...");
                string tmpPath = exePath + ".download";
                using (var resp = await http.GetAsync($"{ReleaseBaseUrl}/{selectedAsset}", HttpCompletionOption.ResponseHeadersRead))
                {
                    resp.EnsureSuccessStatusCode();
                    await using var src = await resp.Content.ReadAsStreamAsync();
                    await using var dst = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None);
                    await src.CopyToAsync(dst);
                }

                Console.WriteLine("[3/4] Verifying SHA-256 integrity (fail-closed)...");
                string actualHash = ComputeSha256(tmpPath);
                Console.WriteLine($"      Actual:   {actualHash}");
                if (!string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase))
                {
                    try { File.Delete(tmpPath); } catch { }
                    Console.Error.WriteLine("[ERROR] SHA-256 mismatch! Downloaded file removed and will NOT be executed.");
                    return 2;
                }

                File.Move(tmpPath, exePath, overwrite: true);
                Console.WriteLine("      Cryptographic SHA-256 verified.");
            }
            else
            {
                Console.WriteLine("[3/4] SHA-256 verified against published manifest.");
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[ERROR] Download or verification failed: {ex.Message}");
            return 1;
        }

        Console.WriteLine("[4/4] Launching Minecraft SS Forensics...");
        Console.WriteLine();

        var psi = new ProcessStartInfo(exePath)
        {
            UseShellExecute = false
        };
        foreach (string a in passThroughArgs)
            psi.ArgumentList.Add(a);

        try
        {
            using var proc = Process.Start(psi);
            if (proc == null)
            {
                Console.Error.WriteLine("[ERROR] Failed to start scanner process.");
                return 1;
            }
            await proc.WaitForExitAsync();
            return proc.ExitCode;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[ERROR] Failed to run scanner: {ex.Message}");
            return 1;
        }
    }

    private static async Task<Dictionary<string, string>> FetchChecksumsAsync(HttpClient http)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string manifestName in new[] { "checksums.txt", "checksums.sha256" })
        {
            try
            {
                string body = await http.GetStringAsync($"{ReleaseBaseUrl}/{manifestName}");
                foreach (Match m in Regex.Matches(body, @"([0-9a-fA-F]{64})\s+\*?(\S+)"))
                {
                    string hash = m.Groups[1].Value.ToLowerInvariant();
                    string file = Path.GetFileName(m.Groups[2].Value.Trim());
                    if (!string.IsNullOrEmpty(file))
                        map[file] = hash;
                }
                if (map.Count > 0) return map;
            }
            catch { }
        }
        return map;
    }

    private static string ComputeSha256(string path)
    {
        using var fs = File.OpenRead(path);
        byte[] digest = SHA256.HashData(fs);
        return Convert.ToHexString(digest).ToLowerInvariant();
    }

    private static bool IsAdministrator()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private static bool TryRelaunchElevated(string[] args)
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            string? self = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(self)) return false;

            var psi = new ProcessStartInfo(self)
            {
                UseShellExecute = true,
                Verb = "runas"
            };
            foreach (string a in args)
                psi.ArgumentList.Add(a);
            psi.ArgumentList.Add("--no-elevate");
            Process.Start(psi);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
