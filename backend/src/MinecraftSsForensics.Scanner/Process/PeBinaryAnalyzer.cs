using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using MinecraftSsForensics.Scanner.Cheats;

namespace MinecraftSsForensics.Scanner.Process;

public class PeSectionSummary
{
    public string Name { get; set; } = string.Empty;
    public uint VirtualSize { get; set; }
    public uint VirtualAddress { get; set; }
    public uint RawSize { get; set; }
    public uint RawAddress { get; set; }
    public uint Characteristics { get; set; }
    public double Entropy { get; set; }
}

public class PeAnalysisResult
{
    public bool IsValidPe { get; set; }
    public bool Is64Bit { get; set; }
    public bool IsDotNetAssembly { get; set; }
    public double MaxSectionEntropy { get; set; }
    public List<PeSectionSummary> Sections { get; set; } = new();
    public List<string> PackerSections { get; set; } = new();
    public List<string> ImportedDlls { get; set; } = new();
    public List<string> InjectionImports { get; set; } = new();
    public List<string> AntiDebugOrHollowImports { get; set; } = new();
    public List<string> InputMacroImports { get; set; } = new();
    public List<string> JvmAttachImports { get; set; } = new();
    public List<string> NativeHookStrings { get; set; } = new();
    public List<string> MatchedCheatStrings { get; set; } = new();
    public string? Error { get; set; }

    public bool HasHighEntropyPacking => MaxSectionEntropy >= 7.2 || PackerSections.Count > 0;
}

/// <summary>
/// Clean-room read-only Portable Executable (PE32/PE32+) analyzer.
/// Parses section entropy, packer signatures, Import Directory APIs, and bounded printable strings
/// without executing the inspected binary.
/// </summary>
public static class PeBinaryAnalyzer
{
    private const long MaxFileInspectBytes = 32L * 1024 * 1024;
    private const int MaxEntropySampleBytes = 2 * 1024 * 1024;
    private const int MaxStringScanBytes = 8 * 1024 * 1024;

    private static readonly HashSet<string> PackerSectionNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ".vmp0", ".vmp1", ".vmp2", "UPX0", "UPX1", "UPX2", "UPX!", ".themida", ".winlice", ".winlicense",
        ".enigma1", ".enigma2", ".petite", ".nsp0", ".nsp1", ".mpress1", ".mpress2",
        ".aspack", ".asdata", ".fsg", ".packed", ".shrink"
    };

    private static readonly HashSet<string> InjectionApiNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
        "NtWriteVirtualMemory", "NtMapViewOfSection", "VirtualAllocEx",
        "SetThreadContext", "QueueUserAPC", "NtCreateThreadEx"
    };

    private static readonly HashSet<string> AntiDebugOrHollowApiNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtGetContextThread", "NtSetContextThread",
        "VirtualProtectEx", "SuspendThread", "ResumeThread", "NtAllocateVirtualMemory",
        "InitializeProcThreadAttributeList"
    };

    private static readonly HashSet<string> InputMacroApiNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "SendInput", "mouse_event", "keybd_event", "SetWindowsHookExA", "SetWindowsHookExW",
        "GetAsyncKeyState", "GetKeyState", "RegisterRawInputDevices"
    };

    private static readonly HashSet<string> JvmAttachApiNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "JNI_GetCreatedJavaVMs", "AttachCurrentThread", "AttachCurrentThreadAsDaemon",
        "RedefineClasses", "RetransformClasses", "DefineClass"
    };

    public static PeAnalysisResult AnalyzeFile(string filePath)
    {
        var result = new PeAnalysisResult();
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            result.Error = "File does not exist.";
            return result;
        }

        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length < 64)
            {
                result.Error = "File smaller than DOS header.";
                return result;
            }
            if (fs.Length > MaxFileInspectBytes)
            {
                result.Error = $"Skipped deep PE analysis: file exceeds {MaxFileInspectBytes / (1024 * 1024)} MB safety limit.";
                return result;
            }

            using var br = new BinaryReader(fs, Encoding.ASCII, leaveOpen: true);

            // DOS Header
            ushort eMagic = br.ReadUInt16();
            if (eMagic != 0x5A4D) // MZ
            {
                result.Error = "Missing MZ DOS header.";
                return result;
            }

            fs.Position = 0x3C;
            int eLfanew = br.ReadInt32();
            if (eLfanew < 0x40 || eLfanew + 24 >= fs.Length)
            {
                result.Error = "Invalid e_lfanew offset.";
                return result;
            }

            // PE Signature + COFF Header
            fs.Position = eLfanew;
            uint peSig = br.ReadUInt32();
            if (peSig != 0x00004550) // "PE\0\0"
            {
                result.Error = "Invalid PE signature.";
                return result;
            }

            _ = br.ReadUInt16(); // Machine
            ushort numberOfSections = br.ReadUInt16();
            _ = br.ReadUInt32(); // TimeDateStamp
            _ = br.ReadUInt32(); // PointerToSymbolTable
            _ = br.ReadUInt32(); // NumberOfSymbols
            ushort sizeOfOptionalHeader = br.ReadUInt16();
            _ = br.ReadUInt16(); // Characteristics

            if (numberOfSections == 0 || numberOfSections > 96)
            {
                result.Error = $"Implausible PE section count: {numberOfSections}.";
                return result;
            }

            long optHeaderStart = fs.Position;
            if (optHeaderStart + sizeOfOptionalHeader > fs.Length || sizeOfOptionalHeader < 96)
            {
                result.Error = "Truncated PE OptionalHeader.";
                return result;
            }

            ushort optMagic = br.ReadUInt16();
            if (optMagic != 0x010B && optMagic != 0x020B)
            {
                result.Error = $"Unsupported OptionalHeader magic: 0x{optMagic:X}.";
                return result;
            }

            result.Is64Bit = optMagic == 0x020B;
            result.IsValidPe = true;

            int numRvaOffset = result.Is64Bit ? 108 : 92;
            uint importTableRva = 0;
            uint clrHeaderRva = 0;
            if (sizeOfOptionalHeader >= numRvaOffset + 4)
            {
                fs.Position = optHeaderStart + numRvaOffset;
                uint numberOfRvaAndSizes = Math.Min(br.ReadUInt32(), 16u);
                long dataDirsStart = fs.Position;
                if (numberOfRvaAndSizes >= 2 && dataDirsStart + 16 <= optHeaderStart + sizeOfOptionalHeader)
                {
                    fs.Position = dataDirsStart + 8; // DataDirectory[1] = Import Table
                    importTableRva = br.ReadUInt32();
                }
                if (numberOfRvaAndSizes >= 15 && dataDirsStart + 15 * 8 <= optHeaderStart + sizeOfOptionalHeader)
                {
                    fs.Position = dataDirsStart + 14 * 8; // DataDirectory[14] = CLR Runtime Header
                    clrHeaderRva = br.ReadUInt32();
                    result.IsDotNetAssembly = clrHeaderRva != 0;
                }
            }

            // Section Headers
            long sectionTablePos = optHeaderStart + sizeOfOptionalHeader;
            if (sectionTablePos + numberOfSections * 40L > fs.Length)
            {
                result.Error = "Truncated section table.";
                return result;
            }

            fs.Position = sectionTablePos;
            for (int i = 0; i < numberOfSections; i++)
            {
                byte[] nameBytes = br.ReadBytes(8);
                string secName = Encoding.ASCII.GetString(nameBytes).TrimEnd('\0', ' ');
                uint virtualSize = br.ReadUInt32();
                uint virtualAddr = br.ReadUInt32();
                uint rawSize = br.ReadUInt32();
                uint rawAddr = br.ReadUInt32();
                fs.Position += 12; // relocs, linenums, counts
                uint characteristics = br.ReadUInt32();

                var sec = new PeSectionSummary
                {
                    Name = secName,
                    VirtualSize = virtualSize,
                    VirtualAddress = virtualAddr,
                    RawSize = rawSize,
                    RawAddress = rawAddr,
                    Characteristics = characteristics
                };

                if (PackerSectionNames.Contains(secName) && !result.PackerSections.Contains(secName))
                {
                    result.PackerSections.Add(secName);
                }

                result.Sections.Add(sec);
            }

            // Calculate Shannon entropy per section
            foreach (var sec in result.Sections)
            {
                if (sec.RawSize == 0 || sec.RawAddress == 0 || sec.RawAddress >= fs.Length) continue;
                int toRead = (int)Math.Min(Math.Min(sec.RawSize, (uint)MaxEntropySampleBytes), (uint)(fs.Length - sec.RawAddress));
                if (toRead < 256) continue;

                fs.Position = sec.RawAddress;
                byte[] buf = new byte[toRead];
                int read = fs.Read(buf, 0, toRead);
                double entropy = ComputeShannonEntropy(buf, read);
                sec.Entropy = Math.Round(entropy, 2);
                if (sec.Entropy > result.MaxSectionEntropy)
                {
                    result.MaxSectionEntropy = sec.Entropy;
                }
            }

            // Parse Import Directory Table
            if (importTableRva != 0)
            {
                ParseImports(fs, br, result, importTableRva);
            }

            // Bounded high-specificity string scan (ASCII & UTF-16LE)
            ScanStrings(fs, result);
        }
        catch (Exception ex)
        {
            result.Error = ex.Message;
        }

        return result;
    }

    private static void ParseImports(FileStream fs, BinaryReader br, PeAnalysisResult result, uint importDirRva)
    {
        if (!TryRvaToFileOffset(result.Sections, importDirRva, out long importOffset)) return;
        if (importOffset < 0 || importOffset + 20 > fs.Length) return;

        for (int dllIdx = 0; dllIdx < 64; dllIdx++)
        {
            long descPos = importOffset + dllIdx * 20L;
            if (descPos + 20 > fs.Length) break;

            fs.Position = descPos;
            uint originalFirstThunk = br.ReadUInt32();
            uint timeDateStamp = br.ReadUInt32();
            uint forwarderChain = br.ReadUInt32();
            uint nameRva = br.ReadUInt32();
            uint firstThunk = br.ReadUInt32();

            if (originalFirstThunk == 0 && nameRva == 0 && firstThunk == 0 && timeDateStamp == 0 && forwarderChain == 0)
                break;

            if (nameRva != 0 && TryRvaToFileOffset(result.Sections, nameRva, out long dllNameOff))
            {
                string dllName = ReadAsciiZ(fs, dllNameOff, 128);
                if (!string.IsNullOrEmpty(dllName) && !result.ImportedDlls.Contains(dllName, StringComparer.OrdinalIgnoreCase))
                {
                    result.ImportedDlls.Add(dllName);
                }
            }

            uint thunkRva = originalFirstThunk != 0 ? originalFirstThunk : firstThunk;
            if (thunkRva == 0 || !TryRvaToFileOffset(result.Sections, thunkRva, out long thunkOff))
                continue;

            int entrySize = result.Is64Bit ? 8 : 4;
            for (int fnIdx = 0; fnIdx < 256; fnIdx++)
            {
                long entryPos = thunkOff + fnIdx * (long)entrySize;
                if (entryPos + entrySize > fs.Length) break;

                fs.Position = entryPos;
                ulong val = result.Is64Bit ? br.ReadUInt64() : br.ReadUInt32();
                if (val == 0) break;

                bool isOrdinal = result.Is64Bit ? (val & 0x8000000000000000UL) != 0 : (val & 0x80000000UL) != 0;
                if (isOrdinal) continue;

                uint hintNameRva = (uint)(val & 0x7FFFFFFFUL);
                if (!TryRvaToFileOffset(result.Sections, hintNameRva, out long hintOff)) continue;
                if (hintOff + 3 >= fs.Length) continue;

                string apiName = ReadAsciiZ(fs, hintOff + 2, 128);
                if (string.IsNullOrEmpty(apiName)) continue;

                if (InjectionApiNames.Contains(apiName) && !result.InjectionImports.Contains(apiName))
                    result.InjectionImports.Add(apiName);
                else if (AntiDebugOrHollowApiNames.Contains(apiName) && !result.AntiDebugOrHollowImports.Contains(apiName))
                    result.AntiDebugOrHollowImports.Add(apiName);
                else if (InputMacroApiNames.Contains(apiName) && !result.InputMacroImports.Contains(apiName))
                    result.InputMacroImports.Add(apiName);
                else if (JvmAttachApiNames.Contains(apiName) && !result.JvmAttachImports.Contains(apiName))
                    result.JvmAttachImports.Add(apiName);
            }
        }
    }

    private static bool TryRvaToFileOffset(List<PeSectionSummary> sections, uint rva, out long offset)
    {
        foreach (var s in sections)
        {
            uint span = Math.Max(s.VirtualSize, s.RawSize);
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + span)
            {
                uint delta = rva - s.VirtualAddress;
                if (delta < s.RawSize)
                {
                    offset = (long)s.RawAddress + delta;
                    return true;
                }
            }
        }
        offset = 0;
        return false;
    }

    private static string ReadAsciiZ(FileStream fs, long offset, int maxLen)
    {
        if (offset < 0 || offset >= fs.Length) return string.Empty;
        fs.Position = offset;
        var sb = new StringBuilder(32);
        for (int i = 0; i < maxLen && fs.Position < fs.Length; i++)
        {
            int b = fs.ReadByte();
            if (b <= 0 || b < 0x20 || b > 0x7E) break;
            sb.Append((char)b);
        }
        return sb.ToString();
    }

    private static readonly string[] HookMarkerTokens =
    {
        "JNI_GetCreatedJavaVMs", "RetransformClasses", "RedefineClasses",
        "AddToBootstrapClassLoaderSearch", "GetAllLoadedClasses",
        "wglSwapBuffers", "MH_CreateHook", "MinHook"
    };

    private static void ScanStrings(FileStream fs, PeAnalysisResult result)
    {
        fs.Position = 0;
        long limit = Math.Min(fs.Length, MaxStringScanBytes);
        byte[] buf = new byte[Math.Min(limit, 512 * 1024)];
        long readTotal = 0;
        var ascii = new StringBuilder(64);
        var wide = new StringBuilder(64);

        static void CheckString(string token, PeAnalysisResult res)
        {
            string? hit = CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(token);
            if (hit != null && !res.MatchedCheatStrings.Contains(hit, StringComparer.OrdinalIgnoreCase))
                res.MatchedCheatStrings.Add(hit);

            foreach (var hook in HookMarkerTokens)
            {
                if (token.Contains(hook, StringComparison.OrdinalIgnoreCase) &&
                    !res.NativeHookStrings.Contains(hook, StringComparer.OrdinalIgnoreCase))
                {
                    res.NativeHookStrings.Add(hook);
                }
            }
        }

        while (readTotal < limit && result.MatchedCheatStrings.Count < 20)
        {
            int n = fs.Read(buf, 0, (int)Math.Min(buf.Length, limit - readTotal));
            if (n <= 0) break;
            readTotal += n;

            for (int i = 0; i < n && result.MatchedCheatStrings.Count < 20; i++)
            {
                byte b = buf[i];
                if (b >= 0x20 && b <= 0x7E)
                {
                    ascii.Append((char)b);
                    if (ascii.Length > 256) ascii.Remove(0, 128);
                }
                else
                {
                    if (ascii.Length >= 8)
                        CheckString(ascii.ToString(), result);
                    ascii.Clear();
                }
            }

            for (int i = 0; i + 1 < n && result.MatchedCheatStrings.Count < 20; i += 2)
            {
                byte lo = buf[i];
                byte hi = buf[i + 1];
                if (hi == 0 && lo >= 0x20 && lo <= 0x7E)
                {
                    wide.Append((char)lo);
                    if (wide.Length > 256) wide.Remove(0, 128);
                }
                else
                {
                    if (wide.Length >= 8)
                        CheckString(wide.ToString(), result);
                    wide.Clear();
                }
            }
        }
    }

    public static double ComputeShannonEntropy(byte[] data, int length)
    {
        if (length <= 0) return 0.0;
        Span<int> counts = stackalloc int[256];
        for (int i = 0; i < length; i++) counts[data[i]]++;

        double entropy = 0.0;
        double lenD = length;
        for (int i = 0; i < 256; i++)
        {
            if (counts[i] == 0) continue;
            double p = counts[i] / lenD;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }
}
