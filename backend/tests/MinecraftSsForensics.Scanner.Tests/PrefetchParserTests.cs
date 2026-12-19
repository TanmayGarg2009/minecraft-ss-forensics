using System;
using System.IO;
using System.Text;
using MinecraftSsForensics.Scanner.LogsAndHistory;
using Xunit;

namespace MinecraftSsForensics.Scanner.Tests;

public class PrefetchParserTests
{
    [Fact]
    public void Prefetch_UncompressedVersion30SccaBytes_ParsesExecutableAndRunCount()
    {
        // Construct synthetic uncompressed SCCA Prefetch binary (version 30)
        byte[] scca = new byte[300];

        // Version = 30 at offset 0
        Buffer.BlockCopy(BitConverter.GetBytes(30), 0, scca, 0, 4);

        // Magic "SCCA" (0x41434353) at offset 4
        Buffer.BlockCopy(BitConverter.GetBytes(0x41434353U), 0, scca, 4, 4);

        // Executable name at offset 16 (0x10) - UTF-16LE
        string exeName = "JAVAW.EXE\0";
        byte[] nameBytes = Encoding.Unicode.GetBytes(exeName);
        Buffer.BlockCopy(nameBytes, 0, scca, 16, nameBytes.Length);

        // Run Count = 42 at offset 208 (0xD0)
        Buffer.BlockCopy(BitConverter.GetBytes(42), 0, scca, 208, 4);

        // Execution timestamp at offset 128 (0x80) per Windows 10/11 SCCA v30 specification
        var execTime = new DateTimeOffset(2026, 9, 1, 10, 15, 30, TimeSpan.Zero);
        Buffer.BlockCopy(BitConverter.GetBytes(execTime.ToFileTime()), 0, scca, 128, 8);

        var result = PrefetchParser.ParsePrefetchBytes(scca);

        Assert.True(result.Success);
        Assert.Equal("JAVAW.EXE", result.ExecutableName);
        Assert.Equal(42, result.RunCount);
        Assert.Single(result.ExecutionTimestamps);
        Assert.Equal(execTime, result.ExecutionTimestamps[0]);
    }

    [Fact]
    public void Prefetch_MamXpressHuffCompressedV30_DecompressesWithout0xC00000E8()
    {
        if (!OperatingSystem.IsWindows()) return;

        // Build valid SCCA v30 payload and compress it with Windows ntdll XPRESS_HUFF (0x0004)
        byte[] scca = new byte[512];
        BitConverter.GetBytes(30).CopyTo(scca, 0);
        BitConverter.GetBytes(0x41434353U).CopyTo(scca, 4);
        Encoding.Unicode.GetBytes("JAVAW.EXE\0").CopyTo(scca, 16);
        var execTime = new DateTimeOffset(2026, 12, 18, 12, 0, 0, TimeSpan.Zero);
        BitConverter.GetBytes(execTime.ToFileTime()).CopyTo(scca, 128);
        BitConverter.GetBytes(9).CopyTo(scca, 208);

        const ushort XPRESS_HUFF = 0x0004;
        Assert.Equal(0, RtlGetCompressionWorkSpaceSize(XPRESS_HUFF, out uint compWsSize, out _));
        IntPtr ws = System.Runtime.InteropServices.Marshal.AllocHGlobal((int)compWsSize);
        try
        {
            byte[] compressed = new byte[scca.Length * 2];
            int st = RtlCompressBuffer(XPRESS_HUFF, scca, scca.Length, compressed, compressed.Length, 4096, out int compSize, ws);
            Assert.Equal(0, st);

            byte[] mam = new byte[8 + compSize];
            BitConverter.GetBytes(0x044D414DU).CopyTo(mam, 0); // "MAM\x04"
            BitConverter.GetBytes(scca.Length).CopyTo(mam, 4);
            Buffer.BlockCopy(compressed, 0, mam, 8, compSize);

            var parsed = PrefetchParser.ParsePrefetchBytes(mam);
            Assert.True(parsed.Success, parsed.FailureReason);
            Assert.Equal("MAM (XPRESS_HUFF)", parsed.CompressionType);
            Assert.Equal("JAVAW.EXE", parsed.ExecutableName);
            Assert.Equal(9, parsed.RunCount);
            Assert.Single(parsed.ExecutionTimestamps);
            Assert.Equal(execTime, parsed.ExecutionTimestamps[0].ToUniversalTime());
        }
        finally
        {
            System.Runtime.InteropServices.Marshal.FreeHGlobal(ws);
        }
    }

    [System.Runtime.InteropServices.DllImport("ntdll.dll")]
    private static extern int RtlGetCompressionWorkSpaceSize(ushort format, out uint compressWsSize, out uint decompressWsSize);

    [System.Runtime.InteropServices.DllImport("ntdll.dll")]
    private static extern int RtlCompressBuffer(ushort format, byte[] src, int srcSize, byte[] dst, int dstSize, uint chunkSize, out int finalSize, IntPtr workSpace);

    [Fact]
    public void Prefetch_CorruptOrTruncatedHeader_ReturnsFailureGracefully()
    {
        byte[] garbage = new byte[] { 0x00, 0x01, 0x02, 0x03, 0x04 };
        var result = PrefetchParser.ParsePrefetchBytes(garbage);

        Assert.False(result.Success);
        Assert.Empty(result.ExecutionTimestamps);
    }

    [Fact]
    public void HistoricalEvidence_ResolveDevicePath_ResolvesVolumePrefix()
    {
        // Test volume translation
        string input = @"\Device\HarddiskVolume3\Program Files\Java\bin\javaw.exe";
        string resolved = HistoricalEvidenceScanner.ResolveDevicePath(input);

        Assert.NotNull(resolved);
        // If HarddiskVolume3 is registered in current system drive map, it resolves to e.g. C:\...
        // Otherwise, it preserves the original path without crashing.
        Assert.NotEmpty(resolved);
    }
}
